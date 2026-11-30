//! The Docker install uses only the Ubuntu noble archive and Docker's signed repository.
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::error::{failed, refused, Result};
use crate::fsx::{self, Owner};

const ARCHIVE_KEY: &str = "F6ECB3762474EDA9D21B7022871920D1991BC93C";
const ARCHIVE_KEYRING: &str = "usr/share/keyrings/ubuntu-archive-keyring.gpg";

fn inspect_error(path: &Path, err: std::io::Error) -> crate::error::Error {
    refused(format!("Cannot verify {}: {err}. Check its owner and permissions.", path.display()))
}

// Resolve links one component at a time. Even a directory left via ".." must be safe:
// otherwise its owner can replace the next link without changing the final file.
fn trusted_path(top: &Path, path: &Path, owner: u32, links: usize) -> Result<PathBuf> {
    let rel = path.strip_prefix(top).map_err(|_| refused(format!("{} leaves the trusted path", path.display())))?;
    let mut here = top.to_owned();
    for part in rel.components() {
        match part {
            Component::Normal(name) => here.push(name),
            Component::ParentDir if here != top => {
                here.pop();
                continue;
            }
            _ => return Err(refused(format!("Cannot verify the path {}", path.display()))),
        }
        let m = fs::symlink_metadata(&here).map_err(|e| inspect_error(&here, e))?;
        let link = m.is_symlink();
        // Unix link permission bits do not control who may change the link. Its parent does.
        if m.uid() != owner || (!link && (m.mode() & 0o022 != 0 || !(m.is_file() || m.is_dir()))) {
            return Err(refused(format!("{} must be root-owned and writable only by root.", here.display())));
        }
        if link {
            if links >= 40 {
                return Err(refused(format!("Too many links in {}.", path.display())));
            }
            let target = fs::read_link(&here).map_err(|e| inspect_error(&here, e))?;
            let target = here.parent().expect("entry has a parent").join(target);
            here = trusted_path(top, &target, owner, links + 1)?;
        }
    }
    Ok(here)
}

fn inspect_tree(top: &Path, path: &Path, owner: u32, parents: &mut Vec<PathBuf>) -> Result<()> {
    let resolved = trusted_path(top, path, owner, 0)?;
    if fs::metadata(path).map_err(|e| inspect_error(path, e))?.is_dir() {
        if parents.contains(&resolved) {
            return Err(refused(format!("Directory link loop at {}.", path.display())));
        }
        let entries = fs::read_dir(&resolved).map_err(|e| inspect_error(path, e))?;
        parents.push(resolved);
        for entry in entries {
            inspect_tree(top, &entry.map_err(|e| inspect_error(path, e))?.path(), owner, parents)?;
        }
        parents.pop();
    }
    Ok(())
}

pub(super) fn preflight(top: &Path, owner: u32) -> Result<()> {
    fsx::open_trusted_dir(&top.join("etc/apt"), top, owner, None)?;
    inspect_tree(top, &top.join("etc/apt"), owner, &mut Vec::new())
}

pub(super) fn stage(top: &Path, owner: u32) -> Result<tempfile::TempDir> {
    let parent = top.join("var/lib/apt");
    fsx::open_trusted_dir(&parent, top, owner, None)?;
    tempfile::Builder::new()
        .prefix("ekka-docker-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&parent)
        .map_err(|e| failed(format!("Creating the apt staging directory: {e}")))
}

fn sources(arch: &str, stage: &Path) -> String {
    let archive =
        if arch == "arm64" { "https://ports.ubuntu.com/ubuntu-ports" } else { "https://archive.ubuntu.com/ubuntu" };
    let security = if arch == "arm64" { archive } else { "https://security.ubuntu.com/ubuntu" };
    let ubuntu = |uri, suites| {
        format!(
            "Types: deb\nURIs: {uri}\nSuites: {suites}\nComponents: main universe\n\
             Architectures: {arch}\nSigned-By: {}/ubuntu.gpg {ARCHIVE_KEY}\n",
            stage.display()
        )
    };
    format!(
        "{}\n{}\n{}",
        ubuntu(archive, "noble noble-updates"),
        ubuntu(security, "noble-security"),
        super::repository(arch, &stage.join("docker.asc"))
    )
}

pub(super) fn configure_stage(top: &Path, stage: &Path, root: Owner, arch: &str, key: &str) -> Result<()> {
    let ring = trusted_path(top, &top.join(ARCHIVE_KEYRING), root.uid, 0)?;
    let ring = fs::read(&ring).map_err(|e| inspect_error(&ring, e))?;
    let dir = fsx::open_trusted_dir(stage, top, root.uid, None)?;
    for name in ["empty", "lists", "archives"] {
        fsx::ensure_dir(&dir, name, 0o755, root, name)?;
    }
    // APT_CONFIG is read before the host's apt.conf and apt.conf.d. Keep includes in the stage too.
    let config =
        format!("Dir::Etc \"{}\";\nDir::Etc::parts \"empty\";\nDir::Etc::main \"/dev/null\";\n", stage.display());
    for (name, bytes) in [
        ("apt.conf", config.as_bytes()),
        ("verified.sources", sources(arch, stage).as_bytes()),
        ("ubuntu.gpg", &ring),
        ("docker.asc", key.as_bytes()),
        ("trusted.gpg", &[]),
    ] {
        fsx::write_at(&dir, name, bytes, 0o644, root)?;
    }
    // Let _apt traverse the completed stage to read its sources and public keys.
    fs::set_permissions(stage, fs::Permissions::from_mode(0o711)).map_err(|e| inspect_error(stage, e))
}

fn command(stage: &Path, args: &[&str]) -> Command {
    let mut cmd = super::command("/usr/bin/apt-get", stage);
    cmd.env("APT_CONFIG", stage.join("apt.conf"));
    for (option, name) in [
        ("Dir::Etc::sourcelist", "verified.sources"),
        ("Dir::Etc::sourceparts", "empty"),
        ("Dir::Etc::trusted", "trusted.gpg"),
        ("Dir::Etc::trustedparts", "empty"),
        ("Dir::State::lists", "lists"),
        ("Dir::Cache::archives", "archives"),
        ("Dir::Cache::pkgcache", "pkgcache.bin"),
        ("Dir::Cache::srcpkgcache", "srcpkgcache.bin"),
    ] {
        cmd.arg("-o").arg(format!("{option}={}", stage.join(name).display()));
    }
    cmd.args(args);
    cmd
}

pub(super) fn run(stage: &Path, args: &[&str]) -> Result<()> {
    let out = command(stage, args).output().map_err(|e| failed(format!("Cannot run apt-get: {e}")))?;
    if !out.status.success() {
        return Err(failed(format!(
            "apt-get {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::tests::me;
    use std::os::unix::fs::symlink;

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn apt_refuses_unsafe_files_and_parents_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path();
        let apt = top.join("etc/apt");
        fs::create_dir_all(&apt).unwrap();
        for file in [
            "sources.list",
            "apt.conf",
            "trusted.gpg",
            "preferences",
            "sources.list.d/old.list",
            "trusted.gpg.d/archive.gpg",
            "keyrings/archive.asc",
            "apt.conf.d/10local",
            "preferences.d/docker",
        ] {
            let path = apt.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"existing").unwrap();
            for mode in [0o664, 0o646] {
                chmod(&path, mode);
                assert!(preflight(top, me().uid).is_err(), "{file} {mode:o}");
                assert_eq!(fs::read(&path).unwrap(), b"existing");
            }
            chmod(&path, 0o644);
            assert!(preflight(top, me().uid).is_ok());
        }
        for path in [top.join("etc"), apt.clone(), apt.join("apt.conf.d")] {
            chmod(&path, 0o775);
            assert!(preflight(top, me().uid).is_err());
            chmod(&path, 0o755);
        }
        assert!(trusted_path(top, &apt.join("sources.list"), me().uid + 1, 0).is_err());
    }

    #[test]
    fn apt_checks_each_link_and_every_directory_to_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path();
        let keys = top.join("etc/apt/keyrings");
        let share = top.join("usr/share");
        fs::create_dir_all(&keys).unwrap();
        fs::create_dir_all(share.join("links")).unwrap();
        fs::write(share.join("archive.gpg"), []).unwrap();
        symlink("../archive.gpg", share.join("links/archive.gpg")).unwrap();
        symlink("../../../usr/share/links/archive.gpg", keys.join("ubuntu.gpg")).unwrap();
        assert!(preflight(top, me().uid).is_ok());
        chmod(&share.join("links"), 0o777);
        assert!(preflight(top, me().uid).is_err());
        chmod(&share.join("links"), 0o755);
        chmod(&share.join("archive.gpg"), 0o666);
        assert!(preflight(top, me().uid).is_err());
        fs::remove_file(share.join("archive.gpg")).unwrap();
        assert!(preflight(top, me().uid).is_err());
        symlink("links/archive.gpg", share.join("archive.gpg")).unwrap();
        assert!(preflight(top, me().uid).is_err());
    }

    #[test]
    fn staging_requires_a_trusted_parent_before_creating_anything() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path();
        let parent = top.join("var/lib/apt");
        fs::create_dir_all(&parent).unwrap();
        chmod(&parent, 0o777);
        assert!(stage(top, me().uid).is_err());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
        chmod(&parent, 0o755);
        let tmp = stage(top, me().uid).unwrap();
        assert_eq!(tmp.path().parent(), Some(parent.as_path()));
        assert_eq!(tmp.path().metadata().unwrap().mode() & 0o777, 0o700);
    }

    #[test]
    fn update_download_and_install_share_only_the_staged_archives_and_keys() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path();
        fs::create_dir_all(top.join("var/lib/apt")).unwrap();
        let ring = top.join(ARCHIVE_KEYRING);
        fs::create_dir_all(ring.parent().unwrap()).unwrap();
        fs::write(&ring, "archive fixture").unwrap();
        let tmp = stage(top, me().uid).unwrap();
        let stage = tmp.path();
        for (arch, archive, security) in [
            ("amd64", "archive.ubuntu.com/ubuntu", "security.ubuntu.com/ubuntu"),
            ("arm64", "ports.ubuntu.com/ubuntu-ports", "ports.ubuntu.com/ubuntu-ports"),
        ] {
            configure_stage(top, stage, me(), arch, "docker fixture").unwrap();
            assert_eq!(stage.metadata().unwrap().mode() & 0o777, 0o711);
            let source = fs::read_to_string(stage.join("verified.sources")).unwrap();
            let uris: Vec<_> = source.lines().filter_map(|l| l.strip_prefix("URIs: ")).collect();
            assert_eq!(
                uris,
                [
                    format!("https://{archive}"),
                    format!("https://{security}"),
                    "https://download.docker.com/linux/ubuntu".into()
                ]
            );
            let signed_by: Vec<_> = source.lines().filter_map(|l| l.strip_prefix("Signed-By: ")).collect();
            let ubuntu = format!("{}/ubuntu.gpg {ARCHIVE_KEY}", stage.display());
            assert_eq!(signed_by, [ubuntu.clone(), ubuntu, stage.join("docker.asc").display().to_string()]);
            assert_eq!(fs::read(stage.join("ubuntu.gpg")).unwrap(), b"archive fixture");
            assert_eq!(fs::read(stage.join("docker.asc")).unwrap(), b"docker fixture");
        }
        for action in ["update", "download", "install"] {
            let cmd = command(stage, &[action]);
            let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
            for (option, name) in [
                ("Dir::Etc::sourcelist", "verified.sources"),
                ("Dir::Etc::sourceparts", "empty"),
                ("Dir::Etc::trusted", "trusted.gpg"),
                ("Dir::Etc::trustedparts", "empty"),
                ("Dir::State::lists", "lists"),
                ("Dir::Cache::archives", "archives"),
                ("Dir::Cache::pkgcache", "pkgcache.bin"),
                ("Dir::Cache::srcpkgcache", "srcpkgcache.bin"),
            ] {
                let setting = format!("{option}={}", stage.join(name).display());
                assert!(args.windows(2).any(|a| a == ["-o", &setting]), "{action}: {option}");
            }
            assert!(cmd.get_envs().any(|(k, v)| k == "APT_CONFIG" && v == Some(stage.join("apt.conf").as_os_str())));
            assert_eq!(args.last(), Some(&action));
        }
        assert_eq!(fs::read_dir(stage.join("empty")).unwrap().count(), 0);
        chmod(&ring, 0o664);
        assert!(configure_stage(top, stage, me(), "arm64", "docker fixture").is_err());
    }
}
