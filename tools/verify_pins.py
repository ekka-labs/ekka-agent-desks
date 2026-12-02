"""Check deploy/pins.json, this setup's committed pins for NVIDIA's OpenShell and EKKA's backend adapter.

    python3 tools/verify_pins.py                    shape only: digests and checksums are well formed
    python3 tools/verify_pins.py --online           + each release tarball matches NVIDIA's checksums file,
                                                      and the binary inside it matches the committed sha256;
                                                      + each pinned adapter archive is the one ekka-backend's
                                                      release workflow built and signed for that version
                                                      (needs docker, for the pinned cosign)
    python3 tools/verify_pins.py --online --images  + the binary inside each pinned image matches too (needs docker)
    ... --machine <uname -m>                        only that processor type (an install checks its own only)

NVIDIA signs neither image, so the binary is the check: the committed sha256 must equal the binary in
NVIDIA's checksummed release tarball AND the binary in the image this setup runs. Each processor type this
setup installs on (PLATFORMS, keyed by `uname -m`) has its own release tarball and its own sha256, and each
is checked; the image is one multi-platform index, read once per platform. Setup compares against these
committed values, never against a page it fetches at run time.

The installer checks an adapter archive against its pin and the release's own checksum file, so the pin alone
decides which program runs. Here, when the pin is made, each pinned adapter archive (a pin with a version) must
hash to archive_sha256 AND to its line in the release's checksum file, carry a keyless signature by exactly
ekka-backend's release workflow (ekka_backend.release_workflow) run for the tag v<version>, and hold the program
whose sha256 is binary_sha256. The downloads go into a fresh temporary folder; nothing in them is run, and only
the named program is read out of the archive, in memory.
"""
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PINS = os.path.join(ROOT, "deploy", "pins.json")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
IMAGE = re.compile(r"^ghcr\.io/nvidia/openshell/[a-z-]+@sha256:[0-9a-f]{64}$")
COMPONENTS = ("gateway", "supervisor", "sandbox")
# `uname -m` of each machine this setup installs on, and the image platform docker runs there.
PLATFORMS = {"x86_64": "linux/amd64", "aarch64": "linux/arm64"}

# EKKA's backend adapter: ekka-backend's release workflow publishes, for a version tag, an archive per platform,
# a keyless cosign bundle beside each archive (<archive>.cosign.bundle) and one checksum file for all of them.
BACKEND = "https://github.com/ekka-labs/ekka-backend"
BACKEND_SUMS = "ekka-backend-checksums-sha256.txt"
BACKEND_BINARY = "ekka-backend"
ISSUER = "https://token.actions.githubusercontent.com"
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
WORKFLOW = re.compile(r"\.github/workflows/[A-Za-z0-9_-]+\.ya?ml")
COSIGN = re.compile(r"gcr\.io/projectsigstore/cosign:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}")
# Each adapter archive pin, by where it sits in pins.json, and the release target its archive is built for.
ADAPTERS = {"macos": "aarch64-apple-darwin",
            "linux.x86_64": "x86_64-unknown-linux-musl",
            "linux.aarch64": "aarch64-unknown-linux-musl"}
# One line of a checksum file as sha256sum and `shasum -a 256` write it: `<sha256>  <file name>`.
SUM_LINE = re.compile(r"([0-9a-f]{64})  (.+)")


def binary_sha256(pins, name, machine_name):
    """The committed sha256 of a component's binary for one processor type."""
    return pins[name]["platforms"][machine_name]["binary_sha256"]


def load(path=PINS):
    return load_all(path)["openshell"]


def load_all(path=PINS):
    with open(path) as f:
        return json.load(f)


def shape_errors(pins):
    """Every reason the pins are malformed; empty when they are well formed."""
    errors = []
    if not re.fullmatch(r"\d+\.\d+\.\d+", pins.get("version", "")):
        errors.append("version is not MAJOR.MINOR.PATCH")
    if pins.get("release") != f"https://github.com/NVIDIA/OpenShell/releases/download/v{pins.get('version')}":
        errors.append("release is not NVIDIA's download URL for this version")
    for machine in PLATFORMS:
        entry = pins.get("cli", {}).get("platforms", {}).get(machine, {})
        if (entry.get("release_asset") != f"openshell-{machine}-unknown-linux-musl.tar.gz"
                or not HEX64.fullmatch(entry.get("archive_sha256", ""))):
            errors.append(f"invalid CLI archive pin for {machine}")
    for name in COMPONENTS:
        c = pins.get(name) or {}
        if not IMAGE.fullmatch(c.get("image", "")):
            errors.append(f"{name}.image is not pinned by digest (ghcr.io/nvidia/openshell/...@sha256:<64 hex>)")
        if not c.get("binary_in_image", "").startswith("/"):
            errors.append(f"{name}.binary_in_image is not an absolute path")
        if not c.get("release_checksums"):
            errors.append(f"{name}.release_checksums is missing")
        platforms = c.get("platforms") or {}
        if sorted(platforms) != sorted(PLATFORMS):
            errors.append(f"{name}.platforms is not exactly {', '.join(sorted(PLATFORMS))}")
        for m in sorted(set(platforms) & set(PLATFORMS)):
            p = platforms[m] or {}
            if not HEX64.fullmatch(p.get("binary_sha256", "")):
                errors.append(f"{name}.platforms.{m}.binary_sha256 is not 64 lowercase hex")
            # NVIDIA's own file name for this processor type, so a pin cannot name another platform's tarball.
            libc = "musl" if name == "sandbox" else "gnu"
            if not re.fullmatch(rf"openshell-{name}-{m}-unknown-linux-{libc}\.tar\.gz", p.get("release_asset", "")):
                errors.append(f"{name}.platforms.{m}.release_asset is not NVIDIA's {m} tarball")
        shas = [(platforms.get(m) or {}).get("binary_sha256") for m in PLATFORMS]
        if len(set(shas)) != len(shas):
            errors.append(f"{name}: two processor types pin the same sha256")
    return errors


def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()


def release_binary_sha256(pins, name, machine_name):
    """The sha256 of the one binary in NVIDIA's release tarball, after checking the tarball itself."""
    c = pins[name]
    asset = c["platforms"][machine_name]["release_asset"]
    sums = fetch(f"{pins['release']}/{c['release_checksums']}").decode()
    want = [line.split()[0] for line in sums.splitlines() if line.endswith(" " + asset)]
    if len(want) != 1:
        raise SystemExit(f"{name}: {asset} is not listed exactly once in {c['release_checksums']}")
    blob = fetch(f"{pins['release']}/{asset}")
    if hashlib.sha256(blob).hexdigest() != want[0]:
        raise SystemExit(f"{name}: {asset} does not match NVIDIA's checksums file")
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as t:
        files = [m for m in t.getmembers() if m.isfile()]
        if len(files) != 1:
            raise SystemExit(f"{name}: expected one file in {asset}, found {len(files)}")
        return hashlib.sha256(t.extractfile(files[0]).read()).hexdigest()


def platform_image(image, platform):
    """<repo>@<digest> of one platform's image inside the pinned index, read from the index itself.

    Pulled by its own digest, not as `--platform` of the index: Docker's classic image store keeps one platform
    per digest and refuses a second ("cannot overwrite digest"; measured on GitHub's ubuntu-24.04 runner)."""
    raw = subprocess.run(["docker", "buildx", "imagetools", "inspect", "--raw", image],
                         check=True, capture_output=True).stdout
    if "sha256:" + hashlib.sha256(raw).hexdigest() != image.split("@", 1)[1]:
        raise SystemExit(f"{image}: the registry answered an index that is not the pinned digest")
    want_os, want_arch = platform.split("/")
    found = [m["digest"] for m in json.loads(raw).get("manifests", [])
             if (m.get("platform") or {}).get("os") == want_os and (m.get("platform") or {}).get("architecture") == want_arch]
    if len(found) != 1:
        raise SystemExit(f"{image}: the pinned index holds {len(found)} images for {platform}, not one")
    return image.split("@", 1)[0] + "@" + found[0]


def image_binary_sha256(pins, name, machine_name):
    """The sha256 of the binary inside the pinned image for one platform (docker pull, create, cp; nothing runs)."""
    c = pins[name]
    platform = PLATFORMS[machine_name]
    ref = platform_image(c["image"], platform)
    subprocess.run(["docker", "pull", "-q", "--platform", platform, ref], check=True, stdout=subprocess.DEVNULL)
    cid = subprocess.run(["docker", "create", "--platform", platform, ref, "x"],
                         check=True, capture_output=True, text=True).stdout.strip()
    try:
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "bin")
            subprocess.run(["docker", "cp", f"{cid}:{c['binary_in_image']}", out], check=True)
            with open(out, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
    finally:
        subprocess.run(["docker", "rm", cid], stdout=subprocess.DEVNULL)


def adapter_pin(doc, where):
    """The ekka_backend archive pin in the section `where` names ("macos", "linux.x86_64", ...)."""
    node = doc
    for key in where.split("."):
        node = node.get(key) if isinstance(node, dict) else None
    node = node.get("ekka_backend") if isinstance(node, dict) else None
    return node if isinstance(node, dict) else {}


def adapter_shape_errors(doc):
    """Every reason the adapter pins are malformed. A pin with no version is not pinned yet and is skipped."""
    errors = []
    b = doc.get("ekka_backend") or {}
    if not WORKFLOW.fullmatch(str(b.get("release_workflow"))):
        errors.append("ekka_backend.release_workflow is not .github/workflows/<name>.yml")
    if not COSIGN.fullmatch(str(b.get("cosign_image"))):
        errors.append("ekka_backend.cosign_image is not gcr.io/projectsigstore/cosign:v<version>@sha256:<64 hex>")
    for where, target in ADAPTERS.items():
        a = adapter_pin(doc, where)
        if a.get("version") is None:
            continue
        at = f"{where}.ekka_backend"
        if not VERSION.fullmatch(str(a["version"])):
            errors.append(f"{at}.version is not MAJOR.MINOR.PATCH")
        if a.get("release") != f"{BACKEND}/releases/download":
            errors.append(f"{at}.release is not ekka-backend's download URL")
        if a.get("release_asset") != f"ekka-backend-{target}.tar.gz":
            errors.append(f"{at}.release_asset is not ekka-backend's {target} archive")
        if a.get("release_checksums") != BACKEND_SUMS:
            errors.append(f"{at}.release_checksums is not {BACKEND_SUMS}")
        if a.get("binary") != BACKEND_BINARY:
            errors.append(f"{at}.binary is not {BACKEND_BINARY}")
        for key in ("archive_sha256", "binary_sha256"):
            if not HEX64.fullmatch(str(a.get(key))):
                errors.append(f"{at}.{key} is not 64 lowercase hex")
    return errors


def adapter_signer(doc, version):
    """The one identity that may sign an adapter archive of `version`: ekka-backend's release workflow, as
    ekka_backend.release_workflow names it, run for exactly the tag v<version>. An exact identity, not a pattern:
    a signature from the same workflow for another tag is refused."""
    return f"{BACKEND}/{doc['ekka_backend']['release_workflow']}@refs/tags/v{version}"


def cosign_verify_blob(cosign_image, folder, blob, bundle, identity, run=subprocess.run):
    """None when the pinned cosign finds `bundle` a valid keyless signature of `blob` (both files in `folder`) by
    exactly `identity`, certified by GitHub Actions; otherwise cosign's last line of complaint. The folder is
    mounted read-only; cosign runs as its image's own user."""
    r = run(["docker", "run", "--rm", "--mount", f"type=bind,source={folder},target=/blobs,readonly", cosign_image,
             "verify-blob", "--bundle", f"/blobs/{bundle}",
             "--certificate-identity", identity, "--certificate-oidc-issuer", ISSUER, f"/blobs/{blob}"],
            capture_output=True, text=True)
    if r.returncode == 0:
        return None
    said = [" ".join(line.split()) for line in (r.stderr or "").splitlines() if line.strip()]
    return (said[-1] if said else f"cosign exited {r.returncode}")[:300]


def program_sha256(path, name):
    """The sha256 of the one regular file called `name` at the top of the gzip tarball at `path`, read in memory
    (nothing is written out, nothing is run); None when there is not exactly one."""
    with tarfile.open(path, mode="r:gz") as t:
        found = [m for m in t.getmembers() if m.name == name]
        if len(found) != 1 or not found[0].isreg():
            return None
        h, f = hashlib.sha256(), t.extractfile(found[0])
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
        return h.hexdigest()


def adapter_archive_error(doc, where, fetch=fetch, run=subprocess.run):
    """Why the adapter archive pinned in `where` is not the one ekka-backend's release workflow built and signed
    for the pinned version; None when it is. One line, naming what did not match."""
    a = adapter_pin(doc, where)
    version, asset, sums = a["version"], a["release_asset"], a["release_checksums"]
    identity = adapter_signer(doc, version)
    with tempfile.TemporaryDirectory() as folder:
        # A fresh folder per pin, local names fixed here (never taken from the release). The pinned cosign runs as
        # its image's own user and reads the folder through a read-only mount, so it must be able to read it.
        os.chmod(folder, 0o755)
        got = {}
        for local, remote in (("archive.tar.gz", asset), ("archive.tar.gz.cosign.bundle", f"{asset}.cosign.bundle"),
                              ("checksums.txt", sums)):
            url = f"{a['release']}/v{version}/{remote}"
            try:
                got[local] = fetch(url)
            except (OSError, ValueError) as e:   # urllib's network and HTTP errors are OSErrors
                return f"cannot download {remote} from the v{version} release: {' '.join(str(e).split())}"
            with open(os.path.join(folder, local), "xb") as f:
                f.write(got[local])
            os.chmod(os.path.join(folder, local), 0o644)
        archive_sha = hashlib.sha256(got["archive.tar.gz"]).hexdigest()
        if archive_sha != a["archive_sha256"]:
            return f"{asset} has sha256 {archive_sha}, not the pinned archive_sha256 {a['archive_sha256']}"
        listed = [m.group(1) for m in (SUM_LINE.fullmatch(line) for line in
                                       got["checksums.txt"].decode("utf-8", errors="replace").splitlines())
                  if m and m.group(2) == asset]
        if len(listed) != 1:
            return f"{sums} lists {asset} {len(listed)} times, not once"
        if listed[0] != archive_sha:
            return f"{sums} lists {asset} as {listed[0]}, not its sha256 {archive_sha}"
        complaint = cosign_verify_blob(doc["ekka_backend"]["cosign_image"], folder, "archive.tar.gz",
                                       "archive.tar.gz.cosign.bundle", identity, run=run)
        if complaint is not None:
            return f"{asset} is not signed by {identity}: {complaint}"
        try:
            program = program_sha256(os.path.join(folder, "archive.tar.gz"), a["binary"])
        except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
            return f"{asset} is not a gzip tarball: {' '.join(str(e).split())}"
        if program is None:
            return f"{asset} holds no single regular file named {a['binary']}"
        if program != a["binary_sha256"]:
            return (f"the {a['binary']} in {asset} has sha256 {program}, "
                    f"not the pinned binary_sha256 {a['binary_sha256']}")
    return None


def main(argv):
    doc = load_all()
    pins = doc["openshell"]
    errors = shape_errors(pins) + adapter_shape_errors(doc)
    if errors:
        print("\n".join(f"pins: {e}" for e in errors))
        return 1
    if argv == ["--version"]:
        print(pins["version"])
        return 0
    if argv[:1] == ["--cli-pin"]:
        if len(argv) != 3 or argv[1] not in PLATFORMS or argv[2] not in ("release_asset", "archive_sha256"):
            return 1
        print(pins["cli"]["platforms"][argv[1]][argv[2]])
        return 0
    print(f"pins: shape OK (OpenShell {pins['version']})")
    failed = False
    machines = list(PLATFORMS)
    if "--machine" in argv:
        i = argv.index("--machine")
        only = argv[i + 1] if i + 1 < len(argv) else ""
        if only not in PLATFORMS:
            print(f"pins: no pins for processor type '{only}'; pinned: {', '.join(PLATFORMS)}")
            return 1
        machines = [only]
    for name in COMPONENTS:
        for m in machines:
            want = binary_sha256(pins, name, m)
            checks = []
            if "--online" in argv:
                checks.append(("NVIDIA's release tarball", release_binary_sha256(pins, name, m)))
            if "--images" in argv:
                checks.append((f"the pinned image ({PLATFORMS[m]})", image_binary_sha256(pins, name, m)))
            for where, got in checks:
                ok = got == want
                failed |= not ok
                print(f"pins: {name} {m} binary in {where}: {'matches' if ok else 'DIFFERS: ' + got}")
    adapters = [f"linux.{m}" for m in machines] if "--machine" in argv else list(ADAPTERS)
    for where in adapters if "--online" in argv else []:
        version = adapter_pin(doc, where).get("version")
        if version is None:
            print(f"pins: {where}.ekka_backend: no adapter version pinned, its release check is skipped")
            continue
        why = adapter_archive_error(doc, where)
        failed |= why is not None
        print(f"pins: {where}.ekka_backend v{version}: " + (why or "the pinned archive, listed in its release's "
              f"checksum file, signed by {adapter_signer(doc, version)}, and its program is the pinned binary"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
