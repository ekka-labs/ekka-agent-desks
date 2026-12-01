//! Linux POSIX ACLs on the Docker socket and its parent.
use std::path::Path;

use crate::error::{refused, Result};

#[derive(Clone, Copy)]
pub(super) enum SocketAcl {
    ParentDefault,
    LiveAccess,
}

impl SocketAcl {
    pub(super) fn read(self, path: &Path) -> Result<Option<Vec<u8>>> {
        use rustix::{fs, io::Errno};
        // One read up to the Linux xattr size limit. Follow /var/run to the actual socket parent.
        let mut bytes = vec![0; 65536];
        let result = match self {
            Self::ParentDefault => fs::getxattr(path, "system.posix_acl_default", bytes.as_mut_slice()),
            Self::LiveAccess => fs::lgetxattr(path, "system.posix_acl_access", bytes.as_mut_slice()),
        };
        match result {
            Ok(length) => {
                bytes.truncate(length);
                Ok(Some(bytes))
            }
            Err(Errno::NODATA | Errno::NOTSUP) => Ok(None),
            Err(e) => Err(refused(format!("Cannot read the ACL on {}: {e}. Check its permissions.", path.display()))),
        }
    }

    pub(super) fn check(self, acl: Option<&[u8]>, docker_gid: Option<u32>) -> Result<()> {
        let Some(bytes) = acl else { return Ok(()) };
        let remedy = match self {
            Self::ParentDefault => {
                "Review the default ACL on /var/run and remove write grants to other users or groups."
            }
            Self::LiveAccess => super::SOCKET_REMEDY,
        };
        let invalid = || refused(format!("Cannot verify the Docker socket ACL. {remedy}"));

        // linux/posix_acl_xattr.h: version 2 followed by little-endian (tag, permissions, id) entries.
        let body = bytes.strip_prefix(&2u32.to_le_bytes()).ok_or_else(invalid)?;
        let (entries, remainder) = body.as_chunks::<8>();
        if !remainder.is_empty() || entries.is_empty() {
            return Err(invalid());
        }

        const USER_OBJ: u16 = 1;
        const USER: u16 = 2;
        const GROUP_OBJ: u16 = 4;
        const GROUP: u16 = 8;
        const MASK: u16 = 16;
        const OTHER: u16 = 32;

        let mut mask = 0o7;
        let mut docker = 0;
        let mut named_outside = 0;
        let mut other = 0;
        for &[t0, t1, p0, p1, i0, i1, i2, i3] in entries {
            let perms = u16::from_le_bytes([p0, p1]);
            let id = u32::from_le_bytes([i0, i1, i2, i3]);
            match u16::from_le_bytes([t0, t1]) {
                USER_OBJ => (), // The socket owner is root.
                USER if id == 0 => (),
                // A default group entry applies to the new socket's owning group.
                GROUP_OBJ => docker |= perms,
                GROUP if Some(id) == docker_gid => docker |= perms,
                USER | GROUP => named_outside |= perms,
                MASK => mask = perms,
                OTHER => other = perms,
                _ => return Err(invalid()),
            }
        }

        if ((named_outside & mask) | other) & 0o2 != 0 {
            return Err(refused(format!(
                "The Docker socket ACL grants write access outside root and the docker group. {remedy}"
            )));
        }
        if matches!(self, Self::LiveAccess) && docker & mask & 0o6 != 0o6 {
            return Err(refused(format!("The socket ACL must give the docker group read and write access. {remedy}")));
        }
        Ok(())
    }
}
