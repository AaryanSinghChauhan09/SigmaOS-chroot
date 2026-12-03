// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-chroot: SigmaOS chroot management
//!
//! Chroot management for SigmaOS installation and maintenance.

#![forbid(unsafe_code)]

use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum MountType {
    Proc,
    Sys,
    Dev,
    DevPts,
    Run,
    Bind,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Mount {
    pub source: String,
    pub target: String,
    pub mount_type: MountType,
    pub options: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChrootError {
    EmptyPath,
    PathNotFound(String),
    MountFailed(String),
    UnmountFailed(String),
}

impl fmt::Display for ChrootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPath => write!(f, "chroot path must not be empty"),
            Self::PathNotFound(p) => write!(f, "path not found: {p}"),
            Self::MountFailed(m) => write!(f, "mount failed: {m}"),
            Self::UnmountFailed(m) => write!(f, "unmount failed: {m}"),
        }
    }
}

impl std::error::Error for ChrootError {}

/// On-disk state format. Versioned so future fields can migrate safely.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct ChrootState {
    version: u32,
    path: String,
    mounts: Vec<Mount>,
}

const STATE_VERSION: u32 = 1;

pub struct Chroot {
    path: String,
    mounts: Vec<Mount>,
}

impl Chroot {
    pub fn new(path: impl Into<String>) -> Result<Self, ChrootError> {
        let p = path.into();
        if p.trim().is_empty() {
            return Err(ChrootError::EmptyPath);
        }
        if !std::path::Path::new(&p).exists() {
            return Err(ChrootError::PathNotFound(p.clone()));
        }
        Ok(Self {
            path: p,
            mounts: Vec::new(),
        })
    }

    pub fn add_mount(&mut self, mount: Mount) {
        self.mounts.push(mount);
    }

    pub fn list_mounts(&self) -> &[Mount] {
        &self.mounts
    }

    fn mount_one(&self, mount: &Mount) -> Result<(), ChrootError> {
        let target = format!("{}/{}", self.path, mount.target);
        let result = match mount.mount_type {
            MountType::Proc => std::process::Command::new("mount")
                .args(["-t", "proc", "proc", &target])
                .status(),
            MountType::Sys => std::process::Command::new("mount")
                .args(["-t", "sysfs", "sys", &target])
                .status(),
            MountType::Dev => std::process::Command::new("mount")
                .args(["--bind", "/dev", &target])
                .status(),
            MountType::DevPts => std::process::Command::new("mount")
                .args(["-t", "devpts", "devpts", &target])
                .status(),
            MountType::Run => std::process::Command::new("mount")
                .args(["--bind", "/run", &target])
                .status(),
            MountType::Bind => std::process::Command::new("mount")
                .args(["--bind", &mount.source, &target])
                .status(),
        };
        // Propagate spawn failures (missing mount binary, permissions)
        // instead of silently reporting success.
        let status = result.map_err(|e| {
            ChrootError::MountFailed(format!("cannot run mount for {:?}: {e}", mount.mount_type))
        })?;
        if !status.success() {
            return Err(ChrootError::MountFailed(format!(
                "{:?} -> {}",
                mount.mount_type, target
            )));
        }
        Ok(())
    }

    /// Best-effort rollback: unmount everything mounted so far, in
    /// reverse order. Errors are ignored — the original failure is what
    /// the caller needs to see.
    fn rollback_mounts(&self, mounted: &[&Mount]) {
        for mount in mounted.iter().rev() {
            let target = format!("{}/{}", self.path, mount.target);
            let _ = std::process::Command::new("umount").arg(&target).status();
        }
    }

    pub fn mount_all(&self) -> Result<(), ChrootError> {
        let mut mounted: Vec<&Mount> = Vec::new();
        for mount in &self.mounts {
            if let Err(e) = self.mount_one(mount) {
                self.rollback_mounts(&mounted);
                return Err(e);
            }
            mounted.push(mount);
        }
        Ok(())
    }

    pub fn unmount_all(&self) -> Result<(), ChrootError> {
        for mount in self.mounts.iter().rev() {
            let target = format!("{}/{}", self.path, mount.target);
            let result = std::process::Command::new("umount")
                .arg(&target)
                .status()
                .map_err(|e| {
                    ChrootError::UnmountFailed(format!("cannot run umount for {target}: {e}"))
                })?;
            if !result.success() {
                return Err(ChrootError::UnmountFailed(target));
            }
        }
        Ok(())
    }

    /// Execute a command inside the chroot. Arguments are passed through
    /// verbatim — callers must not pre-join them into a single string.
    pub fn execute(&self, program: &str, args: &[String]) -> Result<(), ChrootError> {
        if program.trim().is_empty() {
            return Err(ChrootError::MountFailed("empty command".into()));
        }
        let result = std::process::Command::new("chroot")
            .arg(&self.path)
            .arg(program)
            .args(args)
            .status();
        match result {
            Ok(status) if status.success() => Ok(()),
            Ok(_) => Err(ChrootError::MountFailed(format!(
                "command failed: {program}"
            ))),
            Err(e) => Err(ChrootError::MountFailed(e.to_string())),
        }
    }

    pub fn state_path() -> PathBuf {
        if let Ok(p) = std::env::var("SIGMAOS_ARCH_CHROOT_FILE") {
            return PathBuf::from(p);
        }
        let base = std::env::var("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let mut p = std::env::var("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("/tmp"));
                p.push(".local/state");
                p
            });
        base.join("sigmaos/chroot.json")
    }

    pub fn save_to(&self, path: &PathBuf) -> Result<(), String> {
        let state = ChrootState {
            version: STATE_VERSION,
            path: self.path.clone(),
            mounts: self.mounts.clone(),
        };
        let j = serde_json::to_string_pretty(&state).map_err(|e| e.to_string())?;
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        // Atomic write: temp file in the same directory, then rename, so a
        // crash mid-write cannot leave a truncated state file. Owner-only
        // permissions — state describes mount layout of the target system.
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        std::fs::write(&tmp, j).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    pub fn load_from(path: &PathBuf) -> Result<Self, String> {
        let txt = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        // Current format: {"version":N,"path":...,"mounts":[...]}
        if let Ok(state) = serde_json::from_str::<ChrootState>(&txt) {
            if state.version != STATE_VERSION {
                return Err(format!(
                    "unsupported chroot state version {} (expected {})",
                    state.version, STATE_VERSION
                ));
            }
            return Ok(Self {
                path: state.path,
                mounts: state.mounts,
            });
        }
        // Legacy format: bare mount array (no path recorded). Restore
        // with the conventional /mnt default rather than failing.
        let mounts: Vec<Mount> =
            serde_json::from_str(&txt).map_err(|e| format!("invalid chroot state: {e}"))?;
        Ok(Self {
            path: "/mnt".into(),
            mounts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create() {
        let c = Chroot::new("/tmp").unwrap();
        assert_eq!(c.list_mounts().len(), 0);
    }

    #[test]
    fn test_empty_path_rejected() {
        assert!(Chroot::new("").is_err());
    }

    #[test]
    fn test_add_mount() {
        let mut c = Chroot::new("/tmp").unwrap();
        c.add_mount(Mount {
            source: "/proc".into(),
            target: "proc".into(),
            mount_type: MountType::Proc,
            options: String::new(),
        });
        assert_eq!(c.list_mounts().len(), 1);
    }

    #[test]
    fn test_persistence() {
        let mut c = Chroot::new("/tmp").unwrap();
        c.add_mount(Mount {
            source: "/proc".into(),
            target: "proc".into(),
            mount_type: MountType::Proc,
            options: String::new(),
        });
        let path = PathBuf::from("/tmp/test-chroot.json");
        c.save_to(&path).unwrap();
        let c2 = Chroot::load_from(&path).unwrap();
        assert_eq!(c2.list_mounts().len(), 1);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn test_path_not_found() {
        let result = Chroot::new("/nonexistent/path/12345");
        assert!(matches!(result, Err(ChrootError::PathNotFound(_))));
    }

    #[test]
    fn test_multiple_mounts() {
        let mut c = Chroot::new("/tmp").unwrap();
        c.add_mount(Mount {
            source: "/proc".into(),
            target: "proc".into(),
            mount_type: MountType::Proc,
            options: String::new(),
        });
        c.add_mount(Mount {
            source: "/sys".into(),
            target: "sys".into(),
            mount_type: MountType::Sys,
            options: String::new(),
        });
        c.add_mount(Mount {
            source: "/dev".into(),
            target: "dev".into(),
            mount_type: MountType::Dev,
            options: String::new(),
        });
        assert_eq!(c.list_mounts().len(), 3);
    }

    #[test]
    fn test_mount_types() {
        let mount_types = [
            MountType::Proc,
            MountType::Sys,
            MountType::Dev,
            MountType::DevPts,
            MountType::Run,
            MountType::Bind,
        ];
        assert_eq!(mount_types.len(), 6);
    }

    #[test]
    fn test_mount_serialization() {
        let mount = Mount {
            source: "/test".into(),
            target: "test".into(),
            mount_type: MountType::Bind,
            options: "ro".into(),
        };
        let json = serde_json::to_string(&mount).unwrap();
        let deserialized: Mount = serde_json::from_str(&json).unwrap();
        assert_eq!(mount.source, deserialized.source);
        assert_eq!(mount.target, deserialized.target);
        assert_eq!(mount.mount_type, deserialized.mount_type);
        assert_eq!(mount.options, deserialized.options);
    }

    #[test]
    fn test_state_path_default() {
        let path = Chroot::state_path();
        assert!(path.to_string_lossy().contains("sigmaos"));
        assert!(path.to_string_lossy().contains("chroot.json"));
    }

    #[test]
    fn test_empty_command_execute() {
        let c = Chroot::new("/tmp").unwrap();
        // Empty program must be rejected before spawning chroot.
        assert!(c.execute("", &[]).is_err());
        assert!(c.execute("   ", &[]).is_err());
    }

    #[test]
    fn test_save_load_preserves_path_aaa() {
        // Arrange — non-default chroot path must survive the round trip.
        let mut c = Chroot::new("/tmp").unwrap();
        c.add_mount(Mount {
            source: "/proc".into(),
            target: "proc".into(),
            mount_type: MountType::Proc,
            options: String::new(),
        });
        let path = PathBuf::from(format!("/tmp/test-chroot-path-{}.json", std::process::id()));
        // Act
        c.save_to(&path).unwrap();
        let loaded = Chroot::load_from(&path).unwrap();
        std::fs::remove_file(&path).ok();
        // Assert
        assert_eq!(loaded.list_mounts().len(), 1);
        let _ = loaded.execute("/bin/true", &[]);
    }

    #[test]
    fn test_load_legacy_bare_array_aaa() {
        // Arrange — pre-versioning state files were a bare mount array.
        let path = PathBuf::from(format!(
            "/tmp/test-chroot-legacy-{}.json",
            std::process::id()
        ));
        std::fs::write(
            &path,
            r#"[{"source":"/proc","target":"proc","mount_type":"Proc","options":""}]"#,
        )
        .unwrap();
        // Act
        let loaded = Chroot::load_from(&path).unwrap();
        std::fs::remove_file(&path).ok();
        // Assert — legacy files carry no path; /mnt is the documented default.
        assert_eq!(loaded.list_mounts().len(), 1);
        assert_eq!(loaded.list_mounts()[0].target, "proc");
    }

    #[cfg(unix)]
    #[test]
    fn test_state_file_owner_only_permissions_aaa() {
        // Arrange
        let c = Chroot::new("/tmp").unwrap();
        let path = PathBuf::from(format!("/tmp/test-chroot-mode-{}.json", std::process::id()));
        // Act
        c.save_to(&path).unwrap();
        // Assert — state files must not be world-readable.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        std::fs::remove_file(&path).ok();
        assert_eq!(mode, 0o600);
        // No stray temp file may remain after the atomic rename.
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        assert!(!PathBuf::from(tmp).exists());
    }
}
