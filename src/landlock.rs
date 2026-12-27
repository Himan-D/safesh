//! Minimal zero-external-crate Linux Landlock LSM helper (ABI v1+).

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

    const ACCESS_FS_READ: u64 = (1 << 2) | (1 << 3); // READ_FILE | READ_DIR
    const ACCESS_FS_WRITE: u64 =
        (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12);
    const ACCESS_FS_EXEC: u64 = 1 << 0;

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    pub fn probe_abi() -> Option<i32> {
        let abi = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<RulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if abi >= 1 {
            Some(abi as i32)
        } else {
            None
        }
    }

    pub fn apply_fs_rules(rw_paths: &[PathBuf]) -> Result<(), String> {
        let attr = RulesetAttr {
            handled_access_fs: ACCESS_FS_EXEC | ACCESS_FS_READ | ACCESS_FS_WRITE,
        };
        let ruleset_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0u32,
            )
        };
        if ruleset_fd < 0 {
            return Err("landlock_create_ruleset failed".to_string());
        }
        let ruleset_fd = ruleset_fd as i32;

        // Read + exec on "/"
        add_path_rule(ruleset_fd, &PathBuf::from("/"), ACCESS_FS_EXEC | ACCESS_FS_READ);
        // Read + write + exec on explicit rw_paths
        for p in rw_paths {
            if p.exists() {
                add_path_rule(ruleset_fd, p, ACCESS_FS_EXEC | ACCESS_FS_READ | ACCESS_FS_WRITE);
            }
        }

        let no_new_privs = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if no_new_privs != 0 {
            unsafe { libc::close(ruleset_fd) };
            return Err("prctl(PR_SET_NO_NEW_PRIVS) failed".to_string());
        }

        let res = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
        unsafe { libc::close(ruleset_fd) };
        if res != 0 {
            return Err("landlock_restrict_self failed".to_string());
        }
        Ok(())
    }

    fn add_path_rule(ruleset_fd: i32, path: &PathBuf, access: u64) {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return;
        }
        let rule = PathBeneathAttr {
            allowed_access: access,
            parent_fd: fd,
        };
        unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const PathBeneathAttr,
                0u32,
            );
            libc::close(fd);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::path::PathBuf;
    pub fn probe_abi() -> Option<i32> {
        None
    }
    pub fn apply_fs_rules(_rw_paths: &[PathBuf]) -> Result<(), String> {
        Ok(())
    }
}

pub use imp::{apply_fs_rules, probe_abi};
