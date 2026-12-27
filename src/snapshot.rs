use std::path::Path;
use std::process::Command;

/// Create a non-destructive snapshot of the current git working tree (tracked + untracked)
/// without mutating `git stash list` or `HEAD`. Returns the snapshot tree SHA.
pub fn create_snapshot(cwd: &Path) -> Result<String, String> {
    let inside = Command::new("git")
        .args(["rev-parse", "--is-inside-work-tree"])
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("git check failed: {e}"))?;
    if !inside.status.success() {
        return Err("Snapshot requires a git repository".to_string());
    }

    // Use a temporary index file so we never touch the user's real .git/index
    let tmp_idx = std::env::temp_dir().join(format!("safesh-idx-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp_idx);

    let add = Command::new("git")
        .args(["add", "-A"])
        .env("GIT_INDEX_FILE", &tmp_idx)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("git add failed: {e}"))?;
    if !add.status.success() {
        let _ = std::fs::remove_file(&tmp_idx);
        return Err(String::from_utf8_lossy(&add.stderr).trim().to_string());
    }

    let tree = Command::new("git")
        .args(["write-tree"])
        .env("GIT_INDEX_FILE", &tmp_idx)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("git write-tree failed: {e}"))?;
    let _ = std::fs::remove_file(&tmp_idx);

    if !tree.status.success() {
        return Err(String::from_utf8_lossy(&tree.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&tree.stdout).trim().to_string())
}

/// Restore the working tree to a previously captured tree SHA.
pub fn restore_snapshot(cwd: &Path, tree_sha: &str) -> Result<(), String> {
    let tmp_idx = std::env::temp_dir().join(format!("safesh-restore-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp_idx);

    let out = Command::new("git")
        .args(["read-tree", "--reset", "-u", tree_sha])
        .env("GIT_INDEX_FILE", &tmp_idx)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("git read-tree failed: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp_idx);
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }

    // Remove untracked files created after the snapshot
    let clean = Command::new("git")
        .args(["clean", "-fd"])
        .env("GIT_INDEX_FILE", &tmp_idx)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("git clean failed: {e}"))?;
    let _ = std::fs::remove_file(&tmp_idx);
    if !clean.status.success() {
        return Err(String::from_utf8_lossy(&clean.stderr).trim().to_string());
    }
    Ok(())
}
