use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn default_shim_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".safesh").join("shims")
    } else {
        PathBuf::from(".safesh-shims")
    }
}

fn find_real_binary(bin: &str, shim_dir: &Path) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir == shim_dir {
            continue;
        }
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn init_shims(shim_dir: &Path, bins: &[String]) -> Result<Vec<String>, String> {
    fs::create_dir_all(shim_dir).map_err(|e| format!("Failed to create {}: {e}", shim_dir.display()))?;
    let safesh_bin = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "safesh".to_string());

    let mut created = Vec::new();
    for bin in bins {
        let Some(real_path) = find_real_binary(bin, shim_dir) else {
            continue;
        };
        let shim_path = shim_dir.join(bin);
        let script = format!(
            "#!/usr/bin/env bash\nexec \"{}\" run --strict -- \"{}\" \"$@\"\n",
            safesh_bin,
            real_path.display()
        );
        fs::write(&shim_path, script)
            .map_err(|e| format!("Failed to write {}: {e}", shim_path.display()))?;
        let mut perms = fs::metadata(&shim_path)
            .map_err(|e| format!("Stat error: {e}"))?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&shim_path, perms)
            .map_err(|e| format!("Chmod error: {e}"))?;
        created.push(bin.clone());
    }
    Ok(created)
}

pub fn http_post_json(url: &str, json_body: &str) -> Result<(), String> {
    let out = Command::new("curl")
        .args([
            "-fsS",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            json_body,
            url,
        ])
        .output()
        .map_err(|e| format!("Failed to invoke curl: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

pub fn http_get_to_file(url: &str, dest: &Path) -> Result<(), String> {
    let out = Command::new("curl")
        .args(["-fsSL", url, "-o", &dest.to_string_lossy()])
        .output()
        .map_err(|e| format!("Failed to invoke curl: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}
