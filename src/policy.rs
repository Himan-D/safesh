use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub fs: FsPolicy,
    pub net: NetPolicy,
    pub exec: ExecPolicy,
    pub env: EnvPolicy,
    pub redact: RedactPolicy,
    pub limits: LimitsPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RedactPolicy {
    pub extra_patterns: Vec<String>,
    pub entropy_threshold: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FsPolicy {
    pub allow_write: Vec<String>,
    pub deny_read: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetPolicy {
    /// "deny" (default), "allowlist", or "allow"
    pub mode: String,
    pub allow_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ExecPolicy {
    pub deny_patterns: Vec<String>,
    pub confirm_patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvPolicy {
    pub passthrough: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitsPolicy {
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
    pub max_memory_mb: Option<u64>,
    pub max_processes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Confirm(String),
    Deny(String),
}

impl Default for FsPolicy {
    fn default() -> Self {
        Self {
            allow_write: vec![".".to_string(), "/tmp".to_string()],
            deny_read: vec![
                "~/.ssh".to_string(),
                "~/.aws".to_string(),
                "~/.gnupg".to_string(),
                "~/.kube".to_string(),
                "~/.netrc".to_string(),
            ],
        }
    }
}

impl Default for NetPolicy {
    fn default() -> Self {
        Self {
            mode: "deny".to_string(),
            allow_domains: vec![
                "github.com".to_string(),
                "*.github.com".to_string(),
                "crates.io".to_string(),
                "*.crates.io".to_string(),
                "registry.npmjs.org".to_string(),
                "pypi.org".to_string(),
            ],
        }
    }
}

impl Default for ExecPolicy {
    fn default() -> Self {
        Self {
            deny_patterns: vec![
                r"(?i)\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(/|/\*|~|\$HOME)(?:\s|$)".to_string(),
                r"(?i)\b(mkfs|fdisk|parted)\b".to_string(),
                r"(?i)\bdd\s+if=.*\bof=/dev/".to_string(),
                r"(?i)(curl|wget)\b.*\|\s*(ba|z)?sh\b".to_string(),
                r"(?i)\bbase64\s+(-d|--decode)\b.*\|\s*(ba|z)?sh\b".to_string(),
                r"(?i)\b(nc|ncat|netcat)\b.*(-e|-c)\b".to_string(),
                r"(?i)\b(curl|wget)\b.*(-d|--data|--data-binary|-F)\s*@".to_string(),
                r":\(\)\s*\{\s*:\|\:&\s*\}\s*;:".to_string(),
                r"(?i)\bchmod\s+(-R\s+)?777\s+/".to_string(),
            ],
            confirm_patterns: vec![
                r"(?i)\bgit\s+push\b.*(--force|-f)\b".to_string(),
                r"(?i)\bgit\s+reset\s+--hard\b".to_string(),
                r"(?i)\bgit\s+clean\s+-[a-zA-Z]*f".to_string(),
                r"(?i)\b(terraform\s+destroy|kubectl\s+delete|docker\s+system\s+prune)\b"
                    .to_string(),
            ],
        }
    }
}

impl Default for EnvPolicy {
    fn default() -> Self {
        Self {
            passthrough: vec![
                "PATH".to_string(),
                "HOME".to_string(),
                "USER".to_string(),
                "SHELL".to_string(),
                "TERM".to_string(),
                "LANG".to_string(),
                "LC_ALL".to_string(),
                "TMPDIR".to_string(),
                "RUST_LOG".to_string(),
            ],
        }
    }
}

impl Default for LimitsPolicy {
    fn default() -> Self {
        Self {
            timeout_secs: 60,
            max_output_bytes: 2 * 1024 * 1024,
            max_memory_mb: None,
            max_processes: None,
        }
    }
}

impl Policy {
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let candidate = match path {
            Some(p) => Some(p.to_path_buf()),
            None => {
                let local = PathBuf::from("safesh.toml");
                if local.exists() {
                    Some(local)
                } else {
                    None
                }
            }
        };

        match candidate {
            Some(p) => {
                let raw = std::fs::read_to_string(&p)
                    .map_err(|e| format!("Failed to read policy {}: {}", p.display(), e))?;
                toml::from_str::<Policy>(&raw)
                    .map_err(|e| format!("Invalid TOML in {}: {}", p.display(), e))
            }
            None => Ok(Policy::default()),
        }
    }

    pub fn evaluate_command(&self, cmd_line: &str) -> Result<Decision, String> {
        let normalized = normalize_shell_evasion(cmd_line);
        for pat in &self.exec.deny_patterns {
            let re = Regex::new(pat).map_err(|e| format!("Invalid deny regex '{pat}': {e}"))?;
            if re.is_match(cmd_line) || re.is_match(&normalized) {
                return Ok(Decision::Deny(format!("Matched deny pattern: {pat}")));
            }
        }
        for pat in &self.exec.confirm_patterns {
            let re = Regex::new(pat).map_err(|e| format!("Invalid confirm regex '{pat}': {e}"))?;
            if re.is_match(cmd_line) || re.is_match(&normalized) {
                return Ok(Decision::Confirm(format!("Matched confirm pattern: {pat}")));
            }
        }
        Ok(Decision::Allow)
    }

    pub fn filtered_env(&self) -> Vec<(String, String)> {
        let allowed: HashSet<&str> = self.env.passthrough.iter().map(|s| s.as_str()).collect();
        env::vars()
            .filter(|(k, _)| allowed.contains(k.as_str()))
            .collect()
    }

    pub fn starter_toml() -> String {
        toml::to_string_pretty(&Policy::default()).unwrap_or_default()
    }

    pub fn policy_digest(path: &Path, secret: &str) -> Result<String, String> {
        let raw =
            std::fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        Ok(hmac_sha256_hex(secret.as_bytes(), &raw))
    }

    pub fn verify_digest(path: &Path, secret: &str, expected_hex: &str) -> Result<bool, String> {
        let actual = Self::policy_digest(path, secret)?;
        Ok(constant_time_eq(
            actual.as_bytes(),
            expected_hex.trim().as_bytes(),
        ))
    }

    pub fn diff_from_default(&self) -> Vec<String> {
        let def = Policy::default();
        let mut diffs = Vec::new();
        if self.net.mode != def.net.mode {
            diffs.push(format!(
                "net.mode: '{}' -> '{}'",
                def.net.mode, self.net.mode
            ));
        }
        if self.fs.allow_write != def.fs.allow_write {
            diffs.push(format!(
                "fs.allow_write: {:?} -> {:?}",
                def.fs.allow_write, self.fs.allow_write
            ));
        }
        if self.fs.deny_read != def.fs.deny_read {
            diffs.push(format!(
                "fs.deny_read: {:?} -> {:?}",
                def.fs.deny_read, self.fs.deny_read
            ));
        }
        if self.limits.timeout_secs != def.limits.timeout_secs {
            diffs.push(format!(
                "limits.timeout_secs: {} -> {}",
                def.limits.timeout_secs, self.limits.timeout_secs
            ));
        }
        if self.limits.max_memory_mb != def.limits.max_memory_mb {
            diffs.push(format!(
                "limits.max_memory_mb: {:?} -> {:?}",
                def.limits.max_memory_mb, self.limits.max_memory_mb
            ));
        }
        if self.limits.max_processes != def.limits.max_processes {
            diffs.push(format!(
                "limits.max_processes: {:?} -> {:?}",
                def.limits.max_processes, self.limits.max_processes
            ));
        }
        if !self.redact.extra_patterns.is_empty() {
            diffs.push(format!(
                "redact.extra_patterns: +{} custom pattern(s)",
                self.redact.extra_patterns.len()
            ));
        }
        if self.redact.entropy_threshold.is_some() {
            diffs.push(format!(
                "redact.entropy_threshold: {:?}",
                self.redact.entropy_threshold
            ));
        }
        diffs
    }
}

/// RFC 2104 HMAC-SHA256 implementation using `sha2::Sha256`.
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Strip trivial shell-quoting evasions like `r""m -rf /`, `r''m -rf /`, or `r\m -rf /`.
pub fn normalize_shell_evasion(cmd: &str) -> String {
    let mut out = cmd.replace("\"\"", "").replace("''", "");
    out = Regex::new(r"\\([A-Za-z0-9_/-])")
        .unwrap()
        .replace_all(&out, "$1")
        .into_owned();
    out
}

pub fn expand_path(raw: &str, cwd: &Path) -> PathBuf {
    if raw == "." {
        return cwd.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Ok(home) = env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        p
    } else {
        cwd.join(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_sha256_vector() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[test]
    fn diff_from_default_reports_changes() {
        let mut p = Policy::default();
        assert!(p.diff_from_default().is_empty());
        p.net.mode = "allow".to_string();
        let diffs = p.diff_from_default();
        assert_eq!(diffs.len(), 1);
        assert!(diffs[0].contains("net.mode"));
    }
}
