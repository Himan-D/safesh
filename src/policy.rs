use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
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
                r"(?i)\b(terraform\s+destroy|kubectl\s+delete|docker\s+system\s+prune)\b".to_string(),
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

impl Default for Policy {
    fn default() -> Self {
        Self {
            fs: FsPolicy::default(),
            net: NetPolicy::default(),
            exec: ExecPolicy::default(),
            env: EnvPolicy::default(),
            redact: RedactPolicy::default(),
            limits: LimitsPolicy::default(),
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
        use sha2::{Digest, Sha256};
        let raw = std::fs::read(path)
            .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        let mut hasher = Sha256::new();
        hasher.update(secret.as_bytes());
        hasher.update(b":");
        hasher.update(&raw);
        Ok(hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect())
    }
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
