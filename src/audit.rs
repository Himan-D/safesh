use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub cwd: String,
    pub command: String,
    pub decision: String,
    pub backend: String,
    pub exit_code: i32,
    pub duration_ms: u128,
    pub redactions: usize,
    pub prev_hash: String,
    pub entry_hash: String,
}

pub fn default_audit_path() -> PathBuf {
    if let Ok(home) = env::var("HOME") {
        PathBuf::from(home).join(".safesh").join("audit.jsonl")
    } else {
        PathBuf::from(".safesh-audit.jsonl")
    }
}

fn compute_hash(entry: &AuditEntry) -> String {
    let payload = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        entry.timestamp,
        entry.cwd,
        entry.command,
        entry.decision,
        entry.backend,
        entry.exit_code,
        entry.duration_ms,
        entry.redactions,
        entry.prev_hash
    );
    let digest = Sha256::digest(payload.as_bytes());
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

fn last_hash(path: &Path) -> String {
    let Ok(file) = fs::File::open(path) else {
        return "0".repeat(64);
    };
    let reader = BufReader::new(file);
    let mut last = "0".repeat(64);
    for line in reader.lines().map_while(Result::ok) {
        if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
            last = entry.entry_hash;
        }
    }
    last
}

#[allow(clippy::too_many_arguments)]
pub fn append_entry(
    path: &Path,
    cwd: &Path,
    command: &str,
    decision: &str,
    backend: &str,
    exit_code: i32,
    duration_ms: u128,
    redactions: usize,
) -> Result<AuditEntry, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create audit dir: {e}"))?;
    }
    let prev_hash = last_hash(path);
    let timestamp = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());

    let mut entry = AuditEntry {
        timestamp,
        cwd: cwd.to_string_lossy().into_owned(),
        command: command.to_string(),
        decision: decision.to_string(),
        backend: backend.to_string(),
        exit_code,
        duration_ms,
        redactions,
        prev_hash,
        entry_hash: String::new(),
    };
    entry.entry_hash = compute_hash(&entry);

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("Failed to open audit log: {e}"))?;
    let line = serde_json::to_string(&entry).map_err(|e| format!("Serialize error: {e}"))?;
    writeln!(file, "{line}").map_err(|e| format!("Write audit error: {e}"))?;
    Ok(entry)
}

pub fn verify_chain(path: &Path) -> Result<usize, String> {
    if !path.exists() {
        return Ok(0);
    }
    let file =
        fs::File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut expected_prev = "0".repeat(64);
    let mut count = 0usize;

    for (idx, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| format!("Read error at line {}: {e}", idx + 1))?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(&line)
            .map_err(|e| format!("Corrupt JSON at line {}: {e}", idx + 1))?;
        if entry.prev_hash != expected_prev {
            return Err(format!("Hash chain broken at line {}", idx + 1));
        }
        let recomputed = compute_hash(&entry);
        if entry.entry_hash != recomputed {
            return Err(format!("Tampered entry_hash at line {}", idx + 1));
        }
        expected_prev = entry.entry_hash;
        count += 1;
    }
    Ok(count)
}

pub fn tail_entries(path: &Path, n: usize) -> Result<Vec<AuditEntry>, String> {
    if !path.exists() {
        return Ok(vec![]);
    }
    let file =
        fs::File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        if let Ok(e) = serde_json::from_str::<AuditEntry>(&line) {
            entries.push(e);
        }
    }
    let start = entries.len().saturating_sub(n);
    Ok(entries.split_off(start))
}

/// Export security findings (blocked commands, denied confirmations, redacted secrets) as SARIF 2.1.0.
pub fn export_sarif(entries: &[AuditEntry]) -> serde_json::Value {
    let results: Vec<serde_json::Value> = entries
        .iter()
        .filter(|e| e.decision.contains("deny") || e.decision == "denied" || e.redactions > 0)
        .map(|e| {
            let (rule_id, level, msg) = if e.redactions > 0 && !e.decision.contains("deny") {
                (
                    "SAFESH-REDACT-001",
                    "warning",
                    format!(
                        "Redacted {} secret(s) from command output: `{}`",
                        e.redactions, e.command
                    ),
                )
            } else {
                (
                    "SAFESH-POLICY-001",
                    "error",
                    format!("Blocked command ({}): `{}`", e.decision, e.command),
                )
            };
            serde_json::json!({
                "ruleId": rule_id,
                "level": level,
                "message": { "text": msg },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": e.cwd }
                    }
                }]
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "safesh",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/Himan-D/safesh"
                }
            },
            "results": results
        }]
    })
}
