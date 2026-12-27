use regex::Regex;
use std::sync::OnceLock;

struct SecretRule {
    label: &'static str,
    regex: Regex,
}

fn rules() -> &'static Vec<SecretRule> {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            SecretRule {
                label: "AWS_KEY",
                regex: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
            },
            SecretRule {
                label: "GITHUB_TOKEN",
                regex: Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b").unwrap(),
            },
            SecretRule {
                label: "API_KEY",
                regex: Regex::new(r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|rk_live_[A-Za-z0-9]{16,}|sk_live_[A-Za-z0-9]{16,})\b").unwrap(),
            },
            SecretRule {
                label: "SLACK_TOKEN",
                regex: Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b").unwrap(),
            },
            SecretRule {
                label: "PRIVATE_KEY",
                regex: Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----").unwrap(),
            },
            SecretRule {
                label: "BEARER_TOKEN",
                regex: Regex::new(r"(?i)(Authorization:\s*Bearer\s+)([A-Za-z0-9._~+/=-]{12,})").unwrap(),
            },
            SecretRule {
                label: "ENV_SECRET",
                regex: Regex::new(r"(?i)\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*)(\[REDACTED:[^\]]+\]|[^\s'\x22]{8,})").unwrap(),
            },
        ]
    })
}

pub fn redact_text(input: &str) -> (String, usize) {
    let mut out = input.to_string();
    let mut count = 0usize;

    for rule in rules() {
        if matches!(rule.label, "BEARER_TOKEN" | "ENV_SECRET") {
            let mut local_hits = 0usize;
            out = rule
                .regex
                .replace_all(&out, |caps: &regex::Captures| {
                    if caps[2].starts_with("[REDACTED:") {
                        return caps[0].to_string();
                    }
                    local_hits += 1;
                    format!("{}[REDACTED:{}]", &caps[1], rule.label)
                })
                .into_owned();
            count += local_hits;
        } else {
            let matches = rule.regex.find_iter(&out).count();
            if matches > 0 {
                count += matches;
                let tag = format!("[REDACTED:{}]", rule.label);
                out = rule.regex.replace_all(&out, tag.as_str()).into_owned();
            }
        }
    }
    (out, count)
}
