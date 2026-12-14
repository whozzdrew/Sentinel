use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalFinding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub category: String,
    pub cwe_id: Option<String>,
    pub file_path: String,
    pub start_line: usize,
    pub evidence: String,
    pub description: String,
    pub remediation: String,
    pub suggested_line: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalScanResult {
    pub root_path: String,
    pub files_scanned: usize,
    pub findings: Vec<LocalFinding>,
    pub logs: Vec<String>,
}

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    "__pycache__",
    ".venv",
    "vendor",
];

pub fn redact_secret(raw: &str) -> String {
    if raw.len() <= 8 {
        return "[REDACTED]".to_string();
    }
    let prefix = &raw[..4];
    let suffix = &raw[raw.len() - 2..];
    format!("{}**********{}", prefix, suffix)
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }
    let len = s.len() as f64;
    counts.values().fold(0.0, |acc, &c| {
        let p = (c as f64) / len;
        acc - p * p.log2()
    })
}

struct RuleDef {
    id: &'static str,
    title: &'static str,
    severity: &'static str,
    confidence: &'static str,
    category: &'static str,
    cwe_id: &'static str,
    regex: Regex,
    description: &'static str,
    remediation: &'static str,
    is_secret: bool,
}

fn build_rules() -> Vec<RuleDef> {
    vec![
        RuleDef {
            id: "SNTL-SAST-SQLI-001",
            title: "Potential SQL Injection via String Interpolation",
            severity: "critical",
            confidence: "high",
            category: "sast",
            cwe_id: "CWE-89",
            regex: Regex::new(r"(?i)(?:query|execute|raw)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{").unwrap(),
            description: "Dynamic SQL query built with string interpolation instead of bound parameters.",
            remediation: "Use parameterized prepared statements ($1, ?) instead of string interpolation.",
            is_secret: false,
        },
        RuleDef {
            id: "SNTL-SAST-XSS-001",
            title: "Unsanitized DOM HTML Injection (XSS)",
            severity: "high",
            confidence: "high",
            category: "sast",
            cwe_id: "CWE-79",
            regex: Regex::new(r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML)").unwrap(),
            description: "Raw HTML inserted directly into the DOM without visible sanitization.",
            remediation: "Use textContent or sanitize strictly with DOMPurify.",
            is_secret: false,
        },
        RuleDef {
            id: "SNTL-SAST-CRYPTO-001",
            title: "Weak Cryptographic Hash Algorithm (MD5 / SHA-1)",
            severity: "medium",
            confidence: "high",
            category: "sast",
            cwe_id: "CWE-327",
            regex: Regex::new(r#"createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)"#).unwrap(),
            description: "MD5 and SHA-1 are cryptographically broken.",
            remediation: "Use SHA-256 for digests or Argon2id/scrypt for passwords.",
            is_secret: false,
        },
        RuleDef {
            id: "SNTL-SAST-TLS-001",
            title: "TLS Certificate Verification Disabled",
            severity: "high",
            confidence: "confirmed",
            category: "sast",
            cwe_id: "CWE-295",
            regex: Regex::new(r"(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true)").unwrap(),
            description: "TLS certificate verification is explicitly bypassed.",
            remediation: "Re-enable certificate validation and configure trusted CAs.",
            is_secret: false,
        },
        RuleDef {
            id: "SNTL-SEC-AWS-001",
            title: "Exposed AWS Access Key ID",
            severity: "critical",
            confidence: "confirmed",
            category: "secret",
            cwe_id: "CWE-798",
            regex: Regex::new(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b").unwrap(),
            description: "AWS access key detected in local source file. Value redacted.",
            remediation: "Revoke and rotate the key immediately; use IAM roles or secret managers.",
            is_secret: true,
        },
        RuleDef {
            id: "SNTL-SEC-GH-001",
            title: "Exposed GitHub Access Token",
            severity: "critical",
            confidence: "confirmed",
            category: "secret",
            cwe_id: "CWE-798",
            regex: Regex::new(r"\b(gh[pousr]_[A-Za-z0-9_]{36,})\b").unwrap(),
            description: "GitHub token detected in local source file. Value redacted.",
            remediation: "Revoke token in GitHub Settings and store credentials in a secret manager.",
            is_secret: true,
        },
        RuleDef {
            id: "SNTL-CFG-K8S-001",
            title: "Kubernetes Privileged Container Enabled",
            severity: "critical",
            confidence: "high",
            category: "config",
            cwe_id: "CWE-250",
            regex: Regex::new(r"^\s*privileged\s*:\s*true\b").unwrap(),
            description: "Container securityContext runs in privileged mode.",
            remediation: "Set privileged: false and drop unnecessary Linux capabilities.",
            is_secret: false,
        },
    ]
}

fn suggest_patch(rule_id: &str, line: &str) -> Option<String> {
    match rule_id {
        "SNTL-SAST-XSS-001" if line.contains(".innerHTML =") => {
            Some(line.replace(".innerHTML =", ".textContent ="))
        }
        "SNTL-SAST-CRYPTO-001" => Some(
            line.replace("'md5'", "'sha256'")
                .replace("\"md5\"", "\"sha256\"")
                .replace("'sha1'", "'sha256'")
                .replace("\"sha1\"", "\"sha256\""),
        ),
        "SNTL-SAST-TLS-001" if line.contains("rejectUnauthorized: false") => {
            Some(line.replace("rejectUnauthorized: false", "rejectUnauthorized: true"))
        }
        "SNTL-CFG-K8S-001" => Some(line.replace("privileged: true", "privileged: false")),
        _ => None,
    }
}

pub fn scan_local_directory(root_path: &str) -> Result<LocalScanResult, String> {
    let root = Path::new(root_path);
    if !root.exists() || !root.is_dir() {
        return Err(format!("Directory does not exist: {}", root_path));
    }

    let rules = build_rules();
    let mut findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut logs = vec![format!(
        "[local-engine] Starting private local scan on {} (0 bytes uploaded)",
        root_path
    )];

    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !IGNORED_DIRS.contains(&name.as_ref())
        });

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.len() == 0 || meta.len() > 1_048_576 {
            continue;
        }
        let bytes = match fs::read(entry.path()) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if bytes.contains(&0) {
            continue; // skip binary files
        }
        let content = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => continue,
        };

        files_scanned += 1;
        let rel_path = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with('#') {
                continue;
            }
            for rule in &rules {
                if let Some(m) = rule.regex.find(line) {
                    let evidence = if rule.is_secret {
                        let raw = m.as_str();
                        if shannon_entropy(raw) < 2.8 {
                            continue;
                        }
                        format!("Detected credential ({})", redact_secret(raw))
                    } else {
                        trimmed.chars().take(200).collect()
                    };

                    findings.push(LocalFinding {
                        id: format!("loc_{}_{}_{}", rule.id, files_scanned, idx + 1),
                        rule_id: rule.id.to_string(),
                        title: rule.title.to_string(),
                        severity: rule.severity.to_string(),
                        confidence: rule.confidence.to_string(),
                        category: rule.category.to_string(),
                        cwe_id: Some(rule.cwe_id.to_string()),
                        file_path: rel_path.clone(),
                        start_line: idx + 1,
                        evidence,
                        description: rule.description.to_string(),
                        remediation: rule.remediation.to_string(),
                        suggested_line: suggest_patch(rule.id, line),
                    });
                }
            }
        }
    }

    logs.push(format!(
        "[local-engine] Completed: scanned {} files, found {} issue(s). All processing remained 100% local.",
        files_scanned,
        findings.len()
    ));

    Ok(LocalScanResult {
        root_path: root_path.to_string(),
        files_scanned,
        findings,
        logs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn detects_local_sast_and_redacts_secrets() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sentinel_rust_test_{}", nanos));
        fs::create_dir_all(&dir).unwrap();
        let fake_aws = "AKIAIOSFODNN7EXAMPLE";
        fs::write(
            dir.join("app.ts"),
            format!(
                "const k = \"{}\";\nconst h = crypto.createHash('md5');\nel.innerHTML = userBio;\n",
                fake_aws
            ),
        )
        .unwrap();

        let res = scan_local_directory(dir.to_str().unwrap()).unwrap();
        assert_eq!(res.files_scanned, 1);
        assert!(res.findings.len() >= 3);
        let secret = res
            .findings
            .iter()
            .find(|f| f.rule_id == "SNTL-SEC-AWS-001")
            .unwrap();
        assert!(!secret.evidence.contains(fake_aws));

        let _ = fs::remove_dir_all(&dir);
    }
}
