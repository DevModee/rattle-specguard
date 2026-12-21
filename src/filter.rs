use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::Finding;

#[derive(Debug, Clone, Default)]
pub struct FilterOptions {
    pub ignore_rules: HashSet<String>,
    pub exclude: Vec<String>,
    pub baseline: Option<HashSet<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpecguardConfig {
    pub ignore_rules: Vec<String>,
    pub exclude: Vec<String>,
    pub baseline: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineFile {
    pub version: u32,
    pub fingerprints: Vec<String>,
}

impl FilterOptions {
    pub fn from_inputs(
        base_dir: &Path,
        config_path: Option<&Path>,
        cli_ignore_rules: &[String],
        cli_excludes: &[String],
        cli_baseline: Option<&Path>,
    ) -> Result<Self, String> {
        let mut cfg = SpecguardConfig::default();
        if let Some(explicit) = config_path {
            cfg = load_config(explicit)?;
        } else {
            let candidate = base_dir.join(".specguard.toml");
            if candidate.is_file() {
                cfg = load_config(&candidate)?;
            }
        }

        let mut ignore_rules = HashSet::new();
        for rule in cfg.ignore_rules.iter().chain(cli_ignore_rules.iter()) {
            let normalized = rule.trim().to_ascii_uppercase();
            if !normalized.is_empty() {
                ignore_rules.insert(normalized);
            }
        }

        let mut exclude = Vec::new();
        for pattern in cfg.exclude.iter().chain(cli_excludes.iter()) {
            let normalized = normalize_pattern(pattern);
            if !normalized.is_empty() {
                exclude.push(normalized);
            }
        }

        let baseline = if let Some(path) = cli_baseline {
            Some(load_baseline(path)?)
        } else if let Some(rel_or_abs) = cfg.baseline {
            let resolved = if rel_or_abs.is_absolute() {
                rel_or_abs
            } else {
                base_dir.join(rel_or_abs)
            };
            Some(load_baseline(&resolved)?)
        } else {
            None
        };

        Ok(Self {
            ignore_rules,
            exclude,
            baseline,
        })
    }

    pub fn is_active(&self) -> bool {
        !self.ignore_rules.is_empty() || !self.exclude.is_empty() || self.baseline.is_some()
    }

    pub fn apply(&self, findings: Vec<Finding>) -> (Vec<Finding>, usize) {
        let mut kept = Vec::with_capacity(findings.len());
        let mut suppressed = 0usize;

        for finding in findings {
            if self
                .ignore_rules
                .contains(&finding.rule_id.to_ascii_uppercase())
            {
                suppressed += 1;
                continue;
            }
            let file_norm = finding.file.replace('\\', "/");
            if self
                .exclude
                .iter()
                .any(|pattern| matches_exclude(&file_norm, pattern))
            {
                suppressed += 1;
                continue;
            }
            if let Some(ref baseline) = self.baseline
                && baseline.contains(&finding_fingerprint(&finding))
            {
                suppressed += 1;
                continue;
            }
            kept.push(finding);
        }

        (kept, suppressed)
    }

    pub fn apply_without_baseline(&self, findings: Vec<Finding>) -> Vec<Finding> {
        let opts = FilterOptions {
            ignore_rules: self.ignore_rules.clone(),
            exclude: self.exclude.clone(),
            baseline: None,
        };
        opts.apply(findings).0
    }
}

pub fn finding_fingerprint(finding: &Finding) -> String {
    let file_norm = finding.file.replace('\\', "/");
    format!(
        "{}|{}|{}|{}",
        finding.rule_id.to_ascii_uppercase(),
        file_norm,
        finding.message.trim(),
        finding.snippet.trim()
    )
}

pub fn load_baseline(path: &Path) -> Result<HashSet<String>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read baseline {}: {e}", path.display()))?;
    let parsed: BaselineFile = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse baseline {}: {e}", path.display()))?;
    if parsed.version != 1 {
        return Err(format!(
            "unsupported baseline version {} in {} (expected 1)",
            parsed.version,
            path.display()
        ));
    }
    Ok(parsed.fingerprints.into_iter().collect())
}

pub fn write_baseline(path: &Path, findings: &[Finding]) -> Result<usize, String> {
    let mut set = HashSet::new();
    for f in findings {
        set.insert(finding_fingerprint(f));
    }
    let mut fingerprints: Vec<String> = set.into_iter().collect();
    fingerprints.sort();
    let count = fingerprints.len();
    let payload = BaselineFile {
        version: 1,
        fingerprints,
    };
    let json = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize baseline: {e}"))?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }
    fs::write(path, format!("{json}\n"))
        .map_err(|e| format!("failed to write baseline {}: {e}", path.display()))?;
    Ok(count)
}

pub fn load_config(path: &Path) -> Result<SpecguardConfig, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
    parse_config(&raw).map_err(|e| format!("invalid config {}: {e}", path.display()))
}

pub fn parse_config(raw: &str) -> Result<SpecguardConfig, String> {
    let mut cfg = SpecguardConfig::default();
    let cleaned = strip_comments(raw);
    let mut pos = 0usize;
    let bytes = cleaned.as_bytes();

    while pos < bytes.len() {
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        let key_start = pos;
        while pos < bytes.len()
            && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_' || bytes[pos] == b'-')
        {
            pos += 1;
        }
        let key = &cleaned[key_start..pos];
        if key.is_empty() {
            return Err(format!(
                "unexpected token near '{}'",
                &cleaned[pos..cleaned.len().min(pos + 16)]
            ));
        }
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() || bytes[pos] != b'=' {
            return Err(format!("expected '=' after key '{key}'"));
        }
        pos += 1;
        skip_ws(bytes, &mut pos);

        match key {
            "ignore_rules" => {
                let items = parse_string_array(&cleaned, &mut pos)?;
                cfg.ignore_rules.extend(items);
            }
            "exclude" => {
                let items = parse_string_array(&cleaned, &mut pos)?;
                cfg.exclude.extend(items);
            }
            "baseline" => {
                let value = parse_string(&cleaned, &mut pos)?;
                if !value.trim().is_empty() {
                    cfg.baseline = Some(PathBuf::from(value));
                }
            }
            other => {
                return Err(format!("unknown config key '{other}'"));
            }
        }
    }

    Ok(cfg)
}

fn strip_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_quote: Option<char> = None;
    let mut escaped = false;

    for line in raw.lines() {
        for ch in line.chars() {
            if let Some(q) = in_quote {
                out.push(ch);
                if q == '"' && escaped {
                    escaped = false;
                    continue;
                }
                if q == '"' && ch == '\\' {
                    escaped = true;
                    continue;
                }
                if ch == q {
                    in_quote = None;
                }
            } else if ch == '#' {
                break;
            } else {
                if ch == '"' || ch == '\'' {
                    in_quote = Some(ch);
                }
                out.push(ch);
            }
        }
        out.push('\n');
    }
    out
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn parse_string_array(src: &str, pos: &mut usize) -> Result<Vec<String>, String> {
    let bytes = src.as_bytes();
    skip_ws(bytes, pos);
    if *pos >= bytes.len() || bytes[*pos] != b'[' {
        return Err("expected '[' for string array".to_string());
    }
    *pos += 1;
    let mut items = Vec::new();
    loop {
        skip_ws(bytes, pos);
        if *pos >= bytes.len() {
            return Err("unterminated array".to_string());
        }
        if bytes[*pos] == b']' {
            *pos += 1;
            break;
        }
        items.push(parse_string(src, pos)?);
        skip_ws(bytes, pos);
        if *pos >= bytes.len() {
            return Err("unterminated array".to_string());
        }
        if bytes[*pos] == b',' {
            *pos += 1;
        } else if bytes[*pos] == b']' {
            *pos += 1;
            break;
        } else {
            return Err("expected ',' or ']' in array".to_string());
        }
    }
    Ok(items)
}

fn parse_string(src: &str, pos: &mut usize) -> Result<String, String> {
    let bytes = src.as_bytes();
    skip_ws(bytes, pos);
    if *pos >= bytes.len() {
        return Err("expected string literal".to_string());
    }
    let quote = bytes[*pos];
    if quote != b'"' && quote != b'\'' {
        return Err("expected quoted string literal".to_string());
    }
    *pos += 1;
    let mut out = String::new();
    let chars: Vec<char> = src[*pos..].chars().collect();
    let mut i = 0usize;
    let mut consumed_bytes = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        consumed_bytes += ch.len_utf8();
        i += 1;
        if quote == b'"' && ch == '\\' {
            let Some(&next) = chars.get(i) else {
                return Err("unterminated escape sequence".to_string());
            };
            consumed_bytes += next.len_utf8();
            i += 1;
            match next {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
            continue;
        }
        if ch as u32 == quote as u32 {
            *pos += consumed_bytes;
            return Ok(out);
        }
        out.push(ch);
    }
    Err("unterminated string literal".to_string())
}

fn normalize_pattern(pattern: &str) -> String {
    let trimmed = pattern.trim().replace('\\', "/");
    trimmed.strip_prefix("./").unwrap_or(&trimmed).to_string()
}

pub fn matches_exclude(file_path: &str, raw_pattern: &str) -> bool {
    let path = file_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    let pattern = normalize_pattern(raw_pattern);
    if pattern.is_empty() {
        return false;
    }
    if pattern.ends_with('/') {
        let prefix = pattern.trim_end_matches('/');
        return path == prefix || path.starts_with(&pattern);
    }
    if !pattern.contains('*') && !pattern.contains('?') {
        return path == pattern
            || path.starts_with(&format!("{pattern}/"))
            || path.ends_with(&format!("/{pattern}"));
    }
    glob_match(pattern.as_bytes(), path.as_bytes())
}

fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    let mut star_is_double = false;

    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == b'*' {
            let is_double = pi + 1 < pattern.len() && pattern[pi + 1] == b'*';
            star_pi = Some(if is_double { pi + 2 } else { pi + 1 });
            star_ti = ti;
            star_is_double = is_double;
            pi = if is_double { pi + 2 } else { pi + 1 };
        } else if pi < pattern.len()
            && (pattern[pi] == b'?' && text[ti] != b'/' || pattern[pi] == text[ti])
        {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            if !star_is_double && text[star_ti] == b'/' {
                return false;
            }
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn sample_finding(rule_id: &str, file: &str, msg: &str) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            severity: Severity::High,
            file: file.to_string(),
            line: 10,
            column: 1,
            message: msg.to_string(),
            snippet: "unsafe { x }".to_string(),
            remediation: "fix".to_string(),
        }
    }

    #[test]
    fn parses_specguard_toml_config() {
        let raw = r#"
# Suppress reviewed unsafe std blocks
ignore_rules = ["RSG003", 'RSG006']
exclude = [
  "generated/",
  "vendor/**/*.rt",
]
baseline = ".specguard-baseline.json"
"#;
        let cfg = parse_config(raw).expect("valid config");
        assert_eq!(cfg.ignore_rules, vec!["RSG003", "RSG006"]);
        assert_eq!(cfg.exclude, vec!["generated/", "vendor/**/*.rt"]);
        assert_eq!(
            cfg.baseline,
            Some(PathBuf::from(".specguard-baseline.json"))
        );
    }

    #[test]
    fn rejects_unknown_config_key() {
        let err = parse_config("unknown_key = [\"a\"]").unwrap_err();
        assert!(err.contains("unknown config key"), "{err}");
    }

    #[test]
    fn matches_exclude_prefixes_and_globs() {
        assert!(matches_exclude("generated/foo.rt", "generated/"));
        assert!(matches_exclude("generated/sub/foo.rt", "generated"));
        assert!(matches_exclude("std/arena.rt", "std/*.rt"));
        assert!(!matches_exclude("std/sub/arena.rt", "std/*.rt"));
        assert!(matches_exclude("std/sub/arena.rt", "std/**/*.rt"));
        assert!(matches_exclude("a\\b\\c.rt", "a/b/"));
        assert!(!matches_exclude("src/lib.rt", "generated/"));
    }

    #[test]
    fn filters_by_rule_exclude_and_baseline() {
        let f1 = sample_finding("RSG003", "std/arena.rt", "unsafe block");
        let f2 = sample_finding("RSG001", "generated/mock.rt", "axiom found");
        let f3 = sample_finding("RSG002", "src/math.rt", "vacuous ensures");
        let f4 = sample_finding("RSG004", "BUILD.bazel", "proved = False");

        let mut ignore_rules = HashSet::new();
        ignore_rules.insert("RSG003".to_string());
        let mut baseline = HashSet::new();
        baseline.insert(finding_fingerprint(&f3));

        let opts = FilterOptions {
            ignore_rules,
            exclude: vec!["generated/".to_string()],
            baseline: Some(baseline),
        };
        let (kept, suppressed) = opts.apply(vec![f1, f2, f3, f4]);
        assert_eq!(suppressed, 3);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].rule_id, "RSG004");
    }
}
