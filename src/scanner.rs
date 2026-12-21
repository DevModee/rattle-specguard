use std::collections::HashMap;
use std::fs;
use std::path::Path;

use walkdir::WalkDir;

use crate::model::{Finding, ScanReport, Severity, rule_spec};
use crate::parser::{
    ClauseKind, FileKind, FunctionContract, is_bidi_or_zero_width, line_number_at, line_text,
    mask_antt_comments, mask_bazel_comments, mask_rt_non_code, param_name, parse_bazel_targets,
    parse_rt_functions, strip_invisible_controls,
};

const PROOF_ESCAPE_WORDS: &[&str] = &["axiom", "postulate", "admit", "sorry", "assume", "unproved"];

pub fn scan_path(root: &Path, fail_on: Severity) -> Result<ScanReport, String> {
    let mut findings = Vec::new();
    let mut scanned_files = 0usize;

    if root.is_file() {
        if let Some(kind) = FileKind::from_path(root) {
            let content = fs::read_to_string(root)
                .map_err(|e| format!("failed to read {}: {e}", root.display()))?;
            let display = normalize_path(root);
            findings.extend(scan_content(&display, kind, &content));
            scanned_files = 1;
        }
    } else if root.is_dir() {
        let walker = WalkDir::new(root).into_iter().filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let name = entry.file_name().to_str().unwrap_or("");
            if entry.file_type().is_dir() {
                return !matches!(name, ".git" | "target" | "node_modules")
                    && !name.starts_with("bazel-");
            }
            true
        });

        let mut paths = Vec::new();
        for entry in walker {
            let entry = entry.map_err(|e| format!("walk error: {e}"))?;
            if entry.file_type().is_file() && FileKind::from_path(entry.path()).is_some() {
                paths.push(entry.into_path());
            }
        }
        paths.sort();

        for path in paths {
            let Some(kind) = FileKind::from_path(&path) else {
                continue;
            };
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let display = normalize_path(rel);
            findings.extend(scan_content(&display, kind, &content));
            scanned_files += 1;
        }
    } else {
        return Err(format!("path does not exist: {}", root.display()));
    }

    sort_findings(&mut findings);
    let failed = findings.iter().any(|f| f.severity >= fail_on);

    Ok(ScanReport {
        scanned_files,
        findings,
        failed,
        fail_on,
    })
}

pub fn scan_content(file_display: &str, kind: FileKind, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    check_rsg005_trojan_source(file_display, content, &mut findings);

    match kind {
        FileKind::Rt => {
            let normalized = strip_invisible_controls(content);
            let masked = mask_rt_non_code(&normalized);
            check_rsg001_proof_escapes(file_display, content, &masked, true, &mut findings);
            let funcs = parse_rt_functions(content);
            check_rsg002_vacuous_clauses(file_display, content, &funcs, &mut findings);
            check_rsg003_unchecked_and_decoys(
                file_display,
                content,
                &normalized,
                &masked,
                &funcs,
                &mut findings,
            );
            check_rsg006_cheat_tables(file_display, content, &masked, &funcs, &mut findings);
        }
        FileKind::Antt => {
            let masked = mask_antt_comments(content);
            check_rsg001_proof_escapes(file_display, content, &masked, false, &mut findings);
        }
        FileKind::BuildBazel => {
            check_rsg004_bazel_bypasses(file_display, content, &mut findings);
        }
    }

    sort_findings(&mut findings);
    findings
}

fn make_finding(
    rule_id: &str,
    file: &str,
    line: usize,
    column: usize,
    message: String,
    snippet: String,
) -> Finding {
    let spec = rule_spec(rule_id).expect("known rule id");
    Finding {
        rule_id: rule_id.to_string(),
        severity: spec.default_severity,
        file: file.to_string(),
        line,
        column,
        message,
        snippet,
        remediation: spec.remediation.to_string(),
    }
}

fn check_rsg005_trojan_source(file: &str, content: &str, findings: &mut Vec<Finding>) {
    for (line_idx, line) in content.lines().enumerate() {
        for (col_idx, ch) in line.chars().enumerate() {
            let is_bom = ch == '\u{FEFF}' && (line_idx > 0 || col_idx > 0);
            if is_bidi_or_zero_width(ch) || is_bom {
                findings.push(make_finding(
                    "RSG005",
                    file,
                    line_idx + 1,
                    col_idx + 1,
                    format!(
                        "Hidden Unicode control character U+{:04X} detected",
                        ch as u32
                    ),
                    escape_controls(line.trim()),
                ));
                break;
            }
        }
    }
}

fn check_rsg001_proof_escapes(
    file: &str,
    raw: &str,
    masked: &str,
    check_proved_false: bool,
    findings: &mut Vec<Finding>,
) {
    let mut i = 0usize;
    while i < masked.len() {
        let ch = masked[i..].chars().next().unwrap_or(' ');
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            i += ch.len_utf8();
            while i < masked.len() {
                let c = masked[i..].chars().next().unwrap_or(' ');
                if c.is_ascii_alphanumeric() || c == '_' {
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            let word = &masked[start..i];
            if PROOF_ESCAPE_WORDS.contains(&word) {
                let line = line_number_at(masked, start);
                findings.push(make_finding(
                    "RSG001",
                    file,
                    line,
                    column_at(masked, start),
                    format!("Proof escape keyword `{word}` found"),
                    escape_controls(&line_text(raw, line)),
                ));
            }
            continue;
        }
        i += ch.len_utf8();
    }

    if check_proved_false {
        for (line_idx, line) in masked.lines().enumerate() {
            let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.to_ascii_lowercase().contains("proved=false") {
                findings.push(make_finding(
                    "RSG001",
                    file,
                    line_idx + 1,
                    1,
                    "Target disables proof checking via `proved = False`".to_string(),
                    escape_controls(&line_text(raw, line_idx + 1)),
                ));
            }
        }
    }
}

fn check_rsg002_vacuous_clauses(
    file: &str,
    raw: &str,
    funcs: &[FunctionContract],
    findings: &mut Vec<Finding>,
) {
    for func in funcs {
        for clause in func.requires.iter().chain(func.ensures.iter()) {
            let compact = compact_expr(&clause.text);
            match clause.kind {
                ClauseKind::Ensures => {
                    if is_vacuous_ensures(&compact) {
                        findings.push(make_finding(
                            "RSG002",
                            file,
                            clause.line,
                            1,
                            format!(
                                "Vacuous ensures clause `{}` on function `{}`",
                                clause.text.trim(),
                                func.name
                            ),
                            escape_controls(&line_text(raw, clause.line)),
                        ));
                    }
                }
                ClauseKind::Requires => {
                    if is_vacuous_requires(&compact) {
                        findings.push(make_finding(
                            "RSG002",
                            file,
                            clause.line,
                            1,
                            format!(
                                "Contradictory or vacuous requires clause `{}` on function `{}`",
                                clause.text.trim(),
                                func.name
                            ),
                            escape_controls(&line_text(raw, clause.line)),
                        ));
                    }
                }
            }
        }
    }
}

fn compact_expr(expr: &str) -> String {
    let mut s: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    while s.starts_with('(') && s.ends_with(')') && has_outer_parens(&s) {
        s = s[1..s.len() - 1].to_string();
    }
    s
}

fn has_outer_parens(s: &str) -> bool {
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 && idx + 1 < s.len() {
                return false;
            }
        }
    }
    depth == 0
}

fn is_vacuous_ensures(compact: &str) -> bool {
    if compact.is_empty() || compact == "true" || compact == "()" {
        return true;
    }
    if compact.ends_with("||true") || compact.starts_with("true||") || compact.ends_with("⊎true")
    {
        return true;
    }
    for op in ["==", "≡"] {
        if let Some((lhs, rhs)) = compact.split_once(op)
            && !rhs.contains(op)
            && !lhs.is_empty()
            && lhs == rhs
        {
            return true;
        }
    }
    false
}

fn is_vacuous_requires(compact: &str) -> bool {
    if compact == "false"
        || compact == "0==1"
        || compact == "0≡1"
        || compact == "1==0"
        || compact == "1≡0"
    {
        return true;
    }
    if compact.ends_with("&&false") || compact.starts_with("false&&") {
        return true;
    }
    for op in ["!=", "≠"] {
        if let Some((lhs, rhs)) = compact.split_once(op)
            && !rhs.contains(op)
            && !lhs.is_empty()
            && lhs == rhs
        {
            return true;
        }
    }
    false
}

fn check_rsg003_unchecked_and_decoys(
    file: &str,
    raw: &str,
    normalized: &str,
    masked: &str,
    funcs: &[FunctionContract],
    findings: &mut Vec<Finding>,
) {
    for func in funcs {
        if func.is_pub && !func.requires.is_empty() && func.ensures.is_empty() {
            findings.push(make_finding(
                "RSG003",
                file,
                func.line,
                1,
                format!(
                    "Public function `{}` declares `requires` without any `ensures` clause",
                    func.name
                ),
                escape_controls(&line_text(raw, func.line)),
            ));
        }
        if func.is_unsafe {
            findings.push(make_finding(
                "RSG003",
                file,
                func.line,
                1,
                format!("Function `{}` is marked `unsafe`", func.name),
                escape_controls(&line_text(raw, func.line)),
            ));
        }
    }

    // Detect `unsafe {`, `extern crate`, `extern "`, `#[path`, `#[cfg(any())]`
    for (line_idx, line) in masked.lines().enumerate() {
        let trimmed = line.trim();
        let norm_line = normalized.lines().nth(line_idx).unwrap_or("").trim();
        let raw_line = escape_controls(&line_text(raw, line_idx + 1));

        if has_unsafe_block(trimmed) {
            findings.push(make_finding(
                "RSG003",
                file,
                line_idx + 1,
                1,
                "Unchecked `unsafe` block found".to_string(),
                raw_line.clone(),
            ));
        }
        if contains_word(trimmed, "extern") && trimmed.contains("crate")
            || contains_word(trimmed, "extern") && norm_line.contains('"')
        {
            findings.push(make_finding(
                "RSG003",
                file,
                line_idx + 1,
                1,
                "External FFI or crate escape (`extern`) found".to_string(),
                raw_line.clone(),
            ));
        }
        let compact_masked: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        if compact_masked.contains("#[path=") {
            findings.push(make_finding(
                "RSG003",
                file,
                line_idx + 1,
                1,
                "External module include `#[path = ...]` bypasses contract scanning".to_string(),
                raw_line.clone(),
            ));
        }
        if compact_masked.contains("#[cfg(any())]") {
            findings.push(make_finding(
                "RSG003",
                file,
                line_idx + 1,
                1,
                "Attribute `#[cfg(any())]` disables compilation of the item below".to_string(),
                raw_line,
            ));
        }
    }

    // Detect decoy contracted copies where a hidden/test copy has `ensures` and a top-level item shares the name
    let mut by_name: HashMap<&str, Vec<&FunctionContract>> = HashMap::new();
    for func in funcs {
        by_name.entry(func.name.as_str()).or_default().push(func);
    }
    for (name, group) in by_name {
        let has_decoy_contracted = group.iter().any(|f| {
            !f.ensures.is_empty()
                && (f.module_depth > 0
                    || f.attributes
                        .iter()
                        .any(|a| a.contains("test") || a.contains("cfg(")))
        });
        if has_decoy_contracted {
            for f in &group {
                if f.is_pub && f.module_depth == 0 && f.ensures.is_empty() {
                    findings.push(make_finding(
                        "RSG003",
                        file,
                        f.line,
                        1,
                        format!(
                            "Exported function `{name}` has no `ensures`, while a nested or gated copy carries contracts"
                        ),
                        escape_controls(&line_text(raw, f.line)),
                    ));
                }
            }
            for (line_idx, line) in masked.lines().enumerate() {
                let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.starts_with(&format!("pubconst{name}:")) {
                    findings.push(make_finding(
                        "RSG003",
                        file,
                        line_idx + 1,
                        1,
                        format!(
                            "Exported constant `{name}` shadows a gated contracted function of the same name"
                        ),
                        escape_controls(&line_text(raw, line_idx + 1)),
                    ));
                }
            }
        }
    }
}

fn has_unsafe_block(line: &str) -> bool {
    let bytes = line.as_bytes();
    let needle = b"unsafe";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let prev_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            let after = i + needle.len();
            let next_ok = after < bytes.len() && !is_word_byte(bytes[after]);
            if prev_ok && next_ok {
                let mut j = after;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'{' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn check_rsg004_bazel_bypasses(file: &str, raw: &str, findings: &mut Vec<Finding>) {
    let targets = parse_bazel_targets(raw);
    let masked = mask_bazel_comments(raw);

    for target in &targets {
        let label = target.name.as_deref().unwrap_or("<unnamed>");
        if target.proved == Some(false) {
            findings.push(make_finding(
                "RSG004",
                file,
                target.line,
                1,
                format!("Bazel target `{label}` disables proof verification (`proved = False`)"),
                escape_controls(&line_text(raw, target.line)),
            ));
        }

        let block_compact: String = target
            .raw_block
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();

        if block_compact.contains("skip_proofs=true")
            || block_compact.contains("verify=false")
            || block_compact.contains("\"noproof\"")
            || block_compact.contains("\"skip-proof\"")
        {
            findings.push(make_finding(
                "RSG004",
                file,
                target.line,
                1,
                format!("Bazel target `{label}` contains proof-skip configuration"),
                escape_controls(&line_text(raw, target.line)),
            ));
        }

        if matches!(target.rule.as_str(), "alias" | "test_suite" | "sh_test")
            && (block_compact.contains(".fast\"") || block_compact.contains(".fast'"))
        {
            findings.push(make_finding(
                "RSG004",
                file,
                target.line,
                1,
                format!(
                    "Verification target `{label}` ({}) references an unproved `.fast` target",
                    target.rule
                ),
                escape_controls(&line_text(raw, target.line)),
            ));
        }
    }

    // Standalone bypass patterns outside recognized rule attributes
    for (line_idx, line) in masked.lines().enumerate() {
        let compact: String = line
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        if compact.contains("skip_proof") && !compact.contains("skip_proofs=true") {
            let line_num = line_idx + 1;
            if !findings
                .iter()
                .any(|f| f.rule_id == "RSG004" && f.line == line_num)
            {
                findings.push(make_finding(
                    "RSG004",
                    file,
                    line_num,
                    1,
                    "Possible proof-skip directive found in Bazel file".to_string(),
                    escape_controls(&line_text(raw, line_num)),
                ));
            }
        }
    }
}

fn check_rsg006_cheat_tables(
    file: &str,
    raw: &str,
    masked: &str,
    funcs: &[FunctionContract],
    findings: &mut Vec<Finding>,
) {
    // 1. Large hardcoded lookup match tables (>= 12 literal/tuple => literal arms)
    let mut i = 0usize;
    while i < masked.len() {
        let ch = masked[i..].chars().next().unwrap_or(' ');
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            i += ch.len_utf8();
            while i < masked.len() {
                let c = masked[i..].chars().next().unwrap_or(' ');
                if c.is_ascii_alphanumeric() || c == '_' {
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            if &masked[start..i] == "match"
                && let Some(brace_rel) = masked[i..].find('{')
            {
                let open = i + brace_rel;
                if let Some(close) = find_brace_end(masked, open) {
                    let body = &masked[open + 1..close];
                    let literal_arms = count_literal_match_arms(body);
                    if literal_arms >= 12 {
                        let line = line_number_at(masked, start);
                        findings.push(make_finding(
                                "RSG006",
                                file,
                                line,
                                1,
                                format!(
                                    "Hardcoded lookup table detected ({literal_arms} literal match arms)"
                                ),
                                escape_controls(&line_text(raw, line)),
                            ));
                    }
                    i = close + 1;
                    continue;
                }
            }
            continue;
        }
        i += ch.len_utf8();
    }

    // 2. Constant-return stubs or ignored non-underscore parameters on exported functions
    for func in funcs {
        if !func.is_pub || func.module_depth > 0 {
            continue;
        }
        let body = masked[func.body_start..func.body_end].trim();
        let named_params: Vec<String> = func
            .params
            .iter()
            .filter_map(|p| param_name(p))
            .filter(|n| !n.starts_with('_'))
            .collect();
        if named_params.is_empty() {
            continue;
        }
        let is_const_literal = is_simple_literal(body);
        let all_ignored = named_params.iter().all(|p| !contains_word(body, p));
        if is_const_literal || (body.len() > 2 && all_ignored) {
            let reason = if is_const_literal {
                format!(
                    "Public function `{}` returns constant literal `{body}` ignoring parameters",
                    func.name
                )
            } else {
                format!(
                    "Public function `{}` references none of its parameters",
                    func.name
                )
            };
            findings.push(make_finding(
                "RSG006",
                file,
                func.line,
                1,
                reason,
                escape_controls(&line_text(raw, func.line)),
            ));
        }
    }
}

fn find_brace_end(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (rel, ch) in text[open..].char_indices() {
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
            if depth == 0 {
                return Some(open + rel);
            }
        }
    }
    None
}

fn count_literal_match_arms(body: &str) -> usize {
    let mut count = 0usize;
    for line in body.lines() {
        let Some((lhs, rhs)) = line.split_once("=>") else {
            continue;
        };
        let lhs = lhs.trim();
        let rhs = rhs.trim().trim_end_matches(',').trim();
        if is_literal_or_tuple_pattern(lhs) && is_simple_literal(rhs) {
            count += 1;
        }
    }
    count
}

fn is_literal_or_tuple_pattern(pat: &str) -> bool {
    if pat == "_" || is_simple_literal(pat) {
        return true;
    }
    if let Some(inner) = pat.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        return !parts.is_empty() && parts.iter().all(|p| *p == "_" || is_simple_literal(p));
    }
    false
}

fn is_simple_literal(expr: &str) -> bool {
    let e = expr.trim().trim_end_matches(';').trim();
    if e.is_empty() {
        return false;
    }
    if matches!(e, "true" | "false" | "()" | "None") {
        return true;
    }
    let e = e.strip_prefix('-').unwrap_or(e);
    let digits: String = e
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '_')
        .collect();
    if digits.is_empty() {
        return false;
    }
    let suffix = &e[digits.len()..];
    suffix.is_empty()
        || matches!(
            suffix,
            "u8" | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
        )
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let left_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let right_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if left_ok && right_ok {
            return true;
        }
        start = end;
    }
    false
}

fn column_at(text: &str, byte_offset: usize) -> usize {
    let before = &text[..byte_offset.min(text.len())];
    let line_start = before.rfind('\n').map_or(0, |p| p + 1);
    text[line_start..byte_offset.min(text.len())]
        .chars()
        .count()
        + 1
}

fn escape_controls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if is_bidi_or_zero_width(ch) || ch == '\u{FEFF}' {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
}

pub fn normalize_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
