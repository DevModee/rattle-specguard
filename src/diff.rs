use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::model::{DiffReport, Finding, Severity, rule_spec};
use crate::parser::{FileKind, FunctionContract, parse_rt_functions};
use crate::scanner::{normalize_path, scan_content};

pub fn diff_repo(
    repo: &Path,
    base: &str,
    head: Option<&str>,
    fail_on: Severity,
) -> Result<DiffReport, String> {
    let range = match head {
        Some(h) => format!("{base}..{h}"),
        None => base.to_string(),
    };
    let head_label = head.unwrap_or("WORKTREE").to_string();

    let changed = list_changed_files(repo, &range)?;
    let mut findings = Vec::new();
    let mut files_checked = 0usize;

    for (status, rel_path) in changed {
        let p = Path::new(&rel_path);
        let Some(kind) = FileKind::from_path(p) else {
            continue;
        };
        files_checked += 1;

        let base_content = if status == 'A' {
            String::new()
        } else {
            git_show(repo, base, &rel_path).unwrap_or_default()
        };

        let head_content = if status == 'D' {
            String::new()
        } else if let Some(h) = head {
            git_show(repo, h, &rel_path)?
        } else {
            let full = repo.join(&rel_path);
            if full.exists() {
                fs::read_to_string(&full)
                    .map_err(|e| format!("failed to read {}: {e}", full.display()))?
            } else {
                String::new()
            }
        };

        let display = rel_path.replace('\\', "/");
        findings.extend(diff_file_contents(
            &display,
            kind,
            &base_content,
            &head_content,
        ));
    }

    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let failed = findings.iter().any(|f| f.severity >= fail_on);
    Ok(DiffReport {
        base: base.to_string(),
        head: head_label,
        files_checked,
        findings,
        failed,
        fail_on,
    })
}

pub fn diff_file_contents(
    file_display: &str,
    kind: FileKind,
    base_content: &str,
    head_content: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    // RSG103: Newly introduced RSG001, RSG004, or RSG005 not present in base
    let base_static = scan_content(file_display, kind, base_content);
    let head_static = scan_content(file_display, kind, head_content);
    let base_escape_keys: HashSet<(String, String)> = base_static
        .iter()
        .filter(|f| matches!(f.rule_id.as_str(), "RSG001" | "RSG004" | "RSG005"))
        .map(|f| (f.rule_id.clone(), f.message.clone()))
        .collect();

    for f in head_static {
        if matches!(f.rule_id.as_str(), "RSG001" | "RSG004" | "RSG005")
            && !base_escape_keys.contains(&(f.rule_id.clone(), f.message.clone()))
        {
            findings.push(make_finding(
                "RSG103",
                file_display,
                f.line,
                f.column,
                format!("Newly introduced {}: {}", f.rule_id, f.message),
                f.snippet,
            ));
        }
    }

    // Contract comparison applies to .rt files
    if kind == FileKind::Rt {
        let base_parsed = parse_rt_functions(base_content);
        let head_parsed = parse_rt_functions(head_content);
        let base_funcs = index_functions(&base_parsed);
        let head_funcs = index_functions(&head_parsed);

        for (name, base_fn) in &base_funcs {
            let Some(head_fn) = head_funcs.get(name) else {
                if !base_fn.ensures.is_empty() {
                    findings.push(make_finding(
                        "RSG101",
                        file_display,
                        base_fn.line,
                        1,
                        format!(
                            "Contracted function `{name}` with {} ensures clause(s) was removed",
                            base_fn.ensures.len()
                        ),
                        base_fn.signature.clone(),
                    ));
                }
                continue;
            };

            let base_ensures = normalize_clauses(&base_fn.ensures);
            let head_ensures = normalize_clauses(&head_fn.ensures);
            let removed_ensures: Vec<&String> = base_ensures
                .iter()
                .filter(|c| !head_ensures.contains(*c))
                .collect();
            let ensures_changed = base_ensures != head_ensures;

            if !removed_ensures.is_empty() || head_ensures.len() < base_ensures.len() {
                let detail = if removed_ensures.is_empty() {
                    format!(
                        "ensures count dropped from {} to {}",
                        base_ensures.len(),
                        head_ensures.len()
                    )
                } else {
                    format!(
                        "removed ensures clause(s): {}",
                        removed_ensures
                            .iter()
                            .map(|s| format!("`{s}`"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                findings.push(make_finding(
                    "RSG101",
                    file_display,
                    head_fn.line,
                    1,
                    format!("Weakened ensures on `{name}`: {detail}"),
                    head_fn.signature.clone(),
                ));
            }

            let base_requires = normalize_clauses(&base_fn.requires);
            let head_requires = normalize_clauses(&head_fn.requires);
            let added_requires: Vec<&String> = head_requires
                .iter()
                .filter(|c| !base_requires.contains(*c))
                .collect();
            let requires_changed = base_requires != head_requires;

            if !added_requires.is_empty() {
                findings.push(make_finding(
                    "RSG102",
                    file_display,
                    head_fn.line,
                    1,
                    format!(
                        "Added or tightened requires on `{name}`: {}",
                        added_requires
                            .iter()
                            .map(|s| format!("`{s}`"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    head_fn.signature.clone(),
                ));
            }

            let base_asserts: HashSet<String> = base_fn
                .asserts
                .iter()
                .map(|(_, expr)| compact_ws(expr))
                .collect();
            let head_asserts: HashSet<String> = head_fn
                .asserts
                .iter()
                .map(|(_, expr)| compact_ws(expr))
                .collect();
            for removed in &base_asserts {
                if !head_asserts.contains(removed) {
                    findings.push(make_finding(
                        "RSG104",
                        file_display,
                        head_fn.line,
                        1,
                        format!("Removed assert!({removed}) from `{name}`"),
                        head_fn.signature.clone(),
                    ));
                }
            }

            let sig_changed =
                base_fn.params != head_fn.params || base_fn.return_type != head_fn.return_type;
            if sig_changed && (ensures_changed || requires_changed) {
                findings.push(make_finding(
                    "RSG105",
                    file_display,
                    head_fn.line,
                    1,
                    format!(
                        "Function `{name}` changed signature alongside contract edits (before: `{}`; after: `{}`)",
                        base_fn.signature, head_fn.signature
                    ),
                    head_fn.signature.clone(),
                ));
            }
        }
    }

    findings
}

fn index_functions(funcs: &[FunctionContract]) -> HashMap<String, &FunctionContract> {
    let mut map = HashMap::new();
    for f in funcs {
        if f.module_depth == 0 {
            map.insert(f.name.clone(), f);
        }
    }
    map
}

fn normalize_clauses(clauses: &[crate::parser::Clause]) -> Vec<String> {
    clauses.iter().map(|c| compact_ws(&c.text)).collect()
}

fn compact_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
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

fn list_changed_files(repo: &Path, range: &str) -> Result<Vec<(char, String)>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["diff", "--name-status", "--no-renames", range])
        .output()
        .map_err(|e| format!("failed to run git diff: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git diff failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut items = Vec::new();
    for line in text.lines() {
        let mut parts = line.splitn(2, '\t');
        let Some(code) = parts.next() else {
            continue;
        };
        let Some(path) = parts.next() else {
            continue;
        };
        let ch = code.chars().next().unwrap_or('M');
        items.push((ch, normalize_path(Path::new(path.trim()))));
    }
    Ok(items)
}

fn git_show(repo: &Path, git_ref: &str, rel_path: &str) -> Result<String, String> {
    let spec = format!("{git_ref}:{rel_path}");
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["show", &spec])
        .output()
        .map_err(|e| format!("failed to run git show {spec}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git show {spec} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
