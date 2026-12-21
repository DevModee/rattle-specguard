use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::model::{Mutant, MutantOutcome, MutationReport, MutationResult};
use crate::parser::{line_number_at, line_text, mask_rt_non_code, parse_rt_functions};
use crate::scanner::normalize_path;

#[derive(Debug, Clone)]
struct EditSite {
    start: usize,
    end: usize,
    function: String,
    operator: &'static str,
    original: String,
    replacement: String,
    line: usize,
}

struct FileRestoreGuard {
    path: PathBuf,
    original: Vec<u8>,
}

impl Drop for FileRestoreGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.path, &self.original);
    }
}

pub fn generate_mutants(src: &str) -> Vec<(Mutant, String)> {
    let masked = mask_rt_non_code(src);
    let funcs = parse_rt_functions(src);
    let mut sites = Vec::new();

    for func in funcs {
        if func.body_start >= func.body_end || func.body_end > masked.len() {
            continue;
        }
        collect_body_sites(
            src,
            &masked,
            &func.name,
            func.body_start,
            func.body_end,
            &mut sites,
        );
    }

    let mut out = Vec::new();
    for (idx, site) in sites.into_iter().enumerate() {
        let mut mutated = String::with_capacity(src.len() + 4);
        mutated.push_str(&src[..site.start]);
        mutated.push_str(&site.replacement);
        mutated.push_str(&src[site.end..]);

        let orig_line = line_text(src, site.line);
        let new_line = line_text(&mutated, site.line);
        let preview = format!("- {orig_line} | + {new_line}");
        out.push((
            Mutant {
                id: idx + 1,
                function: site.function,
                line: site.line,
                operator: site.operator.to_string(),
                original: site.original,
                replacement: site.replacement,
                diff_preview: preview,
            },
            mutated,
        ));
    }

    out
}

pub fn run_mutation(
    file: &Path,
    cmd: Option<&str>,
    dry_run: bool,
) -> Result<MutationReport, String> {
    let original_bytes =
        fs::read(file).map_err(|e| format!("failed to read {}: {e}", file.display()))?;
    let src = String::from_utf8(original_bytes.clone())
        .map_err(|e| format!("file {} is not valid UTF-8: {e}", file.display()))?;

    let mutants = generate_mutants(&src);
    let display = normalize_path(file);
    let effective_dry_run = dry_run || cmd.is_none();

    if effective_dry_run {
        let results = mutants
            .into_iter()
            .map(|(mutant, _)| MutationResult {
                mutant,
                outcome: MutantOutcome::DryRun,
                exit_code: None,
            })
            .collect::<Vec<_>>();
        let total_mutants = results.len();
        return Ok(MutationReport {
            file: display,
            dry_run: true,
            total_mutants,
            killed: 0,
            survived: 0,
            contract_kill_score: None,
            results,
        });
    }

    let verifier = cmd.expect("cmd present when not dry_run");
    let _guard = FileRestoreGuard {
        path: file.to_path_buf(),
        original: original_bytes,
    };

    let mut results = Vec::new();
    let mut killed = 0usize;
    let mut survived = 0usize;

    for (mutant, mutated_src) in mutants {
        fs::write(file, mutated_src.as_bytes())
            .map_err(|e| format!("failed to write mutant to {}: {e}", file.display()))?;

        let status = run_shell_cmd(verifier)?;
        let exit_code = status.code();
        let outcome = if status.success() {
            survived += 1;
            MutantOutcome::Survived
        } else {
            killed += 1;
            MutantOutcome::Killed
        };

        results.push(MutationResult {
            mutant,
            outcome,
            exit_code,
        });
    }

    // Restore explicitly before returning (Drop also guarantees restoration on early error/panic)
    drop(_guard);

    let total_mutants = results.len();
    let score = if total_mutants > 0 {
        Some(killed as f64 / total_mutants as f64)
    } else {
        None
    };

    Ok(MutationReport {
        file: display,
        dry_run: false,
        total_mutants,
        killed,
        survived,
        contract_kill_score: score,
        results,
    })
}

fn collect_body_sites(
    src: &str,
    masked: &str,
    func_name: &str,
    body_start: usize,
    body_end: usize,
    sites: &mut Vec<EditSite>,
) {
    let bytes = masked.as_bytes();
    let mut i = body_start;

    while i < body_end {
        let b = bytes[i];
        let prev = if i > body_start {
            Some(bytes[i - 1])
        } else {
            None
        };
        let next = if i + 1 < body_end {
            Some(bytes[i + 1])
        } else {
            None
        };

        // Two-char comparison operators: <=, >=, ==, !=
        if b == b'<' && next == Some(b'=') {
            sites.push(EditSite {
                start: i,
                end: i + 2,
                function: func_name.to_string(),
                operator: "cmp_flip",
                original: "<=".to_string(),
                replacement: "<".to_string(),
                line: line_number_at(src, i),
            });
            i += 2;
            continue;
        }
        if b == b'>' && next == Some(b'=') {
            sites.push(EditSite {
                start: i,
                end: i + 2,
                function: func_name.to_string(),
                operator: "cmp_flip",
                original: ">=".to_string(),
                replacement: ">".to_string(),
                line: line_number_at(src, i),
            });
            i += 2;
            continue;
        }
        if b == b'=' && next == Some(b'=') {
            sites.push(EditSite {
                start: i,
                end: i + 2,
                function: func_name.to_string(),
                operator: "eq_flip",
                original: "==".to_string(),
                replacement: "!=".to_string(),
                line: line_number_at(src, i),
            });
            i += 2;
            continue;
        }
        if b == b'!' && next == Some(b'=') {
            sites.push(EditSite {
                start: i,
                end: i + 2,
                function: func_name.to_string(),
                operator: "eq_flip",
                original: "!=".to_string(),
                replacement: "==".to_string(),
                line: line_number_at(src, i),
            });
            i += 2;
            continue;
        }

        // Single-char `<` and `>` (skip shifts `<<`/`>>` and arrows `->`/`=>`)
        if b == b'<' && next != Some(b'<') && prev != Some(b'<') {
            sites.push(EditSite {
                start: i,
                end: i + 1,
                function: func_name.to_string(),
                operator: "cmp_flip",
                original: "<".to_string(),
                replacement: "<=".to_string(),
                line: line_number_at(src, i),
            });
            i += 1;
            continue;
        }
        if b == b'>'
            && next != Some(b'>')
            && prev != Some(b'>')
            && prev != Some(b'-')
            && prev != Some(b'=')
        {
            sites.push(EditSite {
                start: i,
                end: i + 1,
                function: func_name.to_string(),
                operator: "cmp_flip",
                original: ">".to_string(),
                replacement: ">=".to_string(),
                line: line_number_at(src, i),
            });
            i += 1;
            continue;
        }

        // Arithmetic `+` <-> `-` (skip `+=`, `-=`, `->`)
        if b == b'+' && next != Some(b'=') {
            sites.push(EditSite {
                start: i,
                end: i + 1,
                function: func_name.to_string(),
                operator: "arith_flip",
                original: "+".to_string(),
                replacement: "-".to_string(),
                line: line_number_at(src, i),
            });
            i += 1;
            continue;
        }
        if b == b'-' && next != Some(b'=') && next != Some(b'>') {
            let is_binary = prev
                .is_some_and(|p| p.is_ascii_whitespace() || p.is_ascii_alphanumeric() || p == b')');
            if is_binary {
                sites.push(EditSite {
                    start: i,
                    end: i + 1,
                    function: func_name.to_string(),
                    operator: "arith_flip",
                    original: "-".to_string(),
                    replacement: "+".to_string(),
                    line: line_number_at(src, i),
                });
            }
            i += 1;
            continue;
        }

        // Identifiers / booleans
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < body_end && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &masked[start..i];
            if word == "true" {
                sites.push(EditSite {
                    start,
                    end: i,
                    function: func_name.to_string(),
                    operator: "bool_flip",
                    original: "true".to_string(),
                    replacement: "false".to_string(),
                    line: line_number_at(src, start),
                });
            } else if word == "false" {
                sites.push(EditSite {
                    start,
                    end: i,
                    function: func_name.to_string(),
                    operator: "bool_flip",
                    original: "false".to_string(),
                    replacement: "true".to_string(),
                    line: line_number_at(src, start),
                });
            }
            continue;
        }

        // Integer literals (avoid tuple fields like `.0` and type-suffix digits like `u8`/`i64`)
        if b.is_ascii_digit() {
            let prev_is_ident_or_dot =
                prev.is_some_and(|p| p.is_ascii_alphanumeric() || p == b'_' || p == b'.');
            let start = i;
            while i < body_end && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
            if !prev_is_ident_or_dot {
                let raw_num = &masked[start..i];
                let clean: String = raw_num.chars().filter(|&c| c != '_').collect();
                if let Ok(val) = clean.parse::<u128>() {
                    let line = line_number_at(src, start);
                    sites.push(EditSite {
                        start,
                        end: i,
                        function: func_name.to_string(),
                        operator: "const_inc",
                        original: raw_num.to_string(),
                        replacement: val.saturating_add(1).to_string(),
                        line,
                    });
                    if val > 0 {
                        sites.push(EditSite {
                            start,
                            end: i,
                            function: func_name.to_string(),
                            operator: "const_dec",
                            original: raw_num.to_string(),
                            replacement: (val - 1).to_string(),
                            line,
                        });
                        sites.push(EditSite {
                            start,
                            end: i,
                            function: func_name.to_string(),
                            operator: "const_zero",
                            original: raw_num.to_string(),
                            replacement: "0".to_string(),
                            line,
                        });
                    }
                }
            }
            continue;
        }

        i += 1;
    }
}

#[cfg(windows)]
fn run_shell_cmd(cmd: &str) -> Result<std::process::ExitStatus, String> {
    use std::os::windows::process::CommandExt;
    Command::new("cmd")
        .raw_arg(format!("/D /S /C \"{cmd}\""))
        .status()
        .map_err(|e| format!("failed to run verifier command: {e}"))
}

#[cfg(not(windows))]
fn run_shell_cmd(cmd: &str) -> Result<std::process::ExitStatus, String> {
    Command::new("sh")
        .args(["-c", cmd])
        .status()
        .map_err(|e| format!("failed to run verifier command: {e}"))
}
