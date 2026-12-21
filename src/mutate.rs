use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::model::{
    BaselineResult, BaselineStatus, CommandOutcome, Mutant, MutantOutcome, MutationReport,
    MutationResult, VerifierPolicy, VerifierPolicyMode, VerifierVerdict,
};
use crate::parser::{line_number_at, line_text, mask_rt_non_code, parse_rt_functions};
use crate::scanner::normalize_path;

#[derive(Debug, Clone, Default)]
pub struct MutationOptions {
    pub reject_codes: Vec<i32>,
    pub inconclusive_codes: Vec<i32>,
    pub timeout_secs: Option<u64>,
}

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
    run_mutation_with_options(file, cmd, dry_run, &MutationOptions::default())
}

pub fn run_mutation_with_options(
    file: &Path,
    cmd: Option<&str>,
    dry_run: bool,
    options: &MutationOptions,
) -> Result<MutationReport, String> {
    let verifier_policy = build_policy(options)?;
    let timeout = verifier_policy.timeout_secs.map(Duration::from_secs);

    let original_bytes =
        fs::read(file).map_err(|e| format!("failed to read {}: {e}", file.display()))?;
    let src = String::from_utf8(original_bytes.clone())
        .map_err(|e| format!("file {} is not valid UTF-8: {e}", file.display()))?;

    let mutants = generate_mutants(&src);
    let total_mutants = mutants.len();
    let display = normalize_path(file);
    let effective_dry_run = dry_run || cmd.is_none();

    if effective_dry_run {
        let results = mutants
            .into_iter()
            .map(|(mutant, _)| MutationResult {
                mutant,
                outcome: MutantOutcome::DryRun,
                verdict: None,
                exit_code: None,
                command_outcome: None,
            })
            .collect::<Vec<_>>();
        return Ok(MutationReport {
            file: display,
            dry_run: true,
            verifier_policy,
            baseline: None,
            total_mutants,
            evaluated_mutants: 0,
            killed: 0,
            survived: 0,
            inconclusive: 0,
            nonzero_exit_count: 0,
            contract_kill_score: None,
            results,
        });
    }

    let verifier = cmd.expect("cmd present when not dry_run");

    // Check unmodified source before writing any mutant.
    let baseline_outcome = run_shell_cmd(verifier, timeout);
    let baseline_verdict = classify_outcome(&baseline_outcome, &verifier_policy);
    if baseline_verdict != VerifierVerdict::Accepted {
        return Ok(MutationReport {
            file: display,
            dry_run: false,
            verifier_policy,
            baseline: Some(BaselineResult {
                status: BaselineStatus::Failed,
                verdict: baseline_verdict,
                command_outcome: baseline_outcome,
            }),
            total_mutants,
            evaluated_mutants: 0,
            killed: 0,
            survived: 0,
            inconclusive: 0,
            nonzero_exit_count: 0,
            contract_kill_score: None,
            results: Vec::new(),
        });
    }

    let baseline = Some(BaselineResult {
        status: BaselineStatus::Passed,
        verdict: baseline_verdict,
        command_outcome: baseline_outcome,
    });

    let _guard = FileRestoreGuard {
        path: file.to_path_buf(),
        original: original_bytes,
    };

    let mut results = Vec::new();
    let mut killed = 0usize;
    let mut survived = 0usize;
    let mut inconclusive = 0usize;
    let mut nonzero_exit_count = 0usize;

    for (mutant, mutated_src) in mutants {
        fs::write(file, mutated_src.as_bytes())
            .map_err(|e| format!("failed to write mutant to {}: {e}", file.display()))?;

        let command_outcome = run_shell_cmd(verifier, timeout);
        if !command_outcome.timed_out
            && command_outcome.error.is_none()
            && command_outcome.exit_code.is_some_and(|c| c != 0)
        {
            nonzero_exit_count += 1;
        }
        let verdict = classify_outcome(&command_outcome, &verifier_policy);
        let outcome = match verdict {
            VerifierVerdict::Rejected => {
                killed += 1;
                MutantOutcome::Killed
            }
            VerifierVerdict::Accepted => {
                survived += 1;
                MutantOutcome::Survived
            }
            VerifierVerdict::Inconclusive => {
                inconclusive += 1;
                MutantOutcome::Inconclusive
            }
        };

        results.push(MutationResult {
            mutant,
            outcome,
            verdict: Some(verdict),
            exit_code: command_outcome.exit_code,
            command_outcome: Some(command_outcome),
        });
    }

    // Restore explicitly before returning (Drop also guarantees restoration on early error/panic)
    drop(_guard);

    let evaluated_mutants = results.len();
    let decided = killed + survived;
    let score = if decided > 0 {
        Some(killed as f64 / decided as f64)
    } else {
        None
    };

    Ok(MutationReport {
        file: display,
        dry_run: false,
        verifier_policy,
        baseline,
        total_mutants,
        evaluated_mutants,
        killed,
        survived,
        inconclusive,
        nonzero_exit_count,
        contract_kill_score: score,
        results,
    })
}

fn build_policy(options: &MutationOptions) -> Result<VerifierPolicy, String> {
    if options.timeout_secs == Some(0) {
        return Err("--timeout-secs must be greater than 0".to_string());
    }
    if options.reject_codes.contains(&0) {
        return Err("--reject-code cannot include 0 (exit code 0 means accepted)".to_string());
    }
    if options.inconclusive_codes.contains(&0) {
        return Err(
            "--inconclusive-code cannot include 0 (exit code 0 means accepted)".to_string(),
        );
    }

    let mut reject_codes = options.reject_codes.clone();
    reject_codes.sort_unstable();
    reject_codes.dedup();

    let mut inconclusive_codes = options.inconclusive_codes.clone();
    inconclusive_codes.sort_unstable();
    inconclusive_codes.dedup();

    for code in &reject_codes {
        if inconclusive_codes.contains(code) {
            return Err(format!(
                "exit code {code} cannot be in both --reject-code and --inconclusive-code"
            ));
        }
    }

    let mode = if reject_codes.is_empty() {
        VerifierPolicyMode::AnyNonzero
    } else {
        VerifierPolicyMode::ExplicitRejectCodes
    };

    Ok(VerifierPolicy {
        mode,
        reject_codes,
        inconclusive_codes,
        timeout_secs: options.timeout_secs,
    })
}

pub fn classify_outcome(outcome: &CommandOutcome, policy: &VerifierPolicy) -> VerifierVerdict {
    if outcome.timed_out || outcome.error.is_some() {
        return VerifierVerdict::Inconclusive;
    }
    let Some(code) = outcome.exit_code else {
        return VerifierVerdict::Inconclusive;
    };
    if code == 0 {
        return VerifierVerdict::Accepted;
    }
    if policy.inconclusive_codes.contains(&code) {
        return VerifierVerdict::Inconclusive;
    }
    match policy.mode {
        VerifierPolicyMode::ExplicitRejectCodes => {
            if policy.reject_codes.contains(&code) {
                VerifierVerdict::Rejected
            } else {
                VerifierVerdict::Inconclusive
            }
        }
        VerifierPolicyMode::AnyNonzero => {
            if matches!(code, 126 | 127) {
                VerifierVerdict::Inconclusive
            } else {
                VerifierVerdict::Rejected
            }
        }
    }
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

fn run_shell_cmd(cmd: &str, timeout: Option<Duration>) -> CommandOutcome {
    let mut command = build_shell_command(cmd);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            return CommandOutcome {
                exit_code: None,
                timed_out: false,
                error: Some(format!("failed to spawn verifier: {e}")),
            };
        }
    };

    let status = match timeout {
        None => match child.wait() {
            Ok(status) => status,
            Err(e) => {
                return CommandOutcome {
                    exit_code: None,
                    timed_out: false,
                    error: Some(format!("failed while waiting for verifier: {e}")),
                };
            }
        },
        Some(limit) => {
            let deadline = Instant::now() + limit;
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status,
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            terminate_child_tree(&mut child);
                            return CommandOutcome {
                                exit_code: None,
                                timed_out: true,
                                error: Some(format!(
                                    "verifier timed out after {}s",
                                    limit.as_secs()
                                )),
                            };
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => {
                        terminate_child_tree(&mut child);
                        return CommandOutcome {
                            exit_code: None,
                            timed_out: false,
                            error: Some(format!("failed while polling verifier: {e}")),
                        };
                    }
                }
            }
        }
    };

    if let Some(code) = status.code() {
        CommandOutcome {
            exit_code: Some(code),
            timed_out: false,
            error: None,
        }
    } else {
        CommandOutcome {
            exit_code: None,
            timed_out: false,
            error: Some(signal_error(&status)),
        }
    }
}

#[cfg(windows)]
fn build_shell_command(cmd: &str) -> Command {
    use std::os::windows::process::CommandExt;
    let mut command = Command::new("cmd");
    command.raw_arg(format!("/D /S /C \"{cmd}\""));
    command
}

#[cfg(not(windows))]
fn build_shell_command(cmd: &str) -> Command {
    let mut command = Command::new("sh");
    command.args(["-c", cmd]);
    command
}

#[cfg(windows)]
fn terminate_child_tree(child: &mut std::process::Child) {
    let pid = child.id().to_string();
    let _ = Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(not(windows))]
fn terminate_child_tree(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn signal_error(status: &std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match status.signal() {
        Some(sig) => format!("verifier terminated by signal {sig}"),
        None => "verifier terminated without exit code".to_string(),
    }
}

#[cfg(not(unix))]
fn signal_error(_status: &std::process::ExitStatus) -> String {
    "verifier terminated without exit code".to_string()
}
