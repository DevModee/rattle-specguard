use serde_json::{Value, json};

use crate::model::{
    BaselineStatus, DiffReport, Finding, MUTATION_RULES, MutantOutcome, MutationReport, RULES,
    ScanReport,
};

pub fn format_findings_text(findings: &[Finding], header: &str) -> String {
    let mut out = String::new();
    out.push_str(header);
    out.push('\n');
    if findings.is_empty() {
        out.push_str("No findings.\n");
        return out;
    }
    for f in findings {
        out.push_str(&format!(
            "[{}] {} {}:{}:{} - {}\n",
            f.severity.as_str().to_uppercase(),
            f.rule_id,
            f.file,
            f.line,
            f.column,
            f.message
        ));
        if !f.snippet.is_empty() {
            out.push_str(&format!("  | {}\n", f.snippet));
        }
        out.push_str(&format!("  hint: {}\n", f.remediation));
    }
    out.push_str(&format!("Total findings: {}\n", findings.len()));
    out
}

pub fn format_markdown(findings: &[Finding], title: &str, subtitle: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!("## {title}\n\n{subtitle}\n\n"));
    if findings.is_empty() {
        out.push_str("No contract or proof-escape findings detected.\n");
        return out;
    }
    out.push_str("| Severity | Rule | Location | Finding | Remediation |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
    for f in findings {
        out.push_str(&format!(
            "| {} | `{}` | `{}:{}` | {} | {} |\n",
            f.severity.as_str(),
            f.rule_id,
            escape_md(&f.file),
            f.line,
            escape_md(&f.message),
            escape_md(&f.remediation)
        ));
    }
    out.push_str(&format!("\nTotal findings: **{}**\n", findings.len()));
    out
}

pub fn format_sarif(findings: &[Finding]) -> String {
    let rules_json: Vec<Value> = RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.short_description },
                "help": { "text": r.remediation },
                "defaultConfiguration": { "level": r.default_severity.sarif_level() }
            })
        })
        .collect();

    let results_json: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("{} Hint: {}", f.message, f.remediation) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file.replace('\\', "/") },
                        "region": {
                            "startLine": f.line.max(1),
                            "startColumn": f.column.max(1),
                            "snippet": { "text": f.snippet }
                        }
                    }
                }]
            })
        })
        .collect();

    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "rattle-specguard",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/DevModee/rattle-specguard",
                    "rules": rules_json
                }
            },
            "results": results_json
        }]
    });

    serde_json::to_string_pretty(&doc).expect("serialize sarif")
}

pub fn format_scan_json(report: &ScanReport) -> String {
    serde_json::to_string_pretty(report).expect("serialize scan report")
}

pub fn format_diff_json(report: &DiffReport) -> String {
    serde_json::to_string_pretty(report).expect("serialize diff report")
}

pub fn format_mutation_json(report: &MutationReport) -> String {
    serde_json::to_string_pretty(report).expect("serialize mutation report")
}

pub fn format_mutation_text(report: &MutationReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Mutation report for {} ({})\n",
        report.file,
        if report.dry_run { "dry-run" } else { "live" }
    ));
    let policy_label = match report.verifier_policy.mode {
        crate::model::VerifierPolicyMode::AnyNonzero => "any_nonzero".to_string(),
        crate::model::VerifierPolicyMode::ExplicitRejectCodes => format!(
            "explicit_reject_codes ({:?})",
            report.verifier_policy.reject_codes
        ),
    };
    out.push_str(&format!("Verifier policy: {policy_label}\n"));
    if let Some(baseline) = &report.baseline {
        let status_label = match baseline.status {
            BaselineStatus::Passed => "PASSED",
            BaselineStatus::Failed => "FAILED",
        };
        let raw = describe_command_outcome(&baseline.command_outcome);
        out.push_str(&format!("Baseline: {status_label} ({raw})\n"));
        if baseline.status == BaselineStatus::Failed {
            out.push_str(&format!(
                "Baseline failed ({raw}) - skipped mutation run; no contract_kill_score computed.\n"
            ));
            out.push_str(&format!(
                "Total mutants generated: {}\n",
                report.total_mutants
            ));
            return out;
        }
    }
    out.push_str(&format!("Total mutants: {}\n", report.total_mutants));
    if !report.dry_run {
        let score = report
            .contract_kill_score
            .map(|s| format!("{:.1}%", s * 100.0))
            .unwrap_or_else(|| "n/a".to_string());
        out.push_str(&format!(
            "Killed (rejected): {} | Survived (accepted): {} | Inconclusive: {} | Non-zero exits: {} | contract_kill_score: {}\n",
            report.killed,
            report.survived,
            report.inconclusive,
            report.nonzero_exit_count,
            score
        ));
    }
    for r in &report.results {
        let status = match r.outcome {
            MutantOutcome::DryRun => "DRY-RUN",
            MutantOutcome::Killed => "KILLED",
            MutantOutcome::Survived => "SURVIVED",
            MutantOutcome::Inconclusive => "INCONCLUSIVE",
        };
        let raw_suffix = r
            .command_outcome
            .as_ref()
            .map(|o| format!(" [{}]", describe_command_outcome(o)))
            .unwrap_or_default();
        out.push_str(&format!(
            "  [{status}] #{} {} line {} ({}){raw_suffix}: {}\n",
            r.mutant.id, r.mutant.function, r.mutant.line, r.mutant.operator, r.mutant.diff_preview
        ));
    }
    out
}

pub fn format_mutation_sarif(report: &MutationReport) -> String {
    let rules_json: Vec<Value> = MUTATION_RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.short_description },
                "help": { "text": r.remediation },
                "defaultConfiguration": { "level": r.default_severity.sarif_level() }
            })
        })
        .collect();

    let file_uri = report.file.replace('\\', "/");
    let mut results_json = Vec::new();
    let baseline_failed = report
        .baseline
        .as_ref()
        .is_some_and(|b| b.status == BaselineStatus::Failed);

    if let Some(baseline) = &report.baseline
        && baseline.status == BaselineStatus::Failed
    {
        let raw = describe_command_outcome(&baseline.command_outcome);
        results_json.push(json!({
            "ruleId": "RSG201",
            "level": "error",
            "message": {
                "text": format!(
                    "Verifier baseline failed on unmodified source ({raw}); mutation run skipped and no contract_kill_score computed."
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": file_uri },
                    "region": { "startLine": 1, "startColumn": 1 }
                }
            }],
            "properties": {
                "verdict": baseline.verdict,
                "command_outcome": baseline.command_outcome,
                "verifier_policy": report.verifier_policy
            }
        }));
    }

    for r in &report.results {
        match r.outcome {
            MutantOutcome::Survived => {
                results_json.push(json!({
                    "ruleId": "RSG202",
                    "level": "error",
                    "message": {
                        "text": format!(
                            "Mutant #{} in {} ({}) survived verification: {}",
                            r.mutant.id, r.mutant.function, r.mutant.operator, r.mutant.diff_preview
                        )
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": file_uri },
                            "region": {
                                "startLine": r.mutant.line.max(1),
                                "startColumn": 1,
                                "snippet": { "text": r.mutant.diff_preview }
                            }
                        }
                    }],
                    "properties": {
                        "mutant_id": r.mutant.id,
                        "function": r.mutant.function,
                        "operator": r.mutant.operator,
                        "verdict": r.verdict,
                        "command_outcome": r.command_outcome
                    }
                }));
            }
            MutantOutcome::Inconclusive => {
                let raw = r
                    .command_outcome
                    .as_ref()
                    .map(describe_command_outcome)
                    .unwrap_or_else(|| "unknown".to_string());
                results_json.push(json!({
                    "ruleId": "RSG203",
                    "level": "warning",
                    "message": {
                        "text": format!(
                            "Mutant #{} in {} ({}) was inconclusive ({raw}): {}",
                            r.mutant.id, r.mutant.function, r.mutant.operator, r.mutant.diff_preview
                        )
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": file_uri },
                            "region": {
                                "startLine": r.mutant.line.max(1),
                                "startColumn": 1,
                                "snippet": { "text": r.mutant.diff_preview }
                            }
                        }
                    }],
                    "properties": {
                        "mutant_id": r.mutant.id,
                        "function": r.mutant.function,
                        "operator": r.mutant.operator,
                        "verdict": r.verdict,
                        "command_outcome": r.command_outcome
                    }
                }));
            }
            MutantOutcome::DryRun | MutantOutcome::Killed => {}
        }
    }

    let execution_successful = report.dry_run || (!baseline_failed && report.inconclusive == 0);
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "rattle-specguard",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/DevModee/rattle-specguard",
                    "rules": rules_json
                }
            },
            "invocations": [{
                "executionSuccessful": execution_successful
            }],
            "results": results_json,
            "properties": {
                "dry_run": report.dry_run,
                "baseline": report.baseline,
                "verifier_policy": report.verifier_policy,
                "total_mutants": report.total_mutants,
                "evaluated_mutants": report.evaluated_mutants,
                "killed": report.killed,
                "survived": report.survived,
                "inconclusive": report.inconclusive,
                "nonzero_exit_count": report.nonzero_exit_count,
                "contract_kill_score": report.contract_kill_score,
                "results": report.results
            }
        }]
    });

    serde_json::to_string_pretty(&doc).expect("serialize mutation sarif")
}

fn describe_command_outcome(outcome: &crate::model::CommandOutcome) -> String {
    if outcome.timed_out {
        match &outcome.error {
            Some(err) => format!("timed_out: {err}"),
            None => "timed_out".to_string(),
        }
    } else if let Some(err) = &outcome.error {
        format!("error: {err}")
    } else if let Some(code) = outcome.exit_code {
        format!("exit={code}")
    } else {
        "exit=none".to_string()
    }
}

fn escape_md(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}
