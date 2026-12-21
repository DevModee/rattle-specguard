use serde_json::{Value, json};

use crate::model::{DiffReport, Finding, MutationReport, RULES, ScanReport};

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
    out.push_str(&format!("Total mutants: {}\n", report.total_mutants));
    if !report.dry_run {
        let score = report
            .contract_kill_score
            .map(|s| format!("{:.1}%", s * 100.0))
            .unwrap_or_else(|| "n/a".to_string());
        out.push_str(&format!(
            "Killed: {} | Survived: {} | contract_kill_score: {}\n",
            report.killed, report.survived, score
        ));
    }
    for r in &report.results {
        let status = match r.outcome {
            crate::model::MutantOutcome::DryRun => "DRY-RUN",
            crate::model::MutantOutcome::Killed => "KILLED",
            crate::model::MutantOutcome::Survived => "SURVIVED",
        };
        out.push_str(&format!(
            "  [{status}] #{} {} line {} ({}): {}\n",
            r.mutant.id, r.mutant.function, r.mutant.line, r.mutant.operator, r.mutant.diff_preview
        ));
    }
    out
}

fn escape_md(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}
