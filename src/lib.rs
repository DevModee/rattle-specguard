pub mod cli;
pub mod diff;
pub mod model;
pub mod mutate;
pub mod parser;
pub mod report;
pub mod scanner;

use cli::{Cli, Commands, DiffFormat, MutateFormat, ScanFormat};

pub fn run(cli: Cli) -> Result<i32, String> {
    match cli.command {
        Commands::Scan {
            path,
            format,
            fail_on,
        } => {
            let report = scanner::scan_path(&path, fail_on)?;
            let output = match format {
                ScanFormat::Text => report::format_findings_text(
                    &report.findings,
                    &format!("Scanned {} file(s)", report.scanned_files),
                ),
                ScanFormat::Json => report::format_scan_json(&report),
                ScanFormat::Sarif => report::format_sarif(&report.findings),
            };
            print!("{output}");
            if !output.ends_with('\n') {
                println!();
            }
            Ok(if report.failed { 1 } else { 0 })
        }
        Commands::Diff {
            base,
            head,
            repo,
            format,
            fail_on,
        } => {
            let report = diff::diff_repo(&repo, &base, head.as_deref(), fail_on)?;
            let output = match format {
                DiffFormat::Text => report::format_findings_text(
                    &report.findings,
                    &format!(
                        "Contract diff {}..{} ({} file(s) checked)",
                        report.base, report.head, report.files_checked
                    ),
                ),
                DiffFormat::Json => report::format_diff_json(&report),
                DiffFormat::Sarif => report::format_sarif(&report.findings),
                DiffFormat::Markdown => report::format_markdown(
                    &report.findings,
                    "rattle-specguard contract diff",
                    &format!(
                        "Base: `{}` | Head: `{}` | Files checked: `{}`",
                        report.base, report.head, report.files_checked
                    ),
                ),
            };
            print!("{output}");
            if !output.ends_with('\n') {
                println!();
            }
            Ok(if report.failed { 1 } else { 0 })
        }
        Commands::Mutate {
            file,
            cmd,
            dry_run,
            format,
        } => {
            let report = mutate::run_mutation(&file, cmd.as_deref(), dry_run)?;
            let output = match format {
                MutateFormat::Text => report::format_mutation_text(&report),
                MutateFormat::Json => report::format_mutation_json(&report),
            };
            print!("{output}");
            if !output.ends_with('\n') {
                println!();
            }
            Ok(if !report.dry_run && report.survived > 0 {
                1
            } else {
                0
            })
        }
    }
}
