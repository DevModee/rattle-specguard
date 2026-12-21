pub mod cli;
pub mod diff;
pub mod filter;
pub mod model;
pub mod mutate;
pub mod parser;
pub mod report;
pub mod scanner;

use cli::{Cli, Commands, DiffFormat, MutateFormat, ScanFormat};
use filter::FilterOptions;
use model::BaselineStatus;
use mutate::MutationOptions;

pub fn run(cli: Cli) -> Result<i32, String> {
    match cli.command {
        Commands::Scan {
            path,
            format,
            fail_on,
            config,
            ignore_rules,
            exclude,
            baseline,
            write_baseline,
        } => {
            let base_dir = if path.is_dir() {
                path.as_path()
            } else {
                path.parent().unwrap_or_else(|| std::path::Path::new("."))
            };
            let opts = FilterOptions::from_inputs(
                base_dir,
                config.as_deref(),
                &ignore_rules,
                &exclude,
                if write_baseline.is_some() {
                    None
                } else {
                    baseline.as_deref()
                },
            )?;
            let mut report = scanner::scan_path(&path, fail_on)?;
            if let Some(target) = write_baseline {
                let to_write = opts.apply_without_baseline(report.findings);
                let count = filter::write_baseline(&target, &to_write)?;
                println!(
                    "Wrote {count} baseline fingerprint(s) to {}",
                    target.display()
                );
                return Ok(0);
            }
            if opts.is_active() {
                let (kept, _suppressed) = opts.apply(report.findings);
                report.findings = kept;
                report.failed = report.findings.iter().any(|f| f.severity >= fail_on);
            }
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
            config,
            ignore_rules,
            exclude,
            baseline,
        } => {
            let opts = FilterOptions::from_inputs(
                &repo,
                config.as_deref(),
                &ignore_rules,
                &exclude,
                baseline.as_deref(),
            )?;
            let mut report = diff::diff_repo(&repo, &base, head.as_deref(), fail_on)?;
            if opts.is_active() {
                let (kept, _suppressed) = opts.apply(report.findings);
                report.findings = kept;
                report.failed = report.findings.iter().any(|f| f.severity >= fail_on);
            }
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
            reject_codes,
            inconclusive_codes,
            timeout_secs,
            format,
        } => {
            let options = MutationOptions {
                reject_codes,
                inconclusive_codes,
                timeout_secs,
            };
            let report =
                mutate::run_mutation_with_options(&file, cmd.as_deref(), dry_run, &options)?;
            let output = match format {
                MutateFormat::Text => report::format_mutation_text(&report),
                MutateFormat::Json => report::format_mutation_json(&report),
                MutateFormat::Sarif => report::format_mutation_sarif(&report),
            };
            print!("{output}");
            if !output.ends_with('\n') {
                println!();
            }
            let exit_code = if report.dry_run {
                0
            } else if report
                .baseline
                .as_ref()
                .is_some_and(|b| b.status == BaselineStatus::Failed)
            {
                2
            } else if report.survived > 0 {
                1
            } else if report.inconclusive > 0 {
                2
            } else {
                0
            };
            Ok(exit_code)
        }
    }
}
