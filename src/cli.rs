use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::model::Severity;

#[derive(Debug, Parser)]
#[command(
    name = "rattle-specguard",
    version,
    about = "Audit Rattle/AnTT contracts for proof escapes, weakening diffs, and weak specs"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DiffFormat {
    Text,
    Json,
    Sarif,
    Markdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MutateFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan .rt, .antt, and BUILD/BUILD.bazel files for static contract red flags.
    Scan {
        /// File or directory path to scan.
        path: PathBuf,
        /// Output format.
        #[arg(long, value_enum, default_value_t = ScanFormat::Text)]
        format: ScanFormat,
        /// Minimum severity that causes a non-zero exit code.
        #[arg(long, value_enum, default_value_t = Severity::High)]
        fail_on: Severity,
        /// Optional path to a .specguard.toml configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Suppress findings for the given rule ID (repeatable, for example RSG003).
        #[arg(long = "ignore-rule")]
        ignore_rules: Vec<String>,
        /// Exclude matching relative paths or glob patterns (repeatable).
        #[arg(long)]
        exclude: Vec<String>,
        /// Suppress findings whose fingerprints exist in this baseline JSON file.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Write current non-ignored findings as a baseline JSON file and exit 0.
        #[arg(long)]
        write_baseline: Option<PathBuf>,
    },
    /// Compare contracts between git revisions and flag weakened specs or new escapes.
    Diff {
        /// Base git ref to compare against (for example, origin/main or HEAD~1).
        #[arg(long)]
        base: String,
        /// Optional head git ref. When omitted, compares the working tree against --base.
        #[arg(long)]
        head: Option<String>,
        /// Path to the git repository.
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Output format.
        #[arg(long, value_enum, default_value_t = DiffFormat::Text)]
        format: DiffFormat,
        /// Minimum severity that causes a non-zero exit code.
        #[arg(long, value_enum, default_value_t = Severity::High)]
        fail_on: Severity,
        /// Optional path to a .specguard.toml configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Suppress findings for the given rule ID (repeatable, for example RSG105).
        #[arg(long = "ignore-rule")]
        ignore_rules: Vec<String>,
        /// Exclude matching relative paths or glob patterns (repeatable).
        #[arg(long)]
        exclude: Vec<String>,
        /// Suppress findings whose fingerprints exist in this baseline JSON file.
        #[arg(long)]
        baseline: Option<PathBuf>,
    },
    /// Generate single-site body mutants to test contract strength without touching requires/ensures.
    Mutate {
        /// Path to the .rt file to mutate.
        file: PathBuf,
        /// Verification command to run per mutant.
        #[arg(long)]
        cmd: Option<String>,
        /// Preview mutants without modifying the file on disk (default when --cmd is omitted).
        #[arg(long)]
        dry_run: bool,
        /// Exit code indicating proof or contract rejection (repeatable). When set, other non-zero codes are inconclusive.
        #[arg(long = "reject-code")]
        reject_codes: Vec<i32>,
        /// Exit code indicating tool/environment error rather than contract rejection (repeatable).
        #[arg(long = "inconclusive-code")]
        inconclusive_codes: Vec<i32>,
        /// Per-invocation verifier timeout in seconds (timed-out runs are inconclusive).
        #[arg(long = "timeout-secs")]
        timeout_secs: Option<u64>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = MutateFormat::Text)]
        format: MutateFormat,
    },
}
