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
    },
    /// Generate single-site body mutants to test contract strength without touching requires/ensures.
    Mutate {
        /// Path to the .rt file to mutate.
        file: PathBuf,
        /// Verification command to run per mutant (non-zero exit marks mutant killed).
        #[arg(long)]
        cmd: Option<String>,
        /// Preview mutants without modifying the file on disk (default when --cmd is omitted).
        #[arg(long)]
        dry_run: bool,
        /// Output format.
        #[arg(long, value_enum, default_value_t = MutateFormat::Text)]
        format: MutateFormat,
    },
}
