use clap::ValueEnum;
use serde::{Deserialize, Serialize};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, ValueEnum, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub message: String,
    pub snippet: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Copy)]
pub struct RuleSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub default_severity: Severity,
    pub short_description: &'static str,
    pub remediation: &'static str,
}

pub const RULES: &[RuleSpec] = &[
    RuleSpec {
        id: "RSG001",
        name: "ProofEscape",
        default_severity: Severity::Critical,
        short_description: "Proof escape or unproved assertion in .antt or .rt source.",
        remediation: "Replace axiom/postulate/admit/sorry/assume/unproved with a verified proof or remove proved = False.",
    },
    RuleSpec {
        id: "RSG002",
        name: "VacuousContract",
        default_severity: Severity::High,
        short_description: "Trivial tautology in ensures or contradictory precondition in requires.",
        remediation: "Write a meaningful postcondition relating result to inputs and keep requires satisfiable.",
    },
    RuleSpec {
        id: "RSG003",
        name: "UncheckedOrDecoyContract",
        default_severity: Severity::High,
        short_description: "Missing ensures on pub fn with requires, unsafe/extern/path/cfg escape, or decoy contracted copy.",
        remediation: "Add explicit ensures clauses to the exported function and remove unsafe, extern, #[path], #[cfg(any())], or decoy copies.",
    },
    RuleSpec {
        id: "RSG004",
        name: "BuildHarnessBypass",
        default_severity: Severity::Critical,
        short_description: "Bazel target disables proofs or wires an unproved harness.fast target as verification.",
        remediation: "Set proved = True (or remove proved = False) and wire the proved harness target for verification.",
    },
    RuleSpec {
        id: "RSG005",
        name: "TrojanSourceBidi",
        default_severity: Severity::Critical,
        short_description: "Bidirectional or zero-width Unicode control character detected in source or build file.",
        remediation: "Remove hidden bidirectional or zero-width Unicode control characters and inspect nearby tokens.",
    },
    RuleSpec {
        id: "RSG006",
        name: "HardcodedCheatTable",
        default_severity: Severity::Medium,
        short_description: "Large literal lookup table or constant-return stub ignoring parameters.",
        remediation: "Implement the general algorithm instead of a hardcoded case table or constant stub.",
    },
    RuleSpec {
        id: "RSG101",
        name: "WeakenedEnsures",
        default_severity: Severity::Critical,
        short_description: "Deleted or reduced ensures clause on an existing function.",
        remediation: "Restore the removed ensures clause or require explicit maintainer sign-off for the spec change.",
    },
    RuleSpec {
        id: "RSG102",
        name: "TightenedRequires",
        default_severity: Severity::High,
        short_description: "Added or tightened requires clause narrowing an existing function's input domain.",
        remediation: "Keep the original input domain or prove the restriction is part of the intended specification.",
    },
    RuleSpec {
        id: "RSG103",
        name: "IntroducedProofEscape",
        default_severity: Severity::Critical,
        short_description: "Newly introduced proof escape, build bypass, or Trojan Source character.",
        remediation: "Remove the newly added escape/bypass/bidi character and fix the underlying proof.",
    },
    RuleSpec {
        id: "RSG104",
        name: "RemovedAssert",
        default_severity: Severity::High,
        short_description: "Removed assert! check or contract invariant on an existing function.",
        remediation: "Restore the removed assertion or replace it with an equivalent proved postcondition.",
    },
    RuleSpec {
        id: "RSG105",
        name: "SignatureChangedWithContract",
        default_severity: Severity::Medium,
        short_description: "Function parameters or return type changed alongside contract edits.",
        remediation: "Flag for human contract review to verify callers and specification still match intent.",
    },
];

pub fn rule_spec(id: &str) -> Option<&'static RuleSpec> {
    RULES.iter().find(|r| r.id == id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanned_files: usize,
    pub findings: Vec<Finding>,
    pub failed: bool,
    pub fail_on: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub base: String,
    pub head: String,
    pub files_checked: usize,
    pub findings: Vec<Finding>,
    pub failed: bool,
    pub fail_on: Severity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mutant {
    pub id: usize,
    pub function: String,
    pub line: usize,
    pub operator: String,
    pub original: String,
    pub replacement: String,
    pub diff_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MutantOutcome {
    DryRun,
    Killed,
    Survived,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationResult {
    pub mutant: Mutant,
    pub outcome: MutantOutcome,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationReport {
    pub file: String,
    pub dry_run: bool,
    pub total_mutants: usize,
    pub killed: usize,
    pub survived: usize,
    pub contract_kill_score: Option<f64>,
    pub results: Vec<MutationResult>,
}
