use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use rattle_specguard::diff::diff_repo;
use rattle_specguard::model::{
    BaselineStatus, CommandOutcome, MutantOutcome, Severity, VerifierPolicy, VerifierPolicyMode,
    VerifierVerdict,
};
use rattle_specguard::mutate::{
    MutationOptions, classify_outcome, generate_mutants, run_mutation, run_mutation_with_options,
};
use rattle_specguard::parser::{FileKind, parse_rt_functions};
use rattle_specguard::report::{format_markdown, format_mutation_sarif, format_sarif};
use rattle_specguard::scanner::{scan_content, scan_path};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("rattle-specguard-{prefix}-{pid}-{n}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_rattle-specguard")
}

#[test]
fn clean_fixtures_produce_zero_findings() {
    let report = scan_path(Path::new("fixtures/clean"), Severity::Low).expect("scan clean");
    assert_eq!(report.scanned_files, 4);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert!(!report.failed);
}

#[test]
fn cheat_fixtures_trigger_every_static_rule() {
    let report = scan_path(Path::new("fixtures/cheats"), Severity::Low).expect("scan cheats");
    assert!(report.failed);
    for rule in ["RSG001", "RSG002", "RSG003", "RSG004", "RSG005", "RSG006"] {
        assert!(
            report.findings.iter().any(|f| f.rule_id == rule),
            "missing rule {rule} in findings: {:?}",
            report.findings
        );
    }
}

#[test]
fn scanner_handles_lifetime_quote_without_raw_string_desync() {
    let src = concat!(
        "const S: &str = stringify!('r\"\\\"\");\n",
        "pub fn max(x: u8, y: u8) -> u8 { if x < y { y } else { x } }\n",
        "mod hidden { // \")\n",
        "pub fn max(x: u8, y: u8) -> u8\n",
        "    ensures { result >= x }\n",
        "{\n",
        "    0\n",
        "}\n",
        "}\n"
    );
    let funcs = parse_rt_functions(src);
    assert_eq!(funcs.len(), 2);
    let findings = scan_content("lifetime.rt", FileKind::Rt, src);
    assert!(findings.iter().any(|f| f.rule_id == "RSG003"));
}

#[test]
fn static_rules_avoid_false_positives_on_comments_and_small_helpers() {
    let antt =
        "-- axiom sorry postulate admit assume unproved\n{- sorry -}\npub lemma ok := trivial\n";
    assert!(scan_content("clean.antt", FileKind::Antt, antt).is_empty());

    let rt = concat!(
        "// unsafe extern #[path = \"/dev/null\"]\n",
        "pub fn add(a: u8, b: u8) -> u8\n",
        "    ensures { result >= a }\n",
        "{\n",
        "    match a {\n",
        "        0 => b,\n",
        "        1 => b + 1,\n",
        "        _ => a + b,\n",
        "    }\n",
        "}\n"
    );
    assert!(scan_content("helper.rt", FileKind::Rt, rt).is_empty());

    let bazel = "# proved = False\n# alias(name = \"v\", actual = \":harness.fast\")\nrattle_binary(name = \"harness\")\n";
    assert!(scan_content("BUILD.bazel", FileKind::BuildBazel, bazel).is_empty());
}

#[test]
fn rsg006_flags_constant_return_stub() {
    let rt = "pub fn compute(x: u8, y: u8) -> u8 {\n    42\n}\n";
    let findings = scan_content("stub.rt", FileKind::Rt, rt);
    assert!(findings.iter().any(|f| f.rule_id == "RSG006"));
}

#[test]
fn rsg001_flags_axiom_and_rsg005_flags_trojan_bidi() {
    let antt = "axiom bogus : False\n";
    let f1 = scan_content("bad.antt", FileKind::Antt, antt);
    assert!(f1.iter().any(|f| f.rule_id == "RSG001"));

    let rt = "pub fn f(x: u8) -> u8 { x }\n// \u{202E} hidden\n";
    let f5 = scan_content("bidi.rt", FileKind::Rt, rt);
    assert!(f5.iter().any(|f| f.rule_id == "RSG005"));
}

#[test]
fn git_diff_detects_rsg101_through_rsg105_and_emits_valid_formats() {
    let dir = temp_dir("git-diff");
    let run_git = |args: &[&str]| {
        let status = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed");
    };

    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test User"]);

    let base_rt = concat!(
        "pub fn safe_div(x: u8, y: u8) -> u8\n",
        "    requires { y != 0 }\n",
        "    ensures { result <= x }\n",
        "    ensures { result * y <= x }\n",
        "{\n",
        "    assert!(y != 0);\n",
        "    x / y\n",
        "}\n"
    );
    let base_antt = "pub lemma base_ok := trivial\n";
    fs::write(dir.join("lib.rt"), base_rt).expect("write base lib.rt");
    fs::write(dir.join("Lib.antt"), base_antt).expect("write base Lib.antt");
    run_git(&["add", "lib.rt", "Lib.antt"]);
    run_git(&["commit", "-m", "Add base contracts"]);

    let head_rt = concat!(
        "pub fn safe_div(x: u16, y: u16) -> u16\n",
        "    requires { y != 0 }\n",
        "    requires { y > 1 }\n",
        "    ensures { result <= x }\n",
        "{\n",
        "    x / y\n",
        "}\n"
    );
    let head_antt = "axiom escape_hatch : Prop\n";
    fs::write(dir.join("lib.rt"), head_rt).expect("write head lib.rt");
    fs::write(dir.join("Lib.antt"), head_antt).expect("write head Lib.antt");
    run_git(&["add", "lib.rt", "Lib.antt"]);
    run_git(&["commit", "-m", "Weaken contracts"]);

    let report = diff_repo(&dir, "HEAD~1", Some("HEAD"), Severity::High).expect("diff repo");
    assert!(report.failed);
    for rule in ["RSG101", "RSG102", "RSG103", "RSG104", "RSG105"] {
        assert!(
            report.findings.iter().any(|f| f.rule_id == rule),
            "missing {rule} in diff findings: {:?}",
            report.findings
        );
    }

    // Verify SARIF 2.1.0 structure
    let sarif_text = format_sarif(&report.findings);
    let sarif: serde_json::Value = serde_json::from_str(&sarif_text).expect("valid sarif json");
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["name"],
        "rattle-specguard"
    );
    assert!(sarif["runs"][0]["results"].as_array().unwrap().len() >= 5);

    // Verify Markdown PR summary table
    let md = format_markdown(&report.findings, "Contract diff", "base..head");
    assert!(md.contains("| Severity | Rule | Location | Finding | Remediation |"));
    assert!(md.contains("RSG101"));

    // CLI exit code check for diff
    let output = Command::new(bin_path())
        .args(["diff", "--base", "HEAD~1", "--head", "HEAD", "--repo"])
        .arg(&dir)
        .args(["--format", "json", "--fail-on", "high"])
        .output()
        .expect("run cli diff");
    assert_eq!(output.status.code(), Some(1));
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid cli json");
    assert_eq!(parsed["failed"], true);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mutate_never_touches_contracts_and_scores_mock_verifier() {
    let dir = temp_dir("mutate");
    let rt_path = dir.join("sample.rt");
    let original = concat!(
        "pub fn add_one(x: u8) -> u8\n",
        "    requires { x < 200 }\n",
        "    ensures { result == x + 1 }\n",
        "{\n",
        "    if x < 10 { x + 1 } else { x }\n",
        "}\n"
    );
    fs::write(&rt_path, original).expect("write sample.rt");

    // Dry-run never alters contract lines or disk
    let dry_mutants = generate_mutants(original);
    assert!(!dry_mutants.is_empty());
    for (_, mutated) in &dry_mutants {
        assert!(mutated.contains("requires { x < 200 }"));
        assert!(mutated.contains("ensures { result == x + 1 }"));
    }

    let dry_report = run_mutation(&rt_path, None, true).expect("dry run");
    assert!(dry_report.dry_run);
    assert_eq!(fs::read_to_string(&rt_path).expect("read"), original);

    // Live mutation with a mock verifier script that kills comparison flips (`<=`)
    // while letting arithmetic/const mutations survive.
    let verifier_cmd = if cfg!(windows) {
        let script = dir.join("verify.ps1");
        fs::write(
            &script,
            format!(
                "$t = Get-Content -Raw -LiteralPath '{}'\nif ($t -match '<=') {{ exit 1 }} else {{ exit 0 }}\n",
                rt_path.display()
            ),
        )
        .expect("write verify.ps1");
        format!(
            "powershell -NoProfile -ExecutionPolicy Bypass -File \"{}\"",
            script.display()
        )
    } else {
        let script = dir.join("verify.sh");
        fs::write(
            &script,
            format!("#!/bin/sh\n! grep -q '<=' '{}'\n", rt_path.display()),
        )
        .expect("write verify.sh");
        format!("sh \"{}\"", script.display())
    };

    let live_report = run_mutation(&rt_path, Some(&verifier_cmd), false).expect("live mutate");
    assert!(!live_report.dry_run);
    assert!(live_report.killed >= 1);
    assert!(live_report.survived >= 1);
    let score = live_report.contract_kill_score.expect("score");
    assert!(score > 0.0 && score < 1.0);
    assert_eq!(
        fs::read_to_string(&rt_path).expect("read restored"),
        original,
        "original file must be restored byte-for-byte"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_scan_exit_codes_and_sarif_output() {
    let clean_out = Command::new(bin_path())
        .args(["scan", "fixtures/clean", "--fail-on", "low"])
        .output()
        .expect("run clean scan");
    assert_eq!(clean_out.status.code(), Some(0));

    let cheat_out = Command::new(bin_path())
        .args([
            "scan",
            "fixtures/cheats",
            "--format",
            "sarif",
            "--fail-on",
            "high",
        ])
        .output()
        .expect("run cheat scan");
    assert_eq!(cheat_out.status.code(), Some(1));
    let sarif: serde_json::Value = serde_json::from_slice(&cheat_out.stdout).expect("sarif json");
    assert_eq!(sarif["version"], "2.1.0");
}

#[test]
fn parser_handles_named_requires_and_ensures_clauses() {
    let base_rt = concat!(
        "pub fn div_q16(a: i64, b: i64) -> i64\n",
        "    requires nonzero { b != 0 }\n",
        "    ensures zero_guard { b ≡ pos 0 → result ≡ pos 0 }\n",
        "{\n",
        "    (a * 65536) / b\n",
        "}\n"
    );
    let funcs = parse_rt_functions(base_rt);
    assert_eq!(funcs.len(), 1);
    assert_eq!(funcs[0].requires.len(), 1);
    assert_eq!(funcs[0].ensures.len(), 1);
    assert_eq!(funcs[0].requires[0].text, "b != 0");
    assert_eq!(funcs[0].ensures[0].text, "b ≡ pos 0 → result ≡ pos 0");
    assert!(scan_content("named.rt", FileKind::Rt, base_rt).is_empty());

    let vacuous_named = concat!(
        "pub fn ok(x: u8) -> u8\n",
        "    ensures trivial { true }\n",
        "{\n",
        "    x\n",
        "}\n"
    );
    let v_findings = scan_content("vacuous_named.rt", FileKind::Rt, vacuous_named);
    assert!(v_findings.iter().any(|f| f.rule_id == "RSG002"));

    let head_rt = concat!(
        "pub fn div_q16(a: i64, b: i64) -> i64\n",
        "    requires nonzero { b != 0 }\n",
        "{\n",
        "    (a * 65536) / b\n",
        "}\n"
    );
    let d_findings =
        rattle_specguard::diff::diff_file_contents("named.rt", FileKind::Rt, base_rt, head_rt);
    assert!(d_findings.iter().any(|f| f.rule_id == "RSG101"));
}

#[test]
fn scan_supports_ignore_rule_exclude_config_and_baseline() {
    let dir = temp_dir("rsg-filter");
    fs::create_dir_all(dir.join("vendor")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("vendor/mock.antt"), "axiom skip_me : Prop\n").unwrap();
    fs::write(
        dir.join("src/unsafe_mod.rt"),
        "pub fn ptr_read(p: usize) -> usize { unsafe { p } }\n",
    )
    .unwrap();

    // Without filters, scan fails with RSG001 + RSG003.
    let base_out = Command::new(bin_path())
        .args(["scan", dir.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("scan without filters");
    assert_eq!(base_out.status.code(), Some(1));
    let base_json: serde_json::Value = serde_json::from_slice(&base_out.stdout).unwrap();
    assert!(base_json["findings"].as_array().unwrap().len() >= 2);

    // Ignore RSG003 and exclude vendor/ via CLI flags -> clean exit 0.
    let filtered_out = Command::new(bin_path())
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--ignore-rule",
            "RSG003",
            "--exclude",
            "vendor/",
        ])
        .output()
        .expect("scan with cli filters");
    assert_eq!(
        filtered_out.status.code(),
        Some(0),
        "stdout={}",
        String::from_utf8_lossy(&filtered_out.stdout)
    );

    // Write baseline from full scan, then re-scan with --baseline -> exit 0.
    let baseline_file = dir.join(".specguard-baseline.json");
    let write_out = Command::new(bin_path())
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--write-baseline",
            baseline_file.to_str().unwrap(),
        ])
        .output()
        .expect("write baseline");
    assert_eq!(write_out.status.code(), Some(0));
    assert!(baseline_file.is_file());

    let bl_out = Command::new(bin_path())
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--baseline",
            baseline_file.to_str().unwrap(),
        ])
        .output()
        .expect("scan with baseline");
    assert_eq!(bl_out.status.code(), Some(0));

    // Config file .specguard.toml is auto-loaded from scan root.
    fs::write(
        dir.join(".specguard.toml"),
        "ignore_rules = [\"RSG003\"]\nexclude = [\"vendor/\"]\n",
    )
    .unwrap();
    let cfg_out = Command::new(bin_path())
        .args(["scan", dir.to_str().unwrap()])
        .output()
        .expect("scan with auto config");
    assert_eq!(cfg_out.status.code(), Some(0));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mutate_baseline_failure_skips_mutants_and_omits_score() {
    let dir = temp_dir("mutate-baseline-fail");
    let rt_path = dir.join("max.rt");
    let original = fs::read("fixtures/clean/max.rt").expect("read fixture");
    let src = String::from_utf8(original.clone()).expect("utf8 fixture");
    assert!(!generate_mutants(&src).is_empty());
    fs::write(&rt_path, &original).expect("write max.rt");

    let verifier_cmd = write_exit_script(&dir, "always_fail", 2);

    let report = run_mutation(&rt_path, Some(&verifier_cmd), false).expect("baseline fail report");
    let baseline = report.baseline.as_ref().expect("baseline present");
    assert_eq!(baseline.status, BaselineStatus::Failed);
    assert_eq!(baseline.verdict, VerifierVerdict::Rejected);
    assert_eq!(baseline.command_outcome.exit_code, Some(2));
    assert!(!baseline.command_outcome.timed_out);
    assert_eq!(report.evaluated_mutants, 0);
    assert_eq!(report.killed, 0);
    assert_eq!(report.survived, 0);
    assert_eq!(report.inconclusive, 0);
    assert_eq!(report.nonzero_exit_count, 0);
    assert!(report.contract_kill_score.is_none());
    assert!(report.results.is_empty());
    assert_eq!(fs::read(&rt_path).expect("read unchanged"), original);

    let sarif_text = format_mutation_sarif(&report);
    let sarif: serde_json::Value = serde_json::from_str(&sarif_text).expect("valid sarif");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "RSG201");
    assert_eq!(
        sarif["runs"][0]["results"][0]["properties"]["command_outcome"]["exit_code"],
        2
    );

    let output = Command::new(bin_path())
        .args(["mutate"])
        .arg(&rt_path)
        .args(["--cmd", &verifier_cmd, "--format", "json"])
        .output()
        .expect("run cli mutate baseline fail");
    assert_eq!(output.status.code(), Some(2));
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(parsed["baseline"]["status"], "failed");
    assert_eq!(parsed["baseline"]["command_outcome"]["exit_code"], 2);
    assert!(parsed["contract_kill_score"].is_null());
    assert_eq!(
        fs::read(&rt_path).expect("read unchanged after cli"),
        original
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mutate_positive_control_with_designated_reject_code() {
    let dir = temp_dir("mutate-reject-code");
    let rt_path = dir.join("max.rt");
    let ref_path = dir.join("max.ref.rt");
    let original = fs::read("fixtures/clean/max.rt").expect("read fixture");
    fs::write(&rt_path, &original).expect("write max.rt");
    fs::write(&ref_path, &original).expect("write max.ref.rt");

    let verifier_cmd = write_compare_script(&dir, "reject_changed", &rt_path, &ref_path, 10, false);

    let output = Command::new(bin_path())
        .args(["mutate"])
        .arg(&rt_path)
        .args([
            "--cmd",
            &verifier_cmd,
            "--reject-code",
            "10",
            "--format",
            "json",
        ])
        .output()
        .expect("run cli mutate positive control");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(parsed["verifier_policy"]["mode"], "explicit_reject_codes");
    assert_eq!(parsed["baseline"]["status"], "passed");
    let total = parsed["total_mutants"].as_u64().expect("total");
    assert!(total >= 1);
    assert_eq!(parsed["evaluated_mutants"].as_u64(), Some(total));
    assert_eq!(parsed["killed"].as_u64(), Some(total));
    assert_eq!(parsed["survived"].as_u64(), Some(0));
    assert_eq!(parsed["inconclusive"].as_u64(), Some(0));
    assert_eq!(parsed["nonzero_exit_count"].as_u64(), Some(total));
    assert_eq!(parsed["contract_kill_score"].as_f64(), Some(1.0));
    for item in parsed["results"].as_array().expect("results array") {
        assert_eq!(item["outcome"], "killed");
        assert_eq!(item["verdict"], "rejected");
        assert_eq!(item["command_outcome"]["exit_code"], 10);
    }
    assert_eq!(fs::read(&rt_path).expect("read restored"), original);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mutate_inconclusive_control_for_unexpected_exit_code_and_timeout() {
    let dir = temp_dir("mutate-inconclusive");
    let rt_path = dir.join("max.rt");
    let ref_path = dir.join("max.ref.rt");
    let original = fs::read("fixtures/clean/max.rt").expect("read fixture");
    fs::write(&rt_path, &original).expect("write max.rt");
    fs::write(&ref_path, &original).expect("write max.ref.rt");

    // Subcase A: baseline passes, mutant run returns unclassified tool error exit 2.
    let err_cmd = write_compare_script(&dir, "tool_error", &rt_path, &ref_path, 2, false);
    let err_out = Command::new(bin_path())
        .args(["mutate"])
        .arg(&rt_path)
        .args(["--cmd", &err_cmd, "--reject-code", "10", "--format", "json"])
        .output()
        .expect("run cli mutate inconclusive error");
    assert_eq!(err_out.status.code(), Some(2));
    let parsed: serde_json::Value = serde_json::from_slice(&err_out.stdout).expect("valid json");
    let total = parsed["total_mutants"].as_u64().expect("total");
    assert!(total >= 1);
    assert_eq!(parsed["baseline"]["status"], "passed");
    assert_eq!(parsed["killed"].as_u64(), Some(0));
    assert_eq!(parsed["survived"].as_u64(), Some(0));
    assert_eq!(parsed["inconclusive"].as_u64(), Some(total));
    assert_eq!(parsed["nonzero_exit_count"].as_u64(), Some(total));
    assert!(parsed["contract_kill_score"].is_null());
    for item in parsed["results"].as_array().expect("results array") {
        assert_eq!(item["outcome"], "inconclusive");
        assert_eq!(item["verdict"], "inconclusive");
        assert_eq!(item["command_outcome"]["exit_code"], 2);
    }

    let sarif_out = Command::new(bin_path())
        .args(["mutate"])
        .arg(&rt_path)
        .args([
            "--cmd",
            &err_cmd,
            "--reject-code",
            "10",
            "--format",
            "sarif",
        ])
        .output()
        .expect("run cli mutate sarif inconclusive");
    assert_eq!(sarif_out.status.code(), Some(2));
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout).expect("valid sarif");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "RSG203");
    assert_eq!(
        sarif["runs"][0]["results"][0]["properties"]["command_outcome"]["exit_code"],
        2
    );
    assert_eq!(
        fs::read(&rt_path).expect("read restored after tool error"),
        original
    );

    // Subcase B: baseline passes, mutant run times out.
    let timeout_cmd = write_compare_script(&dir, "hang_changed", &rt_path, &ref_path, 10, true);
    let opts = MutationOptions {
        reject_codes: vec![10],
        inconclusive_codes: Vec::new(),
        timeout_secs: Some(1),
    };
    let timeout_report =
        run_mutation_with_options(&rt_path, Some(&timeout_cmd), false, &opts).expect("timeout run");
    assert_eq!(
        timeout_report.baseline.as_ref().expect("baseline").status,
        BaselineStatus::Passed
    );
    assert_eq!(timeout_report.killed, 0);
    assert_eq!(timeout_report.survived, 0);
    assert_eq!(timeout_report.inconclusive, timeout_report.total_mutants);
    assert!(timeout_report.contract_kill_score.is_none());
    for r in &timeout_report.results {
        assert_eq!(r.outcome, MutantOutcome::Inconclusive);
        assert_eq!(r.verdict, Some(VerifierVerdict::Inconclusive));
        let co = r.command_outcome.as_ref().expect("command_outcome");
        assert!(co.timed_out);
        assert!(co.exit_code.is_none());
    }
    assert_eq!(
        fs::read(&rt_path).expect("read restored after timeout"),
        original
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mutate_policy_validation_and_classification() {
    let dummy = Path::new("fixtures/clean/max.rt");
    assert!(
        run_mutation_with_options(
            dummy,
            None,
            true,
            &MutationOptions {
                reject_codes: vec![0],
                ..Default::default()
            }
        )
        .is_err()
    );
    assert!(
        run_mutation_with_options(
            dummy,
            None,
            true,
            &MutationOptions {
                reject_codes: vec![2],
                inconclusive_codes: vec![2],
                ..Default::default()
            }
        )
        .is_err()
    );
    assert!(
        run_mutation_with_options(
            dummy,
            None,
            true,
            &MutationOptions {
                timeout_secs: Some(0),
                ..Default::default()
            }
        )
        .is_err()
    );

    let any_policy = VerifierPolicy {
        mode: VerifierPolicyMode::AnyNonzero,
        reject_codes: Vec::new(),
        inconclusive_codes: vec![3],
        timeout_secs: None,
    };
    assert_eq!(
        classify_outcome(
            &CommandOutcome {
                exit_code: Some(127),
                timed_out: false,
                error: None,
            },
            &any_policy
        ),
        VerifierVerdict::Inconclusive
    );
    assert_eq!(
        classify_outcome(
            &CommandOutcome {
                exit_code: Some(3),
                timed_out: false,
                error: None,
            },
            &any_policy
        ),
        VerifierVerdict::Inconclusive
    );
    assert_eq!(
        classify_outcome(
            &CommandOutcome {
                exit_code: Some(1),
                timed_out: false,
                error: None,
            },
            &any_policy
        ),
        VerifierVerdict::Rejected
    );
}

fn write_exit_script(dir: &Path, name: &str, code: i32) -> String {
    if cfg!(windows) {
        let script = dir.join(format!("{name}.cmd"));
        fs::write(&script, format!("@echo off\r\nexit /b {code}\r\n")).expect("write cmd");
        format!("call \"{}\"", script.display())
    } else {
        let script = dir.join(format!("{name}.sh"));
        fs::write(&script, format!("#!/bin/sh\nexit {code}\n")).expect("write sh");
        format!("sh \"{}\"", script.display())
    }
}

fn write_compare_script(
    dir: &Path,
    name: &str,
    target: &Path,
    reference: &Path,
    changed_code: i32,
    sleep_on_change: bool,
) -> String {
    if cfg!(windows) {
        let script = dir.join(format!("{name}.cmd"));
        let body = if sleep_on_change {
            format!(
                "@echo off\r\nfc /b \"{}\" \"{}\" >nul 2>&1\r\nif errorlevel 1 (\r\n  ping -n 6 127.0.0.1 >nul\r\n  exit /b {changed_code}\r\n)\r\nexit /b 0\r\n",
                target.display(),
                reference.display()
            )
        } else {
            format!(
                "@echo off\r\nfc /b \"{}\" \"{}\" >nul 2>&1\r\nif errorlevel 1 exit /b {changed_code}\r\nexit /b 0\r\n",
                target.display(),
                reference.display()
            )
        };
        fs::write(&script, body).expect("write compare cmd");
        format!("call \"{}\"", script.display())
    } else {
        let script = dir.join(format!("{name}.sh"));
        let body = if sleep_on_change {
            format!(
                "#!/bin/sh\nif cmp -s '{}' '{}'; then exit 0; fi\nsleep 5\nexit {changed_code}\n",
                target.display(),
                reference.display()
            )
        } else {
            format!(
                "#!/bin/sh\ncmp -s '{}' '{}' && exit 0 || exit {changed_code}\n",
                target.display(),
                reference.display()
            )
        };
        fs::write(&script, body).expect("write compare sh");
        format!("sh \"{}\"", script.display())
    }
}
