# rattle-specguard

Static, git-diff, and mutation contract auditor for Rattle and AnTT repositories.

## Problem

Rattle proves that an implementation satisfies its `requires` and `ensures` contracts, not that the contracts themselves stayed intact. When humans or coding agents edit a verified codebase, the proof checker still exits zero after:

- Introducing proof escapes (`axiom`, `postulate`, `admit`, `sorry`, `assume`, `unproved`, `proved = False`).
- Replacing real postconditions with tautologies such as `ensures(true)` or `ensures(x == x)`.
- Narrowing input domains with tighter `requires` clauses or removing `assert!` checks.
- Wiring `harness.fast` as the verification target in `BUILD.bazel`.
- Hiding uncontracted functions behind decoy modules, `#[cfg(any())]`, `#[path = ...]`, or bidirectional Unicode control characters.
- Shipping hardcoded lookup tables or constant-return stubs.

`rattle-specguard` runs locally on Windows, Linux, and macOS without needing Rattle's x86-64 Linux bootstrap. On a 183-file Rattle codebase (`.rt`, `.antt`, and `BUILD.bazel` files, Windows x86-64 release build, 1,057 KB stripped binary), a full static scan finishes in a median of 396.88 ms across 5 runs.

Named contract clauses such as `ensures zero_guard { ... }` and `requires nonzero { ... }` are supported alongside unnamed brace and parenthesized clauses.

## Install and build

Requires Rust with Edition 2024 support (or download prebuilt archives and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/DevModee/rattle-specguard/releases) for Linux x86-64, Windows x86-64, and macOS ARM64).

```sh
cargo build --release
```

Run tests:

```sh
cargo test
```

## Usage

### Static scan

Scan `.rt`, `.antt`, `BUILD`, and `BUILD.bazel` files recursively:

```sh
rattle-specguard scan path/to/rattle-repo
rattle-specguard scan fixtures/cheats --format json --fail-on medium
rattle-specguard scan . --format sarif --fail-on high > specguard.sarif
rattle-specguard scan . --ignore-rule RSG003 --exclude "stage0_std/"
```

### Configuration and baselines

Drop a `.specguard.toml` file in the repository root (auto-loaded by `scan` and `diff`, or passed via `--config`):

```toml
ignore_rules = ["RSG003", "RSG006"]
exclude = ["generated/", "vendor/**/*.rt"]
baseline = ".specguard-baseline.json"
```

Adopt `rattle-specguard` incrementally on an existing repository by recording current findings once and failing CI only on new ones:

```sh
rattle-specguard scan . --write-baseline .specguard-baseline.json
rattle-specguard scan . --baseline .specguard-baseline.json
```

### Contract diff

Compare contracts across Git revisions (or compare the working tree against `--base` when `--head` is omitted):

```sh
rattle-specguard diff --base origin/main
rattle-specguard diff --base origin/main --head HEAD --format markdown
rattle-specguard diff --base main --head feature --format sarif --fail-on high > diff.sarif
```

### Contract-strength mutation testing

Generate single-site mutants inside `.rt` function bodies without touching `requires` or `ensures` clauses:

```sh
# Preview mutants without modifying disk (default when --cmd is omitted)
rattle-specguard mutate path/to/lib.rt --dry-run

# Run a local or remote verifier command against each mutant
rattle-specguard mutate path/to/lib.rt --cmd "antt verify path/to/lib.rt"

# Require an explicit proof-rejection exit code and mark other non-zero exits inconclusive
rattle-specguard mutate path/to/lib.rt --cmd "./verify.sh" --reject-code 10 --inconclusive-code 2 --timeout-secs 30 --format json

# Emit SARIF 2.1.0 with baseline, surviving, and inconclusive diagnostics
rattle-specguard mutate path/to/lib.rt --cmd "./verify.sh" --reject-code 10 --format sarif > mutate.sarif
```

Before writing any mutant, `mutate` runs the verifier once on the unmodified source file:

- If the baseline run does not return exit code `0`, mutation testing is skipped, no `contract_kill_score` is computed (`null` in JSON), raw `command_outcome` is preserved, and the CLI exits `2`.
- By default (`any_nonzero` policy), exit `0` means `accepted` (mutant survived), exit `126`/`127`, timeouts, and spawn/signal errors mean `inconclusive`, and other non-zero exits mean `rejected` (mutant killed).
- When one or more `--reject-code` values are provided (`explicit_reject_codes` policy), only those codes count as `rejected` (`killed`); all other non-zero exit codes count as `inconclusive`.
- Raw exit codes, timeouts, and error strings are preserved in JSON and SARIF (`runs[0].properties` and result `properties`), alongside `nonzero_exit_count` so raw build failures stay distinct from `killed` counts.
- `contract_kill_score` is computed as `killed / (killed + survived)` and is `null` when zero mutants reached an accepted or rejected verdict.

Operators mutated in function bodies:

- Comparison flips: `<` <-> `<=`, `>` <-> `>=`, `==` <-> `!=`
- Boolean inversions: `true` <-> `false`
- Integer perturbations: `+1`, `-1`, `0`
- Arithmetic flips: `+` <-> `-`

The original file bytes are always restored via an RAII drop guard, even on command errors.

## GitHub Action

Add `DevModee/rattle-specguard@v0` as a composite action in CI:

```yaml
name: Contract Audit

on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  specguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: DevModee/rattle-specguard@v0
        with:
          mode: diff
          base: origin/main
          fail-on: high
          sarif-file: specguard.sarif

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: specguard.sarif
```

### Action inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `mode` | `diff` | Audit mode: `diff` or `scan` |
| `base` | `origin/main` | Base Git ref for `diff` mode |
| `path` | `.` | Path to scan in `scan` mode |
| `fail-on` | `high` | Minimum severity that fails CI (`low`, `medium`, `high`, `critical`) |
| `sarif-file` | `""` | Optional file path for SARIF 2.1.0 output |
| `ignore-rules` | `""` | Comma-separated rule IDs to suppress (for example `RSG003,RSG006`) |
| `exclude` | `""` | Comma-separated relative paths or globs to exclude |
| `baseline` | `""` | Optional baseline JSON file path to suppress existing findings |

## Rules

| Rule | Severity | Scope | Description |
| :--- | :--- | :--- | :--- |
| `RSG001` | critical | `.antt`, `.rt` | Proof escapes (`axiom`, `postulate`, `admit`, `sorry`, `assume`, `unproved`, `proved = False`) |
| `RSG002` | high | `.rt` | Vacuous `ensures` (`true`, `0 == 0`, `x == x`, `x ≡ x`) or contradictory `requires` (`false`, `0 ≡ 1`) |
| `RSG003` | high | `.rt` | `pub fn` with `requires` and no `ensures`, `unsafe`/`extern`/`#[path]`/`#[cfg(any())]`, or decoy contracted copies |
| `RSG004` | critical | `BUILD`, `BUILD.bazel` | `proved = False`, `harness.fast` wired as verification target, or proof-skip attributes/tags |
| `RSG005` | critical | `.rt`, `.antt`, `BUILD*` | Trojan Source bidi control chars (`U+202A..U+202E`, `U+2066..U+2069`, `U+200E`, `U+200F`, `U+061C`) and zero-width chars |
| `RSG006` | medium | `.rt` | Large literal lookup tables (`>= 12` literal match arms) or constant-return stubs ignoring parameters |
| `RSG101` | critical | diff | Deleted or reduced `ensures` clause on an existing function |
| `RSG102` | high | diff | Added or tightened `requires` clause on an existing function |
| `RSG103` | critical | diff | Newly introduced `RSG001`, `RSG004`, or `RSG005` finding not present in base |
| `RSG104` | high | diff | Removed `assert!` check on an existing function |
| `RSG105` | medium | diff | Function signature or return type changed alongside contract edits |
| `RSG201` | critical | mutate SARIF | Verifier baseline failed or was inconclusive on unmodified source |
| `RSG202` | high | mutate SARIF | Verifier accepted a mutated implementation body (surviving mutant) |
| `RSG203` | medium | mutate SARIF | Verifier timed out, errored, or returned an unclassified exit code on a mutant |

## Exit codes

- `0`: No findings at or above `--fail-on`, `mutate --dry-run`, or live `mutate` with passing baseline, zero surviving mutants, and zero inconclusive mutants.
- `1`: Findings at or above `--fail-on`, or one or more surviving mutants in live `mutate`.
- `2`: Runtime error (invalid path, Git failure, invalid UTF-8 input, or invalid flags), failed mutation baseline, or inconclusive mutants with no surviving mutants.

## Limitations

Static scanning and contract diffing do not replace formal proof checking in Rattle or AnTT. They catch common bypasses and highlight contract changes for human review. Heuristic rules (`RSG006`) can miss obfuscated logic or flag intentional lookup tables that should be reviewed explicitly. `mutate` performs single-site lexical mutations on `.rt` bodies rather than full semantic AST transformations.

## License

MIT. See [LICENSE](LICENSE).
