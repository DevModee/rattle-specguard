# Contributing

Contributions to `rattle-specguard` are welcome.

## Local setup

Use Rust with Edition 2024 support. Run all checks before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Rules and fixtures

- Every new rule should include both a positive cheat fixture and a non-triggering negative test case.
- Keep parser and scanner logic self-contained and dependency-light.
- Document new rule IDs, severities, and remediation hints in `README.md`.
- Write direct imperative commit messages (for example, `Add rule for skipped proof tags`).
