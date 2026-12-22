# Contributing to `dtnpm-cla-aprs-kiss`

Thank you for contributing to `dtnpm-cla-aprs-kiss`.

## Prerequisites

- Rust 1.95 or later (2024 edition)
- `cargo-audit`, `cargo-deny`, `gitleaks`, `python3`

## Installing Git Hooks

Enable the pre-commit validation hook before making commits:

```bash
./scripts/install-hooks.sh
```

## Verification Before Opening a Pull Request

Please ensure formatting, strict Clippy lints, security checks, documentation link checks, and all tests pass:

```bash
./scripts/check-security.sh --strict
cargo fmt --all -- --check
cargo clippy --workspace --lib -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic
cargo clippy --workspace --tests -- -D warnings
cargo test --workspace --all-targets
```

Follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages and review [adr/README.md](adr/README.md) before proposing architectural changes.
