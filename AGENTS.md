# Agent Guidelines — `dtnpm-cla-aprs-kiss`

- Follow all Architecture Decision Records in [adr/README.md](adr/README.md) ([ADR 0001](adr/0001-aprs-kiss-transport-and-ax25-architecture.md), [ADR 0002](adr/0002-aprs-ingress-rego-policy-and-security.md), and [ADR 0003](adr/0003-aprs-sensors-to-senml-ingress.md)) and [`dtnpm` ADR 0026](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0026-cla-lifecycle-invariants-and-lossless-config-persistence.md).
- English must be used for all documentation unless explicitly requested otherwise.
- **Library-only crate**: Embedded in `dtnpm` under the `cla-aprs` feature; do not add a `[[bin]]` target unless explicitly requested.
- **Zero-panic production code**: Forbid `unwrap()`, `expect()`, and `panic!()` across library code (`-D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic`), and keep tests warning-free (`-D warnings`).
- **Fail-closed pre-bundle Rego contract**: Keep `package dtn.aprs.ingress` deserialization annotated with `#[serde(deny_unknown_fields)]`, enforce non-bypassable Rust caps (`max_spray_quota`, `max_lifetime_secs`, `max_hop_limit`), never allow `next_hop` selection in `dtn.aprs.ingress`, and unconditionally force `send_ack = false` for non-message broadcast sensor frames (`packet.kind != "message"`).
- **No RF fragmentation & no BPSec forgery**: Never fragment oversized `/chat` messages on APRS RF and never forge BPSec BIB signatures for unauthenticated inbound RF frames.
- **Mockable transport & fuzzing**: Keep the KISS TCP transport mockable (`tokio::io::duplex`) and maintain `cargo-fuzz` targets for KISS, AX.25, APRS message/weather/telemetry/metadata parsing, SenML encoding, and ASCII sanitization.
- **Mandatory validation before completion**:
  ```bash
  ./scripts/check-security.sh --strict
  cargo fmt --all -- --check
  cargo clippy --workspace --lib -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic
  cargo clippy --workspace --tests -- -D warnings
  cargo test --workspace --all-targets
  ```
