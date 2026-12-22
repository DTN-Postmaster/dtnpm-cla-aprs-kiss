# dtnpm-cla-aprs-kiss

APRS/AX.25 over KISS TCP Convergence Layer Adapter (CLA) with a dedicated pre-bundle OPA/Rego ingress policy for Hardy DTN BPv7 and DTN Postmaster ([`dtnpm`](https://github.com/DTN-Postmaster/dtnpm)).

## Features

- **Library-Only Embedded CLA**: Embedded directly into `dtnpm` under the `cla-aprs` feature (`type = "aprs-kiss"` in `config.toml`), with no standalone binary target.
- **Direwolf KISS TCP & AX.25 UI Transport**: Connects to a KISS-over-TCP TNC (default `127.0.0.1:8001`), encoding and decoding AX.25 UI frames (`Control 0x03`, `PID 0xF0`) using the experimental `APZDTN` tocall and operator-configurable `tx_path`.
- **APRS 1.01 Message Bridge**: Parses and formats `:ADDR9    :text{msgno` messages, filters `ack`/`rej` control packets and local RF echoes, deduplicates `(kind, src, dst, msgno, hash)`, and performs ASCII transliteration without RF fragmentation (67-character limit).
- **Phase 2 — APRS Weather & Telemetry -> RFC 8428 SenML (Opt-In)**: When `senml_target_eid` is configured, parses APRS 1.01 Ch. 12 weather reports (positionless and uncompressed/compressed position reports converted to SI units) and Ch. 13 telemetry readings (`T#seq,a1..a5,bits`) calibrated via a bounded per-station `PARM.`/`UNIT.`/`EQNS.`/`BITS.` cache (`TelemetryMetaCache`) into RFC 8428 `application/senml+json` bundles (`"bn": "urn:dev:aprs:<CALLSIGN>:"`), unconditionally suppressing RF ACKs on broadcast sensor frames.
- **Virtual Gateway Peer**: Registers a single logical gateway peer `dtn://aprs-gw/` carrying the `APRS` alias, relying on explicit recipient routing and upstream `dtn.routing`/`dtn.egress` filtering (`/chat` `<= 67` bytes; Spray-and-Wait excluded by default).
- **Pre-Bundle Rego Ingress Policy (`package dtn.aprs.ingress`)**: Fail-closed `regorus` admission and translation policy using `#[serde(deny_unknown_fields)]`, strictly separated from `dtn.routing` and guarded by non-bypassable Rust anti-amplification caps (`max_spray_quota`, `max_lifetime_secs`, `max_hop_limit`) and RF leaky-bucket pacing.
- **ADR 0026 Lifecycle Compliance**: In-place runtime reuse, immediate TX/RX silence on `pause`/`disable`/`abort`, and exponential backoff with jitter on KISS TCP reconnects.

## Architecture & Configuration

- Architecture Decision Records: [adr/README.md](adr/README.md)
  - [ADR 0001: APRS KISS Transport and AX.25 Architecture](adr/0001-aprs-kiss-transport-and-ax25-architecture.md)
  - [ADR 0002: APRS Ingress Rego Policy and Security](adr/0002-aprs-ingress-rego-policy-and-security.md)
  - [ADR 0003: APRS Weather and Telemetry to RFC 8428 SenML Ingress](adr/0003-aprs-sensors-to-senml-ingress.md)
- Example `dtnpm` configuration: [examples/cla_config.example.toml](examples/cla_config.example.toml)

## Verification

```bash
./scripts/install-hooks.sh
./scripts/check-security.sh --strict
cargo fmt --all -- --check
cargo clippy --workspace --lib -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic
cargo clippy --workspace --tests -- -D warnings
cargo test --workspace --all-targets
```
