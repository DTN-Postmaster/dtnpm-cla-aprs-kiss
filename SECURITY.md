# Security Policy — `dtnpm-cla-aprs-kiss`

The `dtnpm-cla-aprs-kiss` project enforces **EU Cyber Resilience Act (CRA)** hardening requirements, ITU amateur radio operational safeguards, and DTN BPv7 / BPSec specifications (RFC 9171, RFC 9172). See [ADR 0002](adr/0002-aprs-ingress-rego-policy-and-security.md) for the complete threat model and design rationale.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Defaults & Hardening

- **Fail-Closed Pre-Bundle Rego Policy (`package dtn.aprs.ingress`)**: Inbound APRS messages are denied by default and deserialized with `#[serde(deny_unknown_fields)]`. Any compile, evaluation, or schema error rejects the frame before bundle creation.
- **Non-Bypassable Anti-Amplification Caps**: Rust enforces hard ceilings on `max_spray_quota`, `max_lifetime_secs`, and `max_hop_limit`, preventing RF-triggered Spray-and-Wait or long-lived bundle storms even under permissive policies.
- **RF Channel Protection**: Outbound RF frames and `ack<msgno>` replies are paced by a shared leaky bucket (`dtnpm-core::pacing::LeakyBucket`), local station callsign identification is required before TX, anti-echo drops our own callsign, `ack`/`rej` packets are filtered from bundle injection, and bounded `(src, dst, msgno, hash)` deduplication suppresses digipeater duplicates.
- **No Unbounded Wire Allocations & Fuzzing**: KISS and AX.25 decoders bound maximum frame size before allocation and are verified via `cargo-fuzz` targets.
- **BPSec Trust Integrity**: Inbound APRS frames carry no cryptographic authentication and are injected as unsigned BPv7 bundles (compatible with `VerifyPolicy::Warn` and rejected under `VerifyPolicy::Strict`). This CLA never forges BPSec BIB signatures.
- **Zero-Panic Policy**: Production library code forbids `unwrap()`, `expect()`, and `panic!()`.

## Reporting a Vulnerability

Please report security issues privately to the `dtn-postmaster` maintainers (`security@dtn-postmaster.org`) or via a private GitHub Security Advisory before public disclosure.
