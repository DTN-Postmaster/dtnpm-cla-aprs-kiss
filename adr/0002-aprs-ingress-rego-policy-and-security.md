# ADR 0002: Pre-Bundle APRS Ingress Rego Policy, Anti-Amplification Caps, and RF Security

## Status

Accepted (Aligned with [`dtnpm` ADR 0015](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0015-kiss-leaky-bucket-and-half-duplex-pacing.md), [`dtnpm` ADR 0020](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0020-bpsec-bib-authentication-and-keystore.md), [`dtnpm` ADR 0022](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0022-security-hardening-and-cra-compliance.md), and [`dtnpm-mod-rego-routing` ADR 0002](https://github.com/DTN-Postmaster/dtnpm-mod-rego-routing/blob/main/adr/0002-single-pass-classifier-and-rego-rib.md))

## Context

APRS frames transmitted over amateur VHF/UHF radio are completely unauthenticated, visible in cleartext to any receiver in range, routinely duplicated by multiple digipeaters, and trivial to spoof or replay.

Bridging raw APRS packets into a Hardy BPv7 Bundle Processing Agent introduces specific security and reliability risks:

1. **Unauthenticated Injection & Spoofing**: Any nearby RF transmitter can craft arbitrary AX.25 source callsigns and APRS addressees.
2. **DTN Amplification Attacks**: If an RF frame triggers unbounded Spray-and-Wait replication, excessive bundle lifetimes, or high hop limits, a single 40-byte RF packet could amplify across multiple DTN links (TCPCLv4, HF Mercury ARQ, QO-100 LTP).
3. **RF Echoes, Loops, and ACK Storms**: Digipeaters echo transmitted frames back to the originating TNC; flooding a gateway with spoofed `{msgno` frames could abuse automatic `ack<msgno>` generation to key down the station's transmitter continuously.
4. **Policy Typo / Schema Drift Risks**: Loosely parsed Rego JSON outputs could silently ignore misspelled fields (e.g., `next_hop` or `liftime_secs`) and fall back to unintended defaults.
5. **Untrusted Wire Parsing**: Arbitrary bytes received from a KISS/AX.25 radio channel must never trigger panics, arithmetic overflows, or unbounded memory growth.

## Decisions

### 1. Dedicated Pre-Bundle `package dtn.aprs.ingress` Rego Policy (`regorus`)

- Every inbound APRS message that passes AX.25 decoding, anti-echo, `ack`/`rej` filtering, and deduplication is evaluated **before BPv7 bundle construction** by an embedded `regorus` engine querying `data.dtn.aprs.ingress.decision`.
- The Rego `input` document provides normalized frame and station attributes:
  - AX.25 source callsign (uppercase `CALL[-SSID]`), destination tocall, and digipeater path entries.
  - APRS addressee (trimmed uppercase), sanitized ASCII message text, and optional `msgno`.
  - Local station `callsign`, local node EID (`local_eid`), and reception timestamp.
- The crate embeds a conservative **fail-closed default policy** (`default decision := {"status": "rejected", "reason": "denied by default"}`) that operators may customize via an external `.rego` file.
- Any policy compilation error, evaluation error, missing `decision` rule, or deserialization error **fails closed** (the frame is rejected; no bundle is synthesized and no RF ACK is sent).

### 2. Fail-Closed `#[serde(deny_unknown_fields)]` Decision Contract

The JSON result of `data.dtn.aprs.ingress.decision` MUST deserialize into a strictly typed Rust contract annotated with `#[serde(deny_unknown_fields)]` on every variant and nested structure:

- **`rejected`**:
  - `status: "rejected"`
  - `reason: Option<String>` (diagnostic log reason only)
  - Drops the frame without creating a bundle or emitting an RF ACK.
- **`accepted`**:
  - `status: "accepted"`
  - `kind`: typed bundle translation kind (e.g., `"chat"` targeting UTF-8 text `/chat` payloads; unrecognized kinds fail closed).
  - `source_eid`: BPv7 source EID string, strictly validated with `hardy_bpv7::eid::Eid` before bundle construction.
  - `target_eid`: BPv7 destination EID string, strictly validated with `hardy_bpv7::eid::Eid` before bundle construction.
  - `send_ack`: `bool` — authorizes transmitting a rate-limited APRS `ack<msgno>` back to the RF sender when the inbound message included a `{msgno`.
  - `lifetime_secs`: `u64` — requested BPv7 bundle lifetime in seconds.
  - `hop_limit`: `u8` — requested RFC 9171 Hop Count Block (Type 10) limit.
  - `routing`: strictly typed tagged enum specifying initial DTN bundle routing metadata:
    - `default`: plain BPv7 bundle with no mesh routing extension block attached.
    - `spray_and_wait { copies: u32 }`: attaches Spray-and-Wait replication metadata (`ReplicationControl` in Block 200 / `SprayPermit` in Block 194) with the requested copy quota.
    - `aprs_path { hops: Vec<String> }`: attaches a Block 200 `TrajectoryControl` future path parsed via [`dtnpm-core`](https://github.com/DTN-Postmaster/dtnpm-core) strict / New n-N alias rules.

Any unrecognized field anywhere in `decision` or `routing` immediately triggers a deserialization error and fails closed with a structured `warn!` diagnostic.

### 3. Strict Separation from `dtn.routing` (No `next_hop` Selection in Ingress)

- `package dtn.aprs.ingress` is strictly an **RF-to-BPv7 admission and translation boundary**. It determines *whether* an APRS packet becomes a bundle and *what* BPv7 primary/extension block fields it carries.
- It MUST NOT perform peer selection, CLA selection, or RIB forwarding decisions: fields such as `next_hop`, `peer_id`, or `cla` are absent from the contract and rejected by `#[serde(deny_unknown_fields)]`.
- Once synthesized and dispatched via `Sink::dispatch`, the bundle enters Hardy BPA's standard single-pass pipeline (`dtn.ingress` -> `RegoRib` / `dtn.routing` -> `dtn.egress`) defined in [`dtnpm-mod-rego-routing` ADR 0002](https://github.com/DTN-Postmaster/dtnpm-mod-rego-routing/blob/main/adr/0002-single-pass-classifier-and-rego-rib.md), guaranteeing uniform blacklist, loop-prevention, and RIB precedence enforcement.

### 4. Rust-Enforced Non-Bypassable Anti-Amplification Caps

Regardless of what a custom operator Rego policy returns in `accepted`, Rust code enforces hard, non-bypassable configuration ceilings prior to bundle synthesis:

- **`max_spray_quota`** (default `4`, bounded hard maximum `16`): enforces `1 <= copies <= max_spray_quota` for `routing: spray_and_wait(copies)` (rejecting `copies == 0` and clamping values above `max_spray_quota`).
- **`max_lifetime_secs`** (default `3600` seconds / 1 hour): enforces `1 <= lifetime_secs <= max_lifetime_secs`.
- **`max_hop_limit`** (default `8`, bounded to RFC 9171 `1..=255` and hard ceiling `<= 32`): enforces `1 <= hop_limit <= max_hop_limit`.
- **`aprs_path` hop bound**: caps trajectory length (`<= 8` hops) and validates every hop token before encoding Block 200.

Whenever Rust clamps a policy-requested parameter, a `warn!` event is logged recording the requested value and the enforced cap.

### 5. RF Leaky-Bucket Pacing

- All outbound RF frames — both DTN-to-APRS messages from `forward()` and inbound-authorized `ack<msgno>` replies — pass through a single shared [`dtnpm-core`](https://github.com/DTN-Postmaster/dtnpm-core) `pacing::LeakyBucket` (per [`dtnpm` ADR 0015](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0015-kiss-leaky-bucket-and-half-duplex-pacing.md)).
- Default pacing parameters (`rate-limit-bytes-per-sec = 120`, `burst-capacity-bytes = 256`) match 1200-baud half-duplex AFSK duty cycles and prevent TNC FIFO overrun or RF channel monopolization.
- Outbound ACK generation uses a strictly bounded queue so spoofed `{msgno` floods cannot starve outbound DTN chat traffic or force continuous PTT keying.

### 6. Anti-Echo, `ack`/`rej` Filtering, and Bounded `(src, dst, msgno, hash)` Deduplication

Inbound frames pass through three deterministic pre-policy guards in strict order:

1. **Anti-Echo**: Any AX.25 frame whose normalized source callsign (`CALL[-SSID]`) equals the local station's configured `callsign` is dropped immediately so digipeater echoes of our own transmissions can never re-enter the BPA.
2. **`ack`/`rej` Filtering**: APRS message bodies matching `ack<1..=5 alnum>` or `rej<1..=5 alnum>` are intercepted at the codec layer (for optional TX telemetry/correlation only) and are **never** evaluated by `dtn.aprs.ingress` or injected as BPv7 bundles.
3. **Bounded Deduplication Cache**: Frames are keyed by **`(src, dst, msgno, hash)`**, where `src` is the normalized AX.25 source callsign, `dst` is the trimmed uppercase APRS addressee, `msgno` is `Option<String>`, and `hash` is the SHA-256 digest of the sanitized message text. Entries expire after a configurable TTL (`dedup-ttl-secs`, default `120s`) and the cache enforces a strict capacity cap (`dedup-max-entries`, default `1024`) with bounded eviction. Duplicates received via multiple digipeaters are dropped without injecting duplicate bundles.

### 7. ASCII Transliteration Sanitization Without Fragmentation

- **Outbound (DTN -> APRS)**: UTF-8 `/chat` payloads are converted deterministically to printable 7-bit ASCII (`0x20..=0x7E`):
  - Common Latin diacritics are transliterated (e.g., `é -> e`, `à -> a`, `ç -> c`, `ü -> u`, `ñ -> n`).
  - Control characters and non-transliterable Unicode characters are sanitized safely.
  - APRS message framing delimiters (`{`, `|`, `~`) are stripped or replaced so user text cannot forge `{msgno` suffixes or Base91 telemetry extensions.
  - **No Fragmentation**: If the sanitized body is empty or exceeds **67 bytes**, the outbound bundle is rejected rather than split across multiple APRS packets, preventing partial delivery and RF amplification.
- **Inbound (APRS -> DTN)**: Non-printable ASCII control bytes (`< 0x20` or `>= 0x7F`) are rejected/sanitized prior to Rego evaluation and bundle payload creation.

### 8. BPSec `VerifyPolicy::Warn` Compatibility

- Legacy APRS over AX.25 UI cannot transport RFC 9172 BPSec Block Integrity Blocks (BIB), so inbound APRS-originated BPv7 bundles are necessarily **unsigned** (`AuthStatus::Unsigned`).
- Consistent with [`dtnpm` ADR 0020](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0020-bpsec-bib-authentication-and-keystore.md):
  - `dtnpm-cla-aprs-kiss` **MUST NEVER** sign unauthenticated inbound APRS frames with the local station's outbound BPSec key (which would falsely present an unauthenticated RF caller as cryptographically verified).
  - Stations intending to ingest APRS-originated bundles into `/chat` operate with `VerifyPolicy::Warn` (the default open-RF compatibility policy), surfacing the neutral `❓ Unsigned` badge to operators.
  - Stations enforcing `VerifyPolicy::Strict` drop unsigned APRS-originated bundles fail-closed at service ingestion as intended.

### 9. Zero-Panic Code and `cargo-fuzz` Requirements

- Library production code strictly enforces `-D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic`, and tests enforce `-D warnings` (verified in `scripts/check-security.sh` and CI).
- Per [`dtnpm` ADR 0022](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0022-security-hardening-and-cra-compliance.md), untrusted wire parsers MUST ship with `cargo-fuzz` targets under `fuzz/fuzz_targets/` covering:
  - KISS stream deframing/unescaping (`&[u8]`)
  - AX.25 UI address/header decoding (`&[u8]`)
  - APRS message / `ack` / `rej` parsing (`&[u8]`)
  - UTF-8-to-APRS ASCII transliteration sanitizer (`&[u8]`)
  verifying the complete absence of panics, integer overflows, unbounded allocations, and infinite loops.

## Consequences

- DTN Operators can express rich APRS callsign/keyword/group admission rules in Rego without modifying Rust code, while `#[serde(deny_unknown_fields)]` and Rust anti-amplification ceilings prevent policy mistakes from causing DTN or RF storms.
- Cryptographic trust semantics across `dtnpm` remain truthful: unauthenticated APRS RF messages stay visibly unsigned rather than masquerading as BPSec-authenticated bundles.
- Strict pre-policy guards and fuzzing harden the exposed RF ingress surface against malformed frames and replay/echo loops.
