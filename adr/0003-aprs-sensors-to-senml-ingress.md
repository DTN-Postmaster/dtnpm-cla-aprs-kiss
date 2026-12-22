# ADR 0003: APRS Weather and Telemetry to RFC 8428 SenML Ingress

## Status

Accepted (Aligned with [ADR 0001](0001-aprs-kiss-transport-and-ax25-architecture.md), [ADR 0002](0002-aprs-ingress-rego-policy-and-security.md), [`dtnpm` ADR 0020](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0020-bpsec-bib-authentication-and-keystore.md), [`dtnpm` ADR 0022](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0022-security-hardening-and-cra-compliance.md), and [`dtnpm-mod-senml`](https://github.com/DTN-Postmaster/dtnpm-mod-senml))

## Context

Amateur radio APRS VHF/UHF channels carry a large volume of environmental and station health telemetry alongside person-to-person text messages:

1. **APRS Weather Reports** (APRS 1.01 Chapter 12) transmitted by weather stations using imperial units (°F, mph, hundredths of an inch, tenths of millibars), either positionless (`_MMDDhhmm...`) or position-prefixed (`!`, `=`, `/`, `@` with symbol code `_`).
2. **APRS Telemetry Frames** (APRS 1.01 Chapter 13) carrying five analog channels and an 8-bit digital word (`T#seq,a1,a2,a3,a4,a5,bits`), accompanied periodically by station-defined scaling and labeling messages (`PARM.`, `UNIT.`, `EQNS.`, `BITS.`).

DTN Postmaster ([`dtnpm`](https://github.com/DTN-Postmaster/dtnpm)) already provides an RFC 8428 SenML ingestion, SQLite persistence, and Open MCT visualization module ([`dtnpm-mod-senml`](https://github.com/DTN-Postmaster/dtnpm-mod-senml)). Translating policy-approved APRS weather and telemetry packets into standard RFC 8428 SenML JSON bundles enables RF sensor data to flow seamlessly over DTN links into dashboards and time-series archives without inventing a proprietary sensor format.

Because APRS RF traffic is unauthenticated, broadcast-oriented, and prone to digipeater duplication, sensor ingress MUST be strictly opt-in, fail-closed, bounded in memory, and incapable of triggering RF reflection/ACK storms or injecting non-finite floating-point values.

## Decisions

### 1. APRS Weather Report Parsing and Imperial-to-SI Conversion

`dtnpm-cla-aprs-kiss` parses standard APRS 1.01 Chapter 12 weather reports in both positionless and position-prefixed forms:

- **Positionless weather (`_`)**: `_MMDDhhmm` followed by weather tags (`c...s...g...t...r...p...P...h..b.....`, optional `L...`/`l...`).
- **Position-prefixed weather (`!`, `=`, `/`, `@`)**: Uncompressed (`!DDMM.MMN/DDDMM.MMW_...`, with optional 7-byte timestamp for `/` and `@`) and compressed Base91 position reports whose APRS symbol code is strictly **`_`**, followed by optional `ddd/sss` wind header and/or `c...s...g...t...r...p...P...h..b.....` tags. Non-weather position packets (symbol code `!= '_'`) and packets containing zero valid measurements are ignored cleanly.

All meteorological values are converted deterministically from APRS imperial encodings into SI units before Rego evaluation and SenML serialization:

| APRS Tag | Raw APRS Encoding | SenML Name (`n`) | SenML Unit (`u`) | Conversion Formula |
| :--- | :--- | :--- | :--- | :--- |
| `c` or `ddd/` | Wind direction (`000..=360`) | `wind_dir` | `deg` | `deg` |
| `s` or `/sss` | Sustained wind speed (mph) | `wind_speed` | `m/s` | `mph * 0.44704` |
| `g` | Wind gust (mph) | `wind_gust` | `m/s` | `mph * 0.44704` |
| `t` | Temperature (°F, signed `NNN` or `-NN`) | `temp` | `Cel` | `(F - 32) * 5 / 9` |
| `r` | Rain last 1 hour (1/100 in) | `rain_1h` | `mm` | `val * 0.254` |
| `p` | Rain last 24 hours (1/100 in) | `rain_24h` | `mm` | `val * 0.254` |
| `P` | Rain since midnight (1/100 in) | `rain_midnight` | `mm` | `val * 0.254` |
| `h` | Relative humidity (`00` = 100%, `01..=99`) | `humidity` | `%RH` | `if h == 0 { 100 } else { h }` |
| `b` | Barometric pressure (0.1 mbar / 0.1 hPa) | `pressure` | `Pa` | `val * 10.0` |
| `L` / `l` | Solar radiation / luminosity (W/m²) | `luminosity` | `W/m2` | `L: val`, `l: val + 1000` |

Unavailable fields encoded as dots (`...`, `..`, `.....`) or spaces are omitted rather than converted to zero.

### 2. APRS Telemetry Parsing and Bounded Per-Station Metadata Cache

- **Telemetry Data (`T#seq,a1,a2,a3,a4,a5,bits`)**:
  - Parses 1..=3 digit sequence numbers (`0..=999`), up to five finite numeric analog channels (`a1..a5`, supporting both classic 0..255 integers and floating-point values), and an optional 8-bit binary word (`0`/`1` digits, with optional trailing comment).
- **Telemetry Definitions (`PARM.`, `UNIT.`, `EQNS.`, `BITS.`)**:
  - Intercepted at the codec layer prior to `/chat` message parsing so telemetry definition frames are **never** injected as chat bundles and **never** generate RF ACKs.
  - Subject to the Anti-Echo guard (`ax25.source != local_callsign`).
  - Strictly keyed by the transmitting **`ax25.source`** callsign (normalized uppercase) so station A can never poison or overwrite station B's scaling equations or parameter names.
  - Stored in a bounded **`TelemetryMetaCache`** enforcing:
    - Maximum tracked stations: `telemetry-meta-max-stations` (default `256`, hard ceiling `4096`).
    - Entry TTL: `telemetry-meta-ttl-secs` (default `86400` / 24 hours, hard ceiling `7 * 86400` / 7 days).
    - Bounded oldest-entry eviction and queue compaction so forged callsign floods cannot exhaust heap memory.
- **Calibration and Polarity Resolution**:
  - Analog channel `i` (`1..=5`) applies cached quadratic equation `a*v^2 + b*v + c` from `EQNS.` (defaulting to `0*v^2 + 1*v + 0`), verified strictly finite (`is_finite()`), labeled by sanitized `PARM.` name (defaulting to `a1`..`a5`) and optional `UNIT.` engineering unit.
  - Digital bit `j` (`1..=8`) applies cached `BITS.` polarity sense (`effective = (raw_bit == sense_bit)`, defaulting to active-high `sense = 1`), labeled by sanitized `PARM.` bit name (defaulting to `b1`..`b8`), and emitted as a SenML boolean `vb`.

### 3. RFC 8428 SenML JSON Encoding (`dtnpm-mod-senml` Compatibility)

Sensor bundles encode payloads as RFC 8428 `application/senml+json` arrays directly compatible with [`dtnpm-mod-senml`](https://github.com/DTN-Postmaster/dtnpm-mod-senml):

- Base name on the first record: `"bn": "urn:dev:aprs:<CALLSIGN>:"` where `<CALLSIGN>` is the normalized uppercase AX.25 source callsign (e.g., `urn:dev:aprs:WX1STA:` or `urn:dev:aprs:F4ABC-13:`).
- Base time on the first record: `"bt"` set to the reception Unix timestamp in seconds when `> 2^28` (`268_435_456`, RFC 8428 §4.5.3 absolute timestamp); omitted otherwise so `dtnpm-mod-senml` anchors to the bundle creation timestamp.
- Every numeric measurement (`"v"`) and `"bt"` is explicitly verified via `f64::is_finite()` (normalizing `-0.0` to `0.0`); non-finite results fail closed rather than serializing invalid JSON.
- Digital telemetry bits serialize as RFC 8428 boolean values (`"vb": true | false`).
- Packs with zero valid records are rejected so an empty `[]` payload is never dispatched.

### 4. Opt-In `package dtn.aprs.ingress` Governance and No-ACK Enforcement

- `AprsIngressInput` exposes structured sensor and station context to `package dtn.aprs.ingress` while preserving all Phase 1 top-level message fields:
  - `input.packet.kind`: `"message" | "weather" | "telemetry"`
  - `input.packet.weather`: parsed SI weather fields (when `kind == "weather"`)
  - `input.packet.telemetry`: parsed & calibrated telemetry channels/bits (when `kind == "telemetry"`)
  - `input.station.senml_target_eid`: optional operator-configured target EID (`senml-target-eid`, default `None`)
- `IngressDecision::Accepted` adds `kind: "senml"` alongside `kind: "chat"`, retaining `#[serde(deny_unknown_fields)]` and non-bypassable Rust anti-amplification caps (`max_spray_quota`, `max_lifetime_secs`, `max_hop_limit`, `aprs_path <= 8` hops).
- **Opt-in Default Policy**: The embedded `policies/aprs_ingress.rego` remains fail-closed by default when `senml_target_eid` is unset (`None`). Only when an operator explicitly configures `senml-target-eid` (or supplies a custom `.rego` rule) are `weather` and `telemetry` packets accepted as:
  - `kind: "senml"`
  - `source_eid: "dtn://<source_dtn_node>/senml"`
  - `target_eid: input.station.senml_target_eid`
  - `send_ack: false`
  - `routing: { "mode": "default" }`
- **Mandatory No-ACK Invariant**: Broadcast weather and telemetry frames have no APRS message acknowledgement protocol. Rust code unconditionally forces `send_ack = false` for every non-message frame (`packet.kind != "message"`), logging a `warn!` if a custom Rego policy requests `send_ack: true`.
- **Kind Consistency**: `packet.kind == "message"` admits only `kind: "chat"`, while `packet.kind == "weather" | "telemetry"` admits only `kind: "senml"`; mismatched kinds fail closed.

### 5. Deduplication, Unsigned BPv7 Bundles, and Fuzzing

- Weather and telemetry frames pass the full ingress guard pipeline: **Anti-Echo -> Bounded Deduplication (`(kind, src, dst, msgno, sha256(info))`) -> `dtn.aprs.ingress` -> SenML JSON -> Unsigned BPv7 Bundle -> `Sink::dispatch`**. On transient `Acceptance::Refused` or dispatch error, the deduplication entry is removed so legitimate retransmissions can recover.
- Consistent with [ADR 0002 §8](0002-aprs-ingress-rego-policy-and-security.md), sensor-originated BPv7 bundles are strictly **unsigned** (`AuthStatus::Unsigned`). `dtnpm-mod-senml` ingests them under `VerifyPolicy::Warn` and drops them fail-closed under `VerifyPolicy::Strict`.
- Zero `unwrap()`, `expect()`, or `panic!()` in production code. `fuzz/fuzz_targets/fuzz_aprs_decoders.rs` exercises weather parsing, telemetry parsing, telemetry metadata parsing + bounded cache updates, and RFC 8428 SenML JSON encoding over arbitrary `&[u8]` byte slices.

## Consequences

- Operators can bridge local APRS weather stations and telemetry beacons into DTN Postmaster's Open MCT / SenML time-series storage simply by setting `senml-target-eid = "dtn://<station>/senml"` (or writing custom callsign/geo/threshold Rego rules).
- Stations that do not opt into `senml-target-eid` incur zero unintended bundle injection from ambient APRS weather or telemetry traffic.
- Strict bounds on metadata cache size/TTL, finite float checks, anti-echo, deduplication, and forced `send_ack = false` harden the sensor ingress path against RF DoS and spoofing.
