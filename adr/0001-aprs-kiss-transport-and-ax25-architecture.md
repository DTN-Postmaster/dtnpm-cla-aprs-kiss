# ADR 0001: APRS KISS TCP Transport, AX.25 UI Codec, and Virtual Gateway Architecture

## Status

Accepted (Aligned with [`dtnpm` ADR 0026](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0026-cla-lifecycle-invariants-and-lossless-config-persistence.md) and [`dtnpm` ADR 0001 (APRS CLA and Group Aliases)](https://github.com/DTN-Postmaster/dtnpm/blob/main/docs/adr/0001-aprs-cla-and-group-aliases.md))

## Context

Amateur radio VHF/UHF APRS networks (typically 1200-baud AFSK over 144.800 MHz in ITU Region 1 or 144.390 MHz in ITU Region 2, accessed via software TNCs such as Direwolf) carry short text messages (`:ADDR9    :text{msgno`) between handhelds, mobile transceivers, and fixed stations that do not implement Bundle Protocol Version 7 (BPv7, RFC 9171).

DTN Postmaster ([`dtnpm`](https://github.com/DTN-Postmaster/dtnpm)) needs a bidirectional APRS messaging gateway Convergence Layer Adapter (`dtnpm-cla-aprs-kiss`) that:

1. Receives APRS text messages over KISS TCP from Direwolf and translates policy-approved frames into BPv7 bundles for Hardy BPA.
2. Transmits eligible outbound BPv7 `/chat` messages back onto APRS RF without fragmenting payloads or allowing bulk/opportunistic DTN mesh traffic (files, telemetry, Spray-and-Wait replication) to saturate the shared 1200-baud channel.
3. Integrates cleanly into `dtnpm`'s embedded CLA lifecycle, runtime supervisor, and unified Rego routing pipeline without introducing standalone daemon duplication.

## Decisions

### 1. Library-Only Embedded CLA (`cla-aprs`)

- `dtnpm-cla-aprs-kiss` is a **library-only crate** (`crate-type = ["rlib"]`, no `[[bin]]` target), following the same architectural pattern as [`dtnpm-cla-cscl-bluetooth`](https://github.com/DTN-Postmaster/dtnpm-cla-cscl-bluetooth).
- It is embedded directly in `dtnpm` behind the `cla-aprs` Cargo feature (`type = "aprs-kiss"` in `config.toml`).
- The crate implements `hardy_bpa::cla::Cla` (`on_register`, `on_unregister`, `forward`) backed by an asynchronous actor `Driver` communicating exclusively over bounded `tokio::sync::mpsc` channels (never `unbounded_channel`).
- The underlying KISS byte stream is abstracted behind a mockable transport trait so unit and integration tests execute deterministically over `tokio::io::duplex` without requiring a live Direwolf process.

### 2. Direwolf KISS TCP Transport (`127.0.0.1:8001`)

- Connects to a KISS-over-TCP TNC such as Direwolf at `127.0.0.1:8001` by default (`kiss-addr`), targeting a configurable KISS port nibble `0..=15` (default `0`).
- Uses standard KISS framing (`FEND = 0xC0`, `FESC = 0xDB`, `TFEND = 0xDC`, `TFESC = 0xDD`, Data command nibble `0x00`), consistent with [`dtnpm-core`](https://github.com/DTN-Postmaster/dtnpm-core) `kiss_hw`.
- Enforces a strict maximum frame size ceiling (AX.25 frame bound, e.g. `512` bytes) during unescaping before buffer growth so malformed or hostile TNC streams cannot trigger unbounded allocations.
- Emits **zero unsolicited KISS control frames** (`TXDELAY`, `Persistence`, `SlotTime`, `FullDuplex`, `SetHardware`) during normal operation, consistent with [`dtnpm` ADR 0015](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0015-kiss-leaky-bucket-and-half-duplex-pacing.md) and [`dtnpm` ADR 0024](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0024-cla-runtime-supervisor-live-cockpit-and-kiss-hardware-abstraction.md).

### 3. AX.25 UI Frame Codec (`Control 0x03`, `PID 0xF0`)

- Encodes and decodes AX.25 v2.2 **Unnumbered Information (UI)** frames exclusively:
  - **Address header**: 7-byte Destination (tocall), 7-byte Source (local station callsign + SSID), and `0..=8` 7-byte Digipeater addresses. Each callsign is encoded as 6 uppercase ASCII characters space-padded and left-shifted by 1 bit, followed by the SSID byte with extension bit (`0x01`) set solely on the final address entry.
  - **Control field**: `0x03` (UI frame).
  - **Protocol ID (PID)**: `0xF0` (No Layer 3 protocol).
  - **Information field**: APRS payload bytes.
- Frames with `Control != 0x03`, `PID != 0xF0`, truncated headers, missing end-of-address marker, or more than 8 digipeaters are discarded safely without panicking.
- Amateur radio identification is mandatory: a valid local station `callsign` (with optional SSID `0..=15`) MUST be configured before any RF transmission is permitted.

### 4. Experimental `APZDTN` Tocall and Configurable `tx_path`

- Outbound AX.25 UI frames default to the experimental APRS destination tocall **`APZDTN`** (SSID `0`), adhering to the APRS 1.01 `APZxxx` experimental software namespace, while remaining operator-configurable if an official tocall is allocated later.
- Outbound digipeater routing is configured via **`tx_path`** (for example `["WIDE1-1", "WIDE2-1"]`, or `[]` for direct simplex RF). Configuration validation enforces `<= 8` digipeater entries and valid AX.25 callsign/SSID syntax for each hop.

### 5. APRS 1.01 Message Codec (`:ADDR9    :text{msgno`)

- Implements strict APRS 1.01 standard message encoding and decoding:
  - Data Type Identifier `:` (`0x3A`).
  - Fixed 9-byte space-padded ASCII addressee (`ADDR9    `) followed by `:`.
  - Message body up to **67 printable ASCII characters** (`0x20..=0x7E`, excluding `{`, `|`, `~`).
  - Optional message number suffix `{msgno` (`1..=5` ASCII alphanumeric characters).
- On RX, message text and optional `msgno` are separated cleanly; `ack<msgno>` and `rej<msgno>` control responses are classified distinctly from user messages (see [ADR 0002](0002-aprs-ingress-rego-policy-and-security.md)).
- On TX, outbound messages are encoded as single self-contained APRS packets with **no multi-packet RF fragmentation**; payloads exceeding 67 characters after ASCII transliteration are rejected.

### 6. Virtual Gateway Peer (`dtn://aprs-gw/` with `APRS` Alias) and Explicit Recipient Routing

- When the CLA is active and connected to the KISS TNC, the driver registers a single logical virtual gateway peer **`dtn://aprs-gw/`** in Hardy BPA via `Sink::add_peer`.
- The CLA advertises the canonical transport alias **`APRS`** (combined with any operator-configured band aliases such as `2M` or `VHF`, aligning with `dtnpm-core::config::cla::canonical_cla_aliases`).
- **Explicit Recipient Routing**:
  - Outbound DTN-to-APRS traffic is never routed via blanket wildcard floods onto RF. Operators route specific callsign destinations explicitly (e.g., `dtn://f4abc-7/chat` -> `next-hop = dtn://aprs-gw/`) or via an explicit Block 200 APRS trajectory alias (`APRS1-1`).
  - Inside `AprsKissCla::forward`, the APRS addressee is derived explicitly from the bundle's `primary.destination` node name (normalized to uppercase and validated as a 1..=9 character APRS callsign/SSID, e.g., `dtn://f4abc-7/chat` -> `F4ABC-7`). Bundles whose destination cannot be mapped to a valid APRS addressee or do not target `/chat` are rejected cleanly.
- Inbound APRS messages approved by `package dtn.aprs.ingress` ([ADR 0002](0002-aprs-ingress-rego-policy-and-security.md)) are packaged into BPv7 bundles and dispatched into Hardy BPA via `Sink::dispatch`.

### 7. Upstream `dtn.routing` and `dtn.egress` Filtering

To protect the low-bandwidth shared APRS frequency from DTN mesh replication and incompatible services, upstream Rego routing and egress policies in [`dtnpm-mod-rego-routing`](https://github.com/DTN-Postmaster/dtnpm-mod-rego-routing) enforce two default channel guards alongside in-CLA defense-in-depth checks:

1. **`dtn.routing` (`RegoRib`)**: Peers belonging to `aprs-kiss` / `dtn://aprs-gw/` are **excluded from Spray-and-Wait relay selection by default**, preventing opportunistic multi-copy DTN replication from leaking onto APRS RF.
2. **`dtn.egress` (`RegoEgressRewriter`)**: Contacts on `aprs-kiss` admit only **`/chat`** service bundles whose payload length is **`<= 67` bytes** by default; all non-`/chat` services (`/files`, `/senml`, `/atlas`, `/ansrvr`, etc.) and payloads `> 67` bytes evaluate to `SKIP` before reaching the CLA.
3. **In-CLA Defense-in-Depth**: `AprsKissCla::forward` re-verifies the `/chat` service target, recipient callsign syntax, and sanitized ASCII length `<= 67` bytes so misconfigured upstream policies cannot transmit invalid or binary payloads over APRS.

### 8. ADR 0026 Lifecycle Invariants and Reconnect Backoff

`dtnpm-cla-aprs-kiss` strictly implements all seven lifecycle invariants of [`dtnpm` ADR 0026](https://github.com/DTN-Postmaster/dtnpm/blob/main/adr/0026-cla-lifecycle-invariants-and-lossless-config-persistence.md):

- **In-Place Structure Reuse**: `AprsKissCla`, `Driver`, bounded command channels, and BPA `Sink` handles are created once (starting dormant in `DISABLED` when `enabled = false` at boot, opening zero sockets and emitting zero RF frames) and transitioned in-place across `enable`, `disable`, `pause`, `resume`, and `abort`.
- **Immediate Abort and Full Silence**: Transitioning to `DISABLED` or `PAUSED_BY_USER` immediately closes the KISS TCP socket, drops any queued outbound RF frames, withdraws the virtual `dtn://aprs-gw/` peer via `Sink::remove_peer`, and rejects/ignores inbound frames.
- **Exponential Backoff with Jitter**: Failed KISS TCP connection attempts and unexpected disconnects retry using `dtnpm_core::backoff::ExponentialBackoff` (with jitter and optional `max_retries`), resetting backoff state on successful connection and on `pause`, `disable`, `resume`, `enable`, or `abort`.
- **Schedule and One-Shot Startup**: Remains dormant outside active scheduled or one-shot windows and supports mid-window catch-up when started inside an active window.

## Consequences

- Legacy APRS transceivers can exchange `/chat` messages with DTN Postmaster stations without running BPv7 over 1200-baud AFSK.
- The shared APRS channel is shielded from Spray-and-Wait storms, binary payloads, and oversized bundle fragmentation at both the routing/egress layer and the CLA boundary.
- Embedding `dtnpm-cla-aprs-kiss` as a library-only crate avoids standalone gRPC daemon duplication and aligns directly with `dtnpm` ADR 0026 cockpit controls.
