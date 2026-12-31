//! Pre-bundle `package dtn.aprs.ingress` OPA/Rego admission policy powered by `regorus`.
//!
//! Implements ADR 0002:
//! - Fail-closed evaluation of `data.dtn.aprs.ingress.decision`.
//! - Strict `#[serde(deny_unknown_fields)]` on every decision and routing variant so typos
//!   or forbidden routing fields (`next_hop`, `peer_id`, `cla`) always fail closed.
//! - Non-bypassable Rust anti-amplification ceilings (`max_spray_quota`, `max_lifetime_secs`,
//!   `max_hop_limit`, and `aprs_path` hop count <= 8).

use std::io::Read;
use std::path::{Component, Path};
use std::sync::Arc;

use hardy_bpv7::eid::Eid;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::{Config, HARD_MAX_HOP_LIMIT, HARD_MAX_LIFETIME_SECS, HARD_MAX_SPRAY_QUOTA};
use crate::error::{AprsClaError, Result};
use crate::senml::{AprsWeather, ResolvedTelemetry};

/// Embedded conservative fail-closed default `package dtn.aprs.ingress` policy.
pub const EMBEDDED_APRS_INGRESS_REGO: &str = include_str!("../policies/aprs_ingress.rego");

/// Entrypoint queried on every candidate inbound APRS message.
pub const APRS_INGRESS_ENTRYPOINT: &str = "data.dtn.aprs.ingress.decision";

/// Maximum accepted Rego policy source size (256 KiB).
pub const MAX_POLICY_BYTES: usize = 256 * 1024;

/// Maximum number of hops allowed in `routing = aprs_path` (ADR 0002 §4).
pub const MAX_APRS_PATH_HOPS: usize = 8;

const fn default_decision_lifetime_secs() -> u64 {
    3600
}

const fn default_decision_hop_limit() -> u8 {
    8
}

/// Non-bypassable Rust anti-amplification ceilings enforced on every accepted decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AntiAmplificationCaps {
    /// Maximum Spray-and-Wait copy quota (`1..=16`).
    pub max_spray_quota: u32,
    /// Maximum synthesized BPv7 bundle lifetime in seconds.
    pub max_lifetime_secs: u64,
    /// Maximum RFC 9171 Hop Count Block limit (`1..=32`).
    pub max_hop_limit: u8,
}

impl AntiAmplificationCaps {
    /// Builds anti-amplification caps from [`Config`], clamped against hard compile-time limits.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        Self {
            max_spray_quota: config.max_spray_quota.clamp(1, HARD_MAX_SPRAY_QUOTA),
            max_lifetime_secs: config.max_lifetime_secs.clamp(1, HARD_MAX_LIFETIME_SECS),
            max_hop_limit: config.max_hop_limit.clamp(1, HARD_MAX_HOP_LIMIT),
        }
    }

    /// Returns a copy with hard non-bypassable bounds applied even if constructed directly.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            max_spray_quota: self.max_spray_quota.clamp(1, HARD_MAX_SPRAY_QUOTA),
            max_lifetime_secs: self.max_lifetime_secs.clamp(1, HARD_MAX_LIFETIME_SECS),
            max_hop_limit: self.max_hop_limit.clamp(1, HARD_MAX_HOP_LIMIT),
        }
    }
}

/// Digipeater entry exposed to `package dtn.aprs.ingress` in `input.digipeaters`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigipeaterInput {
    /// Normalized uppercase AX.25 callsign (`CALL` or `CALL-SSID`).
    pub callsign: String,
    /// Whether the AX.25 `H-bit` (`repeated`) was set.
    pub repeated: bool,
}

/// Kind of decoded APRS packet evaluated by `package dtn.aprs.ingress`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketKind {
    /// APRS 1.01 standard text message (`:ADDR9    :text{msgno`).
    Message,
    /// APRS weather report (`_MMDDhhmm...` or `!`/`=`/`/`/`@` with `_` weather symbol).
    Weather,
    /// APRS telemetry reading (`T#seq,a1..a5,bits`).
    Telemetry,
}

/// Structured APRS packet attributes exposed to `package dtn.aprs.ingress` at `input.packet`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacketInput {
    /// Decoded packet kind (`"message"`, `"weather"`, or `"telemetry"`).
    pub kind: PacketKind,
    /// Parsed APRS weather measurements (SI units) when `kind == "weather"`.
    pub weather: Option<AprsWeather>,
    /// Parsed and calibrated APRS telemetry channels/bits when `kind == "telemetry"`.
    pub telemetry: Option<ResolvedTelemetry>,
}

/// Structured local station settings exposed to `package dtn.aprs.ingress` at `input.station`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StationInput {
    /// Local station configured AX.25 callsign (uppercase).
    pub callsign: String,
    /// Local station configured `local_callsigns` (normalized uppercase).
    pub local_callsigns: Vec<String>,
    /// Local station BPv7 node EID (if known).
    pub local_eid: Option<String>,
    /// Configured `local_target_eid` for local inbox chat delivery (if configured).
    pub local_target_eid: Option<String>,
    /// Opt-in BPv7 target EID for APRS weather/telemetry -> SenML ingestion (if configured).
    pub senml_target_eid: Option<String>,
}

/// Normalized input document supplied to `data.dtn.aprs.ingress.decision`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AprsIngressInput {
    /// Normalized uppercase AX.25 source callsign (`CALL` or `CALL-SSID`).
    pub source: String,
    /// Lowercase DTN node name derived from AX.25 source (`-0` stripped, non-zero SSID preserved).
    pub source_dtn_node: String,
    /// Normalized uppercase AX.25 destination tocall (e.g. `APZDTN`).
    pub tocall: String,
    /// Ordered AX.25 digipeater path.
    pub digipeaters: Vec<DigipeaterInput>,
    /// Final unrepeated digipeater alias (uppercase), if the final hop has `repeated == false`.
    pub final_unrepeated_alias: Option<String>,
    /// Trimmed uppercase APRS addressee (empty for broadcast weather/telemetry frames).
    pub addressee: String,
    /// Lowercase DTN node name derived from APRS addressee, if valid.
    pub addressee_dtn_node: Option<String>,
    /// Sanitized printable ASCII message text (without `{msgno`, empty for sensor frames).
    pub text: String,
    /// Optional APRS message number (`1..=5` ASCII alphanumeric characters; `None` for sensor frames).
    pub msgno: Option<String>,
    /// Local station configured AX.25 callsign (uppercase).
    pub local_callsign: String,
    /// Local station configured `local_callsigns` (normalized uppercase).
    pub local_callsigns: Vec<String>,
    /// Local station BPv7 node EID (if known).
    pub local_eid: Option<String>,
    /// Configured `local_target_eid` for local inbox delivery (if configured).
    pub local_target_eid: Option<String>,
    /// Reception timestamp in Unix epoch seconds.
    pub received_at_unix_secs: u64,
    /// Structured packet view (`input.packet.kind`, `input.packet.weather`, `input.packet.telemetry`).
    pub packet: PacketInput,
    /// Structured station configuration view (`input.station.senml_target_eid`, etc.).
    pub station: StationInput,
}

/// Supported BPv7 bundle translation kinds produced by `dtn.aprs.ingress`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleKind {
    /// UTF-8 `/chat` text message bundle.
    Chat,
    /// RFC 8428 SenML JSON sensor/telemetry bundle (`/senml`).
    Senml,
}

/// Strictly typed routing metadata selected by `package dtn.aprs.ingress` (ADR 0002 §2).
///
/// Annotated with `#[serde(deny_unknown_fields)]` to prevent typo drift or unauthorized
/// peer/CLA selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum IngressRouting {
    /// Plain BPv7 bundle without Spray-and-Wait or APRS trajectory extension blocks.
    Default {},
    /// Spray-and-Wait replication quota (Block 194 + Block 200).
    SprayAndWait { copies: u32 },
    /// Ordered APRS trajectory future path (Block 200).
    AprsPath { hops: Vec<String> },
}

impl Default for IngressRouting {
    fn default() -> Self {
        Self::Default {}
    }
}

/// Strictly typed admission decision returned by `data.dtn.aprs.ingress.decision` (ADR 0002 §2).
///
/// Enforces `#[serde(deny_unknown_fields)]`; fields such as `next_hop`, `peer_id`, or `cla`
/// fail deserialization and reject the frame fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum IngressDecision {
    /// Frame rejected: no BPv7 bundle is synthesized and no RF ACK is transmitted.
    Rejected {
        /// Optional human-readable diagnostic reason.
        #[serde(default)]
        reason: Option<String>,
    },
    /// Frame accepted for BPv7 bundle synthesis.
    Accepted {
        /// Bundle translation kind (`"chat"` or `"senml"`).
        kind: BundleKind,
        /// Validated BPv7 source EID string.
        source_eid: String,
        /// Validated BPv7 destination EID string.
        target_eid: String,
        /// Whether to send a rate-limited APRS `ack<msgno>` after successful BPA dispatch.
        #[serde(default)]
        send_ack: bool,
        /// Requested BPv7 bundle lifetime in seconds (clamped by Rust `max_lifetime_secs`).
        #[serde(default = "default_decision_lifetime_secs")]
        lifetime_secs: u64,
        /// Requested RFC 9171 Hop Count Block limit (clamped by Rust `max_hop_limit`).
        #[serde(default = "default_decision_hop_limit")]
        hop_limit: u8,
        /// Initial routing metadata attached to the synthesized bundle.
        #[serde(default)]
        routing: IngressRouting,
    },
}

impl IngressDecision {
    /// Convenience constructor for a fail-closed rejection with a diagnostic reason.
    #[must_use]
    pub fn rejected(reason: impl Into<String>) -> Self {
        Self::Rejected {
            reason: Some(reason.into()),
        }
    }
}

/// Thread-safe compiled `package dtn.aprs.ingress` Rego policy engine.
#[derive(Clone)]
pub struct AprsIngressPolicy {
    compiled: regorus::CompiledPolicy,
}

impl std::fmt::Debug for AprsIngressPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AprsIngressPolicy").finish_non_exhaustive()
    }
}

impl AprsIngressPolicy {
    /// Compiles the embedded fail-closed default `policies/aprs_ingress.rego`.
    pub fn default_policy() -> Result<Self> {
        Self::from_rego_source(EMBEDDED_APRS_INGRESS_REGO)
    }

    /// Compiles a custom `package dtn.aprs.ingress` Rego source string.
    pub fn from_rego_source(source: &str) -> Result<Self> {
        if source.len() > MAX_POLICY_BYTES {
            return Err(AprsClaError::PolicyCompile(format!(
                "Rego policy exceeds maximum size of {MAX_POLICY_BYTES} bytes"
            )));
        }
        let mut engine = regorus::Engine::new();
        let uses_v0 =
            source.contains("import future.keywords") && !source.contains("import rego.v1");
        engine.set_rego_v0(uses_v0);
        engine
            .add_policy("aprs_ingress.rego".to_string(), source.to_string())
            .map_err(|e| {
                AprsClaError::PolicyCompile(format!("failed to parse aprs_ingress.rego: {e}"))
            })?;

        let ep: Arc<str> = Arc::from(APRS_INGRESS_ENTRYPOINT);
        let compiled = engine.compile_with_entrypoint(&ep).map_err(|e| {
            AprsClaError::PolicyCompile(format!(
                "failed to compile Rego entrypoint {APRS_INGRESS_ENTRYPOINT}: {e}"
            ))
        })?;
        Ok(Self { compiled })
    }

    /// Loads and compiles an external `.rego` policy file after validating size and path safety.
    pub fn from_file(path: &Path) -> Result<Self> {
        if path.as_os_str().is_empty() {
            return Err(AprsClaError::InvalidConfig(
                "ingress_policy_path cannot be empty".to_string(),
            ));
        }
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(AprsClaError::InvalidConfig(format!(
                "ingress_policy_path '{}' must not contain '..'",
                path.display()
            )));
        }
        let file = dtnpm_core::secure_fs::open_regular_nofollow(path).map_err(|e| {
            AprsClaError::PolicyCompile(format!(
                "failed to open Rego policy file '{}': {e}",
                path.display()
            ))
        })?;
        let meta = file.metadata().map_err(|e| {
            AprsClaError::PolicyCompile(format!(
                "failed to stat Rego policy file '{}': {e}",
                path.display()
            ))
        })?;
        let initial_cap = usize::try_from(meta.len())
            .unwrap_or(MAX_POLICY_BYTES)
            .min(MAX_POLICY_BYTES);
        let mut bytes = Vec::with_capacity(initial_cap);
        file.take((MAX_POLICY_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| {
                AprsClaError::PolicyCompile(format!(
                    "failed to read Rego policy file '{}': {e}",
                    path.display()
                ))
            })?;
        if bytes.len() > MAX_POLICY_BYTES {
            return Err(AprsClaError::PolicyCompile(format!(
                "Rego policy file '{}' exceeds maximum size of {MAX_POLICY_BYTES} bytes",
                path.display()
            )));
        }
        let content = String::from_utf8(bytes).map_err(|e| {
            AprsClaError::PolicyCompile(format!(
                "Rego policy file '{}' is not valid UTF-8: {e}",
                path.display()
            ))
        })?;
        Self::from_rego_source(&content)
    }

    /// Loads the external policy from `config.ingress_policy_path` if set, otherwise the default.
    pub fn from_config(config: &Config) -> Result<Self> {
        match config.ingress_policy_path {
            Some(ref path) => Self::from_file(path),
            None => Self::default_policy(),
        }
    }

    /// Evaluates `data.dtn.aprs.ingress.decision` fail-closed and enforces Rust anti-amplification caps.
    ///
    /// Any evaluation error, malformed JSON, unknown field, invalid EID, zero lifetime/hop/copies,
    /// or invalid APRS trajectory hop logs a `warn!` and returns [`IngressDecision::Rejected`].
    #[must_use]
    pub fn evaluate(
        &self,
        input: &AprsIngressInput,
        caps: &AntiAmplificationCaps,
    ) -> IngressDecision {
        let caps = caps.clamped();
        let json_str = match serde_json::to_string(input) {
            Ok(s) => s,
            Err(e) => {
                warn!("Failed to serialize APRS ingress input for Rego: {e}");
                return IngressDecision::rejected("failed to serialize ingress input");
            }
        };
        let rego_input = match regorus::Value::from_json_str(&json_str) {
            Ok(v) => v,
            Err(e) => {
                warn!("Failed to construct Regorus input value: {e}");
                return IngressDecision::rejected("failed to build rego input");
            }
        };
        let output = match self.compiled.eval_with_input(rego_input) {
            Ok(v) => v,
            Err(e) => {
                warn!(source = %input.source, addressee = %input.addressee, "APRS ingress Rego evaluation error (fail-closed): {e}");
                return IngressDecision::rejected(format!("rego evaluation error: {e}"));
            }
        };
        let out_json = match output.to_json_str() {
            Ok(s) => s,
            Err(e) => {
                warn!(source = %input.source, "Failed to encode Rego decision to JSON (fail-closed): {e}");
                return IngressDecision::rejected("rego output JSON conversion failed");
            }
        };
        let raw: IngressDecision = match serde_json::from_str(&out_json) {
            Ok(d) => d,
            Err(e) => {
                warn!(
                    source = %input.source,
                    addressee = %input.addressee,
                    "Malformed or schema-violating APRS ingress decision (fail-closed): {e}"
                );
                return IngressDecision::rejected(format!("invalid decision schema: {e}"));
            }
        };

        validate_and_clamp_decision(raw, input.packet.kind, &caps)
    }
}

fn validate_and_clamp_decision(
    decision: IngressDecision,
    packet_kind: PacketKind,
    caps: &AntiAmplificationCaps,
) -> IngressDecision {
    match decision {
        IngressDecision::Rejected { reason } => IngressDecision::Rejected { reason },
        IngressDecision::Accepted {
            kind,
            source_eid,
            target_eid,
            mut send_ack,
            mut lifetime_secs,
            mut hop_limit,
            routing,
        } => {
            let kind_compatible = match packet_kind {
                PacketKind::Message => kind == BundleKind::Chat,
                PacketKind::Weather | PacketKind::Telemetry => kind == BundleKind::Senml,
            };
            if !kind_compatible {
                warn!(
                    ?packet_kind,
                    ?kind,
                    "APRS ingress decision rejected: bundle kind incompatible with packet kind"
                );
                return IngressDecision::rejected(format!(
                    "bundle kind {kind:?} is incompatible with packet kind {packet_kind:?}"
                ));
            }

            // Broadcast sensor frames (weather/telemetry) MUST NEVER trigger RF ACKs (ADR 0003 §4).
            if packet_kind != PacketKind::Message && send_ack {
                warn!(
                    ?packet_kind,
                    "Forcing send_ack=false for non-message APRS broadcast sensor frame"
                );
                send_ack = false;
            }

            if !is_valid_non_null_eid(&source_eid) {
                warn!(source_eid = %source_eid, "APRS ingress decision rejected: invalid source_eid");
                return IngressDecision::rejected(format!("invalid source_eid '{source_eid}'"));
            }
            if !is_valid_non_null_eid(&target_eid) {
                warn!(target_eid = %target_eid, "APRS ingress decision rejected: invalid target_eid");
                return IngressDecision::rejected(format!("invalid target_eid '{target_eid}'"));
            }

            if lifetime_secs == 0 {
                warn!("APRS ingress decision rejected: lifetime_secs must be >= 1");
                return IngressDecision::rejected("lifetime_secs must be >= 1");
            }
            if lifetime_secs > caps.max_lifetime_secs {
                warn!(
                    requested = lifetime_secs,
                    max = caps.max_lifetime_secs,
                    "Clamping APRS ingress lifetime_secs to anti-amplification cap"
                );
                lifetime_secs = caps.max_lifetime_secs;
            }

            if hop_limit == 0 {
                warn!("APRS ingress decision rejected: hop_limit must be >= 1");
                return IngressDecision::rejected("hop_limit must be >= 1");
            }
            if hop_limit > caps.max_hop_limit {
                warn!(
                    requested = hop_limit,
                    max = caps.max_hop_limit,
                    "Clamping APRS ingress hop_limit to anti-amplification cap"
                );
                hop_limit = caps.max_hop_limit;
            }

            let routing = match validate_routing(routing, caps) {
                Ok(r) => r,
                Err(reason) => return IngressDecision::rejected(reason),
            };

            IngressDecision::Accepted {
                kind,
                source_eid,
                target_eid,
                send_ack,
                lifetime_secs,
                hop_limit,
                routing,
            }
        }
    }
}

fn validate_routing(
    routing: IngressRouting,
    caps: &AntiAmplificationCaps,
) -> std::result::Result<IngressRouting, String> {
    match routing {
        IngressRouting::Default {} => Ok(IngressRouting::Default {}),
        IngressRouting::SprayAndWait { mut copies } => {
            if copies == 0 {
                warn!("APRS ingress decision rejected: spray_and_wait copies == 0");
                return Err("spray_and_wait copies must be >= 1".to_string());
            }
            if copies > caps.max_spray_quota {
                warn!(
                    requested = copies,
                    max = caps.max_spray_quota,
                    "Clamping APRS ingress spray_and_wait copies to max_spray_quota"
                );
                copies = caps.max_spray_quota;
            }
            Ok(IngressRouting::SprayAndWait { copies })
        }
        IngressRouting::AprsPath { mut hops } => {
            if hops.is_empty() {
                warn!("APRS ingress decision rejected: aprs_path hops cannot be empty");
                return Err("aprs_path hops cannot be empty".to_string());
            }
            if hops.len() > MAX_APRS_PATH_HOPS {
                warn!(
                    requested = hops.len(),
                    max = MAX_APRS_PATH_HOPS,
                    "Clamping APRS ingress aprs_path length to {MAX_APRS_PATH_HOPS} hops"
                );
                hops.truncate(MAX_APRS_PATH_HOPS);
            }
            for hop in &hops {
                let trimmed = hop.trim();
                if trimmed.is_empty()
                    || trimmed
                        .chars()
                        .any(|c| c == ',' || c.is_whitespace() || c.is_control())
                {
                    warn!(hop = %hop, "APRS ingress decision rejected: invalid hop token");
                    return Err(format!("invalid aprs_path hop '{hop}'"));
                }
            }
            let joined = hops.join(",");
            if let Err(e) = dtnpm_core::mesh_blocks::parse_aprs_path(&joined) {
                warn!(path = %joined, "APRS ingress decision rejected: invalid aprs_path: {e}");
                return Err(format!("invalid aprs_path: {e}"));
            }
            Ok(IngressRouting::AprsPath { hops })
        }
    }
}

fn is_valid_non_null_eid(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return false;
    }
    matches!(trimmed.parse::<Eid>(), Ok(eid) if !matches!(eid, Eid::Null))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> AprsIngressInput {
        AprsIngressInput {
            source: "MY0CALL".to_string(),
            source_dtn_node: "my0call".to_string(),
            tocall: "APZDTN".to_string(),
            digipeaters: vec![],
            final_unrepeated_alias: None,
            addressee: "N0CALL".to_string(),
            addressee_dtn_node: Some("n0call".to_string()),
            text: "Hello".to_string(),
            msgno: Some("42".to_string()),
            local_callsign: "N0CALL-10".to_string(),
            local_callsigns: vec!["N0CALL".to_string()],
            local_eid: Some("dtn://n0call-10/".to_string()),
            local_target_eid: Some("dtn://n0call-2/chat".to_string()),
            received_at_unix_secs: 1_700_000_000,
            packet: PacketInput {
                kind: PacketKind::Message,
                weather: None,
                telemetry: None,
            },
            station: StationInput {
                callsign: "N0CALL-10".to_string(),
                local_callsigns: vec!["N0CALL".to_string()],
                local_eid: Some("dtn://n0call-10/".to_string()),
                local_target_eid: Some("dtn://n0call-2/chat".to_string()),
                senml_target_eid: None,
            },
        }
    }

    fn sample_weather_input(senml_target_eid: Option<&str>) -> AprsIngressInput {
        let weather = crate::senml::parse_aprs_weather(
            b"!4903.50N/07201.75W_220/010g015t077r000p000P000h50b10132",
        )
        .expect("parse weather");
        AprsIngressInput {
            source: "WX1STA-13".to_string(),
            source_dtn_node: "wx1sta-13".to_string(),
            tocall: "APRS".to_string(),
            digipeaters: vec![],
            final_unrepeated_alias: None,
            addressee: String::new(),
            addressee_dtn_node: None,
            text: String::new(),
            msgno: None,
            local_callsign: "N0CALL-10".to_string(),
            local_callsigns: vec!["N0CALL".to_string()],
            local_eid: Some("dtn://n0call-10/".to_string()),
            local_target_eid: Some("dtn://n0call-2/chat".to_string()),
            received_at_unix_secs: 1_770_000_000,
            packet: PacketInput {
                kind: PacketKind::Weather,
                weather: Some(weather),
                telemetry: None,
            },
            station: StationInput {
                callsign: "N0CALL-10".to_string(),
                local_callsigns: vec!["N0CALL".to_string()],
                local_eid: Some("dtn://n0call-10/".to_string()),
                local_target_eid: Some("dtn://n0call-2/chat".to_string()),
                senml_target_eid: senml_target_eid.map(str::to_string),
            },
        }
    }

    fn default_caps() -> AntiAmplificationCaps {
        AntiAmplificationCaps {
            max_spray_quota: 4,
            max_lifetime_secs: 3600,
            max_hop_limit: 8,
        }
    }

    #[test]
    fn default_policy_accepts_local_inbox_and_dtn_alias_and_rejects_unknown() {
        let policy = AprsIngressPolicy::default_policy().expect("compile default");
        let caps = default_caps();

        // 1. Local inbox match
        let dec = policy.evaluate(&sample_input(), &caps);
        assert_eq!(
            dec,
            IngressDecision::Accepted {
                kind: BundleKind::Chat,
                source_eid: "dtn://my0call/chat".to_string(),
                target_eid: "dtn://n0call-2/chat".to_string(),
                send_ack: true,
                lifetime_secs: 3600,
                hop_limit: 8,
                routing: IngressRouting::Default {},
            }
        );

        // 2. Final unrepeated DTN alias
        let mut dtn_in = sample_input();
        dtn_in.addressee = "F4XYZ-7".to_string();
        dtn_in.addressee_dtn_node = Some("f4xyz-7".to_string());
        dtn_in.final_unrepeated_alias = Some("DTN".to_string());
        let dec2 = policy.evaluate(&dtn_in, &caps);
        assert_eq!(
            dec2,
            IngressDecision::Accepted {
                kind: BundleKind::Chat,
                source_eid: "dtn://my0call/chat".to_string(),
                target_eid: "dtn://f4xyz-7/chat".to_string(),
                send_ack: true,
                lifetime_secs: 3600,
                hop_limit: 8,
                routing: IngressRouting::Default {},
            }
        );

        // 3. Unrelated addressee without DTN alias -> fail closed
        let mut denied_in = sample_input();
        denied_in.addressee = "OTHER1".to_string();
        denied_in.addressee_dtn_node = Some("other1".to_string());
        assert!(matches!(
            policy.evaluate(&denied_in, &caps),
            IngressDecision::Rejected { .. }
        ));
    }

    #[test]
    fn deny_unknown_fields_blocks_next_hop_and_typos() {
        let policy_with_next_hop = r#"
package dtn.aprs.ingress
import rego.v1
decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": "dtn://my0call/chat",
    "target_eid": "dtn://n0call/chat",
    "send_ack": true,
    "lifetime_secs": 3600,
    "hop_limit": 8,
    "next_hop": "dtn://evil/",
    "routing": {"mode": "default"}
}
"#;
        let policy = AprsIngressPolicy::from_rego_source(policy_with_next_hop).expect("compile");
        assert!(matches!(
            policy.evaluate(&sample_input(), &default_caps()),
            IngressDecision::Rejected { .. }
        ));

        let policy_with_routing_extra = r#"
package dtn.aprs.ingress
import rego.v1
decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": "dtn://my0call/chat",
    "target_eid": "dtn://n0call/chat",
    "routing": {"mode": "default", "peer_id": 1}
}
"#;
        let policy2 =
            AprsIngressPolicy::from_rego_source(policy_with_routing_extra).expect("compile");
        assert!(matches!(
            policy2.evaluate(&sample_input(), &default_caps()),
            IngressDecision::Rejected { .. }
        ));

        // Direct JSON deserialization checks for deny_unknown_fields on every variant.
        assert!(
            serde_json::from_str::<IngressDecision>(
                r#"{"status":"rejected","reason":"ok","extra":1}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<IngressDecision>(
            r#"{"status":"accepted","kind":"chat","source_eid":"dtn://a/chat","target_eid":"dtn://b/chat","cla":"aprs0"}"#
        )
        .is_err());
        assert!(
            serde_json::from_str::<IngressRouting>(r#"{"mode":"default","extra":true}"#).is_err()
        );
        assert!(
            serde_json::from_str::<IngressRouting>(
                r#"{"mode":"spray_and_wait","copies":2,"peer_id":7}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<IngressRouting>(
                r#"{"mode":"aprs_path","hops":["VHF2-2"],"next_hop":"dtn://x/"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn rust_enforces_anti_amplification_caps_and_rejects_zero_copies() {
        let spray_policy = r#"
package dtn.aprs.ingress
import rego.v1
decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": "dtn://my0call/chat",
    "target_eid": "dtn://n0call/chat",
    "send_ack": false,
    "lifetime_secs": 999999,
    "hop_limit": 200,
    "routing": {"mode": "spray_and_wait", "copies": 99}
}
"#;
        let policy = AprsIngressPolicy::from_rego_source(spray_policy).expect("compile");
        let dec = policy.evaluate(&sample_input(), &default_caps());
        assert_eq!(
            dec,
            IngressDecision::Accepted {
                kind: BundleKind::Chat,
                source_eid: "dtn://my0call/chat".to_string(),
                target_eid: "dtn://n0call/chat".to_string(),
                send_ack: false,
                lifetime_secs: 3600,
                hop_limit: 8,
                routing: IngressRouting::SprayAndWait { copies: 4 },
            }
        );

        let zero_copies = r#"
package dtn.aprs.ingress
import rego.v1
decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": "dtn://my0call/chat",
    "target_eid": "dtn://n0call/chat",
    "routing": {"mode": "spray_and_wait", "copies": 0}
}
"#;
        let policy_zero = AprsIngressPolicy::from_rego_source(zero_copies).expect("compile");
        assert!(matches!(
            policy_zero.evaluate(&sample_input(), &default_caps()),
            IngressDecision::Rejected { .. }
        ));
    }

    #[test]
    fn validates_eids_zero_bounds_and_aprs_path_clamping() {
        let caps = default_caps();

        // Null / invalid EID rejected
        let bad_eid = r#"
package dtn.aprs.ingress
import rego.v1
decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": "dtn:none",
    "target_eid": "dtn://n0call/chat",
    "routing": {"mode": "default"}
}
"#;
        let p = AprsIngressPolicy::from_rego_source(bad_eid).expect("compile");
        assert!(matches!(
            p.evaluate(&sample_input(), &caps),
            IngressDecision::Rejected { .. }
        ));

        // Zero lifetime_secs and zero hop_limit rejected
        let zero_lt = r#"
package dtn.aprs.ingress
import rego.v1
decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": "dtn://a/chat",
    "target_eid": "dtn://b/chat",
    "lifetime_secs": 0,
    "routing": {"mode": "default"}
}
"#;
        let p = AprsIngressPolicy::from_rego_source(zero_lt).expect("compile");
        assert!(matches!(
            p.evaluate(&sample_input(), &caps),
            IngressDecision::Rejected { .. }
        ));

        // aprs_path > 8 hops clamped to 8
        let long_path = r#"
package dtn.aprs.ingress
import rego.v1
decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": "dtn://a/chat",
    "target_eid": "dtn://b/chat",
    "routing": {"mode": "aprs_path", "hops": ["VHF1-1","dtn://r1/","dtn://r2/","dtn://r3/","dtn://r4/","dtn://r5/","dtn://r6/","dtn://r7/","dtn://r8/","dtn://r9/"]}
}
"#;
        let p = AprsIngressPolicy::from_rego_source(long_path).expect("compile");
        match p.evaluate(&sample_input(), &caps) {
            IngressDecision::Accepted {
                routing: IngressRouting::AprsPath { hops },
                ..
            } => assert_eq!(hops.len(), MAX_APRS_PATH_HOPS),
            other => panic!("expected clamped AprsPath, got {other:?}"),
        }

        // Invalid New n-N token in aprs_path rejected
        let bad_path = r#"
package dtn.aprs.ingress
import rego.v1
decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": "dtn://a/chat",
    "target_eid": "dtn://b/chat",
    "routing": {"mode": "aprs_path", "hops": ["WIDE8-8"]}
}
"#;
        let p = AprsIngressPolicy::from_rego_source(bad_path).expect("compile");
        assert!(matches!(
            p.evaluate(&sample_input(), &caps),
            IngressDecision::Rejected { .. }
        ));

        // Path traversal rejected by from_file
        assert!(AprsIngressPolicy::from_file(Path::new("/tmp/../etc/passwd")).is_err());

        // Non-regular file (directory) rejected by from_file
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(AprsIngressPolicy::from_file(dir.path()).is_err());

        // Oversized policy file rejected by bounded read
        let big_file = tempfile::NamedTempFile::new().expect("big file");
        std::fs::write(big_file.path(), vec![b'a'; MAX_POLICY_BYTES + 1]).expect("write big");
        assert!(AprsIngressPolicy::from_file(big_file.path()).is_err());

        // Symlink and FIFO rejected atomically without blocking on Unix
        #[cfg(unix)]
        {
            let target_file = dir.path().join("valid.rego");
            std::fs::write(&target_file, EMBEDDED_APRS_INGRESS_REGO).expect("write policy");
            let link_file = dir.path().join("link.rego");
            std::os::unix::fs::symlink(&target_file, &link_file).expect("symlink");
            assert!(AprsIngressPolicy::from_file(&link_file).is_err());

            let fifo_file = dir.path().join("policy.fifo");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo_file)
                .status()
                .expect("mkfifo");
            assert!(status.success());
            let started = std::time::Instant::now();
            assert!(AprsIngressPolicy::from_file(&fifo_file).is_err());
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
        }
    }

    #[test]
    fn default_policy_senml_opt_in_and_forced_no_ack_and_kind_checks() {
        let policy = AprsIngressPolicy::default_policy().expect("compile default");
        let caps = default_caps();

        // 1. senml_target_eid = None -> weather rejected fail-closed
        let wx_denied = sample_weather_input(None);
        assert!(matches!(
            policy.evaluate(&wx_denied, &caps),
            IngressDecision::Rejected { .. }
        ));

        // 2. senml_target_eid = Some(...) -> weather accepted as kind="senml", send_ack=false
        let wx_ok = sample_weather_input(Some("dtn://n0call-2/senml"));
        assert_eq!(
            policy.evaluate(&wx_ok, &caps),
            IngressDecision::Accepted {
                kind: BundleKind::Senml,
                source_eid: "dtn://wx1sta-13/senml".to_string(),
                target_eid: "dtn://n0call-2/senml".to_string(),
                send_ack: false,
                lifetime_secs: 3600,
                hop_limit: 8,
                routing: IngressRouting::Default {},
            }
        );

        // 3. Telemetry accepted when senml_target_eid configured
        let raw_tel = crate::senml::parse_aprs_telemetry(b"T#001,100,200,050,025,010,10101010")
            .expect("parse telemetry");
        let resolved = crate::senml::resolve_telemetry(&raw_tel, None).expect("resolve");
        let mut tel_in = sample_weather_input(Some("dtn://n0call-2/senml"));
        tel_in.packet = PacketInput {
            kind: PacketKind::Telemetry,
            weather: None,
            telemetry: Some(resolved),
        };
        assert_eq!(
            policy.evaluate(&tel_in, &caps),
            IngressDecision::Accepted {
                kind: BundleKind::Senml,
                source_eid: "dtn://wx1sta-13/senml".to_string(),
                target_eid: "dtn://n0call-2/senml".to_string(),
                send_ack: false,
                lifetime_secs: 3600,
                hop_limit: 8,
                routing: IngressRouting::Default {},
            }
        );

        // 4. Custom policy asking send_ack=true on weather -> Rust MUST force send_ack=false
        //    and still clamp spray/lifetime/hop_limit
        let custom_wx_ack = r#"
package dtn.aprs.ingress
import rego.v1
decision := {
    "status": "accepted",
    "kind": "senml",
    "source_eid": "dtn://wx1sta-13/senml",
    "target_eid": "dtn://n0call-2/senml",
    "send_ack": true,
    "lifetime_secs": 999999,
    "hop_limit": 200,
    "routing": {"mode": "spray_and_wait", "copies": 99}
} if {
    input.packet.kind == "weather"
    input.packet.weather.temp_cel >= 20
}
"#;
        let custom_pol = AprsIngressPolicy::from_rego_source(custom_wx_ack).expect("compile");
        assert_eq!(
            custom_pol.evaluate(&wx_ok, &caps),
            IngressDecision::Accepted {
                kind: BundleKind::Senml,
                source_eid: "dtn://wx1sta-13/senml".to_string(),
                target_eid: "dtn://n0call-2/senml".to_string(),
                send_ack: false,
                lifetime_secs: 3600,
                hop_limit: 8,
                routing: IngressRouting::SprayAndWait { copies: 4 },
            }
        );

        // 5. Mismatched kind (weather -> chat) rejected fail-closed
        let bad_kind = r#"
package dtn.aprs.ingress
import rego.v1
decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": "dtn://wx1sta-13/chat",
    "target_eid": "dtn://n0call-2/chat",
    "routing": {"mode": "default"}
}
"#;
        let bad_pol = AprsIngressPolicy::from_rego_source(bad_kind).expect("compile");
        assert!(matches!(
            bad_pol.evaluate(&wx_ok, &caps),
            IngressDecision::Rejected { .. }
        ));
    }
}
