//! Configuration schema and strict validation for `dtnpm-cla-aprs-kiss`.

use std::collections::BTreeSet;
use std::path::{Component, PathBuf};

use bytes::Bytes;
use hardy_bpa::cla::ClaAddress;
use hardy_bpv7::eid::{Eid, NodeId};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::ax25::{AX25_MAX_DIGIPEATERS, Ax25Address, normalize_aprs_addressee};
use crate::error::{AprsClaError, Result};
use crate::{
    CANONICAL_APRS_ALIAS, DEFAULT_APRS_TOCALL, DEFAULT_KISS_TCP_ADDR, VIRTUAL_GATEWAY_PEER_EID,
};

/// Default KISS port nibble (`0..=15`).
pub const DEFAULT_KISS_PORT: u8 = 0;

/// Default Spray-and-Wait anti-amplification quota cap (ADR 0002 §4).
pub const DEFAULT_MAX_SPRAY_QUOTA: u32 = 4;

/// Non-bypassable hard upper ceiling on Spray-and-Wait quota (ADR 0002 §4).
pub const HARD_MAX_SPRAY_QUOTA: u32 = 16;

/// Default maximum synthesized BPv7 bundle lifetime in seconds (1 hour, ADR 0002 §4).
pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 3600;

/// Non-bypassable hard upper ceiling on synthesized BPv7 bundle lifetime (30 days).
pub const HARD_MAX_LIFETIME_SECS: u64 = 30 * 86_400;

/// Default maximum RFC 9171 Hop Count limit (ADR 0002 §4).
pub const DEFAULT_MAX_HOP_LIMIT: u8 = 8;

/// Non-bypassable hard upper ceiling on RFC 9171 Hop Count limit (ADR 0002 §4).
pub const HARD_MAX_HOP_LIMIT: u8 = 32;

/// Default inbound deduplication TTL in seconds (ADR 0002 §6).
pub const DEFAULT_DEDUP_TTL_SECS: u64 = 120;

/// Hard upper ceiling on inbound deduplication TTL in seconds (7 days).
pub const HARD_MAX_DEDUP_TTL_SECS: u64 = 7 * 86_400;

/// Default bounded deduplication cache capacity.
pub const DEFAULT_DEDUP_MAX_ENTRIES: usize = 1024;

/// Hard upper ceiling on bounded deduplication cache capacity.
pub const HARD_MAX_DEDUP_ENTRIES: usize = 65_536;

/// Default maximum stations tracked in the APRS telemetry metadata cache (`PARM.`/`UNIT.`/`EQNS.`/`BITS.`).
pub const DEFAULT_TELEMETRY_META_MAX_STATIONS: usize = 256;

/// Hard upper ceiling on tracked stations in the APRS telemetry metadata cache.
pub const HARD_MAX_TELEMETRY_META_STATIONS: usize = 4096;

/// Default TTL in seconds for cached per-station APRS telemetry metadata (24 hours).
pub const DEFAULT_TELEMETRY_META_TTL_SECS: u64 = 86_400;

/// Hard upper ceiling on APRS telemetry metadata TTL in seconds (7 days).
pub const HARD_MAX_TELEMETRY_META_TTL_SECS: u64 = 7 * 86_400;

/// Default maximum concurrent outbound pending `{msgno}` messages awaiting RF ACK.
pub const DEFAULT_MAX_PENDING_TX: usize = 32;

/// Hard upper ceiling on concurrent outbound pending `{msgno}` messages.
pub const HARD_MAX_PENDING_TX: usize = 1024;

/// Default outbound `{msgno}` retry delays in seconds.
pub const DEFAULT_TX_RETRY_DELAYS_SECS: &[u64] = &[15, 30, 60];

/// Maximum number of scheduled retry intervals permitted in configuration.
pub const MAX_TX_RETRY_STEPS: usize = 10;

/// Hard upper ceiling on any single outbound retry delay in seconds (24 hours).
pub const HARD_MAX_TX_RETRY_DELAY_SECS: u64 = 86_400;

/// Default maximum RF transmissions per minute.
pub const DEFAULT_RF_RATE_LIMIT_PER_MIN: u32 = 30;

/// Default RF leaky-bucket average byte rate (bytes/sec for 1200-baud half-duplex AFSK).
pub const DEFAULT_RATE_LIMIT_BYTES_PER_SEC: u64 = 120;

/// Default RF leaky-bucket burst capacity in bytes.
pub const DEFAULT_BURST_CAPACITY_BYTES: usize = 256;

/// Default initial KISS TCP reconnect backoff in milliseconds.
pub const DEFAULT_RECONNECT_INITIAL_MS: u64 = 1_000;

/// Default maximum KISS TCP reconnect backoff in milliseconds.
pub const DEFAULT_RECONNECT_MAX_MS: u64 = 60_000;

/// Hard upper ceiling on KISS TCP reconnect backoff delays in milliseconds (1 hour).
pub const HARD_MAX_RECONNECT_MS: u64 = 3_600_000;

fn default_kiss_addr() -> String {
    DEFAULT_KISS_TCP_ADDR.to_string()
}

const fn default_kiss_port() -> u8 {
    DEFAULT_KISS_PORT
}

fn default_gateway_peer_eid() -> String {
    VIRTUAL_GATEWAY_PEER_EID.to_string()
}

fn default_aliases() -> Vec<String> {
    vec![CANONICAL_APRS_ALIAS.to_string()]
}

fn default_tocall() -> String {
    DEFAULT_APRS_TOCALL.to_string()
}

const fn default_max_spray_quota() -> u32 {
    DEFAULT_MAX_SPRAY_QUOTA
}

const fn default_max_lifetime_secs() -> u64 {
    DEFAULT_MAX_LIFETIME_SECS
}

const fn default_max_hop_limit() -> u8 {
    DEFAULT_MAX_HOP_LIMIT
}

const fn default_dedup_ttl_secs() -> u64 {
    DEFAULT_DEDUP_TTL_SECS
}

const fn default_dedup_max_entries() -> usize {
    DEFAULT_DEDUP_MAX_ENTRIES
}

const fn default_telemetry_meta_max_stations() -> usize {
    DEFAULT_TELEMETRY_META_MAX_STATIONS
}

const fn default_telemetry_meta_ttl_secs() -> u64 {
    DEFAULT_TELEMETRY_META_TTL_SECS
}

const fn default_max_pending_tx() -> usize {
    DEFAULT_MAX_PENDING_TX
}

fn default_tx_retry_delays_secs() -> Vec<u64> {
    DEFAULT_TX_RETRY_DELAYS_SECS.to_vec()
}

const fn default_rf_rate_limit_per_min() -> u32 {
    DEFAULT_RF_RATE_LIMIT_PER_MIN
}

const fn default_rate_limit_bytes_per_sec() -> u64 {
    DEFAULT_RATE_LIMIT_BYTES_PER_SEC
}

const fn default_burst_capacity_bytes() -> usize {
    DEFAULT_BURST_CAPACITY_BYTES
}

const fn default_reconnect_initial_ms() -> u64 {
    DEFAULT_RECONNECT_INITIAL_MS
}

const fn default_reconnect_max_ms() -> u64 {
    DEFAULT_RECONNECT_MAX_MS
}

fn validate_non_null_eid(field: &str, target: &str) -> Result<()> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed != target {
        return Err(AprsClaError::InvalidEid(format!(
            "invalid {field} '{target}'"
        )));
    }
    let parsed: Eid = trimmed
        .parse()
        .map_err(|e| AprsClaError::InvalidEid(format!("invalid {field} '{target}': {e}")))?;
    if matches!(parsed, Eid::Null) {
        return Err(AprsClaError::InvalidEid(format!(
            "{field} cannot be dtn:none"
        )));
    }
    Ok(())
}

/// Converts a virtual gateway EID string into its canonical Hardy [`ClaAddress`].
#[must_use]
pub fn gateway_cla_address(gateway_peer_eid: &str) -> ClaAddress {
    let normalized = gateway_peer_eid.trim().to_ascii_lowercase();
    ClaAddress::Private(Bytes::from(format!("aprs-gw:{normalized}").into_bytes()))
}

/// Configuration for [`crate::AprsKissCla`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(default, rename_all = "kebab-case")
)]
pub struct Config {
    /// Mandatory amateur radio station callsign (with optional SSID `0..=15`) for AX.25 UI TX.
    pub callsign: String,

    /// Direwolf / KISS-over-TCP endpoint (default: `127.0.0.1:8001`).
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_kiss_addr", alias = "kiss_addr")
    )]
    pub kiss_addr: String,

    /// KISS port nibble `0..=15` (default: `0`).
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_kiss_port", alias = "kiss_port")
    )]
    pub kiss_port: u8,

    /// Local station callsigns admitted into `local_target_eid` by the default ingress policy.
    #[cfg_attr(feature = "serde", serde(default, alias = "local_callsigns"))]
    pub local_callsigns: Vec<String>,

    /// Target BPv7 EID for messages addressed to `local_callsigns` (e.g., `dtn://n0call-2/chat`).
    #[cfg_attr(feature = "serde", serde(default, alias = "local_target_eid"))]
    pub local_target_eid: Option<String>,

    /// Opt-in target BPv7 EID for APRS weather/telemetry -> RFC 8428 SenML ingestion
    /// (e.g., `dtn://n0call-2/senml`). Disabled (`None`) by default.
    #[cfg_attr(feature = "serde", serde(default, alias = "senml_target_eid"))]
    pub senml_target_eid: Option<String>,

    /// Virtual gateway peer NodeId registered in Hardy BPA (default: `dtn://aprs-gw/`).
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_gateway_peer_eid",
            alias = "gateway-eid",
            alias = "gateway_eid",
            alias = "gateway_peer_eid"
        )
    )]
    pub gateway_peer_eid: String,

    /// CLA transport and band aliases (canonical `APRS` is always included via [`Self::effective_aliases`]).
    #[cfg_attr(feature = "serde", serde(default = "default_aliases"))]
    pub aliases: Vec<String>,

    /// Outbound AX.25 digipeater path (max 8 hops, e.g. `["WIDE1-1", "WIDE2-1"]`).
    #[cfg_attr(feature = "serde", serde(default, alias = "tx_path"))]
    pub tx_path: Vec<String>,

    /// Experimental APRS destination tocall (default: `APZDTN`).
    #[cfg_attr(feature = "serde", serde(default = "default_tocall"))]
    pub tocall: String,

    /// Optional external `.rego` file overriding the embedded `package dtn.aprs.ingress` policy.
    #[cfg_attr(feature = "serde", serde(default, alias = "ingress_policy_path"))]
    pub ingress_policy_path: Option<PathBuf>,

    /// Non-bypassable Spray-and-Wait copy cap (`1..=16`, default: `4`).
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_max_spray_quota", alias = "max_spray_quota")
    )]
    pub max_spray_quota: u32,

    /// Non-bypassable BPv7 bundle lifetime cap in seconds (default: `3600`).
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_max_lifetime_secs", alias = "max_lifetime_secs")
    )]
    pub max_lifetime_secs: u64,

    /// Non-bypassable RFC 9171 Hop Count Block limit cap (`1..=32`, default: `8`).
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_max_hop_limit", alias = "max_hop_limit")
    )]
    pub max_hop_limit: u8,

    /// Inbound deduplication cache entry TTL in seconds (default: `120`).
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_dedup_ttl_secs", alias = "dedup_ttl_secs")
    )]
    pub dedup_ttl_secs: u64,

    /// Bounded deduplication cache capacity (default: `1024`).
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_dedup_max_entries", alias = "dedup_max_entries")
    )]
    pub dedup_max_entries: usize,

    /// Maximum stations cached for APRS telemetry `PARM.`/`UNIT.`/`EQNS.`/`BITS.` metadata (default: `256`).
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_telemetry_meta_max_stations",
            alias = "telemetry_meta_max_stations"
        )
    )]
    pub telemetry_meta_max_stations: usize,

    /// Entry TTL in seconds for cached APRS telemetry metadata (default: `86400`).
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_telemetry_meta_ttl_secs",
            alias = "telemetry_meta_ttl_secs"
        )
    )]
    pub telemetry_meta_ttl_secs: u64,

    /// Maximum concurrent outbound pending `{msgno}` messages awaiting RF ACK (default: `32`).
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_max_pending_tx", alias = "max_pending_tx")
    )]
    pub max_pending_tx: usize,

    /// Retry schedule in seconds for unacknowledged outbound `{msgno}` messages (default: `[15, 30, 60]`).
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_tx_retry_delays_secs",
            alias = "tx_retry_delays_secs"
        )
    )]
    pub tx_retry_delays_secs: Vec<u64>,

    /// Maximum RF transmissions per minute (default: `30`).
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_rf_rate_limit_per_min",
            alias = "rf_rate_limit_per_min"
        )
    )]
    pub rf_rate_limit_per_min: u32,

    /// RF leaky-bucket average byte rate (bytes/sec, default: `120`).
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_rate_limit_bytes_per_sec",
            alias = "rate_limit_bytes_per_sec"
        )
    )]
    pub rate_limit_bytes_per_sec: u64,

    /// RF leaky-bucket burst capacity in bytes (default: `256`).
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_burst_capacity_bytes",
            alias = "burst_capacity_bytes"
        )
    )]
    pub burst_capacity_bytes: usize,

    /// Initial KISS TCP reconnect backoff delay in milliseconds (default: `1000`).
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_reconnect_initial_ms",
            alias = "reconnect_initial_ms"
        )
    )]
    pub reconnect_initial_ms: u64,

    /// Maximum KISS TCP reconnect backoff delay in milliseconds (default: `60000`).
    #[cfg_attr(
        feature = "serde",
        serde(default = "default_reconnect_max_ms", alias = "reconnect_max_ms")
    )]
    pub reconnect_max_ms: u64,

    /// Optional maximum consecutive KISS TCP reconnect attempts before stopping retries.
    #[cfg_attr(feature = "serde", serde(default, alias = "max_retries"))]
    pub max_retries: Option<u32>,

    /// Optional local BPv7 Node EID (auto-populated from BPA registration when omitted).
    #[cfg_attr(feature = "serde", serde(default, alias = "local_node_id"))]
    pub local_node_id: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            callsign: String::new(),
            kiss_addr: default_kiss_addr(),
            kiss_port: default_kiss_port(),
            local_callsigns: Vec::new(),
            local_target_eid: None,
            senml_target_eid: None,
            gateway_peer_eid: default_gateway_peer_eid(),
            aliases: default_aliases(),
            tx_path: Vec::new(),
            tocall: default_tocall(),
            ingress_policy_path: None,
            max_spray_quota: default_max_spray_quota(),
            max_lifetime_secs: default_max_lifetime_secs(),
            max_hop_limit: default_max_hop_limit(),
            dedup_ttl_secs: default_dedup_ttl_secs(),
            dedup_max_entries: default_dedup_max_entries(),
            telemetry_meta_max_stations: default_telemetry_meta_max_stations(),
            telemetry_meta_ttl_secs: default_telemetry_meta_ttl_secs(),
            max_pending_tx: default_max_pending_tx(),
            tx_retry_delays_secs: default_tx_retry_delays_secs(),
            rf_rate_limit_per_min: default_rf_rate_limit_per_min(),
            rate_limit_bytes_per_sec: default_rate_limit_bytes_per_sec(),
            burst_capacity_bytes: default_burst_capacity_bytes(),
            reconnect_initial_ms: default_reconnect_initial_ms(),
            reconnect_max_ms: default_reconnect_max_ms(),
            max_retries: None,
            local_node_id: None,
        }
    }
}

impl Config {
    /// Returns canonical sorted, deduplicated uppercase aliases, always including `APRS`.
    #[must_use]
    pub fn effective_aliases(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        set.insert(CANONICAL_APRS_ALIAS.to_string());
        for raw in &self.aliases {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_ascii_uppercase());
            }
        }
        set.into_iter().collect()
    }

    /// Returns the canonical Hardy [`ClaAddress`] for the configured virtual gateway peer.
    #[must_use]
    pub fn gateway_cla_address(&self) -> ClaAddress {
        gateway_cla_address(&self.gateway_peer_eid)
    }

    /// Parses and returns the configured virtual gateway [`NodeId`].
    pub fn gateway_peer_node_id(&self) -> Result<NodeId> {
        let normalized = dtnpm_core::normalize_eid(&self.gateway_peer_eid);
        let nid: NodeId = normalized.parse().map_err(|e| {
            AprsClaError::InvalidEid(format!(
                "invalid gateway_peer_eid '{}': {e}",
                self.gateway_peer_eid
            ))
        })?;
        if matches!(nid, NodeId::LocalNode) {
            return Err(AprsClaError::InvalidEid(
                "gateway_peer_eid cannot be LocalNode".to_string(),
            ));
        }
        Ok(nid)
    }

    /// Performs strict fail-closed validation on all configuration fields.
    pub fn validate(&self) -> Result<()> {
        if self.callsign.trim().is_empty() {
            return Err(AprsClaError::InvalidConfig(
                "mandatory amateur radio callsign must be configured".to_string(),
            ));
        }
        let _ = Ax25Address::parse(&self.callsign)?;

        if self.kiss_addr.trim().is_empty()
            || self
                .kiss_addr
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(AprsClaError::InvalidConfig(format!(
                "invalid kiss_addr '{}'",
                self.kiss_addr
            )));
        }
        let Some((host, port_str)) = self.kiss_addr.rsplit_once(':') else {
            return Err(AprsClaError::InvalidConfig(format!(
                "kiss_addr '{}' must be in 'host:port' format",
                self.kiss_addr
            )));
        };
        let host_valid = if host.starts_with('[') || host.ends_with(']') {
            host.starts_with('[') && host.ends_with(']') && host.len() > 2
        } else {
            !host.is_empty()
        };
        if !host_valid {
            return Err(AprsClaError::InvalidConfig(format!(
                "kiss_addr '{}' has an empty or malformed host",
                self.kiss_addr
            )));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            AprsClaError::InvalidConfig(format!(
                "kiss_addr '{}' has an invalid TCP port",
                self.kiss_addr
            ))
        })?;
        if port == 0 {
            return Err(AprsClaError::InvalidConfig(format!(
                "kiss_addr '{}' port must be > 0",
                self.kiss_addr
            )));
        }

        if self.kiss_port > crate::kiss::MAX_KISS_PORT {
            return Err(AprsClaError::InvalidConfig(format!(
                "kiss_port {} exceeds maximum {}",
                self.kiss_port,
                crate::kiss::MAX_KISS_PORT
            )));
        }

        let _ = Ax25Address::parse(&self.tocall)?;

        if self.tx_path.len() > AX25_MAX_DIGIPEATERS {
            return Err(AprsClaError::InvalidConfig(format!(
                "tx_path length {} exceeds AX.25 maximum {AX25_MAX_DIGIPEATERS}",
                self.tx_path.len()
            )));
        }
        for hop in &self.tx_path {
            let _ = Ax25Address::parse(hop)?;
        }

        for local in &self.local_callsigns {
            let _ = normalize_aprs_addressee(local)?;
        }

        if let Some(ref target) = self.local_target_eid {
            validate_non_null_eid("local_target_eid", target)?;
        }

        if let Some(ref target) = self.senml_target_eid {
            validate_non_null_eid("senml_target_eid", target)?;
        }

        let _ = self.gateway_peer_node_id()?;

        if let Some(ref node_str) = self.local_node_id {
            let normalized = dtnpm_core::normalize_eid(node_str);
            let nid: NodeId = normalized.parse().map_err(|e| {
                AprsClaError::InvalidEid(format!("invalid local_node_id '{node_str}': {e}"))
            })?;
            if matches!(nid, NodeId::LocalNode) {
                return Err(AprsClaError::InvalidEid(
                    "local_node_id cannot be LocalNode".to_string(),
                ));
            }
        }

        if let Some(ref path) = self.ingress_policy_path {
            if path.as_os_str().is_empty() {
                return Err(AprsClaError::InvalidConfig(
                    "ingress_policy_path cannot be empty".to_string(),
                ));
            }
            if path.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(AprsClaError::InvalidConfig(format!(
                    "ingress_policy_path '{}' must not contain '..' path traversal",
                    path.display()
                )));
            }
        }

        if self.max_spray_quota == 0 || self.max_spray_quota > HARD_MAX_SPRAY_QUOTA {
            return Err(AprsClaError::InvalidConfig(format!(
                "max_spray_quota must be within 1..={HARD_MAX_SPRAY_QUOTA}, got {}",
                self.max_spray_quota
            )));
        }

        if self.max_lifetime_secs == 0 || self.max_lifetime_secs > HARD_MAX_LIFETIME_SECS {
            return Err(AprsClaError::InvalidConfig(format!(
                "max_lifetime_secs must be within 1..={HARD_MAX_LIFETIME_SECS}, got {}",
                self.max_lifetime_secs
            )));
        }

        if self.max_hop_limit == 0 || self.max_hop_limit > HARD_MAX_HOP_LIMIT {
            return Err(AprsClaError::InvalidConfig(format!(
                "max_hop_limit must be within 1..={HARD_MAX_HOP_LIMIT}, got {}",
                self.max_hop_limit
            )));
        }

        if self.dedup_ttl_secs == 0 || self.dedup_ttl_secs > HARD_MAX_DEDUP_TTL_SECS {
            return Err(AprsClaError::InvalidConfig(format!(
                "dedup_ttl_secs must be within 1..={HARD_MAX_DEDUP_TTL_SECS}, got {}",
                self.dedup_ttl_secs
            )));
        }
        if self.dedup_max_entries == 0 || self.dedup_max_entries > HARD_MAX_DEDUP_ENTRIES {
            return Err(AprsClaError::InvalidConfig(format!(
                "dedup_max_entries must be within 1..={HARD_MAX_DEDUP_ENTRIES}, got {}",
                self.dedup_max_entries
            )));
        }
        if self.telemetry_meta_max_stations == 0
            || self.telemetry_meta_max_stations > HARD_MAX_TELEMETRY_META_STATIONS
        {
            return Err(AprsClaError::InvalidConfig(format!(
                "telemetry_meta_max_stations must be within 1..={HARD_MAX_TELEMETRY_META_STATIONS}, got {}",
                self.telemetry_meta_max_stations
            )));
        }
        if self.telemetry_meta_ttl_secs == 0
            || self.telemetry_meta_ttl_secs > HARD_MAX_TELEMETRY_META_TTL_SECS
        {
            return Err(AprsClaError::InvalidConfig(format!(
                "telemetry_meta_ttl_secs must be within 1..={HARD_MAX_TELEMETRY_META_TTL_SECS}, got {}",
                self.telemetry_meta_ttl_secs
            )));
        }
        if self.max_pending_tx == 0 || self.max_pending_tx > HARD_MAX_PENDING_TX {
            return Err(AprsClaError::InvalidConfig(format!(
                "max_pending_tx must be within 1..={HARD_MAX_PENDING_TX}, got {}",
                self.max_pending_tx
            )));
        }
        if self.tx_retry_delays_secs.len() > MAX_TX_RETRY_STEPS {
            return Err(AprsClaError::InvalidConfig(format!(
                "tx_retry_delays_secs cannot exceed {MAX_TX_RETRY_STEPS} steps"
            )));
        }
        if let Some(&bad_delay) = self
            .tx_retry_delays_secs
            .iter()
            .find(|&&d| d == 0 || d > HARD_MAX_TX_RETRY_DELAY_SECS)
        {
            return Err(AprsClaError::InvalidConfig(format!(
                "tx_retry_delays_secs entries must be within 1..={HARD_MAX_TX_RETRY_DELAY_SECS}, got {bad_delay}"
            )));
        }
        if self.rf_rate_limit_per_min == 0 {
            return Err(AprsClaError::InvalidConfig(
                "rf_rate_limit_per_min must be >= 1".to_string(),
            ));
        }
        if self.rate_limit_bytes_per_sec == 0 {
            return Err(AprsClaError::InvalidConfig(
                "rate_limit_bytes_per_sec must be >= 1".to_string(),
            ));
        }
        if self.burst_capacity_bytes == 0 {
            return Err(AprsClaError::InvalidConfig(
                "burst_capacity_bytes must be >= 1".to_string(),
            ));
        }
        if self.reconnect_initial_ms == 0 || self.reconnect_initial_ms > HARD_MAX_RECONNECT_MS {
            return Err(AprsClaError::InvalidConfig(format!(
                "reconnect_initial_ms must be within 1..={HARD_MAX_RECONNECT_MS}, got {}",
                self.reconnect_initial_ms
            )));
        }
        if self.reconnect_max_ms < self.reconnect_initial_ms
            || self.reconnect_max_ms > HARD_MAX_RECONNECT_MS
        {
            return Err(AprsClaError::InvalidConfig(format!(
                "reconnect_max_ms ({}) must be within {}..={HARD_MAX_RECONNECT_MS}",
                self.reconnect_max_ms, self.reconnect_initial_ms
            )));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_requires_callsign() {
        let mut cfg = Config::default();
        assert!(cfg.validate().is_err());

        cfg.callsign = "N0CALL-10".to_string();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.kiss_addr, DEFAULT_KISS_TCP_ADDR);
        assert_eq!(cfg.gateway_peer_eid, VIRTUAL_GATEWAY_PEER_EID);
        assert_eq!(cfg.tocall, DEFAULT_APRS_TOCALL);
        assert_eq!(cfg.max_spray_quota, 4);
        assert_eq!(cfg.max_lifetime_secs, 3600);
        assert_eq!(cfg.max_hop_limit, 8);
        assert_eq!(cfg.dedup_ttl_secs, 120);
        assert_eq!(cfg.effective_aliases(), vec!["APRS".to_string()]);
    }

    #[test]
    fn validate_rejects_upper_bounds_and_invalid_kiss_addr() {
        let base = Config {
            callsign: "N0CALL-10".to_string(),
            ..Config::default()
        };

        // Valid IPv6 bracketed kiss_addr passes
        let mut ok_v6 = base.clone();
        ok_v6.kiss_addr = "[::1]:8001".to_string();
        assert!(ok_v6.validate().is_ok());

        for bad_addr in [
            "127.0.0.1",
            ":8001",
            "[]:8001",
            "[::1:8001",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "127.0.0.1:abc",
        ] {
            let mut bad = base.clone();
            bad.kiss_addr = bad_addr.to_string();
            assert!(bad.validate().is_err(), "should reject '{bad_addr}'");
        }

        let mut bad = base.clone();
        bad.dedup_max_entries = HARD_MAX_DEDUP_ENTRIES + 1;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.dedup_ttl_secs = HARD_MAX_DEDUP_TTL_SECS + 1;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.max_pending_tx = HARD_MAX_PENDING_TX + 1;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.tx_retry_delays_secs = vec![HARD_MAX_TX_RETRY_DELAY_SECS + 1];
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.reconnect_initial_ms = HARD_MAX_RECONNECT_MS + 1;
        bad.reconnect_max_ms = HARD_MAX_RECONNECT_MS + 1;
        assert!(bad.validate().is_err());

        let mut bad = base;
        bad.reconnect_max_ms = HARD_MAX_RECONNECT_MS + 1;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn validate_rejects_invalid_bounds_eids_callsigns_and_traversal() {
        let base = Config {
            callsign: "N0CALL-10".to_string(),
            ..Config::default()
        };

        let mut bad = base.clone();
        bad.callsign = "TOOLONG123".to_string();
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.tx_path = vec!["WIDE1-16".to_string()];
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.local_target_eid = Some("not-an-eid".to_string());
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.local_target_eid = Some(" dtn://n0call-10/chat".to_string());
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.local_target_eid = Some("dtn:none".to_string());
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.gateway_peer_eid = "invalid".to_string();
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.ingress_policy_path = Some(PathBuf::from("/etc/dtnpm/../secret.rego"));
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.max_spray_quota = 0;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.max_spray_quota = HARD_MAX_SPRAY_QUOTA + 1;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.max_hop_limit = 33;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.dedup_max_entries = 0;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.tx_retry_delays_secs = vec![0];
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.senml_target_eid = Some("not-an-eid".to_string());
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.senml_target_eid = Some("dtn:none".to_string());
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.senml_target_eid = Some("dtn://n0call-10/senml ".to_string());
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.telemetry_meta_max_stations = 0;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.telemetry_meta_max_stations = HARD_MAX_TELEMETRY_META_STATIONS + 1;
        assert!(bad.validate().is_err());

        let mut bad = base.clone();
        bad.telemetry_meta_ttl_secs = 0;
        assert!(bad.validate().is_err());

        let mut bad = base;
        bad.telemetry_meta_ttl_secs = HARD_MAX_TELEMETRY_META_TTL_SECS + 1;
        assert!(bad.validate().is_err());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn deserializes_example_kebab_case_fields() {
        let json = r#"{
            "aliases": ["2M", "VHF"],
            "kiss-addr": "127.0.0.1:8001",
            "kiss-port": 0,
            "callsign": "N0CALL-10",
            "tocall": "APZDTN",
            "tx-path": ["WIDE1-1", "WIDE2-1"],
            "gateway-eid": "dtn://aprs-gw/",
            "local-callsigns": ["N0CALL", "N0CALL-10"],
            "local-target-eid": "dtn://n0call-10/chat",
            "senml-target-eid": "dtn://n0call-10/senml",
            "telemetry-meta-max-stations": 128,
            "telemetry-meta-ttl-secs": 43200,
            "max-spray-quota": 4,
            "max-lifetime-secs": 3600,
            "max-hop-limit": 8,
            "rate-limit-bytes-per-sec": 120,
            "burst-capacity-bytes": 256,
            "dedup-ttl-secs": 120,
            "dedup-max-entries": 1024
        }"#;
        let cfg: Config = serde_json::from_str(json).expect("deserialize example fields");
        cfg.validate().expect("example config valid");
        assert_eq!(cfg.gateway_peer_eid, "dtn://aprs-gw/");
        assert_eq!(cfg.effective_aliases(), vec!["2M", "APRS", "VHF"]);
        assert_eq!(cfg.tx_path, vec!["WIDE1-1", "WIDE2-1"]);
        assert_eq!(cfg.local_callsigns, vec!["N0CALL", "N0CALL-10"]);
        assert_eq!(
            cfg.local_target_eid.as_deref(),
            Some("dtn://n0call-10/chat")
        );
        assert_eq!(
            cfg.senml_target_eid.as_deref(),
            Some("dtn://n0call-10/senml")
        );
        assert_eq!(cfg.telemetry_meta_max_stations, 128);
        assert_eq!(cfg.telemetry_meta_ttl_secs, 43_200);
    }
}
