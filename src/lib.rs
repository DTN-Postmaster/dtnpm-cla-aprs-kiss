//! APRS/AX.25 over KISS TCP Convergence Layer Adapter for DTN Postmaster.
//!
//! Library-only CLA crate embedded in `dtnpm` under the `cla-aprs` feature.
//! See `adr/0001-aprs-kiss-transport-and-ax25-architecture.md`,
//! `adr/0002-aprs-ingress-rego-policy-and-security.md`, and
//! `adr/0003-aprs-sensors-to-senml-ingress.md` for the complete
//! transport, AX.25/APRS codec, virtual gateway peer, pre-bundle Rego
//! ingress policy, and APRS Weather/Telemetry -> SenML specification.

pub mod aprs;
pub mod ax25;
pub mod cla;
pub mod config;
pub mod driver;
pub mod error;
pub mod kiss;
pub mod policy;
pub mod senml;
pub mod transport;

/// Default Direwolf KISS TCP endpoint.
pub const DEFAULT_KISS_TCP_ADDR: &str = "127.0.0.1:8001";

/// Experimental APRS destination tocall used for outbound DTN Postmaster frames.
pub const DEFAULT_APRS_TOCALL: &str = "APZDTN";

/// Logical virtual gateway peer NodeId registered in Hardy BPA.
pub const VIRTUAL_GATEWAY_PEER_EID: &str = "dtn://aprs-gw/";

/// Canonical CLA transport alias registered for the APRS gateway peer.
pub const CANONICAL_APRS_ALIAS: &str = "APRS";

/// Maximum printable ASCII message length defined by APRS 1.01.
pub const MAX_APRS_MESSAGE_LEN: usize = 67;

pub use aprs::{
    AprsMessage, MAX_APRS_MSGNO_LEN, encode_aprs_ack, encode_aprs_message, encode_aprs_rej,
    is_valid_msgno, parse_aprs_message, sanitize_bytes_for_aprs, sanitize_for_aprs,
};
pub use ax25::{
    AX25_ADDR_LEN, AX25_CONTROL_UI, AX25_MAX_DIGIPEATERS, AX25_MAX_SSID, AX25_PID_NO_L3,
    Ax25Address, Ax25UiFrame, MAX_APRS_ADDRESSEE_LEN, callsign_to_dtn_node,
    normalize_aprs_addressee, normalize_callsign_ax25,
};
pub use cla::{AprsKissCla, MAX_FORWARD_BUNDLE_LEN};
pub use config::{
    Config, DEFAULT_BURST_CAPACITY_BYTES, DEFAULT_DEDUP_MAX_ENTRIES, DEFAULT_DEDUP_TTL_SECS,
    DEFAULT_KISS_PORT, DEFAULT_MAX_HOP_LIMIT, DEFAULT_MAX_LIFETIME_SECS, DEFAULT_MAX_PENDING_TX,
    DEFAULT_MAX_SPRAY_QUOTA, DEFAULT_RATE_LIMIT_BYTES_PER_SEC, DEFAULT_RECONNECT_INITIAL_MS,
    DEFAULT_RECONNECT_MAX_MS, DEFAULT_RF_RATE_LIMIT_PER_MIN, DEFAULT_TELEMETRY_META_MAX_STATIONS,
    DEFAULT_TELEMETRY_META_TTL_SECS, DEFAULT_TX_RETRY_DELAYS_SECS, HARD_MAX_DEDUP_ENTRIES,
    HARD_MAX_DEDUP_TTL_SECS, HARD_MAX_HOP_LIMIT, HARD_MAX_LIFETIME_SECS, HARD_MAX_PENDING_TX,
    HARD_MAX_RECONNECT_MS, HARD_MAX_SPRAY_QUOTA, HARD_MAX_TELEMETRY_META_STATIONS,
    HARD_MAX_TELEMETRY_META_TTL_SECS, HARD_MAX_TX_RETRY_DELAY_SECS, gateway_cla_address,
};
pub use driver::{ClaLifecycleState, DriverSnapshot};
pub use error::{AprsClaError, Result};
pub use kiss::{
    CMD_DATA, FEND, FESC, KissFrame, KissStreamDecoder, MAX_KISS_FRAME_LEN, MAX_KISS_PORT, TFEND,
    TFESC, decode_frames, encode_data_frame,
};
pub use policy::{
    APRS_INGRESS_ENTRYPOINT, AntiAmplificationCaps, AprsIngressInput, AprsIngressPolicy,
    BundleKind, DigipeaterInput, EMBEDDED_APRS_INGRESS_REGO, IngressDecision, IngressRouting,
    MAX_APRS_PATH_HOPS, MAX_POLICY_BYTES, PacketInput, PacketKind, StationInput,
};
pub use senml::{
    AprsTelemetry, AprsWeather, MAX_APRS_SENSOR_INFO_LEN, MAX_TELEMETRY_PARM_LEN,
    MAX_TELEMETRY_PROJECT_LEN, MAX_TELEMETRY_UNIT_LEN, ResolvedTelemetry, StationTelemetryMeta,
    TelemetryEquation, TelemetryMetaCache, TelemetryMetaUpdate, encode_resolved_telemetry_senml,
    encode_telemetry_senml, encode_weather_senml, parse_aprs_telemetry, parse_aprs_telemetry_meta,
    parse_aprs_weather, resolve_telemetry,
};
pub use transport::{
    DEFAULT_TCP_CONNECT_TIMEOUT, KissBoxStream, KissStream, KissTransport, TcpKissTransport,
};
