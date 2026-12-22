//! Typed error definitions for `dtnpm-cla-aprs-kiss`.

use thiserror::Error;

/// Crate-wide result alias.
pub type Result<T> = std::result::Result<T, AprsClaError>;

/// Errors produced by the APRS/AX.25 over KISS TCP Convergence Layer Adapter.
#[derive(Debug, Error)]
pub enum AprsClaError {
    /// CLA has not been registered with a Hardy BPA instance.
    #[error("CLA is not registered with BPA")]
    NotRegistered,

    /// Background CLA driver task has terminated.
    #[error("CLA driver task has closed")]
    DriverClosed,

    /// Operation rejected because the CLA is currently paused or disabled.
    #[error("CLA is paused or disabled")]
    PausedOrDisabled,

    /// Invalid configuration parameter.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// Invalid AX.25 or APRS callsign / addressee syntax.
    #[error("invalid AX.25/APRS callsign: {0}")]
    InvalidCallsign(String),

    /// Invalid BPv7 Endpoint Identifier or NodeId.
    #[error("invalid BPv7 EID: {0}")]
    InvalidEid(String),

    /// KISS framing or unescaping error.
    #[error("KISS framing error: {0}")]
    Kiss(String),

    /// AX.25 v2.2 UI frame encoding or decoding error.
    #[error("AX.25 UI frame error: {0}")]
    Ax25(String),

    /// APRS 1.01 message encoding or decoding error.
    #[error("APRS message error: {0}")]
    Aprs(String),

    /// Outbound payload exceeded the 67-byte APRS 1.01 limit (fragmentation is forbidden).
    #[error("APRS message exceeds {max}-byte ceiling without fragmentation (got {len} bytes)")]
    PayloadTooLong { len: usize, max: usize },

    /// Outbound serialized BPv7 bundle exceeded the maximum inspectable bundle length.
    #[error("outbound BPv7 bundle exceeds {max}-byte ceiling (got {len} bytes)")]
    BundleTooLarge { len: u64, max: u64 },

    /// Payload was empty after ASCII sanitization.
    #[error("APRS message payload is empty after ASCII sanitization")]
    EmptyPayload,

    /// Pre-bundle Rego ingress policy failed to compile.
    #[error("Rego policy compilation error: {0}")]
    PolicyCompile(String),

    /// Pre-bundle Rego ingress policy evaluation or strict deserialization failed.
    #[error("Rego policy evaluation error: {0}")]
    PolicyEval(String),

    /// BPv7 bundle parsing or construction failed.
    #[error("BPv7 bundle error: {0}")]
    Bundle(String),

    /// Bounded outbound RF queue is at capacity.
    #[error("outbound RF queue is full")]
    QueueFull,

    /// Asynchronous command or connection operation timed out.
    #[error("operation timed out")]
    Timeout,

    /// Error buffering a Hardy BPA bundle stream.
    #[error("buffer error: {0}")]
    Buffer(#[from] hardy_bpa::stream::BufferError),

    /// Underlying transport I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<AprsClaError> for hardy_bpa::cla::Error {
    fn from(err: AprsClaError) -> Self {
        match err {
            AprsClaError::Buffer(e) => Self::from(e),
            other => Self::Internal(Box::new(other)),
        }
    }
}
