//! Mockable KISS byte-stream transport abstraction (`TcpStream` in production,
//! `tokio::io::duplex` or loopback mock TCP server in tests).

use std::time::Duration;

use hardy_bpa::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::error::{AprsClaError, Result};

/// Default TCP connect timeout when dialing Direwolf KISS TCP.
pub const DEFAULT_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Trait alias for a bidirectional async KISS byte stream.
pub trait KissStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> KissStream for T {}

/// Boxed bidirectional KISS byte stream.
pub type KissBoxStream = Box<dyn KissStream>;

/// Abstract KISS transport connector (ADR 0001 §1).
#[async_trait]
pub trait KissTransport: Send + Sync + 'static {
    /// Connects to the KISS TNC at `addr` and returns a bidirectional byte stream.
    async fn connect(&self, addr: &str) -> Result<KissBoxStream>;
}

/// Production KISS-over-TCP transport connecting to Direwolf (`127.0.0.1:8001` by default).
#[derive(Debug, Clone)]
pub struct TcpKissTransport {
    connect_timeout: Duration,
}

impl Default for TcpKissTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpKissTransport {
    /// Creates a [`TcpKissTransport`] using [`DEFAULT_TCP_CONNECT_TIMEOUT`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            connect_timeout: DEFAULT_TCP_CONNECT_TIMEOUT,
        }
    }

    /// Creates a [`TcpKissTransport`] with a custom TCP dial timeout.
    #[must_use]
    pub const fn with_connect_timeout(connect_timeout: Duration) -> Self {
        Self { connect_timeout }
    }
}

#[async_trait]
impl KissTransport for TcpKissTransport {
    async fn connect(&self, addr: &str) -> Result<KissBoxStream> {
        let stream = tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| AprsClaError::Timeout)?
            .map_err(AprsClaError::Io)?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }
}
