//! Hardy BPA Convergence Layer Adapter implementation for APRS/AX.25 over KISS TCP.

use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use hardy_bpa::async_trait;
use hardy_bpa::cla::{Cla, ClaAddress, ClaInit, ForwardBundleResult, Result as ClaResult, Sink};
use hardy_bpa::stream::{Receiver, Segment, buffer_stream};
use hardy_bpv7::bundle::Id;
use hardy_bpv7::eid::{Eid, NodeId};
use tokio::sync::{RwLock, mpsc, oneshot, watch};
use tracing::{debug, info, warn};

use crate::aprs::sanitize_bytes_for_aprs;
use crate::ax25::normalize_aprs_addressee;
use crate::config::Config;
use crate::driver::{ClaLifecycleState, Driver, DriverCommand, DriverSnapshot};
use crate::error::{AprsClaError, Result};
use crate::policy::AprsIngressPolicy;
use crate::transport::{KissTransport, TcpKissTransport};

/// Bounded driver command channel capacity.
const DRIVER_CMD_CHANNEL_CAPACITY: usize = 64;

/// Maximum serialized BPv7 bundle size accepted for `forward()` inspection (64 KiB).
///
/// The extracted UTF-8 `/chat` payload is additionally enforced to be `<= 67` bytes after
/// ASCII transliteration without fragmentation.
pub const MAX_FORWARD_BUNDLE_LEN: u64 = 64 * 1024;

/// Control command round-trip timeout to the local driver task.
const CONTROL_CMD_TIMEOUT: Duration = Duration::from_secs(5);

struct ClaInner {
    sink: Arc<dyn Sink>,
    cmd_tx: mpsc::Sender<DriverCommand>,
    telemetry_rx: watch::Receiver<DriverSnapshot>,
    driver_handle: tokio::task::JoinHandle<()>,
}

/// APRS/AX.25 over KISS TCP Convergence Layer Adapter (`type = "aprs-kiss"`).
#[derive(Clone)]
pub struct AprsKissCla {
    config: Config,
    policy: AprsIngressPolicy,
    transport: Arc<dyn KissTransport>,
    inner: Arc<RwLock<Option<ClaInner>>>,
    initial_disabled: Arc<AtomicBool>,
}

impl AprsKissCla {
    /// Creates a new [`AprsKissCla`] backed by [`TcpKissTransport`], validating `config`
    /// and compiling the configured (or embedded default) `package dtn.aprs.ingress` policy.
    pub fn new(config: Config) -> Result<Self> {
        Self::with_transport(config, Arc::new(TcpKissTransport::new()))
    }

    /// Creates a new [`AprsKissCla`] with a custom [`KissTransport`] (e.g., `tokio::io::duplex` in tests).
    pub fn with_transport(config: Config, transport: Arc<dyn KissTransport>) -> Result<Self> {
        config.validate()?;
        let policy = AprsIngressPolicy::from_config(&config)?;
        Ok(Self {
            config,
            policy,
            transport,
            inner: Arc::new(RwLock::new(None)),
            initial_disabled: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Creates a new [`AprsKissCla`] with an explicit pre-compiled [`AprsIngressPolicy`]
    /// and custom [`KissTransport`].
    pub fn with_policy_and_transport(
        config: Config,
        policy: AprsIngressPolicy,
        transport: Arc<dyn KissTransport>,
    ) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            policy,
            transport,
            inner: Arc::new(RwLock::new(None)),
            initial_disabled: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns the validated CLA configuration.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Returns canonical sorted uppercase aliases advertised by this CLA (always includes `APRS`).
    #[must_use]
    pub fn aliases(&self) -> Vec<String> {
        self.config.effective_aliases()
    }

    /// Returns the Hardy [`ClaAddress`] associated with the virtual gateway peer (`dtn://aprs-gw/`).
    #[must_use]
    pub fn gateway_cla_address(&self) -> ClaAddress {
        self.config.gateway_cla_address()
    }

    /// Configures whether the driver boots dormant in `DISABLED` before `on_register` is called
    /// (ADR 0026 in-place dormant startup).
    pub fn set_initial_paused(&self, disabled: bool) {
        self.initial_disabled.store(disabled, Ordering::Release);
    }

    /// Returns initialization parameters for registering this CLA with Hardy BPA.
    #[must_use]
    pub fn cla_init(&self) -> ClaInit {
        ClaInit {
            address_type: None,
            lane_count: NonZeroU32::new(1),
            max_bundle_size: NonZeroU64::new(MAX_FORWARD_BUNDLE_LEN),
        }
    }

    async fn cmd_tx(&self) -> Result<mpsc::Sender<DriverCommand>> {
        let guard = self.inner.read().await;
        guard
            .as_ref()
            .map(|i| i.cmd_tx.clone())
            .ok_or(AprsClaError::NotRegistered)
    }

    async fn send_unit_cmd<F>(&self, build: F) -> Result<()>
    where
        F: FnOnce(oneshot::Sender<Result<()>>) -> DriverCommand,
    {
        let cmd_tx = self.cmd_tx().await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(build(reply_tx))
            .await
            .map_err(|_| AprsClaError::DriverClosed)?;
        tokio::time::timeout(CONTROL_CMD_TIMEOUT, reply_rx)
            .await
            .map_err(|_| AprsClaError::Timeout)?
            .map_err(|_| AprsClaError::DriverClosed)?
    }

    /// Pauses the CLA in-place (`PAUSED_BY_USER`), immediately closing the KISS TCP socket,
    /// cancelling pending retries, withdrawing `dtn://aprs-gw/`, and silencing RX/TX (ADR 0026).
    pub async fn pause(&self) -> Result<()> {
        self.send_unit_cmd(|reply| DriverCommand::Pause { reply })
            .await
    }

    /// Resumes the CLA in-place from `PAUSED_BY_USER` and resets reconnect backoff (ADR 0026).
    pub async fn resume(&self) -> Result<()> {
        self.send_unit_cmd(|reply| DriverCommand::Resume { reply })
            .await
    }

    /// Disables the CLA in-place (`DISABLED`), immediately closing the KISS TCP socket,
    /// cancelling pending retries, withdrawing `dtn://aprs-gw/`, and silencing RX/TX (ADR 0026).
    pub async fn disable(&self) -> Result<()> {
        self.send_unit_cmd(|reply| DriverCommand::Disable { reply })
            .await
    }

    /// Enables the CLA in-place from `DISABLED` and resets reconnect backoff (ADR 0026).
    pub async fn enable(&self) -> Result<()> {
        self.send_unit_cmd(|reply| DriverCommand::Enable { reply })
            .await
    }

    /// Immediately aborts active TX, cancels all pending retries and ACK queues, closes the KISS
    /// socket, withdraws `dtn://aprs-gw/`, and resets reconnect backoff without modifying persistent
    /// `paused`/`disabled` flags (ADR 0026).
    pub async fn abort(&self) -> Result<()> {
        self.send_unit_cmd(|reply| DriverCommand::Abort { reply })
            .await
    }

    /// Alias for [`Self::abort`] for runtime handle parity with other embedded `dtnpm` CLAs.
    pub async fn abort_active_sessions(&self) -> Result<()> {
        self.abort().await
    }

    /// Disconnects the active KISS TCP link, cancels pending retries, and withdraws `dtn://aprs-gw/`.
    pub async fn disconnect(&self) -> Result<()> {
        self.send_unit_cmd(|reply| DriverCommand::Disconnect { reply })
            .await
    }

    /// Initiates a KISS TCP connection when active (`!paused && !disabled`) and disconnected.
    pub async fn connect(&self) -> Result<()> {
        self.send_unit_cmd(|reply| DriverCommand::Connect { reply })
            .await
    }

    /// Cleanly shuts down the driver and unregisters the CLA from Hardy BPA.
    pub async fn close(&self) {
        self.on_unregister().await;
    }

    /// Returns the current lifecycle state of the driver (`Closed` if not registered).
    pub async fn state(&self) -> ClaLifecycleState {
        self.snapshot()
            .await
            .map_or(ClaLifecycleState::Closed, |s| s.state)
    }

    /// Returns the latest telemetry snapshot from the running driver, if registered.
    pub async fn snapshot(&self) -> Option<DriverSnapshot> {
        let guard = self.inner.read().await;
        guard.as_ref().map(|i| i.telemetry_rx.borrow().clone())
    }

    async fn shutdown_inner(mut inner: ClaInner) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            inner.cmd_tx.send(DriverCommand::Shutdown),
        )
        .await;
        if tokio::time::timeout(Duration::from_secs(5), &mut inner.driver_handle)
            .await
            .is_err()
        {
            warn!("APRS KISS driver did not shut down within timeout; aborting task");
            inner.driver_handle.abort();
        }
        inner.sink.unregister().await;
    }
}

/// Extracts and validates the outbound APRS addressee and sanitized ASCII message text
/// from a serialized BPv7 bundle (ADR 0001 §6-7 & ADR 0002 §7 defense-in-depth).
fn extract_outbound_aprs_chat(bundle_bytes: &bytes::Bytes) -> Result<(String, String)> {
    let parsed = hardy_bpv7::parse::parse(bundle_bytes.clone())
        .map_err(|e| AprsClaError::Bundle(format!("failed to parse outbound BPv7 bundle: {e}")))?;
    let bundle = parsed.bundle;

    let addressee = match &bundle.primary.destination {
        Eid::Dtn {
            node_name,
            service_name,
        } => {
            if service_name.as_ref() != "chat" {
                return Err(AprsClaError::InvalidEid(format!(
                    "APRS CLA only admits '/chat' bundles, got destination '{}'",
                    bundle.primary.destination
                )));
            }
            normalize_aprs_addressee(node_name.node_name.as_ref())?
        }
        other => {
            return Err(AprsClaError::InvalidEid(format!(
                "APRS CLA requires a 'dtn://<callsign>/chat' destination EID, got '{other}'"
            )));
        }
    };

    let payload = bundle
        .blocks
        .get(&1)
        .and_then(|blk| blk.payload(bundle_bytes))
        .ok_or_else(|| AprsClaError::Bundle("outbound BPv7 bundle has no payload block".into()))?;

    let sanitized = sanitize_bytes_for_aprs(payload)?;
    Ok((addressee, sanitized))
}

#[async_trait]
impl Cla for AprsKissCla {
    async fn on_register(
        &self,
        sink: Box<dyn Sink>,
        node_ids: &[NodeId],
        _max_bundle_size: Option<NonZeroU64>,
    ) {
        let previous = self.inner.write().await.take();
        if let Some(prev) = previous {
            Self::shutdown_inner(prev).await;
        }

        let mut cfg = self.config.clone();
        if cfg.local_node_id.is_none()
            && let Some(first) = node_ids.first()
        {
            cfg.local_node_id = Some(first.to_string());
        }

        let sink_arc: Arc<dyn Sink> = Arc::from(sink);
        let (cmd_tx, cmd_rx) = mpsc::channel(DRIVER_CMD_CHANNEL_CAPACITY);
        let initial_disabled = self.initial_disabled.load(Ordering::Acquire);
        let initial_snapshot = DriverSnapshot {
            state: if initial_disabled {
                ClaLifecycleState::Disabled
            } else {
                ClaLifecycleState::Connecting
            },
            disabled: initial_disabled,
            ..DriverSnapshot::default()
        };
        let (telemetry_tx, telemetry_rx) = watch::channel(initial_snapshot);

        let driver = match Driver::new(
            cfg,
            self.policy.clone(),
            Arc::clone(&sink_arc),
            Arc::clone(&self.transport),
            cmd_tx.clone(),
            cmd_rx,
            telemetry_tx,
            initial_disabled,
        ) {
            Ok(d) => d,
            Err(e) => {
                warn!("Failed to initialize APRS KISS driver during on_register: {e}");
                sink_arc.unregister().await;
                return;
            }
        };

        let driver_handle = tokio::spawn(driver.run());

        let displaced = {
            let mut guard = self.inner.write().await;
            guard.replace(ClaInner {
                sink: sink_arc,
                cmd_tx,
                telemetry_rx,
                driver_handle,
            })
        };
        if let Some(prev) = displaced {
            Self::shutdown_inner(prev).await;
        }

        info!(
            callsign = %self.config.callsign,
            kiss_addr = %self.config.kiss_addr,
            gateway_eid = %self.config.gateway_peer_eid,
            initial_disabled,
            "AprsKissCla registered with BPA"
        );
    }

    async fn on_unregister(&self) {
        let inner = self.inner.write().await.take();
        if let Some(inner) = inner {
            Self::shutdown_inner(inner).await;
            info!("AprsKissCla unregistered from BPA");
        }
    }

    async fn forward(
        &self,
        _queue: Option<u32>,
        cla_addr: &ClaAddress,
        bundle_id: &Id,
        total_len: u64,
        stream: &mut (dyn Receiver<Segment> + '_),
    ) -> ClaResult<ForwardBundleResult> {
        if cla_addr != &self.gateway_cla_address() {
            debug!(?cla_addr, "Forward targets unknown CLA address; ignoring");
            return Ok(ForwardBundleResult::NoNeighbour);
        }

        if total_len > MAX_FORWARD_BUNDLE_LEN {
            return Err(AprsClaError::BundleTooLarge {
                len: total_len,
                max: MAX_FORWARD_BUNDLE_LEN,
            }
            .into());
        }

        let bundle_bytes = buffer_stream(stream, total_len)
            .await
            .map_err(AprsClaError::Buffer)?;

        let (addressee, text) = extract_outbound_aprs_chat(&bundle_bytes)?;

        let cmd_tx = self.cmd_tx().await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::Forward {
                bundle_id: bundle_id.clone(),
                addressee,
                text,
                reply: reply_tx,
            })
            .await
            .map_err(|_| AprsClaError::DriverClosed)?;

        // Strictly non-blocking w.r.t. RF retries: only awaits driver queue admission.
        match tokio::time::timeout(CONTROL_CMD_TIMEOUT, reply_rx).await {
            Ok(Ok(res)) => Ok(res?),
            Ok(Err(_)) => Err(AprsClaError::DriverClosed.into()),
            Err(_) => Err(AprsClaError::Timeout.into()),
        }
    }
}
