//! Asynchronous KISS TCP / AX.25 / APRS driver actor.
//!
//! Manages:
//! - KISS TCP connection lifecycle with `dtnpm_core::backoff::ExponentialBackoff` + jitter (ADR 0026).
//! - Immediate silence, socket teardown, and pending TX/retry cancellation on `Pause`/`Disable`/`Abort`.
//! - Pre-policy RX guards in strict order: Anti-Echo -> `ack`/`rej` filtering -> bounded `(src, dst, msgno, hash)` dedup.
//! - Pre-bundle `package dtn.aprs.ingress` Rego evaluation and unsigned BPv7 bundle synthesis with
//!   optional Hop Count (Block 10), Spray-and-Wait (Block 194 + 200), or APRS Trajectory (Block 200).
//! - Shared `dtnpm_core::pacing::LeakyBucket` + per-minute RF frame cap and non-blocking `{msgno}` retry scheduler.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use dtnpm_core::backoff::{BackoffConfig, ExponentialBackoff};
use dtnpm_core::bounded::BoundedVecDeque;
use dtnpm_core::pacing::LeakyBucket;
use hardy_bpa::cla::{Acceptance, ClaAddress, ForwardBundleResult, Sink, TransferOutcome};
use hardy_bpv7::builder::Builder;
use hardy_bpv7::bundle::Id;
use hardy_bpv7::creation_timestamp::CreationTimestamp;
use hardy_bpv7::eid::{Eid, NodeId};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::aprs::{AprsMessage, encode_aprs_ack, encode_aprs_message, parse_aprs_message};
use crate::ax25::{Ax25Address, Ax25UiFrame, callsign_to_dtn_node, normalize_aprs_addressee};
use crate::config::Config;
use crate::error::{AprsClaError, Result};
use crate::kiss::{CMD_DATA, KissFrame, KissStreamDecoder, MAX_KISS_FRAME_LEN, encode_data_frame};
use crate::policy::{
    AntiAmplificationCaps, AprsIngressInput, AprsIngressPolicy, BundleKind, DigipeaterInput,
    IngressDecision, IngressRouting, PacketInput, PacketKind, StationInput,
};
use crate::senml::{
    AprsTelemetry, AprsWeather, TelemetryMetaCache, encode_resolved_telemetry_senml,
    encode_weather_senml, parse_aprs_telemetry, parse_aprs_telemetry_meta, parse_aprs_weather,
    resolve_telemetry,
};
use crate::transport::{KissBoxStream, KissTransport};

/// Maximum queued inbound-triggered APRS ACK replies (ADR 0002 §5 anti-flood bound).
const MAX_PENDING_ACKS: usize = 32;

/// Read buffer size for KISS TCP stream chunks.
const KISS_READ_BUF_LEN: usize = 1024;

/// Bounded timeout for KISS TCP write/flush/shutdown operations so a stalled TNC
/// cannot block the driver actor loop or shutdown sequence.
const KISS_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Adds `dur` to `base` without panicking on platform `Instant` overflow.
#[inline]
fn add_duration_saturating(base: Instant, dur: Duration) -> Instant {
    base.checked_add(dur).unwrap_or(base)
}

/// Runtime lifecycle state of [`crate::AprsKissCla`] (ADR 0026).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClaLifecycleState {
    /// Not connected to the KISS TNC (or idle after `abort`/`disconnect`).
    #[default]
    Disconnected,
    /// Dialing or waiting on exponential backoff to connect to the KISS TNC.
    Connecting,
    /// Connected to the KISS TNC with the virtual gateway peer registered in Hardy BPA.
    Connected,
    /// Runtime-paused (`PAUSED_BY_USER`): socket closed, TX/RX silenced, retries cancelled.
    Paused,
    /// Administratively disabled (`DISABLED`): dormant, zero sockets, zero RF activity.
    Disabled,
    /// Permanently closed / unregistered from Hardy BPA.
    Closed,
}

/// Point-in-time telemetry snapshot published by [`Driver`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriverSnapshot {
    pub state: ClaLifecycleState,
    pub connected: bool,
    pub paused: bool,
    pub disabled: bool,
    pub gateway_peer_registered: bool,
    pub pending_tx_count: usize,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub rx_accepted_bundles: u64,
    pub rx_senml_bundles: u64,
    pub rx_rejected_frames: u64,
    pub rx_dedup_dropped: u64,
    pub rx_echo_dropped: u64,
    pub telemetry_meta_stations: usize,
    pub tx_acks_sent: u64,
    pub rx_acks_received: u64,
    pub rx_rejs_received: u64,
    pub reconnect_attempts: u32,
}

/// Commands delivered from [`crate::AprsKissCla`] to [`Driver`] over a bounded channel.
pub(crate) enum DriverCommand {
    Forward {
        bundle_id: Id,
        addressee: String,
        text: String,
        reply: oneshot::Sender<Result<ForwardBundleResult>>,
    },
    Pause {
        reply: oneshot::Sender<Result<()>>,
    },
    Resume {
        reply: oneshot::Sender<Result<()>>,
    },
    Disable {
        reply: oneshot::Sender<Result<()>>,
    },
    Enable {
        reply: oneshot::Sender<Result<()>>,
    },
    Abort {
        reply: oneshot::Sender<Result<()>>,
    },
    Disconnect {
        reply: oneshot::Sender<Result<()>>,
    },
    Connect {
        reply: oneshot::Sender<Result<()>>,
    },
    DialFinished {
        generation: u64,
        result: Result<KissBoxStream>,
    },
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DedupKey {
    kind: PacketKind,
    src: String,
    dst: String,
    msgno: Option<String>,
    hash: [u8; 32],
}

/// Bounded TTL deduplication cache keyed by `(src, dst, msgno, sha256(text))` (ADR 0002 §6).
struct DedupCache {
    ttl: Duration,
    max_entries: usize,
    entries: HashMap<DedupKey, Instant>,
    order: VecDeque<(Instant, DedupKey)>,
}

impl DedupCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        while let Some((ts, _)) = self.order.front() {
            if now.duration_since(*ts) >= self.ttl {
                if let Some((evicted_ts, evicted_key)) = self.order.pop_front()
                    && self.entries.get(&evicted_key) == Some(&evicted_ts)
                {
                    self.entries.remove(&evicted_key);
                }
            } else {
                break;
            }
        }
    }

    /// Returns `true` if `key` is a non-expired duplicate; otherwise inserts it and returns `false`.
    fn check_and_insert(&mut self, key: DedupKey, now: Instant) -> bool {
        self.prune_expired(now);
        if let Some(&seen_at) = self.entries.get(&key)
            && now.duration_since(seen_at) < self.ttl
        {
            return true;
        }
        while self.entries.len() >= self.max_entries {
            if let Some((evicted_ts, evicted_key)) = self.order.pop_front() {
                if self.entries.get(&evicted_key) == Some(&evicted_ts) {
                    self.entries.remove(&evicted_key);
                }
            } else {
                self.entries.clear();
                break;
            }
        }
        self.entries.insert(key.clone(), now);
        self.order.push_back((now, key));
        false
    }

    /// Removes `key` from the cache (used on transient BPA `Refused`/`Err` so legitimate
    /// RF retransmissions can recover instead of being poisoned by a transient failure).
    fn remove(&mut self, key: &DedupKey) {
        if self.entries.remove(key).is_some() {
            if self.order.back().is_some_and(|(_, k)| k == key) {
                let _ = self.order.pop_back();
            } else {
                self.order.retain(|(_, k)| k != key);
            }
        }
    }
}

struct ActiveKissConn {
    reader: ReadHalf<KissBoxStream>,
    writer: WriteHalf<KissBoxStream>,
    decoder: KissStreamDecoder,
}

struct InFlightDial {
    generation: u64,
    handle: tokio::task::JoinHandle<()>,
}

struct PendingOutbound {
    bundle_id: Id,
    addressee: String,
    text: String,
    msgno: String,
    next_retry_index: usize,
    next_event_at: Option<Instant>,
    awaiting_final_ack: bool,
}

struct QueuedTxFrame {
    wire_bytes: Vec<u8>,
    fire_and_forget_bundle: Option<Id>,
    pending_key: Option<(String, String)>,
}

struct QueuedAck {
    wire_bytes: Vec<u8>,
}

/// Shared non-blocking RF pacing state enforcing both the per-minute transmission cap
/// and the `dtnpm_core::pacing::LeakyBucket` byte rate without preemption bypass.
struct RfPacer {
    rf_rate_limit_per_min: u32,
    leaky_bucket: LeakyBucket,
    /// Pending readiness reservation `(ready_at, reserved_byte_len)`.
    bucket_ready: Option<(Instant, usize)>,
    rf_window: BoundedVecDeque<Instant>,
}

impl RfPacer {
    fn new(
        rf_rate_limit_per_min: u32,
        rate_bytes_per_sec: u64,
        burst_capacity_bytes: usize,
    ) -> Self {
        Self {
            rf_rate_limit_per_min,
            leaky_bucket: LeakyBucket::new(rate_bytes_per_sec, burst_capacity_bytes),
            bucket_ready: None,
            rf_window: BoundedVecDeque::new(rf_rate_limit_per_min as usize),
        }
    }

    fn clear_reservation(&mut self) {
        self.bucket_ready = None;
    }

    fn record_tx(&mut self, at: Instant) {
        let _ = self.rf_window.push_back_evicting_oldest(at);
    }

    /// Checks per-minute frame cap and shared [`LeakyBucket`]; consumes tokens immediately when ready,
    /// or returns `Some(wake_instant)` without blocking the driver event loop.
    async fn check_and_consume(&mut self, now: Instant, frame_len: usize) -> Option<Instant> {
        let minute = Duration::from_secs(60);
        while let Some(&oldest) = self.rf_window.iter().next() {
            if now.duration_since(oldest) >= minute {
                let _ = self.rf_window.pop_front();
            } else {
                break;
            }
        }
        if self.rf_window.len() >= self.rf_rate_limit_per_min as usize
            && let Some(&oldest) = self.rf_window.iter().next()
        {
            return Some(add_duration_saturating(oldest, minute));
        }

        let rate = self.leaky_bucket.rate_bytes_per_sec();
        if rate == 0 {
            self.bucket_ready = None;
            return None;
        }

        if let Some((mut ready_at, mut reserved_len)) = self.bucket_ready {
            if frame_len > reserved_len {
                let extra_bytes = frame_len - reserved_len;
                let extra_secs_raw = extra_bytes as f64 / rate as f64;
                let extra_secs = if extra_secs_raw.is_finite() {
                    extra_secs_raw.clamp(0.001, 3600.0)
                } else {
                    1.0
                };
                ready_at = add_duration_saturating(ready_at, Duration::from_secs_f64(extra_secs));
                reserved_len = frame_len;
                self.bucket_ready = Some((ready_at, reserved_len));
            }
            if now < ready_at {
                return Some(ready_at);
            }
            self.bucket_ready = None;
            let avail = self.leaky_bucket.available_tokens().floor() as usize;
            if avail > 0 {
                self.leaky_bucket.acquire(avail.min(frame_len)).await;
            }
            return None;
        }

        let avail = self.leaky_bucket.available_tokens();
        let cost = frame_len as f64;
        if avail >= cost {
            // Immediate non-yielding deduction because avail >= cost.
            self.leaky_bucket.acquire(frame_len).await;
            None
        } else {
            let deficit = cost - avail;
            let wait_secs_raw = deficit / (rate as f64);
            let wait_secs = if wait_secs_raw.is_finite() {
                wait_secs_raw.clamp(0.001, 3600.0)
            } else {
                1.0
            };
            let ready_at = add_duration_saturating(now, Duration::from_secs_f64(wait_secs));
            self.bucket_ready = Some((ready_at, frame_len));
            Some(ready_at)
        }
    }
}

pub(crate) struct Driver {
    config: Config,
    policy: AprsIngressPolicy,
    caps: AntiAmplificationCaps,
    sink: Arc<dyn Sink>,
    transport: Arc<dyn KissTransport>,
    cmd_tx: mpsc::Sender<DriverCommand>,
    cmd_rx: mpsc::Receiver<DriverCommand>,
    telemetry_tx: watch::Sender<DriverSnapshot>,

    local_callsign_addr: Ax25Address,
    local_callsign_norm: String,
    tocall_addr: Ax25Address,
    tx_path_addrs: Vec<Ax25Address>,
    local_callsigns_norm: Vec<String>,
    gateway_peer_node_id: NodeId,
    gateway_cla_addr: ClaAddress,

    paused: bool,
    disabled: bool,
    closed: bool,
    gateway_peer_registered: bool,
    conn: Option<ActiveKissConn>,
    dial_generation: u64,
    in_flight_dial: Option<InFlightDial>,
    backoff: ExponentialBackoff,
    reconnect_at: Option<Instant>,

    dedup: DedupCache,
    telemetry_meta: TelemetryMetaCache,
    rf_pacer: RfPacer,

    next_msgno_seq: u32,
    pending_tx: HashMap<(String, String), PendingOutbound>,
    tx_queue: BoundedVecDeque<QueuedTxFrame>,
    ack_queue: BoundedVecDeque<QueuedAck>,

    tx_frames: u64,
    rx_frames: u64,
    rx_accepted_bundles: u64,
    rx_senml_bundles: u64,
    rx_rejected_frames: u64,
    rx_dedup_dropped: u64,
    rx_echo_dropped: u64,
    tx_acks_sent: u64,
    rx_acks_received: u64,
    rx_rejs_received: u64,
    reconnect_attempts: u32,
}

impl Driver {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: Config,
        policy: AprsIngressPolicy,
        sink: Arc<dyn Sink>,
        transport: Arc<dyn KissTransport>,
        cmd_tx: mpsc::Sender<DriverCommand>,
        cmd_rx: mpsc::Receiver<DriverCommand>,
        telemetry_tx: watch::Sender<DriverSnapshot>,
        initial_disabled: bool,
    ) -> Result<Self> {
        let local_callsign_addr = Ax25Address::parse(&config.callsign)?;
        let local_callsign_norm = local_callsign_addr.format_normalized();
        let tocall_addr = Ax25Address::parse(&config.tocall)?;
        let mut tx_path_addrs = Vec::with_capacity(config.tx_path.len());
        for hop in &config.tx_path {
            tx_path_addrs.push(Ax25Address::parse(hop)?);
        }
        let mut local_callsigns_norm = Vec::with_capacity(config.local_callsigns.len());
        for lc in &config.local_callsigns {
            local_callsigns_norm.push(normalize_aprs_addressee(lc)?);
        }
        let gateway_peer_node_id = config.gateway_peer_node_id()?;
        let gateway_cla_addr = config.gateway_cla_address();
        let caps = AntiAmplificationCaps::from_config(&config);
        let backoff = ExponentialBackoff::new(BackoffConfig::with_bounds(
            Duration::from_millis(config.reconnect_initial_ms),
            Duration::from_millis(config.reconnect_max_ms),
            config.max_retries,
        ));
        let dedup = DedupCache::new(
            Duration::from_secs(config.dedup_ttl_secs),
            config.dedup_max_entries,
        );
        let telemetry_meta = TelemetryMetaCache::new(
            Duration::from_secs(config.telemetry_meta_ttl_secs),
            config.telemetry_meta_max_stations,
        );
        let rf_pacer = RfPacer::new(
            config.rf_rate_limit_per_min,
            config.rate_limit_bytes_per_sec,
            config.burst_capacity_bytes,
        );

        let max_tx_queue = config.max_pending_tx.saturating_mul(2).saturating_add(16);

        let reconnect_at = if initial_disabled {
            None
        } else {
            Some(Instant::now())
        };

        Ok(Self {
            config,
            policy,
            caps,
            sink,
            transport,
            cmd_tx,
            cmd_rx,
            telemetry_tx,
            local_callsign_addr,
            local_callsign_norm,
            tocall_addr,
            tx_path_addrs,
            local_callsigns_norm,
            gateway_peer_node_id,
            gateway_cla_addr,
            paused: false,
            disabled: initial_disabled,
            closed: false,
            gateway_peer_registered: false,
            conn: None,
            dial_generation: 1,
            in_flight_dial: None,
            backoff,
            reconnect_at,
            dedup,
            telemetry_meta,
            rf_pacer,
            next_msgno_seq: 1,
            pending_tx: HashMap::new(),
            tx_queue: BoundedVecDeque::new(max_tx_queue),
            ack_queue: BoundedVecDeque::new(MAX_PENDING_ACKS),
            tx_frames: 0,
            rx_frames: 0,
            rx_accepted_bundles: 0,
            rx_senml_bundles: 0,
            rx_rejected_frames: 0,
            rx_dedup_dropped: 0,
            rx_echo_dropped: 0,
            tx_acks_sent: 0,
            rx_acks_received: 0,
            rx_rejs_received: 0,
            reconnect_attempts: 0,
        })
    }

    pub(crate) async fn run(mut self) {
        self.publish_snapshot();
        let mut read_buf = [0u8; KISS_READ_BUF_LEN];

        loop {
            if !self.is_silenced()
                && self.conn.is_none()
                && self.in_flight_dial.is_none()
                && let Some(target) = self.reconnect_at
                && Instant::now() >= target
            {
                self.reconnect_at = None;
                self.start_background_dial();
            }

            let next_tx_wake = if self.conn.is_some() && !self.is_silenced() {
                self.service_outbound_and_retries().await
            } else {
                None
            };

            let next_reconnect_wake =
                if !self.is_silenced() && self.conn.is_none() && self.in_flight_dial.is_none() {
                    self.reconnect_at
                } else {
                    None
                };

            let next_wake = match (next_tx_wake, next_reconnect_wake) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };

            let has_conn = self.conn.is_some();

            tokio::select! {
                biased;

                cmd = self.cmd_rx.recv() => {
                    let Some(cmd) = cmd else { break };
                    if !self.handle_command(cmd).await {
                        break;
                    }
                }

                read_res = async {
                    if let Some(ref mut active) = self.conn {
                        active.reader.read(&mut read_buf).await
                    } else {
                        std::future::pending().await
                    }
                }, if has_conn => {
                    match read_res {
                        Ok(0) => {
                            warn!(addr = %self.config.kiss_addr, "KISS TCP connection closed by TNC");
                            self.handle_unexpected_disconnect().await;
                        }
                        Ok(n) => {
                            let frames = if let Some(ref mut active) = self.conn {
                                active.decoder.push_bytes(&read_buf[..n])
                            } else {
                                Vec::new()
                            };
                            for frame in frames {
                                self.handle_rx_frame(frame).await;
                            }
                            self.publish_snapshot();
                        }
                        Err(e) => {
                            warn!(addr = %self.config.kiss_addr, "KISS TCP read error: {e}");
                            self.handle_unexpected_disconnect().await;
                        }
                    }
                }

                _ = async {
                    if let Some(deadline) = next_wake {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if next_wake.is_some() => {}
            }
        }

        self.closed = true;
        self.teardown_connection_and_queues(true).await;
        self.publish_snapshot();
    }

    fn is_silenced(&self) -> bool {
        self.paused || self.disabled
    }

    fn current_state(&self) -> ClaLifecycleState {
        if self.closed {
            ClaLifecycleState::Closed
        } else if self.disabled {
            ClaLifecycleState::Disabled
        } else if self.paused {
            ClaLifecycleState::Paused
        } else if self.conn.is_some() {
            ClaLifecycleState::Connected
        } else if self.in_flight_dial.is_some() || self.reconnect_at.is_some() {
            ClaLifecycleState::Connecting
        } else {
            ClaLifecycleState::Disconnected
        }
    }

    fn publish_snapshot(&self) {
        let _ = self.telemetry_tx.send(DriverSnapshot {
            state: self.current_state(),
            connected: self.conn.is_some(),
            paused: self.paused,
            disabled: self.disabled,
            gateway_peer_registered: self.gateway_peer_registered,
            pending_tx_count: self.pending_tx.len(),
            tx_frames: self.tx_frames,
            rx_frames: self.rx_frames,
            rx_accepted_bundles: self.rx_accepted_bundles,
            rx_senml_bundles: self.rx_senml_bundles,
            rx_rejected_frames: self.rx_rejected_frames,
            rx_dedup_dropped: self.rx_dedup_dropped,
            rx_echo_dropped: self.rx_echo_dropped,
            telemetry_meta_stations: self.telemetry_meta.len(),
            tx_acks_sent: self.tx_acks_sent,
            rx_acks_received: self.rx_acks_received,
            rx_rejs_received: self.rx_rejs_received,
            reconnect_attempts: self.reconnect_attempts,
        });
    }

    fn cancel_in_flight_dial(&mut self) {
        self.dial_generation = self.dial_generation.wrapping_add(1);
        if let Some(dial) = self.in_flight_dial.take() {
            dial.handle.abort();
        }
    }

    fn start_background_dial(&mut self) {
        self.cancel_in_flight_dial();
        let generation = self.dial_generation;
        let transport = Arc::clone(&self.transport);
        let addr = self.config.kiss_addr.clone();
        let cmd_tx = self.cmd_tx.clone();

        debug!(addr = %addr, generation, "Connecting to KISS TCP TNC");
        let handle = tokio::spawn(async move {
            let result = transport.connect(&addr).await;
            let _ = cmd_tx
                .send(DriverCommand::DialFinished { generation, result })
                .await;
        });

        self.in_flight_dial = Some(InFlightDial { generation, handle });
        self.publish_snapshot();
    }

    async fn register_gateway_peer(&mut self) {
        if self.gateway_peer_registered || self.is_silenced() {
            return;
        }
        match self
            .sink
            .add_peer(
                self.gateway_cla_addr.clone(),
                std::slice::from_ref(&self.gateway_peer_node_id),
            )
            .await
        {
            Ok(_) => {
                self.gateway_peer_registered = true;
                info!(
                    gateway_eid = %self.gateway_peer_node_id,
                    aliases = ?self.config.effective_aliases(),
                    "Registered virtual APRS gateway peer in Hardy BPA"
                );
            }
            Err(e) => {
                warn!(
                    gateway_eid = %self.gateway_peer_node_id,
                    "Failed to register virtual APRS gateway peer: {e}"
                );
            }
        }
    }

    async fn withdraw_gateway_peer(&mut self) {
        if !self.gateway_peer_registered {
            return;
        }
        if let Err(e) = self.sink.remove_peer(&self.gateway_cla_addr).await {
            warn!(
                gateway_eid = %self.gateway_peer_node_id,
                "Failed to remove virtual APRS gateway peer: {e}"
            );
        }
        self.gateway_peer_registered = false;
    }

    async fn fail_all_pending_tx(&mut self) {
        let drained: Vec<PendingOutbound> = self.pending_tx.drain().map(|(_, v)| v).collect();
        for item in drained {
            let _ = self
                .sink
                .transfer_outcome(&item.bundle_id, TransferOutcome::Failed)
                .await;
        }
        let queued: Vec<QueuedTxFrame> = self.tx_queue.drain(..).collect();
        for frame in queued {
            if let Some(bundle_id) = frame.fire_and_forget_bundle {
                let _ = self
                    .sink
                    .transfer_outcome(&bundle_id, TransferOutcome::Failed)
                    .await;
            }
        }
        self.ack_queue.clear();
        self.rf_pacer.clear_reservation();
    }

    async fn teardown_connection_and_queues(&mut self, reset_backoff: bool) {
        self.cancel_in_flight_dial();
        self.reconnect_at = None;
        if let Some(mut active) = self.conn.take() {
            let _ = tokio::time::timeout(KISS_WRITE_TIMEOUT, active.writer.shutdown()).await;
        }
        self.fail_all_pending_tx().await;
        self.withdraw_gateway_peer().await;
        if reset_backoff {
            self.backoff.reset();
        }
    }

    async fn handle_unexpected_disconnect(&mut self) {
        if let Some(mut active) = self.conn.take() {
            let _ = tokio::time::timeout(KISS_WRITE_TIMEOUT, active.writer.shutdown()).await;
        }
        self.fail_all_pending_tx().await;
        self.withdraw_gateway_peer().await;

        if !self.is_silenced() {
            self.schedule_reconnect_with_backoff();
        }
        self.publish_snapshot();
    }

    fn schedule_reconnect_with_backoff(&mut self) {
        self.reconnect_attempts = self.reconnect_attempts.saturating_add(1);
        match self.backoff.next_delay() {
            Some(delay) => {
                debug!(
                    addr = %self.config.kiss_addr,
                    delay_ms = delay.as_millis(),
                    attempts = self.backoff.attempts(),
                    "Scheduling KISS TCP reconnect with exponential backoff"
                );
                self.reconnect_at = Some(add_duration_saturating(Instant::now(), delay));
            }
            None => {
                warn!(
                    addr = %self.config.kiss_addr,
                    max_retries = ?self.config.max_retries,
                    "KISS TCP reconnect max_retries reached; stopping retries"
                );
                self.reconnect_at = None;
            }
        }
    }

    async fn handle_command(&mut self, cmd: DriverCommand) -> bool {
        match cmd {
            DriverCommand::Forward {
                bundle_id,
                addressee,
                text,
                reply,
            } => {
                let res = self.enqueue_outbound(bundle_id, addressee, text);
                self.publish_snapshot();
                let _ = reply.send(res);
            }
            DriverCommand::Pause { reply } => {
                self.paused = true;
                self.teardown_connection_and_queues(true).await;
                self.publish_snapshot();
                let _ = reply.send(Ok(()));
            }
            DriverCommand::Resume { reply } => {
                self.paused = false;
                self.backoff.reset();
                if !self.disabled && self.conn.is_none() && self.in_flight_dial.is_none() {
                    self.reconnect_at = Some(Instant::now());
                }
                self.publish_snapshot();
                let _ = reply.send(Ok(()));
            }
            DriverCommand::Disable { reply } => {
                self.disabled = true;
                self.teardown_connection_and_queues(true).await;
                self.publish_snapshot();
                let _ = reply.send(Ok(()));
            }
            DriverCommand::Enable { reply } => {
                self.disabled = false;
                self.backoff.reset();
                if !self.paused && self.conn.is_none() && self.in_flight_dial.is_none() {
                    self.reconnect_at = Some(Instant::now());
                }
                self.publish_snapshot();
                let _ = reply.send(Ok(()));
            }
            DriverCommand::Abort { reply } => {
                self.teardown_connection_and_queues(true).await;
                self.publish_snapshot();
                let _ = reply.send(Ok(()));
            }
            DriverCommand::Disconnect { reply } => {
                self.teardown_connection_and_queues(true).await;
                self.publish_snapshot();
                let _ = reply.send(Ok(()));
            }
            DriverCommand::Connect { reply } => {
                if self.is_silenced() {
                    let _ = reply.send(Err(AprsClaError::PausedOrDisabled));
                    return true;
                }
                self.backoff.reset();
                if self.conn.is_none() && self.in_flight_dial.is_none() {
                    self.reconnect_at = Some(Instant::now());
                }
                self.publish_snapshot();
                let _ = reply.send(Ok(()));
            }
            DriverCommand::DialFinished { generation, result } => {
                if self
                    .in_flight_dial
                    .as_ref()
                    .is_some_and(|d| d.generation == generation)
                {
                    self.in_flight_dial = None;
                }
                if generation != self.dial_generation || self.is_silenced() {
                    return true;
                }
                match result {
                    Ok(stream) => {
                        let (reader, writer) = tokio::io::split(stream);
                        self.conn = Some(ActiveKissConn {
                            reader,
                            writer,
                            decoder: KissStreamDecoder::new(MAX_KISS_FRAME_LEN),
                        });
                        self.backoff.reset();
                        self.reconnect_at = None;
                        self.register_gateway_peer().await;
                        info!(addr = %self.config.kiss_addr, "Connected to KISS TCP TNC");
                        self.publish_snapshot();
                    }
                    Err(e) => {
                        warn!(addr = %self.config.kiss_addr, "KISS TCP dial failed: {e}");
                        self.schedule_reconnect_with_backoff();
                        self.publish_snapshot();
                    }
                }
            }
            DriverCommand::Shutdown => {
                return false;
            }
        }
        true
    }

    fn allocate_msgno(&mut self, addressee: &str) -> String {
        let max_probe = self.config.max_pending_tx.saturating_add(2);
        for _ in 0..max_probe {
            let seq = self.next_msgno_seq;
            self.next_msgno_seq = if seq >= 99_999 { 1 } else { seq + 1 };
            let candidate = seq.to_string();
            if !self
                .pending_tx
                .contains_key(&(addressee.to_string(), candidate.clone()))
            {
                return candidate;
            }
        }
        let seq = self.next_msgno_seq;
        self.next_msgno_seq = if seq >= 99_999 { 1 } else { seq + 1 };
        seq.to_string()
    }

    fn encode_kiss_ui(&self, info: Vec<u8>) -> Result<Vec<u8>> {
        let ax25 = Ax25UiFrame {
            destination: self.tocall_addr.clone(),
            source: self.local_callsign_addr.clone(),
            digipeaters: self.tx_path_addrs.clone(),
            info,
        };
        let raw_ax25 = ax25.encode()?;
        encode_data_frame(self.config.kiss_port, &raw_ax25)
    }

    fn build_kiss_aprs_message(
        &self,
        addressee: &str,
        text: &str,
        msgno: Option<&str>,
    ) -> Result<Vec<u8>> {
        let info = encode_aprs_message(addressee, text, msgno)?;
        self.encode_kiss_ui(info)
    }

    fn build_kiss_aprs_ack(&self, addressee: &str, msgno: &str) -> Result<Vec<u8>> {
        let info = encode_aprs_ack(addressee, msgno)?;
        self.encode_kiss_ui(info)
    }

    fn max_tx_queue(&self) -> usize {
        self.tx_queue.capacity()
    }

    fn remove_pending_key_from_tx_queue(&mut self, key: &(String, String)) {
        let mut kept = BoundedVecDeque::new(self.tx_queue.capacity());
        for frame in self.tx_queue.drain(..) {
            if frame.pending_key.as_ref() != Some(key) {
                let _ = kept.push_back_or_drop(frame);
            }
        }
        self.tx_queue = kept;
    }

    fn enqueue_outbound(
        &mut self,
        bundle_id: Id,
        addressee: String,
        text: String,
    ) -> Result<ForwardBundleResult> {
        if self.is_silenced() || self.conn.is_none() {
            return Ok(ForwardBundleResult::NoNeighbour);
        }

        if self.tx_queue.len() >= self.max_tx_queue() {
            warn!("APRS outbound TX queue full; returning NoNeighbour");
            return Ok(ForwardBundleResult::NoNeighbour);
        }

        if self.config.tx_retry_delays_secs.is_empty() {
            let msgno = self.allocate_msgno(&addressee);
            let wire_bytes = self.build_kiss_aprs_message(&addressee, &text, Some(&msgno))?;
            if !self.tx_queue.push_back_or_drop(QueuedTxFrame {
                wire_bytes,
                fire_and_forget_bundle: Some(bundle_id),
                pending_key: None,
            }) {
                return Ok(ForwardBundleResult::NoNeighbour);
            }
            return Ok(ForwardBundleResult::Accepted);
        }

        if self.pending_tx.len() >= self.config.max_pending_tx {
            warn!(
                max_pending_tx = self.config.max_pending_tx,
                "APRS pending_tx capacity reached; returning NoNeighbour"
            );
            return Ok(ForwardBundleResult::NoNeighbour);
        }

        let msgno = self.allocate_msgno(&addressee);
        let wire_bytes = self.build_kiss_aprs_message(&addressee, &text, Some(&msgno))?;
        let key = (addressee.clone(), msgno.clone());

        if !self.tx_queue.push_back_or_drop(QueuedTxFrame {
            wire_bytes,
            fire_and_forget_bundle: None,
            pending_key: Some(key.clone()),
        }) {
            return Ok(ForwardBundleResult::NoNeighbour);
        }
        // Retry timer is armed once the initial KISS write succeeds (prevents premature
        // retries while queued behind RF pacing).
        self.pending_tx.insert(
            key,
            PendingOutbound {
                bundle_id,
                addressee,
                text,
                msgno,
                next_retry_index: 0,
                next_event_at: None,
                awaiting_final_ack: false,
            },
        );
        Ok(ForwardBundleResult::Accepted)
    }

    async fn service_outbound_and_retries(&mut self) -> Option<Instant> {
        let now = Instant::now();
        self.process_pending_retries(now).await;
        let rate_wake = self.flush_outbound_queues().await?;
        self.publish_snapshot();

        let retry_wake = self
            .pending_tx
            .values()
            .filter_map(|p| p.next_event_at)
            .min();
        match (rate_wake, retry_wake) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Advances due retry timers, schedules bounded outbound retries, and expires
    /// unacknowledged messages once their final ACK wait elapses.
    async fn process_pending_retries(&mut self, now: Instant) {
        let due_keys: Vec<(String, String)> = self
            .pending_tx
            .iter()
            .filter(|(_, entry)| entry.next_event_at.is_some_and(|t| t <= now))
            .map(|(k, _)| k.clone())
            .collect();

        let mut expired_bundles = Vec::new();
        for key in due_keys {
            let awaiting_final = match self.pending_tx.get(&key) {
                Some(entry) => entry.awaiting_final_ack,
                None => continue,
            };
            if awaiting_final {
                if let Some(removed) = self.pending_tx.remove(&key) {
                    self.remove_pending_key_from_tx_queue(&key);
                    warn!(
                        addressee = %removed.addressee,
                        msgno = %removed.msgno,
                        "APRS outbound message exhausted retries without ACK"
                    );
                    expired_bundles.push(removed.bundle_id);
                }
                continue;
            }

            // Skip pushing a duplicate retry if a frame for this key is already queued.
            if self
                .tx_queue
                .iter()
                .any(|f| f.pending_key.as_ref() == Some(&key))
            {
                if let Some(entry) = self.pending_tx.get_mut(&key) {
                    entry.next_event_at = None;
                }
                continue;
            }

            // Enforce bounded TX queue capacity before queuing a retry.
            if self.tx_queue.len() >= self.max_tx_queue() {
                if let Some(entry) = self.pending_tx.get_mut(&key) {
                    entry.next_event_at =
                        Some(add_duration_saturating(now, Duration::from_millis(200)));
                }
                continue;
            }

            let Some((addressee, text, msgno, delay_idx)) = self.pending_tx.get(&key).map(|e| {
                (
                    e.addressee.clone(),
                    e.text.clone(),
                    e.msgno.clone(),
                    e.next_retry_index,
                )
            }) else {
                continue;
            };

            match self.build_kiss_aprs_message(&addressee, &text, Some(&msgno)) {
                Ok(wire_bytes) => {
                    debug!(
                        addressee = %addressee,
                        msgno = %msgno,
                        retry = delay_idx + 1,
                        "Scheduling APRS outbound retry"
                    );
                    let _ = self.tx_queue.push_back_or_drop(QueuedTxFrame {
                        wire_bytes,
                        fire_and_forget_bundle: None,
                        pending_key: Some(key.clone()),
                    });
                    if let Some(entry) = self.pending_tx.get_mut(&key) {
                        entry.next_retry_index = delay_idx.saturating_add(1);
                        if entry.next_retry_index >= self.config.tx_retry_delays_secs.len() {
                            entry.awaiting_final_ack = true;
                        }
                        // Armed once the retry frame is actually written to KISS TCP.
                        entry.next_event_at = None;
                    }
                }
                Err(e) => {
                    warn!("Failed to encode APRS retry frame: {e}");
                    if let Some(removed) = self.pending_tx.remove(&key) {
                        expired_bundles.push(removed.bundle_id);
                    }
                }
            }
        }

        for bundle_id in expired_bundles {
            let _ = self
                .sink
                .transfer_outcome(&bundle_id, TransferOutcome::Failed)
                .await;
        }
    }

    /// Transmits queued outbound chat frames and inbound-triggered ACKs respecting RF pacing
    /// and bounded write timeouts. Returns `None` if the KISS TCP link disconnected.
    async fn flush_outbound_queues(&mut self) -> Option<Option<Instant>> {
        let mut rate_wake: Option<Instant> = None;
        while !self.tx_queue.is_empty() || !self.ack_queue.is_empty() {
            // Defensively drop any stale queued retry whose pending entry was ACKed/REJed.
            while let Some(front) = self.tx_queue.iter().next() {
                if let Some(ref key) = front.pending_key
                    && !self.pending_tx.contains_key(key)
                {
                    let _ = self.tx_queue.pop_front();
                    continue;
                }
                break;
            }

            let now = Instant::now();
            let next_len = if let Some(front) = self.tx_queue.iter().next() {
                front.wire_bytes.len()
            } else if let Some(front) = self.ack_queue.iter().next() {
                front.wire_bytes.len()
            } else {
                break;
            };

            if let Some(wait_until) = self.rf_pacer.check_and_consume(now, next_len).await {
                rate_wake = Some(wait_until);
                break;
            }

            // Prioritize outbound DTN chat over inbound ACK replies (ADR 0002 §5).
            let (wire_bytes, is_ack, fire_and_forget_bundle, pending_key) =
                if let Some(frame) = self.tx_queue.pop_front() {
                    (
                        frame.wire_bytes,
                        false,
                        frame.fire_and_forget_bundle,
                        frame.pending_key,
                    )
                } else if let Some(ack) = self.ack_queue.pop_front() {
                    (ack.wire_bytes, true, None, None)
                } else {
                    break;
                };

            let write_result = if let Some(ref mut active) = self.conn {
                match tokio::time::timeout(KISS_WRITE_TIMEOUT, async {
                    active.writer.write_all(&wire_bytes).await?;
                    active.writer.flush().await
                })
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "KISS TCP write timed out",
                    )),
                }
            } else {
                break;
            };

            match write_result {
                Ok(()) => {
                    let tx_now = Instant::now();
                    self.rf_pacer.record_tx(tx_now);
                    self.tx_frames = self.tx_frames.saturating_add(1);
                    if is_ack {
                        self.tx_acks_sent = self.tx_acks_sent.saturating_add(1);
                    }
                    if let Some(bundle_id) = fire_and_forget_bundle {
                        let _ = self
                            .sink
                            .transfer_outcome(&bundle_id, TransferOutcome::Completed)
                            .await;
                    }
                    if let Some(key) = pending_key
                        && let Some(entry) = self.pending_tx.get_mut(&key)
                    {
                        let delay_secs = if entry.awaiting_final_ack {
                            self.config
                                .tx_retry_delays_secs
                                .last()
                                .copied()
                                .unwrap_or(15)
                        } else {
                            self.config
                                .tx_retry_delays_secs
                                .get(entry.next_retry_index)
                                .copied()
                                .or_else(|| self.config.tx_retry_delays_secs.last().copied())
                                .unwrap_or(15)
                        };
                        entry.next_event_at = Some(add_duration_saturating(
                            tx_now,
                            Duration::from_secs(delay_secs),
                        ));
                    }
                }
                Err(e) => {
                    warn!(addr = %self.config.kiss_addr, "KISS TCP write failed: {e}");
                    if let Some(bundle_id) = fire_and_forget_bundle {
                        let _ = self
                            .sink
                            .transfer_outcome(&bundle_id, TransferOutcome::Failed)
                            .await;
                    }
                    self.handle_unexpected_disconnect().await;
                    return None;
                }
            }
        }
        Some(rate_wake)
    }

    async fn handle_rx_frame(&mut self, frame: KissFrame) {
        if self.is_silenced() {
            return;
        }
        if frame.command != CMD_DATA || frame.port != self.config.kiss_port {
            debug!(
                port = frame.port,
                command = frame.command,
                "Ignoring non-data or mismatched-port KISS frame"
            );
            return;
        }

        let ax25 = match Ax25UiFrame::decode(&frame.payload) {
            Ok(f) => f,
            Err(e) => {
                debug!("Discarding invalid AX.25 UI frame: {e}");
                self.rx_rejected_frames = self.rx_rejected_frames.saturating_add(1);
                return;
            }
        };
        self.rx_frames = self.rx_frames.saturating_add(1);

        let src_norm = ax25.source.format_normalized();

        // Guard 1: Anti-Echo (ADR 0002 §6)
        if src_norm == self.local_callsign_norm {
            debug!(source = %src_norm, "Dropping local RF echo");
            self.rx_echo_dropped = self.rx_echo_dropped.saturating_add(1);
            return;
        }

        // Guard 1b: APRS telemetry metadata (`PARM.`/`UNIT.`/`EQNS.`/`BITS.`, ADR 0003 §2)
        // Updates bounded per-station cache keyed strictly by `ax25.source` without emitting a bundle.
        match parse_aprs_telemetry_meta(&ax25.info) {
            Ok(Some(meta_update)) => {
                if meta_update.addressee() != src_norm {
                    debug!(
                        source = %src_norm,
                        addressee = %meta_update.addressee(),
                        "APRS telemetry metadata addressee differs from AX.25 source; keying cache strictly by source"
                    );
                }
                self.telemetry_meta
                    .update(&src_norm, meta_update, Instant::now().into_std());
                debug!(
                    source = %src_norm,
                    cached_stations = self.telemetry_meta.len(),
                    "Updated APRS telemetry metadata cache"
                );
                return;
            }
            Err(e) => {
                debug!(
                    source = %src_norm,
                    "Discarding malformed APRS telemetry metadata frame: {e}"
                );
                self.rx_rejected_frames = self.rx_rejected_frames.saturating_add(1);
                return;
            }
            Ok(None) => {}
        }

        // APRS 1.01 standard message / ack / rej (`:` prefix)
        if ax25.info.first() == Some(&b':') {
            let msg = match parse_aprs_message(&ax25.info) {
                Ok(m) => m,
                Err(e) => {
                    debug!(source = %src_norm, "Ignoring malformed APRS message packet: {e}");
                    return;
                }
            };

            // Guard 2: `ack` / `rej` filtering (ADR 0002 §6) — never evaluated by Rego or injected as chat.
            match msg {
                AprsMessage::Ack { addressee, msgno } => {
                    self.handle_ack(&src_norm, &addressee, &msgno).await;
                }
                AprsMessage::Rej { addressee, msgno } => {
                    self.handle_rej(&src_norm, &addressee, &msgno).await;
                }
                AprsMessage::Text {
                    addressee,
                    text,
                    msgno,
                } => {
                    self.handle_inbound_text(&ax25, &src_norm, addressee, text, msgno)
                        .await;
                }
            }
            return;
        }

        // APRS 1.01 telemetry data (`T#seq,a1..a5,bits`, ADR 0003 §2)
        if ax25.info.starts_with(b"T#") {
            match parse_aprs_telemetry(&ax25.info) {
                Ok(telemetry) => {
                    self.handle_inbound_telemetry(&ax25, &src_norm, telemetry)
                        .await;
                }
                Err(e) => {
                    debug!(source = %src_norm, "Ignoring malformed APRS telemetry packet: {e}");
                    self.rx_rejected_frames = self.rx_rejected_frames.saturating_add(1);
                }
            }
            return;
        }

        // APRS 1.01 weather report (`_MMDDhhmm...` or `!`/`=`/`/`/`@` with `_` symbol, ADR 0003 §1)
        if matches!(ax25.info.first(), Some(b'_' | b'!' | b'=' | b'/' | b'@')) {
            match parse_aprs_weather(&ax25.info) {
                Ok(weather) => {
                    self.handle_inbound_weather(&ax25, &src_norm, weather).await;
                }
                Err(e) => {
                    debug!(source = %src_norm, "Ignoring non-weather or malformed APRS packet: {e}");
                }
            }
            return;
        }

        debug!(source = %src_norm, "Ignoring unsupported APRS packet type");
    }

    async fn handle_ack(&mut self, src_norm: &str, addressee: &str, msgno: &str) {
        self.rx_acks_received = self.rx_acks_received.saturating_add(1);
        let key = (src_norm.to_string(), msgno.to_string());
        if addressee == self.local_callsign_norm
            && let Some(done) = self.pending_tx.remove(&key)
        {
            self.remove_pending_key_from_tx_queue(&key);
            debug!(
                from = %src_norm,
                msgno = %msgno,
                "Received APRS ACK for pending outbound bundle"
            );
            let _ = self
                .sink
                .transfer_outcome(&done.bundle_id, TransferOutcome::Completed)
                .await;
        }
    }

    async fn handle_rej(&mut self, src_norm: &str, addressee: &str, msgno: &str) {
        self.rx_rejs_received = self.rx_rejs_received.saturating_add(1);
        let key = (src_norm.to_string(), msgno.to_string());
        if addressee == self.local_callsign_norm
            && let Some(rej) = self.pending_tx.remove(&key)
        {
            self.remove_pending_key_from_tx_queue(&key);
            warn!(
                from = %src_norm,
                msgno = %msgno,
                "Received APRS REJ for pending outbound bundle"
            );
            let _ = self
                .sink
                .transfer_outcome(&rej.bundle_id, TransferOutcome::Failed)
                .await;
        }
    }

    fn current_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn build_station_input(&self) -> StationInput {
        StationInput {
            callsign: self.local_callsign_norm.clone(),
            local_callsigns: self.local_callsigns_norm.clone(),
            local_eid: self.config.local_node_id.clone(),
            local_target_eid: self.config.local_target_eid.clone(),
            senml_target_eid: self.config.senml_target_eid.clone(),
        }
    }

    fn build_ingress_input(
        &self,
        ax25: &Ax25UiFrame,
        src_norm: &str,
        received_at_unix_secs: u64,
        packet: PacketInput,
        message_fields: Option<(&str, &str, Option<String>)>,
    ) -> AprsIngressInput {
        let (addressee, text, msgno) = message_fields.unwrap_or(("", "", None));
        AprsIngressInput {
            source: src_norm.to_string(),
            source_dtn_node: ax25.source.to_dtn_node_name(),
            tocall: ax25.destination.format_normalized(),
            digipeaters: ax25
                .digipeaters
                .iter()
                .map(|d| DigipeaterInput {
                    callsign: d.format_normalized(),
                    repeated: d.repeated,
                })
                .collect(),
            final_unrepeated_alias: ax25
                .final_unrepeated_alias()
                .map(Ax25Address::format_normalized),
            addressee: addressee.to_string(),
            addressee_dtn_node: (!addressee.is_empty())
                .then(|| callsign_to_dtn_node(addressee).ok())
                .flatten(),
            text: text.to_string(),
            msgno,
            local_callsign: self.local_callsign_norm.clone(),
            local_callsigns: self.local_callsigns_norm.clone(),
            local_eid: self.config.local_node_id.clone(),
            local_target_eid: self.config.local_target_eid.clone(),
            received_at_unix_secs,
            packet,
            station: self.build_station_input(),
        }
    }

    async fn handle_inbound_text(
        &mut self,
        ax25: &Ax25UiFrame,
        src_norm: &str,
        addressee: String,
        text: String,
        msgno: Option<String>,
    ) {
        // Guard 3: Bounded `(kind, src, dst, msgno, hash)` deduplication (ADR 0002 §6)
        let hash: [u8; 32] = Sha256::digest(text.as_bytes()).into();
        let dedup_key = DedupKey {
            kind: PacketKind::Message,
            src: src_norm.to_string(),
            dst: addressee.clone(),
            msgno: msgno.clone(),
            hash,
        };
        if self
            .dedup
            .check_and_insert(dedup_key.clone(), Instant::now())
        {
            debug!(
                source = %src_norm,
                addressee = %addressee,
                msgno = ?msgno,
                "Dropping duplicate APRS message"
            );
            self.rx_dedup_dropped = self.rx_dedup_dropped.saturating_add(1);
            return;
        }

        // Pre-bundle Rego ingress evaluation (`package dtn.aprs.ingress`, ADR 0002 §1-4)
        let received_at = Self::current_unix_secs();
        let input = self.build_ingress_input(
            ax25,
            src_norm,
            received_at,
            PacketInput {
                kind: PacketKind::Message,
                weather: None,
                telemetry: None,
            },
            Some((&addressee, &text, msgno.clone())),
        );
        let decision = self.policy.evaluate(&input, &self.caps);
        let ack_target = msgno.as_deref().map(|m| (src_norm, m));
        self.dispatch_ingress_decision(src_norm, dedup_key, decision, ack_target, || {
            Ok(text.into_bytes())
        })
        .await;
    }

    async fn handle_inbound_weather(
        &mut self,
        ax25: &Ax25UiFrame,
        src_norm: &str,
        weather: AprsWeather,
    ) {
        let now = Instant::now();
        let dedup_key = DedupKey {
            kind: PacketKind::Weather,
            src: src_norm.to_string(),
            dst: String::new(),
            msgno: None,
            hash: Sha256::digest(&ax25.info).into(),
        };
        if self.dedup.check_and_insert(dedup_key.clone(), now) {
            debug!(source = %src_norm, "Dropping duplicate APRS weather frame");
            self.rx_dedup_dropped = self.rx_dedup_dropped.saturating_add(1);
            return;
        }

        let received_at = Self::current_unix_secs();
        let input = self.build_ingress_input(
            ax25,
            src_norm,
            received_at,
            PacketInput {
                kind: PacketKind::Weather,
                weather: Some(weather.clone()),
                telemetry: None,
            },
            None,
        );
        let decision = self.policy.evaluate(&input, &self.caps);
        self.dispatch_ingress_decision(src_norm, dedup_key, decision, None, || {
            encode_weather_senml(src_norm, &weather, received_at)
        })
        .await;
    }

    async fn handle_inbound_telemetry(
        &mut self,
        ax25: &Ax25UiFrame,
        src_norm: &str,
        telemetry: AprsTelemetry,
    ) {
        let now = Instant::now();
        let dedup_key = DedupKey {
            kind: PacketKind::Telemetry,
            src: src_norm.to_string(),
            dst: String::new(),
            msgno: Some(telemetry.sequence.to_string()),
            hash: Sha256::digest(&ax25.info).into(),
        };
        if self.dedup.check_and_insert(dedup_key.clone(), now) {
            debug!(
                source = %src_norm,
                seq = telemetry.sequence,
                "Dropping duplicate APRS telemetry frame"
            );
            self.rx_dedup_dropped = self.rx_dedup_dropped.saturating_add(1);
            return;
        }

        let meta = self.telemetry_meta.get(src_norm, now.into_std()).cloned();
        let resolved = match resolve_telemetry(&telemetry, meta.as_ref()) {
            Ok(r) => r,
            Err(e) => {
                warn!(
                    source = %src_norm,
                    "Failed to resolve APRS telemetry reading: {e}"
                );
                self.dedup.remove(&dedup_key);
                self.rx_rejected_frames = self.rx_rejected_frames.saturating_add(1);
                return;
            }
        };

        let received_at = Self::current_unix_secs();
        let input = self.build_ingress_input(
            ax25,
            src_norm,
            received_at,
            PacketInput {
                kind: PacketKind::Telemetry,
                weather: None,
                telemetry: Some(resolved.clone()),
            },
            None,
        );
        let decision = self.policy.evaluate(&input, &self.caps);
        self.dispatch_ingress_decision(src_norm, dedup_key, decision, None, || {
            encode_resolved_telemetry_senml(src_norm, &resolved, received_at)
        })
        .await;
    }

    async fn dispatch_ingress_decision(
        &mut self,
        src_norm: &str,
        dedup_key: DedupKey,
        decision: IngressDecision,
        ack_target: Option<(&str, &str)>,
        encode_payload: impl FnOnce() -> Result<Vec<u8>>,
    ) {
        match decision {
            IngressDecision::Rejected { reason } => {
                debug!(
                    source = %src_norm,
                    reason = ?reason,
                    "APRS frame rejected by dtn.aprs.ingress policy"
                );
                self.rx_rejected_frames = self.rx_rejected_frames.saturating_add(1);
            }
            IngressDecision::Accepted {
                kind,
                source_eid,
                target_eid,
                send_ack,
                lifetime_secs,
                hop_limit,
                routing,
            } => {
                let payload = match encode_payload() {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(
                            source = %src_norm,
                            ?kind,
                            "Failed to encode APRS payload for BPv7 bundle: {e}"
                        );
                        self.rx_rejected_frames = self.rx_rejected_frames.saturating_add(1);
                        return;
                    }
                };

                let raw_bundle = match synthesize_unsigned_bundle(
                    kind,
                    &source_eid,
                    &target_eid,
                    &payload,
                    lifetime_secs,
                    hop_limit,
                    &routing,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        warn!(
                            source = %src_norm,
                            ?kind,
                            "Failed to synthesize BPv7 bundle from APRS frame: {e}"
                        );
                        self.rx_rejected_frames = self.rx_rejected_frames.saturating_add(1);
                        return;
                    }
                };

                let mut stream = Bytes::from(raw_bundle);
                match self
                    .sink
                    .dispatch(
                        Some(&self.gateway_peer_node_id),
                        Some(&self.gateway_cla_addr),
                        &mut stream,
                    )
                    .await
                {
                    Ok(Acceptance::Accepted) => {
                        self.rx_accepted_bundles = self.rx_accepted_bundles.saturating_add(1);
                        if kind == BundleKind::Senml {
                            self.rx_senml_bundles = self.rx_senml_bundles.saturating_add(1);
                        }
                        debug!(
                            source_eid = %source_eid,
                            target_eid = %target_eid,
                            ?kind,
                            "Dispatched APRS-originated unsigned BPv7 bundle to BPA"
                        );
                        // RF ACK sent strictly AFTER successful BPA dispatch for chat messages only.
                        // Broadcast sensor frames NEVER trigger RF ACKs (ADR 0003 §4).
                        if kind == BundleKind::Chat
                            && send_ack
                            && let Some((ack_dst, msgno)) = ack_target
                        {
                            self.enqueue_ack(ack_dst, msgno);
                        }
                    }
                    Ok(Acceptance::Refused) => {
                        warn!(
                            source_eid = %source_eid,
                            target_eid = %target_eid,
                            ?kind,
                            "BPA refused APRS bundle; removing dedup entry and withholding RF ACK"
                        );
                        self.dedup.remove(&dedup_key);
                        self.rx_rejected_frames = self.rx_rejected_frames.saturating_add(1);
                    }
                    Err(e) => {
                        warn!(
                            source_eid = %source_eid,
                            target_eid = %target_eid,
                            ?kind,
                            "BPA dispatch error ({e}); removing dedup entry and withholding RF ACK"
                        );
                        self.dedup.remove(&dedup_key);
                        self.rx_rejected_frames = self.rx_rejected_frames.saturating_add(1);
                    }
                }
            }
        }
    }

    fn enqueue_ack(&mut self, addressee: &str, msgno: &str) {
        if self.ack_queue.len() >= self.ack_queue.capacity() {
            warn!(
                addressee = %addressee,
                msgno = %msgno,
                "APRS outbound ACK queue full ({MAX_PENDING_ACKS}); dropping ACK"
            );
            return;
        }
        match self.build_kiss_aprs_ack(addressee, msgno) {
            Ok(wire_bytes) => {
                if !self.ack_queue.push_back_or_drop(QueuedAck { wire_bytes }) {
                    warn!(
                        addressee = %addressee,
                        msgno = %msgno,
                        "APRS outbound ACK queue full ({MAX_PENDING_ACKS}); dropping ACK"
                    );
                }
            }
            Err(e) => {
                warn!("Failed to encode APRS ACK frame: {e}");
            }
        }
    }
}

/// Synthesizes an unsigned BPv7 bundle (never attaching BPSec BIB, per ADR 0002 §8)
/// with the policy-selected Hop Count (Type 10) and optional Spray-and-Wait (Type 194 & 200)
/// or APRS Trajectory (Type 200) extension blocks.
fn synthesize_unsigned_bundle(
    kind: BundleKind,
    source_eid: &str,
    target_eid: &str,
    payload: &[u8],
    lifetime_secs: u64,
    hop_limit: u8,
    routing: &IngressRouting,
) -> Result<Vec<u8>> {
    match kind {
        BundleKind::Chat | BundleKind::Senml => {}
    }

    let src: Eid = source_eid
        .parse()
        .map_err(|e| AprsClaError::InvalidEid(format!("invalid source_eid '{source_eid}': {e}")))?;
    let dst: Eid = target_eid
        .parse()
        .map_err(|e| AprsClaError::InvalidEid(format!("invalid target_eid '{target_eid}': {e}")))?;

    let builder = Builder::new(src, dst)
        .with_payload(Cow::Borrowed(payload))
        .with_lifetime(Duration::from_secs(lifetime_secs));

    let builder = match routing {
        IngressRouting::Default {} => {
            dtnpm_core::mesh_blocks::apply_routing_extensions(builder, Some(hop_limit), None, None)
        }
        IngressRouting::SprayAndWait { copies } => {
            dtnpm_core::mesh_blocks::apply_routing_extensions(
                builder,
                Some(hop_limit),
                None,
                Some(*copies),
            )
        }
        IngressRouting::AprsPath { hops } => {
            let joined = hops.join(",");
            dtnpm_core::mesh_blocks::apply_routing_extensions(
                builder,
                Some(hop_limit),
                Some(&joined),
                None,
            )
        }
    }
    .map_err(|e| AprsClaError::Bundle(format!("failed to attach routing extensions: {e}")))?;

    let (_bundle, raw_bundle) = builder
        .build(CreationTimestamp::now())
        .map_err(|e| AprsClaError::Bundle(format!("failed to build BPv7 bundle: {e}")))?;
    Ok(raw_bundle.into_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(src: &str, dst: &str, msgno: Option<&str>, text: &str) -> DedupKey {
        DedupKey {
            kind: PacketKind::Message,
            src: src.to_string(),
            dst: dst.to_string(),
            msgno: msgno.map(str::to_string),
            hash: Sha256::digest(text.as_bytes()).into(),
        }
    }

    #[test]
    fn dedup_cache_enforces_ttl_and_bounded_capacity() {
        let mut cache = DedupCache::new(Duration::from_secs(10), 2);
        let t0 = Instant::now();

        let k1 = key("F4ABC", "N0CALL", Some("1"), "hello");
        let k2 = key("F4ABC", "N0CALL", Some("2"), "hello");
        let k3 = key("F4ABC", "N0CALL", Some("3"), "world");

        // Fresh insert, then immediate duplicate -> dropped
        assert!(!cache.check_and_insert(k1.clone(), t0));
        assert!(cache.check_and_insert(k1.clone(), t0 + Duration::from_secs(5)));

        // Different msgno is NOT a duplicate
        assert!(!cache.check_and_insert(k2.clone(), t0 + Duration::from_secs(5)));
        assert_eq!(cache.entries.len(), 2);

        // Inserting k3 evicts oldest (k1), keeping entries bounded at max_entries=2
        assert!(!cache.check_and_insert(k3.clone(), t0 + Duration::from_secs(6)));
        assert_eq!(cache.entries.len(), 2);
        assert!(!cache.check_and_insert(k1.clone(), t0 + Duration::from_secs(6)));

        // After TTL expires, k1 is no longer considered a duplicate
        assert!(!cache.check_and_insert(k1.clone(), t0 + Duration::from_secs(20)));

        // Explicit remove() clears an entry (used on transient BPA refusal)
        cache.remove(&k1);
        assert!(!cache.check_and_insert(k1, t0 + Duration::from_secs(21)));
    }

    #[tokio::test]
    async fn rf_pacer_enforces_per_minute_cap_and_prevents_preemption_bypass() {
        // Burst capacity 30 bytes, rate 100 B/s, per-minute cap = 2 frames.
        let mut pacer = RfPacer::new(2, 100, 30);
        let t0 = Instant::now();

        // 1. Drain initial burst with a 30-byte frame -> immediate pass.
        assert!(pacer.check_and_consume(t0, 30).await.is_none());
        pacer.record_tx(t0);

        // 2. Next a small 20-byte ACK requests pacing -> reserves ~0.20s for 20 bytes.
        let small_wake = pacer
            .check_and_consume(t0, 20)
            .await
            .expect("should pace after burst exhausted");
        assert!(small_wake > t0);

        // 3. A larger 120-byte outbound chat frame preempts the 20-byte reservation right at `small_wake`.
        //    Must extend the deadline by (120 - 20) / 100 = 1.0s rather than bypassing!
        let extended_wake = pacer
            .check_and_consume(small_wake, 120)
            .await
            .expect("larger preempting frame must extend bucket deadline");
        assert!(
            extended_wake >= small_wake + Duration::from_millis(900),
            "expected >= 0.9s extension, got {:?}",
            extended_wake.saturating_duration_since(small_wake)
        );

        // 4. Once `extended_wake` elapses, the 120-byte frame is permitted.
        assert!(pacer.check_and_consume(extended_wake, 120).await.is_none());
        pacer.record_tx(extended_wake);

        // 5. Per-minute cap (2 frames) blocks a 3rd frame until oldest + 60s, then clears after 60s.
        let mut cap_pacer = RfPacer::new(2, 10_000, 10_000);
        assert!(cap_pacer.check_and_consume(t0, 10).await.is_none());
        cap_pacer.record_tx(t0);
        let t1 = t0 + Duration::from_secs(1);
        assert!(cap_pacer.check_and_consume(t1, 10).await.is_none());
        cap_pacer.record_tx(t1);

        let cap_wake = cap_pacer
            .check_and_consume(t1, 10)
            .await
            .expect("3rd frame within 60s must be blocked by rf_rate_limit_per_min");
        assert_eq!(cap_wake, t0 + Duration::from_secs(60));

        // After 60s has elapsed since oldest TX, per-minute window clears and allows TX.
        let after_min = t0 + Duration::from_secs(61);
        assert!(cap_pacer.check_and_consume(after_min, 10).await.is_none());
    }
}
