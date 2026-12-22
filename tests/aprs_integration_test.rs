//! Comprehensive integration tests for `dtnpm-cla-aprs-kiss` over mock KISS TCP and `MockBpa`.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use dtnpm_cla_aprs_kiss::{
    AprsIngressPolicy, AprsKissCla, AprsMessage, Ax25Address, Ax25UiFrame, CMD_DATA,
    ClaLifecycleState, Config, KissFrame, KissStreamDecoder, MAX_KISS_FRAME_LEN, TcpKissTransport,
    encode_data_frame, parse_aprs_message,
};
use dtnpm_core::MockBpa;
use dtnpm_core::mesh_blocks::{PathElement, extract_routing_extensions, format_aprs_path};
use hardy_bpa::async_trait;
use hardy_bpa::bpa::BpaRegistration;
use hardy_bpa::cla::{
    Acceptance, Cla, ClaAddress, ForwardBundleResult, Result as BpaResult, Sink, TransferOutcome,
};
use hardy_bpa::stream::{Receiver, Segment};
use hardy_bpv7::builder::Builder;
use hardy_bpv7::bundle::Id;
use hardy_bpv7::creation_timestamp::CreationTimestamp;
use hardy_bpv7::eid::{Eid, NodeId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, mpsc};

/// Recorded bundle dispatched into the BPA Sink.
#[derive(Debug, Clone)]
struct DispatchedRecord {
    peer_node: Option<NodeId>,
    peer_addr: Option<ClaAddress>,
    raw: Bytes,
}

/// Inspectable Hardy BPA `Sink` mock with optional dispatch gate and refusal switch.
struct RecordingSink {
    dispatched: Mutex<Vec<DispatchedRecord>>,
    added_peers: Mutex<Vec<(ClaAddress, Vec<NodeId>)>>,
    removed_peers: Mutex<Vec<ClaAddress>>,
    outcomes: Mutex<Vec<(Id, TransferOutcome)>>,
    refuse_dispatch: AtomicBool,
    gate_dispatch: AtomicBool,
    dispatch_entered: Notify,
    dispatch_release: Notify,
    dispatch_notify: Notify,
    outcome_notify: Notify,
}

impl RecordingSink {
    fn new() -> Self {
        Self {
            dispatched: Mutex::new(Vec::new()),
            added_peers: Mutex::new(Vec::new()),
            removed_peers: Mutex::new(Vec::new()),
            outcomes: Mutex::new(Vec::new()),
            refuse_dispatch: AtomicBool::new(false),
            gate_dispatch: AtomicBool::new(false),
            dispatch_entered: Notify::new(),
            dispatch_release: Notify::new(),
            dispatch_notify: Notify::new(),
            outcome_notify: Notify::new(),
        }
    }

    async fn wait_for_dispatched(&self, expected: usize) -> Vec<DispatchedRecord> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            {
                let guard = self.dispatched.lock().await;
                if guard.len() >= expected {
                    return guard.clone();
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for {expected} dispatched bundles"
            );
            let _ = tokio::time::timeout(
                remaining.min(Duration::from_millis(50)),
                self.dispatch_notify.notified(),
            )
            .await;
        }
    }

    async fn wait_for_outcome(&self, expected: usize) -> Vec<(Id, TransferOutcome)> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            {
                let guard = self.outcomes.lock().await;
                if guard.len() >= expected {
                    return guard.clone();
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for {expected} transfer outcomes"
            );
            let _ = tokio::time::timeout(
                remaining.min(Duration::from_millis(50)),
                self.outcome_notify.notified(),
            )
            .await;
        }
    }
}

struct SinkForwarder(Arc<RecordingSink>);

#[async_trait]
impl Sink for SinkForwarder {
    async fn unregister(&self) {}

    async fn dispatch(
        &self,
        peer: Option<&NodeId>,
        peer_addr: Option<&ClaAddress>,
        bundle: &mut dyn Receiver<Segment>,
    ) -> BpaResult<Acceptance> {
        let mut buf = Vec::new();
        while let Ok(seg) = bundle.recv().await {
            match seg {
                Segment::Next(chunk) => buf.extend_from_slice(&chunk),
                Segment::Final(chunk) => {
                    buf.extend_from_slice(&chunk);
                    break;
                }
            }
        }

        if self.0.gate_dispatch.load(Ordering::Acquire) {
            self.0.dispatch_entered.notify_one();
            self.0.dispatch_release.notified().await;
        }

        if self.0.refuse_dispatch.load(Ordering::Acquire) {
            return Ok(Acceptance::Refused);
        }

        self.0.dispatched.lock().await.push(DispatchedRecord {
            peer_node: peer.cloned(),
            peer_addr: peer_addr.cloned(),
            raw: Bytes::from(buf),
        });
        self.0.dispatch_notify.notify_waiters();
        Ok(Acceptance::Accepted)
    }

    async fn add_peer(&self, cla_addr: ClaAddress, node_ids: &[NodeId]) -> BpaResult<bool> {
        self.0
            .added_peers
            .lock()
            .await
            .push((cla_addr, node_ids.to_vec()));
        Ok(true)
    }

    async fn remove_peer(&self, cla_addr: &ClaAddress) -> BpaResult<bool> {
        self.0.removed_peers.lock().await.push(cla_addr.clone());
        Ok(true)
    }

    async fn transfer_outcome(&self, bundle_id: &Id, outcome: TransferOutcome) -> BpaResult<()> {
        self.0
            .outcomes
            .lock()
            .await
            .push((bundle_id.clone(), outcome));
        self.0.outcome_notify.notify_waiters();
        Ok(())
    }
}

/// Mock Direwolf KISS TCP server supporting frame injection, capture, and forced disconnects.
struct MockKissServer {
    addr: String,
    inject_tx: mpsc::Sender<Vec<u8>>,
    captured_rx: Mutex<mpsc::Receiver<KissFrame>>,
    disconnect_tx: mpsc::Sender<()>,
    connection_count: Arc<AtomicUsize>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockKissServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock KISS server");
        let addr = listener.local_addr().expect("local addr").to_string();
        let (inject_tx, mut inject_rx) = mpsc::channel::<Vec<u8>>(64);
        let (captured_tx, captured_rx) = mpsc::channel::<KissFrame>(128);
        let (disconnect_tx, mut disconnect_rx) = mpsc::channel::<()>(16);
        let connection_count = Arc::new(AtomicUsize::new(0));
        let conn_count_clone = Arc::clone(&connection_count);

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                conn_count_clone.fetch_add(1, Ordering::AcqRel);
                let (mut reader, mut writer) = tokio::io::split(stream);
                let mut decoder = KissStreamDecoder::new(MAX_KISS_FRAME_LEN);
                let mut buf = [0u8; 1024];

                loop {
                    tokio::select! {
                        res = reader.read(&mut buf) => {
                            match res {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    for frame in decoder.push_bytes(&buf[..n]) {
                                        let _ = captured_tx.send(frame).await;
                                    }
                                }
                            }
                        }
                        maybe_wire = inject_rx.recv() => {
                            match maybe_wire {
                                Some(wire) => {
                                    if writer.write_all(&wire).await.is_err() {
                                        break;
                                    }
                                    let _ = writer.flush().await;
                                }
                                None => return,
                            }
                        }
                        maybe_disc = disconnect_rx.recv() => {
                            if maybe_disc.is_some() {
                                let _ = writer.shutdown().await;
                                break;
                            } else {
                                return;
                            }
                        }
                    }
                }
            }
        });

        Self {
            addr,
            inject_tx,
            captured_rx: Mutex::new(captured_rx),
            disconnect_tx,
            connection_count,
            _task: task,
        }
    }

    async fn send_ax25_ui(&self, src: &str, tocall: &str, digis: &[&str], info: &[u8]) {
        let digipeaters = digis
            .iter()
            .map(|d| Ax25Address::parse_digipeater(d).expect("valid digi"))
            .collect();
        let frame = Ax25UiFrame {
            destination: Ax25Address::parse(tocall).expect("tocall"),
            source: Ax25Address::parse(src).expect("src"),
            digipeaters,
            info: info.to_vec(),
        };
        let wire = encode_data_frame(0, &frame.encode().expect("encode ax25")).expect("kiss");
        self.inject_tx.send(wire).await.expect("inject kiss frame");
    }

    async fn send_raw_kiss(&self, wire: Vec<u8>) {
        self.inject_tx.send(wire).await.expect("inject raw kiss");
    }

    async fn recv_tx_frame(&self, timeout: Duration) -> Option<KissFrame> {
        let mut rx = self.captured_rx.lock().await;
        tokio::time::timeout(timeout, rx.recv())
            .await
            .ok()
            .flatten()
    }

    async fn force_disconnect(&self) {
        let _ = self.disconnect_tx.send(()).await;
    }

    fn connections(&self) -> usize {
        self.connection_count.load(Ordering::Acquire)
    }
}

async fn wait_for_state(cla: &AprsKissCla, expected: ClaLifecycleState) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if cla.state().await == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for state {:?}, current {:?}",
            expected,
            cla.state().await
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn build_chat_bundle(source: &str, destination: &str, payload: &[u8]) -> (Id, Bytes) {
    let src: Eid = source.parse().expect("valid src eid");
    let dst: Eid = destination.parse().expect("valid dst eid");
    let (bundle, raw) = Builder::new(src, dst)
        .with_payload(Cow::Borrowed(payload))
        .with_lifetime(Duration::from_secs(3600))
        .build(CreationTimestamp::now())
        .expect("build test bundle");
    (bundle.primary.id, Bytes::from(raw.into_vec()))
}

fn base_config(kiss_addr: String) -> Config {
    Config {
        callsign: "N0CALL-10".to_string(),
        kiss_addr,
        local_callsigns: vec!["N0CALL".to_string(), "N0CALL-10".to_string()],
        local_target_eid: Some("dtn://n0call-2/chat".to_string()),
        tx_path: vec!["WIDE1-1".to_string()],
        reconnect_initial_ms: 40,
        reconnect_max_ms: 200,
        tx_retry_delays_secs: vec![1, 1],
        ..Config::default()
    }
}

#[tokio::test]
async fn local_inbox_dispatches_unsigned_bundle_and_sends_rf_ack_only_after_dispatch() {
    let server = MockKissServer::start().await;
    let cfg = base_config(server.addr.clone());
    let cla = AprsKissCla::new(cfg).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    // Verify virtual gateway peer dtn://aprs-gw/ registered
    {
        let added = sink.added_peers.lock().await;
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].0, cla.gateway_cla_address());
        assert_eq!(added[0].1[0].to_string(), "dtn://aprs-gw/");
    }

    // Gate dispatch so we can prove RF ACK is NOT emitted before Sink::dispatch completes!
    sink.gate_dispatch.store(true, Ordering::Release);
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], b":N0CALL   :73 de F4ABC{12")
        .await;

    tokio::time::timeout(Duration::from_secs(2), sink.dispatch_entered.notified())
        .await
        .expect("driver should enter Sink::dispatch");

    // While dispatch is still in progress, ZERO RF ACK may be transmitted.
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(120))
            .await
            .is_none(),
        "RF ACK must not be sent before BPA dispatch succeeds"
    );

    // Release dispatch -> bundle accepted -> RF ACK now sent.
    sink.gate_dispatch.store(false, Ordering::Release);
    sink.dispatch_release.notify_one();

    let dispatched = sink.wait_for_dispatched(1).await;
    assert_eq!(
        dispatched[0]
            .peer_node
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("dtn://aprs-gw/")
    );
    assert_eq!(
        dispatched[0].peer_addr.as_ref(),
        Some(&cla.gateway_cla_address())
    );
    let parsed = hardy_bpv7::parse::parse(dispatched[0].raw.clone()).expect("valid BPv7 bundle");
    assert_eq!(
        parsed.bundle.primary.id.source.to_string(),
        "dtn://f4abc/chat"
    );
    assert_eq!(
        parsed.bundle.primary.destination.to_string(),
        "dtn://n0call-2/chat"
    );
    let payload = parsed
        .bundle
        .blocks
        .get(&1)
        .and_then(|b| b.payload(&dispatched[0].raw))
        .expect("payload block");
    assert_eq!(payload, b"73 de F4ABC");

    // Must be unsigned (no BPSec BIB block type 11, per ADR 0002 §8)
    assert!(
        !parsed
            .bundle
            .blocks
            .values()
            .any(|b| matches!(b.block_type, hardy_bpv7::block::Type::BlockIntegrity)),
        "inbound APRS bundle must never forge BPSec BIB"
    );

    // Verify RF ACK arrives after dispatch
    let ack_kiss = server
        .recv_tx_frame(Duration::from_secs(2))
        .await
        .expect("expected RF ACK frame after dispatch");
    assert_eq!(ack_kiss.command, CMD_DATA);
    let ack_ax25 = Ax25UiFrame::decode(&ack_kiss.payload).expect("valid AX.25 ACK");
    assert_eq!(ack_ax25.destination.format_normalized(), "APZDTN");
    assert_eq!(ack_ax25.source.format_normalized(), "N0CALL-10");
    assert_eq!(ack_ax25.digipeaters.len(), 1);
    assert_eq!(ack_ax25.digipeaters[0].format_normalized(), "WIDE1-1");
    assert_eq!(
        parse_aprs_message(&ack_ax25.info).expect("parse ack"),
        AprsMessage::Ack {
            addressee: "F4ABC".to_string(),
            msgno: "12".to_string(),
        }
    );

    // If BPA refuses dispatch, NO RF ACK may be sent.
    sink.refuse_dispatch.store(true, Ordering::Release);
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], b":N0CALL   :Refused msg{13")
        .await;
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(150))
            .await
            .is_none(),
        "RF ACK must be withheld when BPA refuses dispatch"
    );

    cla.close().await;
}

#[tokio::test]
async fn dtn_alias_forwarding_preserves_nonzero_ssids_and_rejects_repeated_dtn() {
    let server = MockKissServer::start().await;
    let cfg = base_config(server.addr.clone());
    let cla = AprsKissCla::new(cfg).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    // 1. MY0CAL -> N0COLL via WIDE1-1*,DTN -> dtn://my0cal/chat -> dtn://n0coll/chat
    server
        .send_ax25_ui(
            "MY0CAL-0",
            "APZDTN",
            &["WIDE1-1*", "DTN"],
            b":N0COLL   :Hello mesh{1",
        )
        .await;

    // 2. Non-zero SSID preservation: F4XYZ-7 -> F6ABC-9 via WIDE1-1*,DTN
    server
        .send_ax25_ui(
            "F4XYZ-7",
            "APZDTN",
            &["WIDE1-1*", "DTN"],
            b":F6ABC-9  :SSID test{2",
        )
        .await;

    // 3. Repeated DTN* must be rejected (no final unrepeated DTN alias)
    server
        .send_ax25_ui(
            "F4XYZ-7",
            "APZDTN",
            &["WIDE1-1*", "DTN*"],
            b":F6ABC-9  :Already repeated{3",
        )
        .await;

    let dispatched = sink.wait_for_dispatched(2).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(sink.dispatched.lock().await.len(), 2);

    let p1 = hardy_bpv7::parse::parse(dispatched[0].raw.clone()).expect("p1");
    assert_eq!(p1.bundle.primary.id.source.to_string(), "dtn://my0cal/chat");
    assert_eq!(
        p1.bundle.primary.destination.to_string(),
        "dtn://n0coll/chat"
    );

    let p2 = hardy_bpv7::parse::parse(dispatched[1].raw.clone()).expect("p2");
    assert_eq!(
        p2.bundle.primary.id.source.to_string(),
        "dtn://f4xyz-7/chat"
    );
    assert_eq!(
        p2.bundle.primary.destination.to_string(),
        "dtn://f6abc-9/chat"
    );

    cla.close().await;
}

#[tokio::test]
async fn ack_rej_filtering_deduplication_and_anti_echo() {
    let server = MockKissServer::start().await;
    let cfg = base_config(server.addr.clone());
    let cla = AprsKissCla::new(cfg).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    // 1. ack and rej must NEVER be injected as chat bundles
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], b":N0CALL   :ack42")
        .await;
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], b":N0CALL   :rej42")
        .await;

    // 2. Anti-echo: frame with our own callsign N0CALL-10 must be dropped
    server
        .send_ax25_ui("N0CALL-10", "APZDTN", &["WIDE1-1*"], b":N0CALL   :echo{7")
        .await;

    // 3. Deduplication: identical (src, dst, msgno, hash) received twice via different digis
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], b":N0CALL   :Unique once{55")
        .await;
    server
        .send_ax25_ui(
            "F4ABC",
            "APZDTN",
            &["WIDE1-1*"],
            b":N0CALL   :Unique once{55",
        )
        .await;

    let dispatched = sink.wait_for_dispatched(1).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(sink.dispatched.lock().await.len(), 1);
    let parsed = hardy_bpv7::parse::parse(dispatched[0].raw.clone()).expect("valid bundle");
    let payload = parsed
        .bundle
        .blocks
        .get(&1)
        .and_then(|b| b.payload(&dispatched[0].raw))
        .expect("payload");
    assert_eq!(payload, b"Unique once");

    let snap = cla.snapshot().await.expect("snapshot");
    assert_eq!(snap.rx_acks_received, 1);
    assert_eq!(snap.rx_rejs_received, 1);
    assert_eq!(snap.rx_echo_dropped, 1);
    assert_eq!(snap.rx_dedup_dropped, 1);
    assert_eq!(snap.rx_accepted_bundles, 1);

    cla.close().await;
}

#[tokio::test]
async fn custom_rego_policies_spray_aprs_path_rejected_malformed_and_caps() {
    // 1. Spray-and-Wait with Rust anti-amplification cap clamping (policy asks 12, cap is 4)
    let spray_rego = r#"
package dtn.aprs.ingress
import rego.v1

default decision := {"status": "rejected", "reason": "denied"}

decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": sprintf("dtn://%s/chat", [input.source_dtn_node]),
    "target_eid": "dtn://mesh-dst/chat",
    "send_ack": true,
    "lifetime_secs": 999999,
    "hop_limit": 200,
    "routing": {"mode": "spray_and_wait", "copies": 12}
} if {
    input.addressee == "SPRAY"
}

decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": sprintf("dtn://%s/chat", [input.source_dtn_node]),
    "target_eid": "dtn://path-dst/chat",
    "send_ack": false,
    "lifetime_secs": 1800,
    "hop_limit": 6,
    "routing": {"mode": "aprs_path", "hops": ["VHF2-2", "dtn://relay1/"]}
} if {
    input.addressee == "TRAJ"
}

decision := {
    "status": "accepted",
    "kind": "chat",
    "source_eid": "dtn://src/chat",
    "target_eid": "dtn://dst/chat",
    "next_hop": "dtn://forbidden-field/",
    "routing": {"mode": "default"}
} if {
    input.addressee == "BADSCHEMA"
}
"#;

    let tmp_policy = tempfile::NamedTempFile::new().expect("temp policy file");
    std::fs::write(tmp_policy.path(), spray_rego).expect("write policy file");

    let server = MockKissServer::start().await;
    let mut cfg = base_config(server.addr.clone());
    cfg.ingress_policy_path = Some(tmp_policy.path().to_path_buf());
    cfg.max_spray_quota = 4;
    cfg.max_lifetime_secs = 3600;
    cfg.max_hop_limit = 10;

    let cla = AprsKissCla::new(cfg).expect("create cla with external rego file");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    // A. Spray-and-Wait clamped to max_spray_quota=4, max_lifetime_secs=3600, max_hop_limit=10
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], b":SPRAY    :Spray msg{1")
        .await;

    // B. APRS trajectory Block 200
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], b":TRAJ     :Path msg{2")
        .await;

    // C. Explicitly rejected (default rule) -> no bundle, no ACK
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], b":DENIED   :Nope{3")
        .await;

    // D. Malformed schema (unknown `next_hop` field) -> fail-closed: no bundle, no ACK
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], b":BADSCHEMA:Fail closed{4")
        .await;

    let dispatched = sink.wait_for_dispatched(2).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(sink.dispatched.lock().await.len(), 2);

    // Inspect Spray-and-Wait bundle extensions + caps
    let p_spray = hardy_bpv7::parse::parse(dispatched[0].raw.clone()).expect("parse spray");
    assert_eq!(
        p_spray.bundle.primary.lifetime,
        Duration::from_secs(3600),
        "lifetime must be clamped to max_lifetime_secs"
    );
    let ext_spray = extract_routing_extensions(&p_spray.bundle, &dispatched[0].raw);
    assert_eq!(ext_spray.hop_count.expect("hop count").limit, 10);
    assert_eq!(ext_spray.spray_permit, Some(4));
    assert_eq!(
        ext_spray
            .mesh_routing
            .expect("mesh block 200")
            .replication_control
            .expect("replication control")
            .quota,
        4
    );

    // Inspect APRS path bundle extensions
    let p_traj = hardy_bpv7::parse::parse(dispatched[1].raw.clone()).expect("parse traj");
    let ext_traj = extract_routing_extensions(&p_traj.bundle, &dispatched[1].raw);
    let traj = ext_traj
        .mesh_routing
        .expect("mesh block 200")
        .trajectory_control
        .expect("trajectory control");
    assert_eq!(traj.path_elements.len(), 2);
    assert!(matches!(traj.path_elements[0], PathElement::Alias(_)));
    assert!(matches!(traj.path_elements[1], PathElement::Strict(_)));
    assert_eq!(
        format_aprs_path(&traj.path_elements),
        "VHF2-2,dtn://relay1/"
    );

    // Only msg 1 (`SPRAY`, send_ack: true) should have triggered an RF ACK!
    let ack1 = server
        .recv_tx_frame(Duration::from_secs(2))
        .await
        .expect("ack for SPRAY");
    let ack1_ax25 = Ax25UiFrame::decode(&ack1.payload).expect("ax25");
    assert_eq!(
        parse_aprs_message(&ack1_ax25.info).expect("ack1"),
        AprsMessage::Ack {
            addressee: "F4ABC".to_string(),
            msgno: "1".to_string(),
        }
    );
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(150))
            .await
            .is_none(),
        "rejected/malformed/send_ack=false frames must not emit RF ACKs"
    );

    cla.close().await;
}

#[tokio::test]
async fn outbound_forward_transliterates_retries_until_ack_and_rejects_oversized() {
    let server = MockKissServer::start().await;
    let mut cfg = base_config(server.addr.clone());
    cfg.tx_retry_delays_secs = vec![1, 1];
    let cla = AprsKissCla::new(cfg).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    let gw_addr = cla.gateway_cla_address();

    // 1. Oversized (> 67 bytes) MUST be rejected without fragmentation and emit zero RF frames.
    let over_payload = "X".repeat(68);
    let (over_id, mut over_raw) = build_chat_bundle(
        "dtn://n0call-10/chat",
        "dtn://f4abc-7/chat",
        over_payload.as_bytes(),
    );
    let over_res = cla
        .forward(
            None,
            &gw_addr,
            &over_id,
            u64::try_from(over_raw.len()).expect("len"),
            &mut over_raw,
        )
        .await;
    assert!(
        over_res.is_err(),
        "payload > 67 bytes must be rejected without fragmentation"
    );

    // 2. Non-/chat service MUST be rejected in-CLA as defense-in-depth.
    let (file_id, mut file_raw) =
        build_chat_bundle("dtn://n0call-10/files", "dtn://f4abc-7/files", b"hi");
    let file_res = cla
        .forward(
            None,
            &gw_addr,
            &file_id,
            u64::try_from(file_raw.len()).expect("len"),
            &mut file_raw,
        )
        .await;
    assert!(file_res.is_err(), "non-/chat bundle must be rejected");
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(80))
            .await
            .is_none()
    );

    // 3. Valid /chat bundle with French accents & delimiters: non-blocking Accepted + retry until ACK
    let (chat_id, mut chat_raw) = build_chat_bundle(
        "dtn://n0call-10/chat",
        "dtn://f4abc-7/chat",
        "Été à Cœur — 73!\r\n{ok|~".as_bytes(),
    );
    let fwd_start = tokio::time::Instant::now();
    let fwd_res = cla
        .forward(
            None,
            &gw_addr,
            &chat_id,
            u64::try_from(chat_raw.len()).expect("len"),
            &mut chat_raw,
        )
        .await
        .expect("valid forward");
    assert!(matches!(fwd_res, ForwardBundleResult::Accepted));
    assert!(
        fwd_start.elapsed() < Duration::from_millis(500),
        "forward() must be non-blocking w.r.t. RF retries"
    );

    // Initial TX #1
    let tx1 = server
        .recv_tx_frame(Duration::from_secs(2))
        .await
        .expect("initial TX frame");
    assert_eq!(tx1.command, CMD_DATA);
    let ax1 = Ax25UiFrame::decode(&tx1.payload).expect("ax25 tx1");
    let msg1 = parse_aprs_message(&ax1.info).expect("aprs tx1");
    let msgno = match msg1 {
        AprsMessage::Text {
            addressee,
            text,
            msgno,
        } => {
            assert_eq!(addressee, "F4ABC-7");
            assert_eq!(text, "Ete a Coeur - 73! ok");
            msgno.expect("outbound message must carry msgno")
        }
        other => panic!("expected Text message, got {other:?}"),
    };

    // Wait for Retry #1 (~1s later) with identical msgno
    let tx2 = server
        .recv_tx_frame(Duration::from_secs(3))
        .await
        .expect("retry TX frame");
    let ax2 = Ax25UiFrame::decode(&tx2.payload).expect("ax25 tx2");
    assert_eq!(
        parse_aprs_message(&ax2.info).expect("aprs tx2"),
        AprsMessage::Text {
            addressee: "F4ABC-7".to_string(),
            text: "Ete a Coeur - 73! ok".to_string(),
            msgno: Some(msgno.clone()),
        }
    );

    // Now acknowledge from F4ABC-7 -> completes transfer and stops further retries
    let ack_info = format!(":N0CALL-10:ack{msgno}");
    server
        .send_ax25_ui("F4ABC-7", "APZDTN", &[], ack_info.as_bytes())
        .await;

    let outcomes = sink.wait_for_outcome(1).await;
    assert_eq!(outcomes[0].0, chat_id);
    assert!(matches!(outcomes[0].1, TransferOutcome::Completed));

    // Confirm no more retries after ACK
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(1300))
            .await
            .is_none(),
        "no retries may be sent after receiving matching ack<msgno>"
    );

    cla.close().await;
}

#[tokio::test]
async fn adr0026_dormant_boot_pause_resume_abort_and_reconnect_backoff() {
    let server = MockKissServer::start().await;
    let mut cfg = base_config(server.addr.clone());
    cfg.tx_retry_delays_secs = vec![1, 1, 1];
    cfg.reconnect_initial_ms = 50;
    cfg.reconnect_max_ms = 200;

    let cla = AprsKissCla::with_policy_and_transport(
        cfg,
        AprsIngressPolicy::default_policy().expect("default policy"),
        Arc::new(TcpKissTransport::new()),
    )
    .expect("create cla");
    cla.set_initial_paused(true);

    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Disabled).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        server.connections(),
        0,
        "dormant disabled CLA must open zero TCP sockets at boot"
    );
    assert!(sink.added_peers.lock().await.is_empty());

    // Enable in-place -> connects and registers virtual gateway peer
    cla.enable().await.expect("enable");
    wait_for_state(&cla, ClaLifecycleState::Connected).await;
    assert_eq!(server.connections(), 1);
    assert_eq!(sink.added_peers.lock().await.len(), 1);

    // Enqueue outbound message, then pause -> must immediately cancel retries and withdraw peer
    let gw_addr = cla.gateway_cla_address();
    let (id1, mut raw1) = build_chat_bundle(
        "dtn://n0call-10/chat",
        "dtn://f4abc/chat",
        b"Cancel on pause",
    );
    let r1 = cla
        .forward(
            None,
            &gw_addr,
            &id1,
            u64::try_from(raw1.len()).expect("len"),
            &mut raw1,
        )
        .await
        .expect("forward");
    assert!(matches!(r1, ForwardBundleResult::Accepted));
    let _ = server
        .recv_tx_frame(Duration::from_secs(2))
        .await
        .expect("initial tx before pause");

    cla.pause().await.expect("pause");
    assert_eq!(cla.state().await, ClaLifecycleState::Paused);
    let outcomes = sink.wait_for_outcome(1).await;
    assert!(matches!(outcomes[0].1, TransferOutcome::Failed));
    assert!(!sink.removed_peers.lock().await.is_empty());

    // While paused, no retries and forward returns NoNeighbour
    let (id_paused, mut raw_paused) =
        build_chat_bundle("dtn://n0call-10/chat", "dtn://f4abc/chat", b"While paused");
    let r_paused = cla
        .forward(
            None,
            &gw_addr,
            &id_paused,
            u64::try_from(raw_paused.len()).expect("len"),
            &mut raw_paused,
        )
        .await
        .expect("paused forward");
    assert!(matches!(r_paused, ForwardBundleResult::NoNeighbour));
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(1200))
            .await
            .is_none(),
        "paused CLA must emit zero RF frames"
    );

    // Resume -> reconnects cleanly
    cla.resume().await.expect("resume");
    wait_for_state(&cla, ClaLifecycleState::Connected).await;
    assert_eq!(server.connections(), 2);

    // Enqueue another outbound message, then abort() -> must cancel retries & go silent
    let (id2, mut raw2) = build_chat_bundle(
        "dtn://n0call-10/chat",
        "dtn://f4abc/chat",
        b"Cancel on abort",
    );
    let r2 = cla
        .forward(
            None,
            &gw_addr,
            &id2,
            u64::try_from(raw2.len()).expect("len"),
            &mut raw2,
        )
        .await
        .expect("forward before abort");
    assert!(matches!(r2, ForwardBundleResult::Accepted));
    let _ = server
        .recv_tx_frame(Duration::from_secs(2))
        .await
        .expect("initial tx before abort");

    cla.abort().await.expect("abort");
    assert_eq!(cla.state().await, ClaLifecycleState::Disconnected);
    let outcomes2 = sink.wait_for_outcome(2).await;
    assert!(matches!(outcomes2[1].1, TransferOutcome::Failed));
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(1200))
            .await
            .is_none(),
        "abort() must cancel pending retries and silence RF TX"
    );

    // Reconnect via connect(), then simulate unexpected Direwolf TCP disconnect -> auto backoff reconnect!
    cla.connect().await.expect("connect");
    wait_for_state(&cla, ClaLifecycleState::Connected).await;
    assert_eq!(server.connections(), 3);

    server.force_disconnect().await;

    // Wait for automatic reconnect with exponential backoff (connection_count becomes 4)
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if server.connections() >= 4 && cla.state().await == ClaLifecycleState::Connected {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "driver did not auto-reconnect after Direwolf disconnect (connections={})",
            server.connections()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let snap = cla.snapshot().await.expect("snap");
    assert!(snap.reconnect_attempts >= 1);
    assert!(snap.gateway_peer_registered);

    cla.close().await;
}

#[tokio::test]
async fn registers_cleanly_with_dtnpm_core_mock_bpa() {
    let server = MockKissServer::start().await;
    let cfg = base_config(server.addr.clone());
    let cla = Arc::new(AprsKissCla::new(cfg).expect("create cla"));
    let bpa = MockBpa::new("dtn://n0call-10/");

    let init = cla.cla_init();
    bpa.register_cla("aprs0".to_string(), cla.clone(), None, init)
        .await
        .expect("register cla with MockBpa");

    wait_for_state(&cla, ClaLifecycleState::Connected).await;
    assert_eq!(bpa.registered_clas(), vec!["aprs0".to_string()]);

    server
        .send_ax25_ui("F4XYZ", "APZDTN", &[], b":N0CALL   :MockBpa E2E{9")
        .await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let bundles = bpa.sent_bundles();
        if !bundles.is_empty() {
            assert_eq!(bundles[0].source.to_string(), "dtn://f4xyz/chat");
            assert_eq!(bundles[0].destination.to_string(), "dtn://n0call-2/chat");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "MockBpa did not receive dispatched APRS bundle"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    cla.close().await;
}

#[tokio::test]
async fn outbound_rej_cancels_retries_and_reports_failed() {
    let server = MockKissServer::start().await;
    let mut cfg = base_config(server.addr.clone());
    cfg.tx_retry_delays_secs = vec![1, 1];
    let cla = AprsKissCla::new(cfg).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    let gw_addr = cla.gateway_cla_address();
    let (chat_id, mut chat_raw) =
        build_chat_bundle("dtn://n0call-10/chat", "dtn://f4abc/chat", b"Reject me");
    let res = cla
        .forward(
            None,
            &gw_addr,
            &chat_id,
            u64::try_from(chat_raw.len()).expect("len"),
            &mut chat_raw,
        )
        .await
        .expect("forward");
    assert!(matches!(res, ForwardBundleResult::Accepted));

    let tx1 = server
        .recv_tx_frame(Duration::from_secs(2))
        .await
        .expect("tx1");
    let ax1 = Ax25UiFrame::decode(&tx1.payload).expect("ax1");
    let msgno = match parse_aprs_message(&ax1.info).expect("parse") {
        AprsMessage::Text { msgno, .. } => msgno.expect("msgno"),
        other => panic!("unexpected {other:?}"),
    };

    let rej_info = format!(":N0CALL-10:rej{msgno}");
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], rej_info.as_bytes())
        .await;

    let outcomes = sink.wait_for_outcome(1).await;
    assert_eq!(outcomes[0].0, chat_id);
    assert!(matches!(outcomes[0].1, TransferOutcome::Failed));
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(1200))
            .await
            .is_none(),
        "no retries may be sent after receiving rej<msgno>"
    );

    cla.close().await;
}

#[tokio::test]
async fn duplex_mock_transport_end_to_end_and_zero_unsolicited_kiss_control_frames() {
    use dtnpm_cla_aprs_kiss::{KissBoxStream, KissTransport};

    struct DuplexTransport {
        client_end: Mutex<Option<KissBoxStream>>,
    }

    #[async_trait]
    impl KissTransport for DuplexTransport {
        async fn connect(&self, _addr: &str) -> dtnpm_cla_aprs_kiss::Result<KissBoxStream> {
            self.client_end
                .lock()
                .await
                .take()
                .ok_or_else(|| dtnpm_cla_aprs_kiss::AprsClaError::Kiss("exhausted".to_string()))
        }
    }

    let (client_end, mut tnc_end) = tokio::io::duplex(16 * 1024);
    let transport = Arc::new(DuplexTransport {
        client_end: Mutex::new(Some(Box::new(client_end))),
    });

    let cfg = Config {
        callsign: "N0CALL-10".to_string(),
        local_callsigns: vec!["N0CALL".to_string()],
        local_target_eid: Some("dtn://n0call-2/chat".to_string()),
        tx_retry_delays_secs: vec![],
        ..Config::default()
    };

    let cla = AprsKissCla::with_transport(cfg, transport).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");
    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    // Verify ZERO unsolicited KISS control frames are emitted upon connection.
    let mut probe = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(80), tnc_end.read(&mut probe))
            .await
            .is_err(),
        "CLA must not emit unsolicited KISS control frames on connect"
    );

    // Inject inbound APRS message over duplex
    let rx_ax25 = Ax25UiFrame {
        destination: Ax25Address::parse("APZDTN").expect("dst"),
        source: Ax25Address::parse("F4DUP-3").expect("src"),
        digipeaters: vec![],
        info: b":N0CALL   :Duplex OK{77".to_vec(),
    };
    let rx_wire = encode_data_frame(0, &rx_ax25.encode().expect("enc")).expect("kiss");
    tnc_end.write_all(&rx_wire).await.expect("write duplex");
    tnc_end.flush().await.expect("flush duplex");

    let dispatched = sink.wait_for_dispatched(1).await;
    let parsed = hardy_bpv7::parse::parse(dispatched[0].raw.clone()).expect("parse");
    assert_eq!(
        parsed.bundle.primary.id.source.to_string(),
        "dtn://f4dup-3/chat"
    );

    // Read outbound ACK frame from duplex and confirm command == CMD_DATA (0x00)
    let mut rx_buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), tnc_end.read(&mut rx_buf))
        .await
        .expect("ack timeout")
        .expect("read ack");
    let mut dec = KissStreamDecoder::new(MAX_KISS_FRAME_LEN);
    let frames = dec.push_bytes(&rx_buf[..n]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].command, CMD_DATA);
    let ack_ax = Ax25UiFrame::decode(&frames[0].payload).expect("ack ax25");
    assert_eq!(
        parse_aprs_message(&ack_ax.info).expect("parse ack"),
        AprsMessage::Ack {
            addressee: "F4DUP-3".to_string(),
            msgno: "77".to_string(),
        }
    );

    cla.close().await;
}

#[tokio::test]
async fn outbound_retry_exhaustion_reports_transfer_failed() {
    let server = MockKissServer::start().await;
    let mut cfg = base_config(server.addr.clone());
    cfg.tx_retry_delays_secs = vec![1];
    let cla = AprsKissCla::new(cfg).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    let gw_addr = cla.gateway_cla_address();
    let (chat_id, mut chat_raw) =
        build_chat_bundle("dtn://n0call-10/chat", "dtn://f4abc/chat", b"No ACK coming");
    let res = cla
        .forward(
            None,
            &gw_addr,
            &chat_id,
            u64::try_from(chat_raw.len()).expect("len"),
            &mut chat_raw,
        )
        .await
        .expect("forward");
    assert!(matches!(res, ForwardBundleResult::Accepted));

    // Initial TX + 1 retry = 2 frames, then final ACK wait expires -> TransferOutcome::Failed.
    let _tx1 = server
        .recv_tx_frame(Duration::from_secs(2))
        .await
        .expect("initial tx");
    let _tx2 = server
        .recv_tx_frame(Duration::from_secs(3))
        .await
        .expect("retry tx");

    let outcomes = sink.wait_for_outcome(1).await;
    assert_eq!(outcomes[0].0, chat_id);
    assert!(matches!(outcomes[0].1, TransferOutcome::Failed));

    assert!(
        server
            .recv_tx_frame(Duration::from_millis(1200))
            .await
            .is_none(),
        "no further retries may be sent after exhaustion"
    );

    cla.close().await;
}

#[tokio::test]
async fn stale_queued_retry_suppressed_when_ack_arrives_under_pacing() {
    let server = MockKissServer::start().await;
    let mut cfg = base_config(server.addr.clone());
    // Burst allows 2 frames immediately, then tight 20 B/s leaky bucket delays subsequent frames > 1.5s.
    cfg.burst_capacity_bytes = 110;
    cfg.rate_limit_bytes_per_sec = 20;
    cfg.tx_retry_delays_secs = vec![1, 1];

    let cla = AprsKissCla::new(cfg).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    let gw_addr = cla.gateway_cla_address();
    let (id1, mut raw1) = build_chat_bundle(
        "dtn://n0call-10/chat",
        "dtn://f4abc/chat",
        b"Message one for stale retry test",
    );
    let (id2, mut raw2) = build_chat_bundle(
        "dtn://n0call-10/chat",
        "dtn://f4def/chat",
        b"Message two drains burst budget",
    );

    assert!(matches!(
        cla.forward(
            None,
            &gw_addr,
            &id1,
            u64::try_from(raw1.len()).expect("len"),
            &mut raw1,
        )
        .await
        .expect("fwd1"),
        ForwardBundleResult::Accepted
    ));
    assert!(matches!(
        cla.forward(
            None,
            &gw_addr,
            &id2,
            u64::try_from(raw2.len()).expect("len"),
            &mut raw2,
        )
        .await
        .expect("fwd2"),
        ForwardBundleResult::Accepted
    ));

    let tx1 = server
        .recv_tx_frame(Duration::from_secs(2))
        .await
        .expect("tx1");
    let ax1 = Ax25UiFrame::decode(&tx1.payload).expect("ax1");
    let msgno1 = match parse_aprs_message(&ax1.info).expect("parse1") {
        AprsMessage::Text { msgno, .. } => msgno.expect("msgno1"),
        other => panic!("unexpected {other:?}"),
    };

    let tx2 = server
        .recv_tx_frame(Duration::from_secs(4))
        .await
        .expect("tx2");
    let ax2 = Ax25UiFrame::decode(&tx2.payload).expect("ax2");
    let msgno2 = match parse_aprs_message(&ax2.info).expect("parse2") {
        AprsMessage::Text { msgno, .. } => msgno.expect("msgno2"),
        other => panic!("unexpected {other:?}"),
    };

    // Wait just past the 1s retry deadline so retry #1 for msgno1 is enqueued in tx_queue
    // while blocked behind the 20 B/s leaky bucket, then deliver ACK for msgno1 and REJ for msgno2.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    server
        .send_ax25_ui(
            "F4ABC",
            "APZDTN",
            &[],
            format!(":N0CALL-10:ack{msgno1}").as_bytes(),
        )
        .await;
    server
        .send_ax25_ui(
            "F4DEF",
            "APZDTN",
            &[],
            format!(":N0CALL-10:rej{msgno2}").as_bytes(),
        )
        .await;

    let outcomes = sink.wait_for_outcome(2).await;
    assert!(
        outcomes
            .iter()
            .any(|(id, o)| *id == id1 && matches!(o, TransferOutcome::Completed))
    );
    assert!(
        outcomes
            .iter()
            .any(|(id, o)| *id == id2 && matches!(o, TransferOutcome::Failed))
    );

    // Wait past the leaky bucket delay to confirm no stale queued retry escapes onto RF.
    if let Some(f) = server.recv_tx_frame(Duration::from_millis(2500)).await {
        let ax = Ax25UiFrame::decode(&f.payload).expect("ax");
        panic!(
            "stale retry leaked onto RF after ACK/REJ: {:?}",
            parse_aprs_message(&ax.info)
        );
    }

    cla.close().await;
}

#[tokio::test]
async fn transient_bpa_refusal_does_not_poison_dedup_cache() {
    let server = MockKissServer::start().await;
    let cfg = base_config(server.addr.clone());
    let cla = AprsKissCla::new(cfg).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    // 1. Transient refusal from BPA: no bundle dispatched, no RF ACK, and dedup cache NOT poisoned.
    sink.refuse_dispatch.store(true, Ordering::Release);
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], b":N0CALL   :Retry after refusal{21")
        .await;
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(150))
            .await
            .is_none(),
        "no RF ACK may be sent on BPA refusal"
    );
    assert!(sink.dispatched.lock().await.is_empty());

    // 2. BPA recovers; sender retransmits the exact same APRS frame -> must succeed now!
    sink.refuse_dispatch.store(false, Ordering::Release);
    server
        .send_ax25_ui("F4ABC", "APZDTN", &[], b":N0CALL   :Retry after refusal{21")
        .await;

    let dispatched = sink.wait_for_dispatched(1).await;
    let parsed = hardy_bpv7::parse::parse(dispatched[0].raw.clone()).expect("valid bundle");
    let payload = parsed
        .bundle
        .blocks
        .get(&1)
        .and_then(|b| b.payload(&dispatched[0].raw))
        .expect("payload");
    assert_eq!(payload, b"Retry after refusal");

    let ack = server
        .recv_tx_frame(Duration::from_secs(2))
        .await
        .expect("expected RF ACK after retry recovery");
    let ack_ax = Ax25UiFrame::decode(&ack.payload).expect("ack ax25");
    assert_eq!(
        parse_aprs_message(&ack_ax.info).expect("parse ack"),
        AprsMessage::Ack {
            addressee: "F4ABC".to_string(),
            msgno: "21".to_string(),
        }
    );

    cla.close().await;
}

#[tokio::test]
async fn nonzero_kiss_port_and_non_data_frame_filtering() {
    use dtnpm_cla_aprs_kiss::FEND;

    let server = MockKissServer::start().await;
    let mut cfg = base_config(server.addr.clone());
    cfg.kiss_port = 3;
    let cla = AprsKissCla::new(cfg).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    let make_ax25 = |info: &[u8]| {
        Ax25UiFrame {
            destination: Ax25Address::parse("APZDTN").expect("tocall"),
            source: Ax25Address::parse("F4PORT").expect("src"),
            digipeaters: vec![],
            info: info.to_vec(),
        }
        .encode()
        .expect("encode ax25")
    };

    // 1. Port 0 DATA frame -> ignored because configured kiss_port == 3.
    let wrong_port_wire =
        encode_data_frame(0, &make_ax25(b":N0CALL   :Wrong port{1")).expect("kiss p0");
    server.send_raw_kiss(wrong_port_wire).await;

    // 2. Port 3 non-DATA command (command = 0x01, type_byte = 0x31) -> ignored.
    let mut non_data_wire = vec![FEND, (3u8 << 4) | 0x01];
    non_data_wire.extend_from_slice(&make_ax25(b":N0CALL   :Non data{2"));
    non_data_wire.push(FEND);
    server.send_raw_kiss(non_data_wire).await;

    // 3. Port 3 DATA frame -> accepted, and RF ACK emitted on port 3.
    let valid_wire = encode_data_frame(3, &make_ax25(b":N0CALL   :Right port{3")).expect("kiss p3");
    server.send_raw_kiss(valid_wire).await;

    let dispatched = sink.wait_for_dispatched(1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(sink.dispatched.lock().await.len(), 1);
    let parsed = hardy_bpv7::parse::parse(dispatched[0].raw.clone()).expect("parse");
    let payload = parsed
        .bundle
        .blocks
        .get(&1)
        .and_then(|b| b.payload(&dispatched[0].raw))
        .expect("payload");
    assert_eq!(payload, b"Right port");

    let ack = server
        .recv_tx_frame(Duration::from_secs(2))
        .await
        .expect("expected ACK on kiss port 3");
    assert_eq!(ack.port, 3);
    assert_eq!(ack.command, CMD_DATA);

    cla.close().await;
}

#[tokio::test]
async fn reconnect_stops_after_max_retries_exhaustion() {
    use dtnpm_cla_aprs_kiss::{AprsClaError, KissBoxStream, KissTransport};

    struct FailingTransport {
        attempts: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl KissTransport for FailingTransport {
        async fn connect(&self, _addr: &str) -> dtnpm_cla_aprs_kiss::Result<KissBoxStream> {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            Err(AprsClaError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "mock TNC unavailable",
            )))
        }
    }

    let attempts = Arc::new(AtomicUsize::new(0));
    let transport = Arc::new(FailingTransport {
        attempts: Arc::clone(&attempts),
    });

    let cfg = Config {
        callsign: "N0CALL-10".to_string(),
        reconnect_initial_ms: 20,
        reconnect_max_ms: 40,
        max_retries: Some(2),
        ..Config::default()
    };

    let cla = AprsKissCla::with_transport(cfg, transport).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;

    // Initial dial + 2 backoff retries = 3 total attempts, then stops in Disconnected state.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if attempts.load(Ordering::Acquire) >= 1
            && cla.state().await == ClaLifecycleState::Disconnected
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "driver did not stop in Disconnected after max_retries (attempts={}, state={:?})",
            attempts.load(Ordering::Acquire),
            cla.state().await
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let count_at_stop = attempts.load(Ordering::Acquire);
    assert_eq!(count_at_stop, 3);

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        attempts.load(Ordering::Acquire),
        count_at_stop,
        "driver must stop dialing after max_retries exhaustion"
    );

    cla.close().await;
}

#[tokio::test]
async fn forward_rejects_bundle_exceeding_max_forward_bundle_len() {
    let server = MockKissServer::start().await;
    let cfg = base_config(server.addr.clone());
    let cla = AprsKissCla::new(cfg).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");

    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    let gw_addr = cla.gateway_cla_address();
    let (id, mut empty_stream) =
        build_chat_bundle("dtn://n0call-10/chat", "dtn://f4abc/chat", b"hi");
    let oversized_len = dtnpm_cla_aprs_kiss::MAX_FORWARD_BUNDLE_LEN + 1;
    let Err(err) = cla
        .forward(None, &gw_addr, &id, oversized_len, &mut empty_stream)
        .await
    else {
        panic!("bundle exceeding MAX_FORWARD_BUNDLE_LEN must fail");
    };
    let msg = err.to_string();
    assert!(
        msg.contains(&dtnpm_cla_aprs_kiss::MAX_FORWARD_BUNDLE_LEN.to_string()),
        "error should report MAX_FORWARD_BUNDLE_LEN ceiling, got: {msg}"
    );

    cla.close().await;
}

#[tokio::test]
async fn aprs_weather_and_telemetry_senml_ingress_opt_in_dedup_and_no_ack() {
    let server = MockKissServer::start().await;

    // 1. Default config (`senml_target_eid = None`) MUST reject weather & telemetry fail-closed.
    let cfg_default = base_config(server.addr.clone());
    assert!(cfg_default.senml_target_eid.is_none());
    let cla_default = AprsKissCla::new(cfg_default).expect("create default cla");
    let sink_default = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");
    cla_default
        .on_register(
            Box::new(SinkForwarder(Arc::clone(&sink_default))),
            std::slice::from_ref(&local_node),
            None,
        )
        .await;
    wait_for_state(&cla_default, ClaLifecycleState::Connected).await;

    server
        .send_ax25_ui(
            "WX1STA-13",
            "APRS",
            &["WIDE1-1*"],
            b"!4903.50N/07201.75W_220/010g015t077r000p000P000h50b10132",
        )
        .await;
    server
        .send_ax25_ui("TEL1", "APRS", &[], b"T#001,100,200,050,025,010,10101010")
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert!(
        sink_default.dispatched.lock().await.is_empty(),
        "weather and telemetry MUST be rejected by default when senml_target_eid is None"
    );
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(150))
            .await
            .is_none(),
        "broadcast sensor frames MUST NOT emit RF ACKs"
    );
    let snap_default = cla_default.snapshot().await.expect("snapshot");
    assert_eq!(snap_default.rx_rejected_frames, 2);
    assert_eq!(snap_default.rx_senml_bundles, 0);
    cla_default.close().await;

    // 2. Opt-in `senml_target_eid = Some("dtn://n0call-2/senml")` accepts weather & telemetry
    //    with `PARM.`/`UNIT.`/`EQNS.`/`BITS.` caching, dedup, transient refusal recovery, and zero RF ACKs.
    let mut cfg_opt_in = base_config(server.addr.clone());
    cfg_opt_in.senml_target_eid = Some("dtn://n0call-2/senml".to_string());
    let cla = AprsKissCla::new(cfg_opt_in).expect("create opt-in senml cla");
    let sink = Arc::new(RecordingSink::new());
    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        std::slice::from_ref(&local_node),
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    // 2a. Position weather + duplicate digipeated copy -> only 1 SenML bundle dispatched.
    let wx_info = b"!4903.50N/07201.75W_220/010g020t077r010p100P050h00b10132L500";
    server
        .send_ax25_ui("WX1STA-13", "APRS", &["WIDE1-1*"], wx_info)
        .await;
    server
        .send_ax25_ui("WX1STA-13", "APRS", &["WIDE1-1*", "WIDE2-1*"], wx_info)
        .await;

    let dispatched = sink.wait_for_dispatched(1).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(sink.dispatched.lock().await.len(), 1);

    let parsed_wx = hardy_bpv7::parse::parse(dispatched[0].raw.clone()).expect("valid BPv7");
    assert_eq!(
        parsed_wx.bundle.primary.id.source.to_string(),
        "dtn://wx1sta-13/senml"
    );
    assert_eq!(
        parsed_wx.bundle.primary.destination.to_string(),
        "dtn://n0call-2/senml"
    );
    // Unsigned BPv7 bundle (no BPSec BIB block type 11)
    assert!(
        !parsed_wx
            .bundle
            .blocks
            .values()
            .any(|b| matches!(b.block_type, hardy_bpv7::block::Type::BlockIntegrity)),
        "APRS-originated SenML bundle must remain unsigned"
    );
    let wx_payload = parsed_wx
        .bundle
        .blocks
        .get(&1)
        .and_then(|b| b.payload(&parsed_wx.data))
        .expect("payload block");
    let wx_json: Vec<serde_json::Value> =
        serde_json::from_slice(wx_payload).expect("valid SenML JSON");
    assert_eq!(wx_json[0]["bn"], "urn:dev:aprs:WX1STA-13:");
    assert!(wx_json[0]["bt"].as_f64().is_some_and(|t| t > 268_435_456.0));
    let temp_rec = wx_json
        .iter()
        .find(|r| r["n"] == "temp")
        .expect("temp metric");
    assert_eq!(temp_rec["u"], "Cel");
    assert_eq!(temp_rec["v"], 25.0);
    let hum_rec = wx_json
        .iter()
        .find(|r| r["n"] == "humidity")
        .expect("humidity metric");
    assert_eq!(hum_rec["u"], "%RH");
    assert_eq!(hum_rec["v"], 100.0);
    let press_rec = wx_json
        .iter()
        .find(|r| r["n"] == "pressure")
        .expect("pressure metric");
    assert_eq!(press_rec["u"], "Pa");
    assert_eq!(press_rec["v"], 101_320.0);

    // 2b. Telemetry metadata (`PARM.`, `UNIT.`, `EQNS.`, `BITS.`) updates cache without emitting bundles.
    server
        .send_ax25_ui(
            "TEL1",
            "APRS",
            &[],
            b":TEL1     :PARM.BattV,TempC,SolarI,RSSI,CPU,Door,Heater,B3,B4,B5,B6,B7,B8",
        )
        .await;
    server
        .send_ax25_ui("TEL1", "APRS", &[], b":TEL1     :UNIT.V,Cel,mA,dBm,%")
        .await;
    server
        .send_ax25_ui(
            "TEL1",
            "APRS",
            &[],
            b":TEL1     :EQNS.0,0.05,0,0,0.5,-40,0,1,0,0,1,0,0,1,0",
        )
        .await;
    server
        .send_ax25_ui("TEL1", "APRS", &[], b":TEL1     :BITS.10111111,TestNode")
        .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        sink.dispatched.lock().await.len(),
        1,
        "telemetry metadata messages must NOT emit BPv7 bundles"
    );

    // 2c. Transient BPA refusal removes dedup entry so retransmission succeeds.
    sink.refuse_dispatch.store(true, Ordering::Release);
    server
        .send_ax25_ui("TEL1", "APRS", &[], b"T#042,250,130,015,080,050,10000001")
        .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(sink.dispatched.lock().await.len(), 1);

    sink.refuse_dispatch.store(false, Ordering::Release);
    server
        .send_ax25_ui("TEL1", "APRS", &[], b"T#042,250,130,015,080,050,10000001")
        .await;
    let dispatched2 = sink.wait_for_dispatched(2).await;

    let parsed_tel = hardy_bpv7::parse::parse(dispatched2[1].raw.clone()).expect("valid BPv7");
    assert_eq!(
        parsed_tel.bundle.primary.id.source.to_string(),
        "dtn://tel1/senml"
    );
    assert_eq!(
        parsed_tel.bundle.primary.destination.to_string(),
        "dtn://n0call-2/senml"
    );
    let tel_payload = parsed_tel
        .bundle
        .blocks
        .get(&1)
        .and_then(|b| b.payload(&parsed_tel.data))
        .expect("payload block");
    let tel_json: Vec<serde_json::Value> =
        serde_json::from_slice(tel_payload).expect("valid telemetry SenML JSON");
    assert_eq!(tel_json[0]["bn"], "urn:dev:aprs:TEL1:");
    assert_eq!(tel_json[0]["n"], "BattV");
    assert_eq!(tel_json[0]["u"], "V");
    assert_eq!(tel_json[0]["v"], 12.5);
    assert_eq!(tel_json[1]["n"], "TempC");
    assert_eq!(tel_json[1]["u"], "Cel");
    assert_eq!(tel_json[1]["v"], 25.0);
    // Bit 0: raw 1, sense 1 -> true; Bit 1: raw 0, sense 0 (active-low) -> true; Bit 2: raw 0, sense 1 -> false
    assert_eq!(tel_json[5]["n"], "Door");
    assert_eq!(tel_json[5]["vb"], true);
    assert_eq!(tel_json[6]["n"], "Heater");
    assert_eq!(tel_json[6]["vb"], true);
    assert_eq!(tel_json[7]["n"], "B3");
    assert_eq!(tel_json[7]["vb"], false);

    // 2d. Confirm ZERO RF ACK frames were ever transmitted for sensor or metadata frames.
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(150))
            .await
            .is_none(),
        "sensor & telemetry metadata frames must NEVER emit RF ACKs"
    );

    let snap = cla.snapshot().await.expect("snapshot");
    assert_eq!(snap.rx_senml_bundles, 2);
    assert_eq!(snap.rx_dedup_dropped, 1);
    assert_eq!(snap.telemetry_meta_stations, 1);

    cla.close().await;
}

#[tokio::test]
async fn custom_rego_can_filter_weather_by_temperature_and_force_no_ack() {
    let custom_rego = r#"
package dtn.aprs.ingress
import rego.v1

default decision := {"status": "rejected", "reason": "denied"}

decision := {
    "status": "accepted",
    "kind": "senml",
    "source_eid": sprintf("dtn://%s/senml", [input.source_dtn_node]),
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

    let tmp_policy = tempfile::NamedTempFile::new().expect("temp policy");
    std::fs::write(tmp_policy.path(), custom_rego).expect("write policy");

    let server = MockKissServer::start().await;
    let mut cfg = base_config(server.addr.clone());
    cfg.ingress_policy_path = Some(tmp_policy.path().to_path_buf());
    cfg.max_spray_quota = 4;
    cfg.max_lifetime_secs = 3600;
    cfg.max_hop_limit = 8;

    let cla = AprsKissCla::new(cfg).expect("create cla");
    let sink = Arc::new(RecordingSink::new());
    let local_node: NodeId = "dtn://n0call-10/".parse().expect("node id");
    cla.on_register(
        Box::new(SinkForwarder(Arc::clone(&sink))),
        &[local_node],
        None,
    )
    .await;
    wait_for_state(&cla, ClaLifecycleState::Connected).await;

    // Cold weather (32 F = 0 C < 20 C) -> rejected by custom Rego
    server
        .send_ax25_ui("WX2CLD", "APRS", &[], b"_10090556c000s000g000t032h50b10132")
        .await;
    // Warm weather (77 F = 25 C >= 20 C) -> accepted with clamped caps and send_ack forced false
    server
        .send_ax25_ui("WX2WRM", "APRS", &[], b"_10090556c090s005g010t077h50b10132")
        .await;

    let dispatched = sink.wait_for_dispatched(1).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(sink.dispatched.lock().await.len(), 1);

    let parsed = hardy_bpv7::parse::parse(dispatched[0].raw.clone()).expect("parse bundle");
    assert_eq!(
        parsed.bundle.primary.id.source.to_string(),
        "dtn://wx2wrm/senml"
    );
    assert_eq!(
        parsed.bundle.primary.lifetime,
        Duration::from_secs(3600),
        "lifetime must be clamped to max_lifetime_secs"
    );
    let ext = extract_routing_extensions(&parsed.bundle, &parsed.data);
    assert_eq!(
        ext.hop_count.expect("hop count").limit,
        8,
        "hop limit must be clamped to max_hop_limit"
    );
    assert_eq!(
        ext.spray_permit,
        Some(4),
        "spray quota must be clamped to max_spray_quota"
    );
    assert!(
        server
            .recv_tx_frame(Duration::from_millis(150))
            .await
            .is_none(),
        "send_ack must be forced false even if custom Rego requests send_ack=true"
    );

    cla.close().await;
}
