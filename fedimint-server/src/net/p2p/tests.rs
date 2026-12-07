use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use anyhow::anyhow;
use async_trait::async_trait;
use fedimint_core::{PeerId, runtime};
use fedimint_server_core::dashboard_ui::{ConnectionType, P2PConnectionStatus};
use futures::{StreamExt, future, stream};
use tokio::sync::{Notify, broadcast, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::{
    P2PConnection, P2PConnectionSMCommon, P2PConnectionSMState, P2PConnectionState,
    P2PConnectionStateMachine, P2PMessageOrder, SEQUENTIAL_FRAME_READS_SWITCH,
    set_sequential_frame_reads,
};
use crate::net::p2p_connection::{
    DynConnectionStatusUpdates, DynIP2PFrame, DynP2PConnection, IP2PConnection, IP2PFrame,
    P2PPathKey, P2PTransportStats,
};
use crate::net::p2p_connector::{DynP2PConnector, IP2PConnector};

#[derive(Clone, Copy)]
enum UpdateStream {
    Events,
    ClosedOnceThenPending,
}

#[derive(Clone)]
struct FakeConnectionControl {
    status: Arc<Mutex<Option<ConnectionType>>>,
    update_during_snapshot: Arc<Mutex<Option<ConnectionType>>>,
    updates: broadcast::Sender<()>,
    subscriptions: Arc<AtomicUsize>,
    update_stream_polls: Arc<AtomicUsize>,
    disconnect: Arc<Notify>,
    update_stream: UpdateStream,
    transport: Arc<Mutex<Option<P2PTransportStats>>>,
    rtt: Arc<Mutex<Option<Duration>>>,
}

impl FakeConnectionControl {
    fn new(status: ConnectionType) -> Self {
        Self::from_status(Some(status))
    }

    fn from_status(status: Option<ConnectionType>) -> Self {
        let (updates, _) = broadcast::channel(8);
        Self {
            status: Arc::new(Mutex::new(status)),
            update_during_snapshot: Arc::new(Mutex::new(None)),
            updates,
            subscriptions: Arc::new(AtomicUsize::new(0)),
            update_stream_polls: Arc::new(AtomicUsize::new(0)),
            disconnect: Arc::new(Notify::new()),
            update_stream: UpdateStream::Events,
            transport: Arc::new(Mutex::new(None)),
            rtt: Arc::new(Mutex::new(None)),
        }
    }

    fn with_closed_update_stream(mut self) -> Self {
        self.update_stream = UpdateStream::ClosedOnceThenPending;
        self
    }

    fn unknown() -> Self {
        Self::from_status(None)
    }

    fn update_status(&self, status: ConnectionType) {
        *self.status.lock().expect("status mutex poisoned") = Some(status);
        let _ = self.updates.send(());
    }

    fn update_status_during_next_snapshot(&self, status: ConnectionType) {
        *self
            .update_during_snapshot
            .lock()
            .expect("snapshot mutex poisoned") = Some(status);
    }

    fn disconnect(&self) {
        self.disconnect.notify_one();
    }

    fn set_transport(&self, transport: P2PTransportStats, rtt: Option<Duration>) {
        *self.transport.lock().expect("transport mutex poisoned") = Some(transport);
        *self.rtt.lock().expect("rtt mutex poisoned") = rtt;
    }

    fn subscriptions(&self) -> usize {
        self.subscriptions.load(Ordering::Relaxed)
    }
}

struct FakeConnection {
    control: FakeConnectionControl,
}

impl FakeConnection {
    fn new(control: FakeConnectionControl) -> Self {
        Self { control }
    }
}

#[async_trait]
impl IP2PConnection<u64> for FakeConnection {
    async fn send(&self, _message: u64) -> anyhow::Result<()> {
        Ok(())
    }

    async fn receive(&self) -> anyhow::Result<DynIP2PFrame<u64>> {
        self.control.disconnect.notified().await;
        Err(anyhow!("fake connection disconnected"))
    }

    fn rtt(&self) -> Option<Duration> {
        *self.control.rtt.lock().expect("rtt mutex poisoned")
    }

    fn transport_stats(&self) -> Option<P2PTransportStats> {
        self.control
            .transport
            .lock()
            .expect("transport mutex poisoned")
            .clone()
    }

    fn connection_type(&self) -> Option<ConnectionType> {
        let status = *self.control.status.lock().expect("status mutex poisoned");
        if let Some(next_status) = self
            .control
            .update_during_snapshot
            .lock()
            .expect("snapshot mutex poisoned")
            .take()
        {
            *self.control.status.lock().expect("status mutex poisoned") = Some(next_status);
            let _ = self.control.updates.send(());
        }
        status
    }

    fn connection_status_updates(&self) -> Option<DynConnectionStatusUpdates> {
        let subscription = self.control.subscriptions.fetch_add(1, Ordering::Relaxed);
        match self.control.update_stream {
            UpdateStream::Events => {
                let receiver = self.control.updates.subscribe();
                Some(
                    stream::unfold(receiver, |mut receiver| async move {
                        match receiver.recv().await {
                            Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => {
                                Some(((), receiver))
                            }
                            Err(broadcast::error::RecvError::Closed) => None,
                        }
                    })
                    .boxed(),
                )
            }
            UpdateStream::ClosedOnceThenPending if subscription == 0 => {
                let polls = self.control.update_stream_polls.clone();
                Some(
                    stream::poll_fn(move |_| {
                        polls.fetch_add(1, Ordering::Relaxed);
                        Poll::Ready(None)
                    })
                    .boxed(),
                )
            }
            UpdateStream::ClosedOnceThenPending => Some(stream::pending().boxed()),
        }
    }
}

struct PendingConnector {
    fallback: Option<ConnectionType>,
}

#[async_trait]
impl IP2PConnector<u64> for PendingConnector {
    fn peers(&self) -> Vec<PeerId> {
        vec![PeerId::from(0)]
    }

    async fn connect(&self, _peer: PeerId) -> anyhow::Result<DynP2PConnection<u64>> {
        future::pending().await
    }

    async fn accept(&self) -> anyhow::Result<(PeerId, DynP2PConnection<u64>)> {
        future::pending().await
    }

    fn connection_type(&self, _peer: PeerId) -> Option<ConnectionType> {
        self.fallback
    }
}

struct StatusMachineHarness {
    connection_sender: async_channel::Sender<DynP2PConnection<u64>>,
    status_receiver: watch::Receiver<P2PConnectionState>,
    _outgoing_sender: async_channel::Sender<u64>,
    _incoming_receiver: async_channel::Receiver<u64>,
    task: JoinHandle<()>,
}

#[derive(Clone, Copy)]
enum ExpectedStatus {
    Connected(ConnectionType),
    Disconnected,
}

impl StatusMachineHarness {
    fn spawn(connection: FakeConnection) -> Self {
        Self::spawn_with_fallback(connection, None)
    }

    fn spawn_with_fallback(connection: FakeConnection, fallback: Option<ConnectionType>) -> Self {
        Self::spawn_for_peer(connection, fallback, PeerId::from(0))
    }

    fn spawn_for_peer(
        connection: FakeConnection,
        fallback: Option<ConnectionType>,
        peer_id: PeerId,
    ) -> Self {
        let (connection_sender, incoming_connections) = async_channel::bounded(4);
        let (outgoing_sender, outgoing_receiver) = async_channel::bounded(5);
        let (incoming_sender, incoming_receiver) = async_channel::bounded(5);
        let (status_sender, status_receiver) = watch::channel(P2PConnectionState {
            connected: None,
            last_error: None,
        });
        let connector: DynP2PConnector<u64> = Arc::new(PendingConnector { fallback });
        let mut state_machine = P2PConnectionStateMachine {
            state: P2PConnectionSMState::Connected(Arc::new(connection)),
            common: P2PConnectionSMCommon {
                metrics: test_metrics().clone(),
                incoming_sender,
                outgoing_receiver,
                our_id: PeerId::from(1),
                our_id_str: "1".to_owned(),
                peer_id,
                peer_id_str: peer_id.to_string(),
                connector,
                incoming_connections,
                status_sender,
                max_connection_age: None,
                connection_deadline: None,
                message_order: P2PMessageOrder::Sent,
            },
        };
        let task = runtime::spawn("p2p-status-machine-test", async move {
            while let Some(next) = state_machine.state_transition().await {
                state_machine = next;
            }
        });

        Self {
            connection_sender,
            status_receiver,
            _outgoing_sender: outgoing_sender,
            _incoming_receiver: incoming_receiver,
            task,
        }
    }

    async fn wait_for_status(&mut self, expected: ExpectedStatus) {
        timeout(Duration::from_secs(1), async {
            loop {
                let matches = match (
                    expected,
                    self.status_receiver.borrow_and_update().connected.as_ref(),
                ) {
                    (ExpectedStatus::Disconnected, None) => true,
                    (ExpectedStatus::Connected(expected), Some(actual)) => {
                        actual.conn_type == Some(expected)
                    }
                    _ => false,
                };
                if matches {
                    return;
                }
                self.status_receiver
                    .changed()
                    .await
                    .expect("status sender remains alive");
            }
        })
        .await
        .expect("expected connection status update");
    }

    fn current_status(&mut self) -> Option<P2PConnectionStatus> {
        self.status_receiver.borrow_and_update().connected.clone()
    }
}

impl Drop for StatusMachineHarness {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The per-peer transport metrics of the test peer, which no other test uses.
#[derive(Debug, PartialEq)]
struct TransportMetrics {
    sent_bytes: u64,
    received_bytes: u64,
    lost_packets: u64,
    congestion_events: u64,
    /// `None` when the gauge has no series for the peer.
    congestion_window_bytes: Option<i64>,
    rtt_seconds: Option<f64>,
}

const TRANSPORT_PEER: &str = "7";

fn transport_metrics() -> TransportMetrics {
    use fedimint_metrics::prometheus::core::Collector as _;
    use fedimint_metrics::prometheus::proto::MetricFamily;

    let counter = |vec: &fedimint_metrics::prometheus::IntCounterVec, labels: &[&str]| {
        vec.with_label_values(labels).get()
    };
    let has_series = |families: Vec<MetricFamily>| {
        families
            .iter()
            .flat_map(MetricFamily::get_metric)
            .any(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "peer_id" && label.value() == TRANSPORT_PEER)
            })
    };
    let labels = ["1", TRANSPORT_PEER];
    TransportMetrics {
        sent_bytes: counter(
            &test_metrics().peer_transport_bytes,
            &["1", TRANSPORT_PEER, "outgoing"],
        ),
        received_bytes: counter(
            &test_metrics().peer_transport_bytes,
            &["1", TRANSPORT_PEER, "incoming"],
        ),
        lost_packets: counter(&test_metrics().peer_transport_lost_packets, &labels),
        congestion_events: counter(&test_metrics().peer_transport_congestion_events, &labels),
        congestion_window_bytes: has_series(
            test_metrics()
                .peer_transport_congestion_window_bytes
                .collect(),
        )
        .then(|| {
            test_metrics()
                .peer_transport_congestion_window_bytes
                .with_label_values(&labels)
                .get()
        }),
        rtt_seconds: has_series(test_metrics().peer_transport_rtt_seconds.collect()).then(|| {
            test_metrics()
                .peer_transport_rtt_seconds
                .with_label_values(&labels)
                .get()
        }),
    }
}

async fn wait_for_transport_metrics(expected: TransportMetrics) {
    let result = timeout(Duration::from_mins(5), async {
        while transport_metrics() != expected {
            runtime::sleep(Duration::from_secs(1)).await;
        }
    })
    .await;
    assert!(
        result.is_ok(),
        "transport metrics stayed at {:?}, expected {expected:?}",
        transport_metrics()
    );
}

fn transport(
    sent_bytes: u64,
    received_bytes: u64,
    lost_packets: u64,
    congestion_events: &[(P2PPathKey, u64)],
    congestion_window_bytes: Option<u64>,
) -> P2PTransportStats {
    P2PTransportStats {
        sent_bytes,
        received_bytes,
        lost_packets,
        congestion_events: congestion_events.iter().copied().collect(),
        congestion_window_bytes,
    }
}

fn path(id: u32) -> P2PPathKey {
    P2PPathKey::IrohV1(iroh_next::endpoint::PathId::from(id))
}

#[tokio::test(start_paused = true)]
async fn transport_metrics_accumulate_across_connections_and_paths() {
    let rtt = Some(Duration::from_millis(40));
    let first = FakeConnectionControl::new(ConnectionType::Direct);
    first.set_transport(transport(1000, 300, 2, &[(path(0), 10)], Some(5000)), rtt);
    let mut harness = StatusMachineHarness::spawn_for_peer(
        FakeConnection::new(first.clone()),
        None,
        TRANSPORT_PEER.parse().expect("valid peer id"),
    );
    harness
        .wait_for_status(ExpectedStatus::Connected(ConnectionType::Direct))
        .await;

    // The periodic refresh adds this connection's counters once, however
    // often it runs.
    wait_for_transport_metrics(TransportMetrics {
        sent_bytes: 1000,
        received_bytes: 300,
        lost_packets: 2,
        congestion_events: 10,
        congestion_window_bytes: Some(5000),
        rtt_seconds: Some(0.04),
    })
    .await;
    runtime::sleep(Duration::from_mins(1)).await;
    assert_eq!(transport_metrics().sent_bytes, 1000);

    // The connection migrates to a path that has already counted more
    // events than the old one. All of the new path's events count.
    first.set_transport(
        transport(1500, 300, 2, &[(path(0), 10), (path(1), 15)], Some(4000)),
        rtt,
    );
    wait_for_transport_metrics(TransportMetrics {
        sent_bytes: 1500,
        received_bytes: 300,
        lost_packets: 2,
        congestion_events: 10 + 15,
        congestion_window_bytes: Some(4000),
        rtt_seconds: Some(0.04),
    })
    .await;

    // The old path closes. With no selected path and no RTT estimate, the
    // gauges show nothing rather than stale values.
    first.set_transport(transport(1600, 300, 2, &[(path(1), 16)], None), None);
    wait_for_transport_metrics(TransportMetrics {
        sent_bytes: 1600,
        received_bytes: 300,
        lost_packets: 2,
        congestion_events: 10 + 16,
        congestion_window_bytes: None,
        rtt_seconds: None,
    })
    .await;

    // The replacement connection starts its own counters. Counts of the
    // replaced connection since the last refresh are recorded first.
    first.set_transport(transport(1700, 310, 3, &[(path(1), 17)], None), None);
    let second = FakeConnectionControl::new(ConnectionType::Direct);
    second.set_transport(
        transport(1800, 50, 0, &[(P2PPathKey::Single, 0)], Some(9000)),
        Some(Duration::from_millis(90)),
    );
    harness
        .connection_sender
        .send(Arc::new(FakeConnection::new(second.clone())))
        .await
        .expect("state machine accepts replacement");
    wait_for_transport_metrics(TransportMetrics {
        sent_bytes: 1700 + 1800,
        received_bytes: 310 + 50,
        lost_packets: 3,
        congestion_events: 10 + 17,
        congestion_window_bytes: Some(9000),
        rtt_seconds: Some(0.09),
    })
    .await;

    // Counters added after the last refresh are recorded on disconnect, and
    // the peer has no current RTT or window afterwards.
    second.set_transport(
        transport(2000, 60, 1, &[(P2PPathKey::Single, 2)], Some(9000)),
        Some(Duration::from_millis(90)),
    );
    second.disconnect();
    harness.wait_for_status(ExpectedStatus::Disconnected).await;
    assert_eq!(
        transport_metrics(),
        TransportMetrics {
            sent_bytes: 1700 + 2000,
            received_bytes: 310 + 60,
            lost_packets: 3 + 1,
            congestion_events: 10 + 17 + 2,
            congestion_window_bytes: None,
            rtt_seconds: None,
        }
    );
}

#[tokio::test]
async fn status_event_refreshes_connection_metadata_without_p2p_message() {
    let control = FakeConnectionControl::new(ConnectionType::Relay);
    let mut harness = StatusMachineHarness::spawn(FakeConnection::new(control.clone()));
    harness
        .wait_for_status(ExpectedStatus::Connected(ConnectionType::Relay))
        .await;

    control.update_status(ConnectionType::Direct);
    harness
        .wait_for_status(ExpectedStatus::Connected(ConnectionType::Direct))
        .await;
}

#[tokio::test]
async fn connector_status_remains_fallback_for_unknown_live_connection() {
    let control = FakeConnectionControl::unknown();
    let mut harness = StatusMachineHarness::spawn_with_fallback(
        FakeConnection::new(control),
        Some(ConnectionType::Relay),
    );

    harness
        .wait_for_status(ExpectedStatus::Connected(ConnectionType::Relay))
        .await;
}

#[tokio::test]
async fn subscribes_before_snapshot_to_close_status_update_race() {
    let control = FakeConnectionControl::new(ConnectionType::Relay);
    control.update_status_during_next_snapshot(ConnectionType::Direct);
    let mut harness = StatusMachineHarness::spawn(FakeConnection::new(control.clone()));

    // An update emitted while the initial snapshot is taken must still be seen.
    // The connected state now holds one subscription for the lifetime of the
    // connection and refreshes in place, rather than re-entering (and so
    // re-subscribing) once per status event.
    harness
        .wait_for_status(ExpectedStatus::Connected(ConnectionType::Direct))
        .await;
    assert!(control.subscriptions() >= 1);
}

#[tokio::test]
async fn superseded_connection_events_do_not_replace_current_status() {
    let old_control = FakeConnectionControl::new(ConnectionType::Relay);
    let mut harness = StatusMachineHarness::spawn(FakeConnection::new(old_control.clone()));
    harness
        .wait_for_status(ExpectedStatus::Connected(ConnectionType::Relay))
        .await;

    let new_control = FakeConnectionControl::new(ConnectionType::Direct);
    harness
        .connection_sender
        .send(Arc::new(FakeConnection::new(new_control)))
        .await
        .expect("state machine receives replacement connection");
    harness
        .wait_for_status(ExpectedStatus::Connected(ConnectionType::Direct))
        .await;

    assert_eq!(old_control.updates.receiver_count(), 0);
    old_control.update_status(ConnectionType::Mixed);
    assert_eq!(
        harness.current_status().and_then(|status| status.conn_type),
        Some(ConnectionType::Direct)
    );
}

#[tokio::test]
async fn disconnect_clears_status_and_drops_old_updates() {
    let control = FakeConnectionControl::new(ConnectionType::Relay);
    let mut harness = StatusMachineHarness::spawn(FakeConnection::new(control.clone()));
    harness
        .wait_for_status(ExpectedStatus::Connected(ConnectionType::Relay))
        .await;

    control.disconnect();
    harness.wait_for_status(ExpectedStatus::Disconnected).await;

    assert_eq!(control.updates.receiver_count(), 0);
    control.update_status(ConnectionType::Direct);
    assert_eq!(harness.current_status(), None);
}

#[tokio::test]
async fn closed_status_stream_does_not_spin() {
    let control = FakeConnectionControl::new(ConnectionType::Relay).with_closed_update_stream();
    let mut harness = StatusMachineHarness::spawn(FakeConnection::new(control.clone()));
    harness
        .wait_for_status(ExpectedStatus::Connected(ConnectionType::Relay))
        .await;

    timeout(Duration::from_secs(1), async {
        while control.update_stream_polls.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("closed update stream was polled");
    assert_eq!(control.subscriptions(), 1);

    control.disconnect();
    harness.wait_for_status(ExpectedStatus::Disconnected).await;
    assert_eq!(harness.current_status(), None);
}

/// A frame that yields a single pre-baked message.
struct FakeFrame(u64);

#[async_trait]
impl IP2PFrame<u64> for FakeFrame {
    async fn read_to_end(&mut self) -> anyhow::Result<u64> {
        Ok(self.0)
    }
}

/// A connection whose `send` cannot complete until `receive` has been served at
/// least once. This is the shape of transport flow control: the peer has to
/// drain our stream before our write can finish.
struct FlowControlledConnection {
    /// Granted by `receive`, awaited by `send`.
    window: Arc<Notify>,
    frames: async_channel::Receiver<u64>,
    /// Number of sends that made it past the window wait.
    sends_completed: Arc<AtomicUsize>,
}

#[async_trait]
impl IP2PConnection<u64> for FlowControlledConnection {
    async fn send(&self, _message: u64) -> anyhow::Result<()> {
        self.window.notified().await;

        self.sends_completed.fetch_add(1, Ordering::Relaxed);

        Ok(())
    }

    async fn receive(&self) -> anyhow::Result<DynIP2PFrame<u64>> {
        let message = self
            .frames
            .recv()
            .await
            .map_err(|_| anyhow!("frame channel closed"))?;

        self.window.notify_one();

        Ok(FakeFrame(message).into_dyn())
    }

    fn rtt(&self) -> Option<Duration> {
        None
    }

    fn connection_type(&self) -> Option<ConnectionType> {
        Some(ConnectionType::Direct)
    }
}

/// Regression test for a p2p deadlock: when send and receive were multiplexed
/// in a single `select!`, a send parked on transport flow control could no
/// longer poll `receive`, so the window never reopened. Two peers that both
/// started writing an oversized message hung forever, silently.
#[tokio::test]
async fn receives_while_a_send_is_parked_on_flow_control() {
    let (frame_sender, frames) = async_channel::bounded(1);
    let (connection_sender, incoming_connections) = async_channel::bounded(1);
    let (outgoing_sender, outgoing_receiver) = async_channel::bounded(1);
    let (incoming_sender, incoming_receiver) = async_channel::bounded(1);
    let (status_sender, _status_receiver) = watch::channel(P2PConnectionState {
        connected: None,
        last_error: None,
    });

    let sends_completed = Arc::new(AtomicUsize::new(0));

    let connection = FlowControlledConnection {
        window: Arc::new(Notify::new()),
        frames,
        sends_completed: sends_completed.clone(),
    };

    let mut state_machine = P2PConnectionStateMachine {
        state: P2PConnectionSMState::Connected(Arc::new(connection)),
        common: P2PConnectionSMCommon {
            metrics: test_metrics().clone(),
            incoming_sender,
            outgoing_receiver,
            our_id: PeerId::from(1),
            our_id_str: "1".to_owned(),
            peer_id: PeerId::from(0),
            peer_id_str: "0".to_owned(),
            connector: Arc::new(PendingConnector { fallback: None }),
            incoming_connections,
            status_sender,
            max_connection_age: None,
            connection_deadline: None,
            message_order: P2PMessageOrder::Sent,
        },
    };

    let task = runtime::spawn("p2p-flow-control-test", async move {
        while let Some(next) = state_machine.state_transition().await {
            state_machine = next;
        }
    });

    // Park a send first, so the connection is mid-write when the peer's frame
    // arrives. Only a receive can unblock it.
    outgoing_sender.send(7).await.expect("outgoing queued");
    frame_sender.send(9).await.expect("frame queued");

    let received = timeout(Duration::from_secs(5), incoming_receiver.recv())
        .await
        .expect("receive must be served while the send is parked")
        .expect("incoming channel is open");

    assert_eq!(received, 9);

    // The send can only get past the window wait because the receive was
    // served, so a completed send proves both halves made progress.
    timeout(Duration::from_secs(5), async {
        while sends_completed.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("parked send completes once the window reopens");

    // If the closed frame channel is observed before the closed outgoing
    // channel, the machine transitions to Disconnected instead of shutting
    // down; the connection channel must be closed too for the task to end.
    drop(frame_sender);
    drop(outgoing_sender);
    drop(connection_sender);
    let _ = task.await;
}

/// A replacement connection that arrives while a send is parked must not
/// cancel the in-flight send: the already dequeued message would be silently
/// lost, and e.g. the DKG sends every message exactly once.
#[tokio::test]
async fn replacement_connection_does_not_cancel_in_flight_send() {
    let (frame_sender, frames) = async_channel::bounded(1);
    let (connection_sender, incoming_connections) = async_channel::bounded(1);
    let (outgoing_sender, outgoing_receiver) = async_channel::bounded(1);
    let (incoming_sender, _incoming_receiver) = async_channel::bounded(1);
    let (status_sender, mut status_receiver) = watch::channel(P2PConnectionState {
        connected: None,
        last_error: None,
    });

    let sends_completed = Arc::new(AtomicUsize::new(0));

    let connection = FlowControlledConnection {
        window: Arc::new(Notify::new()),
        frames,
        sends_completed: sends_completed.clone(),
    };

    let mut state_machine = P2PConnectionStateMachine {
        state: P2PConnectionSMState::Connected(Arc::new(connection)),
        common: P2PConnectionSMCommon {
            metrics: test_metrics().clone(),
            incoming_sender,
            outgoing_receiver,
            our_id: PeerId::from(1),
            our_id_str: "1".to_owned(),
            peer_id: PeerId::from(0),
            peer_id_str: "0".to_owned(),
            connector: Arc::new(PendingConnector { fallback: None }),
            incoming_connections,
            status_sender,
            max_connection_age: None,
            connection_deadline: None,
            message_order: P2PMessageOrder::Sent,
        },
    };

    let task = runtime::spawn("p2p-replacement-test", async move {
        while let Some(next) = state_machine.state_transition().await {
            state_machine = next;
        }
    });

    // Park a send on flow control and wait until the message is dequeued, so
    // the send is in flight before the replacement connection arrives.
    outgoing_sender.send(7).await.expect("outgoing queued");
    timeout(Duration::from_secs(5), async {
        while !outgoing_sender.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("send is dequeued and in flight");

    connection_sender
        .send(Arc::new(FakeConnection::new(FakeConnectionControl::new(
            ConnectionType::Relay,
        ))))
        .await
        .expect("replacement queued");

    // Serving a receive reopens the window; the parked send must still be
    // alive to complete despite the queued replacement.
    frame_sender.send(9).await.expect("frame queued");
    timeout(Duration::from_secs(5), async {
        while sends_completed.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("in-flight send completes despite the queued replacement");

    // Only then does the replacement connection take over.
    timeout(Duration::from_secs(5), async {
        loop {
            if status_receiver
                .borrow_and_update()
                .connected
                .as_ref()
                .is_some_and(|status| status.conn_type == Some(ConnectionType::Relay))
            {
                return;
            }
            status_receiver
                .changed()
                .await
                .expect("status sender remains alive");
        }
    })
    .await
    .expect("replacement connection takes over after the send completes");

    drop(frame_sender);
    drop(outgoing_sender);
    drop(connection_sender);
    let _ = task.await;
}

/// A frame that parks inside `read_to_end`, which the trait documents as not
/// cancel-safe, until it is released.
struct SlowFrame {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    message: u64,
}

#[async_trait]
impl IP2PFrame<u64> for SlowFrame {
    async fn read_to_end(&mut self) -> anyhow::Result<u64> {
        self.entered.notify_one();
        self.release.notified().await;

        Ok(self.message)
    }
}

/// A connection that hands out one slow frame and never completes a send.
struct SlowReceiveConnection {
    frame: Mutex<Option<SlowFrame>>,
}

#[async_trait]
impl IP2PConnection<u64> for SlowReceiveConnection {
    async fn send(&self, _message: u64) -> anyhow::Result<()> {
        future::pending().await
    }

    async fn receive(&self) -> anyhow::Result<DynIP2PFrame<u64>> {
        let frame = self.frame.lock().expect("lock is not poisoned").take();

        match frame {
            Some(frame) => Ok(frame.into_dyn()),
            None => future::pending().await,
        }
    }

    fn rtt(&self) -> Option<Duration> {
        None
    }

    fn connection_type(&self) -> Option<ConnectionType> {
        Some(ConnectionType::Direct)
    }
}

/// A replacement connection halts the send half, which used to return from the
/// connected state and drop the receive half with a frame still being read. The
/// message was lost, and the DKG sends each message exactly once.
#[tokio::test]
async fn replacement_connection_does_not_cancel_in_flight_receive() {
    replacement_connection_lets_in_flight_receive_finish(P2PMessageOrder::Sent).await;
}

/// Reading frames concurrently must keep the same drain guarantee.
#[tokio::test]
async fn replacement_connection_does_not_cancel_in_flight_concurrent_receive() {
    replacement_connection_lets_in_flight_receive_finish(P2PMessageOrder::Arrival).await;
}

async fn replacement_connection_lets_in_flight_receive_finish(message_order: P2PMessageOrder) {
    let (connection_sender, incoming_connections) = async_channel::bounded(1);
    let (_outgoing_sender, outgoing_receiver) = async_channel::bounded(1);
    let (incoming_sender, incoming_receiver) = async_channel::bounded(1);
    let (status_sender, _status_receiver) = watch::channel(P2PConnectionState {
        connected: None,
        last_error: None,
    });

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let connection = SlowReceiveConnection {
        frame: Mutex::new(Some(SlowFrame {
            entered: entered.clone(),
            release: release.clone(),
            message: 42,
        })),
    };

    let mut state_machine = P2PConnectionStateMachine {
        state: P2PConnectionSMState::Connected(Arc::new(connection)),
        common: P2PConnectionSMCommon {
            metrics: test_metrics().clone(),
            incoming_sender,
            outgoing_receiver,
            our_id: PeerId::from(1),
            our_id_str: "1".to_owned(),
            peer_id: PeerId::from(0),
            peer_id_str: "0".to_owned(),
            connector: Arc::new(PendingConnector { fallback: None }),
            incoming_connections,
            status_sender,
            max_connection_age: None,
            connection_deadline: None,
            message_order,
        },
    };

    let task = runtime::spawn("p2p-in-flight-receive-test", async move {
        while let Some(next) = state_machine.state_transition().await {
            state_machine = next;
        }
    });

    // The frame is being read before the replacement arrives.
    timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("the receive half is inside read_to_end");

    connection_sender
        .send(Arc::new(FakeConnection::new(FakeConnectionControl::new(
            ConnectionType::Relay,
        ))))
        .await
        .expect("replacement queued");

    // The send half has to take the replacement off the queue before the frame
    // is released, so the transition really does race the read in flight.
    timeout(Duration::from_secs(5), async {
        while !connection_sender.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the send half observes the replacement");

    release.notify_one();

    let message = timeout(Duration::from_secs(5), incoming_receiver.recv())
        .await
        .expect("the parked read is allowed to finish")
        .expect("incoming channel is open");

    assert_eq!(message, 42);

    drop(connection_sender);
    let _ = task.await;
}

/// A connection whose peer stopped reading it: every send parks for good.
struct UnreadConnection;

#[async_trait]
impl IP2PConnection<u64> for UnreadConnection {
    async fn send(&self, _message: u64) -> anyhow::Result<()> {
        future::pending().await
    }

    async fn receive(&self) -> anyhow::Result<DynIP2PFrame<u64>> {
        future::pending().await
    }

    fn rtt(&self) -> Option<Duration> {
        None
    }

    fn connection_type(&self) -> Option<ConnectionType> {
        Some(ConnectionType::Direct)
    }
}

/// A healthy connection that hands every sent message to the test.
struct DeliveringConnection(async_channel::Sender<u64>);

#[async_trait]
impl IP2PConnection<u64> for DeliveringConnection {
    async fn send(&self, message: u64) -> anyhow::Result<()> {
        self.0.send(message).await?;
        Ok(())
    }

    async fn receive(&self) -> anyhow::Result<DynIP2PFrame<u64>> {
        future::pending().await
    }

    fn rtt(&self) -> Option<Duration> {
        None
    }

    fn connection_type(&self) -> Option<ConnectionType> {
        Some(ConnectionType::Direct)
    }
}

/// Redials with a healthy connection.
struct DeliveringConnector {
    connects: Arc<AtomicUsize>,
    delivered: async_channel::Sender<u64>,
}

#[async_trait]
impl IP2PConnector<u64> for DeliveringConnector {
    fn peers(&self) -> Vec<PeerId> {
        vec![PeerId::from(1)]
    }

    async fn connect(&self, _peer: PeerId) -> anyhow::Result<DynP2PConnection<u64>> {
        self.connects.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(DeliveringConnection(self.delivered.clone())))
    }

    async fn accept(&self) -> anyhow::Result<(PeerId, DynP2PConnection<u64>)> {
        future::pending().await
    }

    fn connection_type(&self, _peer: PeerId) -> Option<ConnectionType> {
        None
    }
}

/// Regression test for a p2p liveness bug: a send to a peer that stopped
/// reading the connection parked forever. The link kept reporting itself as
/// connected, never redialed and dropped every further message.
#[tokio::test(start_paused = true)]
async fn redials_when_a_send_stalls() {
    let (_connection_sender, incoming_connections) = async_channel::bounded(1);
    let (outgoing_sender, outgoing_receiver) = async_channel::bounded(5);
    let (incoming_sender, _incoming_receiver) = async_channel::bounded(5);
    let (status_sender, _status_receiver) = watch::channel(P2PConnectionState {
        connected: None,
        last_error: None,
    });
    let (delivered_sender, delivered) = async_channel::unbounded();
    let connects = Arc::new(AtomicUsize::new(0));

    let mut state_machine = P2PConnectionStateMachine {
        state: P2PConnectionSMState::Connected(Arc::new(UnreadConnection)),
        common: P2PConnectionSMCommon {
            metrics: test_metrics().clone(),
            incoming_sender,
            outgoing_receiver,
            // The lower peer id redials.
            our_id: PeerId::from(0),
            our_id_str: "0".to_owned(),
            peer_id: PeerId::from(1),
            peer_id_str: "1".to_owned(),
            connector: Arc::new(DeliveringConnector {
                connects: connects.clone(),
                delivered: delivered_sender,
            }),
            incoming_connections,
            status_sender,
            max_connection_age: None,
            connection_deadline: None,
            message_order: P2PMessageOrder::Sent,
        },
    };

    let task = runtime::spawn("p2p-send-stall-test", async move {
        while let Some(next) = state_machine.state_transition().await {
            state_machine = next;
        }
    });

    // Keep offering messages, as consensus does, until one reaches the peer.
    let delivery = async {
        for message in 0.. {
            let _ = outgoing_sender.try_send(message);

            if let Ok(Ok(message)) = timeout(Duration::from_secs(1), delivered.recv()).await {
                return message;
            }
        }

        unreachable!("the message counter does not overflow")
    };

    timeout(Duration::from_mins(10), delivery)
        .await
        .expect("the link recovers after a send stalls");

    assert_eq!(connects.load(Ordering::Relaxed), 1);

    task.abort();
}

fn dropped_messages(peer: &str, direction: &str) -> u64 {
    test_metrics()
        .peer_messages_dropped
        .with_label_values(&["1", peer, direction])
        .get()
}

/// Messages that consensus hands to a peer whose queue is full are dropped,
/// and each drop is counted for that peer and direction only.
#[test]
fn full_outgoing_queue_counts_dropped_messages() {
    const PEER: &str = "13";

    let (outgoing_sender, _outgoing_receiver) = async_channel::bounded(2);
    let (_incoming_sender, incoming_receiver) = async_channel::bounded(2);
    let connection = P2PConnection {
        metrics: test_metrics().clone(),
        outgoing_sender,
        incoming_receiver,
        our_id_str: "1".to_owned(),
        peer_id_str: PEER.to_owned(),
    };

    for message in 0..5u64 {
        connection.try_send(message);
    }

    assert_eq!(dropped_messages(PEER, "outgoing"), 3);
    assert_eq!(dropped_messages(PEER, "incoming"), 0);
}

/// A connection that delivers queued frames and whose sends take as many
/// milliseconds as the message says.
struct TimedConnection {
    frames: async_channel::Receiver<u64>,
    sends_completed: Arc<AtomicUsize>,
}

#[async_trait]
impl IP2PConnection<u64> for TimedConnection {
    async fn send(&self, message: u64) -> anyhow::Result<()> {
        runtime::sleep(Duration::from_millis(message)).await;
        self.sends_completed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn receive(&self) -> anyhow::Result<DynIP2PFrame<u64>> {
        let message = self
            .frames
            .recv()
            .await
            .map_err(|_| anyhow!("frame channel closed"))?;

        Ok(FakeFrame(message).into_dyn())
    }

    fn rtt(&self) -> Option<Duration> {
        None
    }
}

/// Frames that arrive while consensus does not drain the incoming queue are
/// dropped and counted, and every send is timed including the time the
/// transport holds it.
#[tokio::test]
async fn counts_incoming_drops_and_times_sends() {
    const PEER: u16 = 12;
    let peer = PEER.to_string();

    let (frame_sender, frames) = async_channel::bounded(8);
    let (_connection_sender, incoming_connections) = async_channel::bounded(1);
    let (outgoing_sender, outgoing_receiver) = async_channel::bounded(5);
    let (incoming_sender, incoming_receiver) = async_channel::bounded(1);
    let (status_sender, _status_receiver) = watch::channel(P2PConnectionState {
        connected: None,
        last_error: None,
    });
    let sends_completed = Arc::new(AtomicUsize::new(0));

    let mut state_machine = P2PConnectionStateMachine {
        state: P2PConnectionSMState::Connected(Arc::new(TimedConnection {
            frames,
            sends_completed: sends_completed.clone(),
        })),
        common: P2PConnectionSMCommon {
            metrics: test_metrics().clone(),
            incoming_sender,
            outgoing_receiver,
            our_id: PeerId::from(1),
            our_id_str: "1".to_owned(),
            peer_id: PeerId::from(PEER),
            peer_id_str: peer.clone(),
            connector: Arc::new(PendingConnector { fallback: None }),
            incoming_connections,
            status_sender,
            max_connection_age: None,
            connection_deadline: None,
            message_order: P2PMessageOrder::Sent,
        },
    };
    let task = runtime::spawn("p2p-drop-metrics-test", async move {
        while let Some(next) = state_machine.state_transition().await {
            state_machine = next;
        }
    });

    // Nothing reads the incoming queue of one slot: the first frame fills
    // it and the other three are dropped.
    for frame in 0..4 {
        frame_sender.send(frame).await.expect("frame queued");
    }
    timeout(Duration::from_secs(5), async {
        while dropped_messages(&peer, "incoming") < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("three incoming frames are dropped");
    assert_eq!(incoming_receiver.len(), 1);

    // Two quick sends and one the transport holds for 150 ms.
    for millis in [0, 0, 150] {
        outgoing_sender.send(millis).await.expect("outgoing queued");
    }
    timeout(Duration::from_secs(5), async {
        while sends_completed.load(Ordering::Relaxed) < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("all sends complete");

    let sends = test_metrics()
        .peer_send_duration_seconds
        .with_label_values(&["1", peer.as_str()]);
    assert_eq!(sends.get_sample_count(), 3);
    assert!(sends.get_sample_sum() >= 0.15, "{}", sends.get_sample_sum());
    assert!(sends.get_sample_sum() < 1.0, "{}", sends.get_sample_sum());
    assert_eq!(dropped_messages(&peer, "incoming"), 3);
    assert_eq!(dropped_messages(&peer, "outgoing"), 0);

    task.abort();
}

/// A frame that is complete as soon as it is accepted.
struct ReadyFrame(u64);

#[async_trait]
impl IP2PFrame<u64> for ReadyFrame {
    async fn read_to_end(&mut self) -> anyhow::Result<u64> {
        Ok(self.0)
    }
}

/// A connection that hands out the frames the test queues, and never
/// completes a send.
struct QueuedFramesConnection {
    frames: async_channel::Receiver<DynIP2PFrame<u64>>,
}

#[async_trait]
impl IP2PConnection<u64> for QueuedFramesConnection {
    async fn send(&self, _message: u64) -> anyhow::Result<()> {
        future::pending().await
    }

    async fn receive(&self) -> anyhow::Result<DynIP2PFrame<u64>> {
        Ok(self.frames.recv().await?)
    }

    fn rtt(&self) -> Option<Duration> {
        None
    }

    fn connection_type(&self) -> Option<ConnectionType> {
        Some(ConnectionType::Direct)
    }
}

/// A connected state machine whose peer's frames the test feeds one by one.
struct QueuedFramesPeer {
    frames: async_channel::Sender<DynIP2PFrame<u64>>,
    incoming: async_channel::Receiver<u64>,
    task: JoinHandle<()>,
}

impl QueuedFramesPeer {
    fn spawn(message_order: P2PMessageOrder) -> Self {
        let (connection_sender, incoming_connections) = async_channel::bounded(1);
        let (outgoing_sender, outgoing_receiver) = async_channel::bounded(1);
        let (incoming_sender, incoming) = async_channel::bounded(5);
        let (status_sender, _status_receiver) = watch::channel(P2PConnectionState {
            connected: None,
            last_error: None,
        });
        let (frames, frame_receiver) = async_channel::unbounded();

        let mut state_machine = P2PConnectionStateMachine {
            state: P2PConnectionSMState::Connected(Arc::new(QueuedFramesConnection {
                frames: frame_receiver,
            })),
            common: P2PConnectionSMCommon {
                metrics: test_metrics().clone(),
                incoming_sender,
                outgoing_receiver,
                our_id: PeerId::from(1),
                our_id_str: "1".to_owned(),
                peer_id: PeerId::from(0),
                peer_id_str: "0".to_owned(),
                connector: Arc::new(PendingConnector { fallback: None }),
                incoming_connections,
                status_sender,
                max_connection_age: None,
                connection_deadline: None,
                message_order,
            },
        };

        let task = runtime::spawn("p2p-queued-frames-test", async move {
            // Holding the senders keeps the state machine connected.
            let _senders = (connection_sender, outgoing_sender);

            while let Some(next) = state_machine.state_transition().await {
                state_machine = next;
            }
        });

        Self {
            frames,
            incoming,
            task,
        }
    }

    /// Queues a frame that stalls in `read_to_end`, waits until it is being
    /// read, and returns its release.
    async fn stalled_frame(&self, message: u64) -> Arc<Notify> {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        self.frames
            .send(
                SlowFrame {
                    entered: entered.clone(),
                    release: release.clone(),
                    message,
                }
                .into_dyn(),
            )
            .await
            .expect("connection is open");

        timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("the stalled frame is being read");

        release
    }

    async fn ready_frame(&self, message: u64) {
        self.frames
            .send(ReadyFrame(message).into_dyn())
            .await
            .expect("connection is open");
    }

    async fn next_message(&self) -> u64 {
        timeout(Duration::from_secs(5), self.incoming.recv())
            .await
            .expect("a message is delivered")
            .expect("incoming channel is open")
    }

    async fn assert_no_message(&self) {
        assert!(
            timeout(Duration::from_millis(200), self.incoming.recv())
                .await
                .is_err(),
            "no message overtakes the stalled frame"
        );
    }
}

impl Drop for QueuedFramesPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// On Iroh every message has its own stream, so a lost packet stalls only the
/// frame it belongs to. Consensus reads past that frame, unless the kill switch
/// is on, which applies to connections that are already open.
#[tokio::test]
async fn arrival_order_reads_past_a_stalled_frame_unless_switched_off() {
    // A features frame applied by another test sets this switch too.
    let _features = crate::config::driven::FEATURES_SWITCH.lock().await;
    let _switch = SEQUENTIAL_FRAME_READS_SWITCH.lock().await;
    set_sequential_frame_reads(false);

    let peer = QueuedFramesPeer::spawn(P2PMessageOrder::Arrival);

    let release = peer.stalled_frame(1).await;
    peer.ready_frame(2).await;
    assert_eq!(peer.next_message().await, 2);
    release.notify_one();
    assert_eq!(peer.next_message().await, 1);

    set_sequential_frame_reads(true);

    let release = peer.stalled_frame(3).await;
    peer.ready_frame(4).await;
    peer.assert_no_message().await;
    release.notify_one();
    assert_eq!(peer.next_message().await, 3);
    assert_eq!(peer.next_message().await, 4);

    set_sequential_frame_reads(false);
}

/// DKG relies on receiving a peer's messages in the order they were sent.
#[tokio::test]
async fn sent_order_waits_for_a_stalled_frame() {
    let peer = QueuedFramesPeer::spawn(P2PMessageOrder::Sent);

    let release = peer.stalled_frame(1).await;
    peer.ready_frame(2).await;
    peer.assert_no_message().await;
    release.notify_one();
    assert_eq!(peer.next_message().await, 1);
    assert_eq!(peer.next_message().await, 2);
}

/// The process-wide server metrics, which these tests observe.
fn test_metrics() -> &'static crate::metrics::ServerMetrics {
    static METRICS: std::sync::LazyLock<crate::metrics::ServerMetrics> =
        std::sync::LazyLock::new(|| {
            crate::metrics::ServerMetrics::new(&fedimint_metrics::MetricsScope::ProcessWide)
        });
    &METRICS
}
