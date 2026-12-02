//! Implements a connection manager for communication with other federation
//! members
//!
//! The main interface is [`fedimint_core::net::IP2PConnections`] and
//! its main implementation is [`ReconnectP2PConnections`], see these for
//! details.

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::anyhow;
use async_channel::{Receiver, Sender, bounded};
use async_trait::async_trait;
use fedimint_core::PeerId;
use fedimint_core::net::{IP2PConnections, Recipient};
use fedimint_core::task::{TaskGroup, sleep};
use fedimint_core::util::FmtCompact;
use fedimint_core::util::backoff_util::{FibonacciBackoff, api_networking_backoff};
use fedimint_logging::{LOG_CONSENSUS, LOG_NET_PEER};
use fedimint_server_core::dashboard_ui::P2PConnectionStatus;
use futures::future::select_all;
use futures::stream::FuturesUnordered;
use futures::{FutureExt, StreamExt};
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep_until, timeout};
use tracing::{Instrument, debug, info, info_span, warn};

use crate::metrics::ServerMetrics;
use crate::net::p2p_connection::{DynConnectionStatusUpdates, DynP2PConnection, P2PTransportStats};
use crate::net::p2p_connector::DynP2PConnector;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P2PConnectionState {
    /// Current connection metadata, or `None` if disconnected.
    pub connected: Option<P2PConnectionStatus>,
    /// Last disconnect/connect error observed while disconnected.
    pub last_error: Option<String>,
}

pub type P2PStatusSenders = BTreeMap<PeerId, watch::Sender<P2PConnectionState>>;
pub type P2PStatusReceivers = BTreeMap<PeerId, watch::Receiver<P2PConnectionState>>;

pub fn p2p_status_channels(peers: Vec<PeerId>) -> (P2PStatusSenders, P2PStatusReceivers) {
    let mut senders = BTreeMap::new();
    let mut receivers = BTreeMap::new();

    for peer in peers {
        let (sender, receiver) = watch::channel(P2PConnectionState {
            connected: None,
            last_error: None,
        });

        senders.insert(peer, sender);
        receivers.insert(peer, receiver);
    }

    (senders, receivers)
}

/// Whether messages from a peer must reach the application in the order the
/// peer sent them.
///
/// Iroh sends every message on its own QUIC stream, so a lost packet only
/// delays the stream it belongs to. Reading one stream at a time stalls every
/// later message from that peer behind it for at least a round trip, which is
/// the price of keeping the peer's send order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2PMessageOrder {
    /// Read one frame at a time. Setup and DKG need this: they exchange
    /// messages in lockstep and reject a message from a later step.
    Sent,
    /// Read up to [`MAX_FRAMES_IN_FLIGHT`] frames concurrently and deliver each
    /// message as soon as its frame is complete. Consensus needs no order: it
    /// already tolerates lost messages and recovers them itself.
    Arrival,
}

/// How many frames from one peer the receive half reads at once when message
/// order does not matter.
///
/// It stays below the 100 concurrent unidirectional streams QUIC allows a
/// peer by default, so the peer is never limited by this rather than by the
/// transport, and bounds the work a single peer can keep in flight.
const MAX_FRAMES_IN_FLIGHT: usize = 64;

/// Fedi kill switch for concurrent frame reads: with it on, every connection
/// reads one frame at a time, as before. Receive loops read it before each
/// frame they accept, so switching applies to open connections.
static SEQUENTIAL_FRAME_READS: AtomicBool = AtomicBool::new(false);

/// Make every connection read one frame at a time, or let consensus
/// connections read frames concurrently again; returns the previous setting.
pub fn set_sequential_frame_reads(sequential: bool) -> bool {
    SEQUENTIAL_FRAME_READS.swap(sequential, Ordering::Relaxed)
}

/// Serializes the tests that depend on the process-wide
/// [`set_sequential_frame_reads`] switch.
#[cfg(test)]
pub(crate) static SEQUENTIAL_FRAME_READS_SWITCH: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

impl P2PMessageOrder {
    fn max_frames_in_flight(self) -> usize {
        match self {
            P2PMessageOrder::Sent => 1,
            P2PMessageOrder::Arrival if SEQUENTIAL_FRAME_READS.load(Ordering::Relaxed) => 1,
            P2PMessageOrder::Arrival => MAX_FRAMES_IN_FLIGHT,
        }
    }
}

#[derive(Clone)]
pub struct ReconnectP2PConnections<M> {
    connections: BTreeMap<PeerId, P2PConnection<M>>,
}

impl<M: Send + 'static> ReconnectP2PConnections<M> {
    pub fn new(
        identity: PeerId,
        connector: DynP2PConnector<M>,
        task_group: &TaskGroup,
        status_senders: P2PStatusSenders,
        max_connection_age: Option<Duration>,
        message_order: P2PMessageOrder,
        metrics: ServerMetrics,
    ) -> Self {
        let mut connection_senders = BTreeMap::new();
        let mut connections = BTreeMap::new();

        for peer_id in connector.peers() {
            assert_ne!(peer_id, identity);

            let (connection_sender, connection_receiver) = bounded(4);

            let connection = P2PConnection::new(
                identity,
                peer_id,
                connector.clone(),
                connection_receiver,
                status_senders
                    .get(&peer_id)
                    .expect("No p2p status sender for peer")
                    .clone(),
                max_connection_age,
                message_order,
                task_group,
                metrics.clone(),
            );

            connection_senders.insert(peer_id, connection_sender);
            connections.insert(peer_id, connection);
        }

        task_group.spawn_cancellable("handle-incoming-p2p-connections", async move {
            info!(target: LOG_NET_PEER, "Starting listening task for p2p connections");

            loop {
                match connector.accept().await {
                    Ok((peer, connection)) => {
                        if connection_senders
                            .get_mut(&peer)
                            .expect("Authenticating connectors dont return unknown peers")
                            .send(connection)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    },
                    Err(err) => {
                        warn!(target: LOG_NET_PEER, our_id = %identity, err = %err.fmt_compact(), "Error while opening incoming connection");
                        warn!(
                            target: LOG_NET_PEER,
                            safe_to_share = true,
                            stage = "p2p_accept",
                            failure_kind = "accept_failed",
                            own_peer_id = %identity,
                            "Peer connection failed"
                        );
                    }
                }
            }

            info!(target: LOG_NET_PEER, "Shutting down listening task for p2p connections");
        });

        ReconnectP2PConnections { connections }
    }
}

#[async_trait]
impl<M: Clone + Send + 'static> IP2PConnections<M> for ReconnectP2PConnections<M> {
    fn send(&self, recipient: Recipient, message: M) {
        match recipient {
            Recipient::Everyone => {
                for connection in self.connections.values() {
                    connection.try_send(message.clone());
                }
            }
            Recipient::Peer(peer) => match self.connections.get(&peer) {
                Some(connection) => {
                    connection.try_send(message);
                }
                _ => {
                    warn!(target: LOG_NET_PEER, "No connection for peer {peer}");
                }
            },
        }
    }

    async fn receive(&self) -> Option<(PeerId, M)> {
        select_all(self.connections.iter().map(|(&peer, connection)| {
            Box::pin(connection.receive().map(move |m| m.map(|m| (peer, m))))
        }))
        .await
        .0
    }

    async fn receive_from_peer(&self, peer: PeerId) -> Option<M> {
        self.connections
            .get(&peer)
            .expect("No connection found for peer")
            .receive()
            .await
    }
}

#[derive(Clone)]
struct P2PConnection<M> {
    outgoing_sender: Sender<M>,
    incoming_receiver: Receiver<M>,
    our_id_str: String,
    peer_id_str: String,
    metrics: ServerMetrics,
}

impl<M: Send + 'static> P2PConnection<M> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        our_id: PeerId,
        peer_id: PeerId,
        connector: DynP2PConnector<M>,
        incoming_connections: Receiver<DynP2PConnection<M>>,
        status_sender: watch::Sender<P2PConnectionState>,
        max_connection_age: Option<Duration>,
        message_order: P2PMessageOrder,
        task_group: &TaskGroup,
        metrics: ServerMetrics,
    ) -> P2PConnection<M> {
        // We use small message queues here to avoid outdated messages such as requests
        // for signed session outcomes to queue up while a peer is disconnected. The
        // consensus expects an unreliable networking layer and will resend lost
        // messages accordingly. Furthermore, during the DKG there will never be more
        // than two messages in those channels at once, due to its sequential
        // nature there.
        let (outgoing_sender, outgoing_receiver) = bounded(5);
        let (incoming_sender, incoming_receiver) = bounded(5);

        // Start both drop counters at zero, so a scrape tells "no drops" apart
        // from "no data".
        for direction in ["outgoing", "incoming"] {
            metrics.peer_messages_dropped.with_label_values(&[
                our_id.to_string().as_str(),
                &peer_id.to_string(),
                direction,
            ]);
        }

        let connection_metrics = metrics.clone();
        task_group.spawn_cancellable(
            format!("io-state-machine-{peer_id}"),
            async move {
                info!(target: LOG_NET_PEER, "Starting peer connection state machine");

                let mut state_machine = P2PConnectionStateMachine {
                    common: P2PConnectionSMCommon {
                        incoming_sender,
                        outgoing_receiver,
                        our_id_str: our_id.to_string(),
                        our_id,
                        peer_id_str: peer_id.to_string(),
                        peer_id,
                        connector,
                        incoming_connections,
                        status_sender,
                        max_connection_age,
                        connection_deadline: None,
                        message_order,
                        metrics: connection_metrics,
                    },
                    state: P2PConnectionSMState::Disconnected {
                        backoff: api_networking_backoff(),
                        last_error: None,
                    },
                };

                while let Some(sm) = state_machine.state_transition().await {
                    state_machine = sm;
                }

                info!(target: LOG_NET_PEER, "Shutting down peer connection state machine");
            }
            .instrument(info_span!("io-state-machine", ?peer_id)),
        );

        P2PConnection {
            outgoing_sender,
            incoming_receiver,
            our_id_str: our_id.to_string(),
            peer_id_str: peer_id.to_string(),
            metrics,
        }
    }

    fn try_send(&self, message: M) {
        if self.outgoing_sender.try_send(message).is_err() {
            self.metrics
                .peer_messages_dropped
                .with_label_values(&[
                    self.our_id_str.as_str(),
                    self.peer_id_str.as_str(),
                    "outgoing",
                ])
                .inc();
            debug!(target: LOG_NET_PEER, "Outgoing message channel is full");
        }
    }

    async fn receive(&self) -> Option<M> {
        self.incoming_receiver.recv().await.ok()
    }
}

struct P2PConnectionStateMachine<M> {
    state: P2PConnectionSMState<M>,
    common: P2PConnectionSMCommon<M>,
}

struct P2PConnectionSMCommon<M> {
    incoming_sender: async_channel::Sender<M>,
    outgoing_receiver: async_channel::Receiver<M>,
    our_id: PeerId,
    our_id_str: String,
    peer_id: PeerId,
    peer_id_str: String,
    connector: DynP2PConnector<M>,
    incoming_connections: Receiver<DynP2PConnection<M>>,
    status_sender: watch::Sender<P2PConnectionState>,
    /// Drop a connection once it exceeds this age so it is re-established;
    /// disabled if `None`.
    max_connection_age: Option<Duration>,
    /// Point in time at which the current connection exceeds the maximum
    /// age; set whenever a new connection is established.
    connection_deadline: Option<Instant>,
    message_order: P2PMessageOrder,
    metrics: ServerMetrics,
}

enum P2PConnectionSMState<M> {
    Disconnected {
        backoff: FibonacciBackoff,
        last_error: Option<String>,
    },
    Connected(DynP2PConnection<M>),
}

/// How often live connection metadata (currently only the round-trip time) is
/// re-published while a connection stays up.
const METADATA_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// How long a halted send half waits for a frame that is already being read.
/// A peer that stalls part way through a frame must not hold the state machine
/// forever, so the wait is bounded. The same grace was proposed for both halves
/// in #9121.
const RECEIVE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound for sending a single message. P2P messages are small compared
/// to what a live connection moves in this time, so a send that takes longer
/// means the peer no longer reads the connection.
const SEND_TIMEOUT: Duration = Duration::from_mins(1);

/// Why the send half of the connection stopped.
enum SendHalt<M> {
    /// The state machine is shutting down.
    Shutdown,
    /// The connection failed and should be re-established.
    Failed(anyhow::Error),
    /// A send did not complete within [`SEND_TIMEOUT`].
    Stalled,
    /// The peer opened a replacement connection that supersedes this one.
    Replaced(DynP2PConnection<M>),
    /// The connection exceeded the maximum age and should be re-established.
    MaxAge,
}

enum ReceiveHalt {
    /// Accepting the next frame failed: the connection failed and should be
    /// re-established.
    Failed(anyhow::Error),
    /// Reading or decoding an accepted frame failed.
    FrameFailed(anyhow::Error),
    /// The send half halted and the receive half stopped between frames.
    Stopped,
}

/// Whether the receive half finished its frame after the send half halted.
#[derive(Clone, Copy)]
enum ReceiveDrain {
    /// Nothing to drain: the receive half itself halted, or shutdown.
    NotNeeded,
    /// The receive half stopped between frames.
    Drained,
    /// The receive half was dropped after [`RECEIVE_DRAIN_TIMEOUT`], with any
    /// frame it was reading.
    TimedOut,
}

impl ReceiveDrain {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotNeeded => "not_needed",
            Self::Drained => "drained",
            Self::TimedOut => "timed_out",
        }
    }
}

/// Why a connection ended, in fixed categories for the shareable disconnect
/// event (fedibtc fork).
struct Disconnect {
    /// Which half halted, and how.
    reason: &'static str,
    /// [`IP2PConnection::close_kind`] when the connection ended.
    close_kind: Option<&'static str>,
    receive_drain: ReceiveDrain,
    connected_for: Duration,
}

impl<M: Send + 'static> P2PConnectionStateMachine<M> {
    async fn state_transition(mut self) -> Option<Self> {
        match self.state {
            P2PConnectionSMState::Disconnected {
                backoff,
                last_error,
            } => {
                self.common.status_sender.send_replace(P2PConnectionState {
                    connected: None,
                    last_error,
                });

                self.common.transition_disconnected(backoff).await
            }
            P2PConnectionSMState::Connected(connection) => {
                // Subscribe before taking the snapshot so an update racing with
                // the snapshot remains queued for the connected transition.
                let status_updates = connection.connection_status_updates();

                self.common.refresh_status(&connection);

                self.common
                    .transition_connected(connection, status_updates)
                    .await
            }
        }
        .map(|state| P2PConnectionStateMachine {
            common: self.common,
            state,
        })
    }
}

impl<M: Send + 'static> P2PConnectionSMCommon<M> {
    async fn transition_connected(
        &mut self,
        connection: DynP2PConnection<M>,
        mut status_updates: Option<DynConnectionStatusUpdates>,
    ) -> Option<P2PConnectionSMState<M>> {
        // The send and receive halves are driven as two long-lived futures that
        // are never cancelled part-way through a message. Multiplexing a single
        // send and a single receive in one `select!` meant that a send parked on
        // transport flow control could no longer poll `receive`, so two peers
        // that both started writing a message larger than the transport window
        // deadlocked permanently and silently.
        //
        // Interleaving reads inside the parked send is *not* sufficient: it just
        // turns a write/write deadlock into a read/read one. The halves have to
        // be genuinely concurrent.
        //
        // Replacement connections and the max-age deadline are observed inside
        // the send half, between messages, so they can never cancel a send that
        // is already in flight. A send half that halts stops the receive half
        // between frames for the same reason.
        let send_loop = Self::send_loop(
            &connection,
            &self.outgoing_receiver,
            &self.incoming_connections,
            self.connection_deadline,
            &self.our_id_str,
            &self.peer_id_str,
            &self.metrics,
        );
        let stop_receiving = Notify::new();

        let receive_loop = Self::receive_loop(
            &connection,
            &self.incoming_sender,
            &stop_receiving,
            self.message_order,
            &self.our_id_str,
            &self.peer_id_str,
            &self.metrics,
        );

        tokio::pin!(send_loop, receive_loop);

        // What this connection's counters were when last added to the metrics.
        let mut recorded_transport = P2PTransportStats::default();
        let connected_at = Instant::now();

        loop {
            tokio::select! {
                halt = &mut send_loop => {
                    self.record_transport(&connection, &mut recorded_transport);
                    // Frames may be part way through `read_to_end`, which is not
                    // cancel-safe, so the receive half is stopped between frames
                    // rather than dropped here. Shutdown is the exception: nothing
                    // reads the incoming queue after it.
                    let receive_drain = if matches!(halt, SendHalt::Shutdown) {
                        ReceiveDrain::NotNeeded
                    } else {
                        stop_receiving.notify_one();

                        match timeout(RECEIVE_DRAIN_TIMEOUT, &mut receive_loop).await {
                            Ok(_) => ReceiveDrain::Drained,
                            Err(_) => ReceiveDrain::TimedOut,
                        }
                    };
                    let disconnect = |error, reason| {
                        self.disconnect(error, Disconnect {
                            reason,
                            close_kind: connection.close_kind(),
                            receive_drain,
                            connected_for: connected_at.elapsed(),
                        })
                    };

                    return match halt {
                        SendHalt::Shutdown => None,
                        SendHalt::Failed(e) => Some(disconnect(e, "send_failed")),
                        SendHalt::Stalled => Some(disconnect(
                            anyhow!("Sending a message did not complete within {SEND_TIMEOUT:?}"),
                            "send_stalled",
                        )),
                        SendHalt::MaxAge => Some(disconnect(
                            anyhow!("Connection exceeded the maximum age"),
                            "max_age",
                        )),
                        SendHalt::Replaced(connection) => {
                            info!(target: LOG_NET_PEER, "Connected to peer");

                            info!(
                                target: LOG_NET_PEER,
                                safe_to_share = true,
                                stage = "p2p_connection",
                                direction = "incoming_replacement",
                                peer_id = %self.peer_id,
                                "Connected to DKG peer"
                            );

                            self.connection_deadline =
                                self.max_connection_age.map(|age| Instant::now() + age);

                            Some(P2PConnectionSMState::Connected(connection))
                        }
                    };
                },
                halt = &mut receive_loop => {
                    self.record_transport(&connection, &mut recorded_transport);
                    let (error, reason) = match halt {
                        ReceiveHalt::Failed(e) => (e, "receive_failed"),
                        ReceiveHalt::FrameFailed(e) => (e, "frame_failed"),
                        ReceiveHalt::Stopped => {
                            (anyhow!("Receive half stopped unprompted"), "receive_stopped")
                        }
                    };
                    return Some(self.disconnect(error, Disconnect {
                        reason,
                        close_kind: connection.close_kind(),
                        receive_drain: ReceiveDrain::NotNeeded,
                        connected_for: connected_at.elapsed(),
                    }));
                },
                Some(()) = async {
                    match status_updates.as_mut() {
                        Some(status_updates) => status_updates.next().await,
                        None => std::future::pending().await,
                    }
                } => {
                    self.refresh_status(&connection);
                },
                () = sleep(METADATA_REFRESH_INTERVAL) => {
                    // Connection metadata used to be refreshed as a side effect
                    // of every message, which the long-lived halves no longer
                    // provide. Only `rtt` needs this; transport changes still
                    // arrive on the status update stream above.
                    self.refresh_status(&connection);
                    self.record_transport(&connection, &mut recorded_transport);
                },
            }
        }
    }

    /// Drains the outgoing queue onto the connection. Replacement connections
    /// and the max-age deadline are observed here, between sends, so they can
    /// never cancel the non-cancel-safe `send` and silently drop a message
    /// that the DKG would not resend. Only a failure of the connection itself,
    /// including a send exceeding [`SEND_TIMEOUT`], can still lose the message
    /// in flight; the networking layer is unreliable by design.
    async fn send_loop(
        connection: &DynP2PConnection<M>,
        outgoing_receiver: &Receiver<M>,
        incoming_connections: &Receiver<DynP2PConnection<M>>,
        connection_deadline: Option<Instant>,
        our_id_str: &str,
        peer_id_str: &str,
        metrics: &ServerMetrics,
    ) -> SendHalt<M> {
        loop {
            // All branches are cancel-safe: `recv` on an async channel does not
            // take an item unless it completes and the timer holds no state.
            let message = tokio::select! {
                message = outgoing_receiver.recv() => match message {
                    Ok(message) => message,
                    Err(..) => return SendHalt::Shutdown,
                },
                connection = incoming_connections.recv() => return match connection {
                    Ok(connection) => SendHalt::Replaced(connection),
                    Err(..) => SendHalt::Shutdown,
                },
                () = async {
                    match connection_deadline {
                        Some(deadline) => sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => return SendHalt::MaxAge,
            };

            metrics
                .peer_messages_count
                .with_label_values(&[our_id_str, peer_id_str, "outgoing"])
                .inc();

            // A peer that stops reading this connection, for example because
            // it moved to a newer connection to us, parks the send for good
            // while keepalives hold the connection open. Bound it, so the link
            // is re-established instead of looking connected while every
            // further message is dropped.
            let send_timer = metrics
                .peer_send_duration_seconds
                .with_label_values(&[our_id_str, peer_id_str])
                .start_timer();
            let sent = timeout(SEND_TIMEOUT, connection.send(message)).await;
            send_timer.observe_duration();

            match sent {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return SendHalt::Failed(e),
                Err(_) => return SendHalt::Stalled,
            }
        }
    }

    /// Drains the connection into the incoming queue until the connection fails
    /// or the send half requests a stop between frames.
    ///
    /// Up to `message_order.max_frames_in_flight()` frames are read at once,
    /// and each message is delivered when its frame is complete, so a
    /// single frame in flight keeps the peer's send order. The limit is
    /// read before each frame is accepted, so the kill switch applies to
    /// this connection.
    async fn receive_loop(
        connection: &DynP2PConnection<M>,
        incoming_sender: &Sender<M>,
        stop: &Notify,
        message_order: P2PMessageOrder,
        our_id_str: &str,
        peer_id_str: &str,
        metrics: &ServerMetrics,
    ) -> ReceiveHalt {
        let mut frames_in_flight = FuturesUnordered::new();
        let mut stopping = false;

        loop {
            if stopping && frames_in_flight.is_empty() {
                return ReceiveHalt::Stopped;
            }

            // `receive` is cancel-safe, `read_to_end` is not, so a stop request
            // only ends the loop once the frames already accepted are read. The
            // caller can still cancel this loop on drain timeout or shutdown.
            tokio::select! {
                biased;
                () = stop.notified(), if !stopping => stopping = true,
                Some(message) = frames_in_flight.next() => match message {
                    Ok(message) => {
                        metrics.peer_messages_count
                            .with_label_values(&[our_id_str, peer_id_str, "incoming"])
                            .inc();

                        if incoming_sender.try_send(message).is_err() {
                            metrics.peer_messages_dropped
                                .with_label_values(&[our_id_str, peer_id_str, "incoming"])
                                .inc();
                            debug!(target: LOG_NET_PEER, "Incoming message channel is full");
                        }
                    }
                    Err(e) => return ReceiveHalt::FrameFailed(e),
                },
                frame = connection.receive(),
                    if !stopping
                        && frames_in_flight.len() < message_order.max_frames_in_flight() =>
                {
                    match frame {
                        Ok(mut frame) => {
                            frames_in_flight.push(async move { frame.read_to_end().await });
                        }
                        Err(e) => return ReceiveHalt::Failed(e),
                    }
                },
            }
        }
    }

    /// Publishes a fresh metadata snapshot for the live connection.
    ///
    /// Refreshing in place rather than re-entering the connected state means a
    /// send already in flight is never cancelled by a status event.
    fn refresh_status(&self, connection: &DynP2PConnection<M>) {
        let status = P2PConnectionStatus {
            conn_type: connection
                .connection_type()
                .or_else(|| self.connector.connection_type(self.peer_id)),
            rtt: connection.rtt(),
        };

        self.status_sender.send_replace(P2PConnectionState {
            connected: Some(status),
            last_error: None,
        });
    }

    /// Adds the transport counters that `connection` accumulated since
    /// `recorded` to the peer metrics, and publishes its current RTT and
    /// congestion window.
    fn record_transport(&self, connection: &DynP2PConnection<M>, recorded: &mut P2PTransportStats) {
        let Some(current) = connection.transport_stats() else {
            return;
        };
        let labels = [self.our_id_str.as_str(), self.peer_id_str.as_str()];
        for (direction, current, recorded) in [
            ("outgoing", current.sent_bytes, recorded.sent_bytes),
            ("incoming", current.received_bytes, recorded.received_bytes),
        ] {
            self.metrics
                .peer_transport_bytes
                .with_label_values(&[labels[0], labels[1], direction])
                .inc_by(current.saturating_sub(recorded));
        }
        self.metrics
            .peer_transport_lost_packets
            .with_label_values(&labels)
            .inc_by(current.lost_packets.saturating_sub(recorded.lost_packets));
        // Each path counts its own events, so a path the connection
        // migrates to adds everything it counted since it was last recorded.
        let congestion_events: u64 = current
            .congestion_events
            .iter()
            .map(|(path, events)| {
                events.saturating_sub(recorded.congestion_events.get(path).copied().unwrap_or(0))
            })
            .sum();
        self.metrics
            .peer_transport_congestion_events
            .with_label_values(&labels)
            .inc_by(congestion_events);
        match current.congestion_window_bytes {
            Some(window) => self
                .metrics
                .peer_transport_congestion_window_bytes
                .with_label_values(&labels)
                .set(i64::try_from(window).unwrap_or(i64::MAX)),
            None => {
                let _ = self
                    .metrics
                    .peer_transport_congestion_window_bytes
                    .remove_label_values(&labels);
            }
        }
        match connection.rtt() {
            Some(rtt) => self
                .metrics
                .peer_transport_rtt_seconds
                .with_label_values(&labels)
                .set(rtt.as_secs_f64()),
            None => {
                let _ = self
                    .metrics
                    .peer_transport_rtt_seconds
                    .remove_label_values(&labels);
            }
        }
        *recorded = current;
    }

    fn disconnect(&self, error: anyhow::Error, disconnect: Disconnect) -> P2PConnectionSMState<M> {
        let last_error = error.fmt_compact().to_string();

        info!(
            target: LOG_NET_PEER,
            error = %last_error,
            "Disconnected from peer"
        );
        // Every field is a fixed category or a duration, so the event can show
        // which part of the 0.13 connection loop or transport ended the link.
        warn!(
            target: LOG_NET_PEER,
            safe_to_share = true,
            stage = "p2p_connection",
            failure_kind = "disconnected",
            peer_id = %self.peer_id,
            reason = disconnect.reason,
            close_kind = disconnect.close_kind.unwrap_or("open"),
            receive_drain = disconnect.receive_drain.as_str(),
            connected_secs = disconnect.connected_for.as_secs(),
            "Disconnected from DKG peer"
        );

        self.metrics
            .peer_disconnect_count
            .with_label_values(&[&self.our_id_str, &self.peer_id_str])
            .inc();
        // A disconnected peer has no current RTT or congestion window.
        let labels = [self.our_id_str.as_str(), self.peer_id_str.as_str()];
        let _ = self
            .metrics
            .peer_transport_congestion_window_bytes
            .remove_label_values(&labels);
        let _ = self
            .metrics
            .peer_transport_rtt_seconds
            .remove_label_values(&labels);

        P2PConnectionSMState::Disconnected {
            backoff: api_networking_backoff(),
            last_error: Some(last_error),
        }
    }

    async fn transition_disconnected(
        &mut self,
        mut backoff: FibonacciBackoff,
    ) -> Option<P2PConnectionSMState<M>> {
        tokio::select! {
            connection = self.incoming_connections.recv() => {
                self.metrics.peer_connect_count
                    .with_label_values(&[self.our_id_str.as_str(), self.peer_id_str.as_str(), "incoming"])
                    .inc();

                info!(target: LOG_NET_PEER, "Connected to peer");
                info!(
                    target: LOG_NET_PEER,
                    safe_to_share = true,
                    stage = "p2p_connection",
                    direction = "incoming",
                    peer_id = %self.peer_id,
                    "Connected to DKG peer"
                );

                self.connection_deadline = self.max_connection_age.map(|age| Instant::now() + age);

                Some(P2PConnectionSMState::Connected(connection.ok()?))
            },
            // to prevent "reconnection ping-pongs", only the side with lower PeerId reconnects
            () = sleep(backoff.next().expect("Unlimited retries")), if self.our_id < self.peer_id => {
                info!(target: LOG_NET_PEER, "Attempting to reconnect to peer");

                match self.connector.connect(self.peer_id).await {
                    Ok(connection) => {
                        self.metrics.peer_connect_count
                            .with_label_values(&[self.our_id_str.as_str(), self.peer_id_str.as_str(), "outgoing"])
                            .inc();

                        info!(target: LOG_NET_PEER, "Connected to peer");
                        info!(
                            target: LOG_NET_PEER,
                            safe_to_share = true,
                            stage = "p2p_connection",
                            direction = "outgoing",
                            peer_id = %self.peer_id,
                            "Connected to DKG peer"
                        );

                        self.connection_deadline = self.max_connection_age.map(|age| Instant::now() + age);

                        Some(P2PConnectionSMState::Connected(connection))
                    }
                    Err(e) => {
                        let last_error = e.fmt_compact().to_string();

                        warn!(
                            target: LOG_CONSENSUS,
                            error = %last_error,
                            "Failed to connect to peer"
                        );

                        warn!(
                            target: LOG_CONSENSUS,
                            safe_to_share = true,
                            stage = "p2p_connection",
                            failure_kind = "connect_failed",
                            peer_id = %self.peer_id,
                            "Peer connection failed"
                        );

                        Some(P2PConnectionSMState::Disconnected {
                            backoff,
                            last_error: Some(last_error),
                        })
                    }
                }
            },
        }
    }
}
