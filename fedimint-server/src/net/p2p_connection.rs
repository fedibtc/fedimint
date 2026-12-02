pub mod compact;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io::Cursor;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_server_core::dashboard_ui::ConnectionType;
use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, Stream, StreamExt};
use iroh_next::endpoint::{Connection as IrohV1Connection, RecvStream as IrohV1RecvStream};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::TcpStream;
use tokio_rustls::TlsStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

use crate::net::p2p_connector::FEDIMINT_P2P_ALPN_COMPACT;

/// Maximum size of a p2p message in bytes. The largest message we expect to
/// receive is a signed session outcome.
pub const MAX_P2P_MESSAGE_SIZE: usize = 10_000_000;

pub type DynP2PConnection<M> = Arc<dyn IP2PConnection<M>>;

pub type DynIP2PFrame<M> = Box<dyn IP2PFrame<M>>;

/// Type-erased stream notifying the P2P state machine that connection metadata
/// may have changed.
pub type DynConnectionStatusUpdates = Pin<Box<dyn Stream<Item = ()> + Send + 'static>>;

/// Transport counters of one live connection, cumulative since it was
/// established, and its current congestion window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct P2PTransportStats {
    pub sent_bytes: u64,
    pub received_bytes: u64,
    pub lost_packets: u64,
    /// Congestion events of each open path, cumulative on that path. A
    /// connection that migrates keeps one count per path.
    pub congestion_events: BTreeMap<P2PPathKey, u64>,
    /// Congestion window of the selected path, if one is selected.
    pub congestion_window_bytes: Option<u64>,
}

/// Identifies one path of a connection for as long as the connection lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum P2PPathKey {
    /// The one path of a transport without multipath.
    Single,
    IrohV1(iroh_next::endpoint::PathId),
}

#[async_trait]
pub trait IP2PFrame<M>: Send + 'static {
    /// Read the entire frame from the connection and deserialize it into a
    /// message. This is *not* required to be cancel-safe.
    async fn read_to_end(&mut self) -> anyhow::Result<M>;

    fn into_dyn(self) -> DynIP2PFrame<M>
    where
        Self: Sized,
    {
        Box::new(self)
    }
}

#[async_trait]
pub trait IP2PConnection<M>: Send + Sync + 'static {
    /// Send a message over the connection. This is *not* required to be
    /// cancel-safe.
    ///
    /// Takes `&self` so that the send and receive halves can be driven
    /// concurrently. A send parked on transport flow control must never stop
    /// the peer's stream from being drained, or two peers that are both
    /// sending an oversized message deadlock permanently.
    ///
    /// While `send` and `receive` may run concurrently with each other, each
    /// of them must have at most one caller at a time: a second concurrent
    /// `receive` would steal frames from the first and silently reorder the
    /// message stream. Frames are returned in send order; a caller that reads
    /// several of them concurrently gives up that order.
    async fn send(&self, message: M) -> anyhow::Result<()>;

    /// Receive a p2p frame from the connection. This is *required* to be
    /// cancel-safe. See [`Self::send`] for the concurrency contract.
    async fn receive(&self) -> anyhow::Result<DynIP2PFrame<M>>;

    /// Get the round-trip time of the connection.
    fn rtt(&self) -> Option<Duration>;

    /// Get the transport type currently backing this live connection.
    fn connection_type(&self) -> Option<ConnectionType> {
        None
    }

    /// Why the transport closed this connection, as a fixed category, or
    /// `None` while it is open or when the transport does not say (fedibtc
    /// fork). Separates idle timeouts from peer closes and resets in the
    /// shareable disconnect event.
    fn close_kind(&self) -> Option<&'static str> {
        None
    }

    /// Get the transport counters of this live connection, if the transport
    /// keeps them.
    fn transport_stats(&self) -> Option<P2PTransportStats> {
        None
    }

    /// Subscribe to notifications that the live connection metadata may have
    /// changed.
    ///
    /// Implementations should treat these as wake-ups only. The state machine
    /// reads a fresh [`Self::connection_type`] and [`Self::rtt`] snapshot after
    /// each notification. `None` means notifications are unsupported, while the
    /// end of a returned stream means there will be no more notifications.
    fn connection_status_updates(&self) -> Option<DynConnectionStatusUpdates> {
        None
    }

    fn into_dyn(self) -> DynP2PConnection<M>
    where
        Self: Sized,
    {
        Arc::new(self)
    }
}

/// Implementations of the IP2PFrame and IP2PConnection traits for TLS

#[async_trait]
impl<M> IP2PFrame<M> for BytesMut
where
    M: Decodable + DeserializeOwned + Send + 'static,
{
    async fn read_to_end(&mut self) -> anyhow::Result<M> {
        if let Ok(message) = M::consensus_decode_whole(self, &ModuleDecoderRegistry::default()) {
            return Ok(message);
        }

        Ok(bincode::deserialize_from(Cursor::new(&**self))?)
    }
}

type TlsFramed = Framed<TlsStream<TcpStream>, LengthDelimitedCodec>;

/// A TLS p2p connection.
///
/// A single `Framed` cannot serve both directions at once, so the sink and
/// stream halves are split and guarded separately. That is what lets a send
/// parked on socket buffers coexist with a concurrent receive.
pub struct TlsP2PConnection<M> {
    sink: tokio::sync::Mutex<SplitSink<TlsFramed, Bytes>>,
    stream: tokio::sync::Mutex<SplitStream<TlsFramed>>,
    // `fn(M) -> M` keeps the struct `Send + Sync` regardless of `M`, which is
    // never stored, only sent.
    _message: PhantomData<fn(M) -> M>,
}

impl<M> TlsP2PConnection<M> {
    pub fn new(framed: TlsFramed) -> Self {
        let (sink, stream) = framed.split();

        Self {
            sink: tokio::sync::Mutex::new(sink),
            stream: tokio::sync::Mutex::new(stream),
            _message: PhantomData,
        }
    }
}

#[async_trait]
impl<M> IP2PConnection<M> for TlsP2PConnection<M>
where
    M: Encodable + Decodable + Serialize + DeserializeOwned + Send + 'static,
{
    async fn send(&self, message: M) -> anyhow::Result<()> {
        let mut bytes = Vec::new();

        bincode::serialize_into(&mut bytes, &message)?;

        // The locks are never contended by contract — see the trait doc — so
        // a second concurrent caller fails loudly instead of queuing behind
        // the lock and interleaving with the first.
        let mut sink = self
            .sink
            .try_lock()
            .expect("send has at most one caller at a time");

        SinkExt::send(&mut *sink, Bytes::from_owner(bytes)).await?;

        Ok(())
    }

    async fn receive(&self) -> anyhow::Result<DynIP2PFrame<M>> {
        let mut stream = self
            .stream
            .try_lock()
            .expect("receive has at most one caller at a time");

        let message = stream
            .next()
            .await
            .context("Framed stream is closed")??
            .into_dyn();

        Ok(message)
    }

    fn rtt(&self) -> Option<Duration> {
        None
    }

    fn connection_type(&self) -> Option<ConnectionType> {
        Some(ConnectionType::Direct)
    }
}

/// Compatibility implementations for the public Iroh 0.35 connection types.

#[async_trait]
impl<M> IP2PFrame<M> for iroh::endpoint::RecvStream
where
    M: Decodable + DeserializeOwned + Send + 'static,
{
    async fn read_to_end(&mut self) -> anyhow::Result<M> {
        let bytes = self.read_to_end(MAX_P2P_MESSAGE_SIZE).await?;

        if let Ok(message) = M::consensus_decode_whole(&bytes, &ModuleDecoderRegistry::default()) {
            return Ok(message);
        }

        Ok(bincode::deserialize_from(Cursor::new(&bytes))?)
    }
}

#[async_trait]
impl<M> IP2PConnection<M> for iroh::endpoint::Connection
where
    M: Encodable + Decodable + Serialize + DeserializeOwned + Send + 'static,
{
    async fn send(&self, message: M) -> anyhow::Result<()> {
        let mut bytes = Vec::new();

        bincode::serialize_into(&mut bytes, &message)?;

        let mut sink = self.open_uni().await?;

        sink.write_all(&bytes).await?;
        sink.finish()?;

        Ok(())
    }

    async fn receive(&self) -> anyhow::Result<DynIP2PFrame<M>> {
        Ok(self.accept_uni().await?.into_dyn())
    }

    fn rtt(&self) -> Option<Duration> {
        Some(iroh::endpoint::Connection::rtt(self))
    }

    fn close_kind(&self) -> Option<&'static str> {
        use iroh::endpoint::ConnectionError as E;
        Some(match self.close_reason()? {
            E::TimedOut => "idle_timeout",
            E::ApplicationClosed(_) => "peer_closed",
            E::ConnectionClosed(_) => "transport_closed",
            E::Reset => "reset",
            E::LocallyClosed => "locally_closed",
            E::VersionMismatch | E::TransportError(_) | E::CidsExhausted => "transport_error",
        })
    }

    fn transport_stats(&self) -> Option<P2PTransportStats> {
        let stats = iroh::endpoint::Connection::stats(self);
        Some(P2PTransportStats {
            sent_bytes: stats.udp_tx.bytes,
            received_bytes: stats.udp_rx.bytes,
            lost_packets: stats.path.lost_packets,
            congestion_events: BTreeMap::from([(P2PPathKey::Single, stats.path.congestion_events)]),
            congestion_window_bytes: Some(stats.path.cwnd),
        })
    }
}

/// Implementations of the P2P traits for Iroh 1.0.

#[async_trait]
impl<M> IP2PFrame<M> for IrohV1RecvStream
where
    M: Decodable + DeserializeOwned + Send + 'static,
{
    async fn read_to_end(&mut self) -> anyhow::Result<M> {
        let bytes = self.read_to_end(MAX_P2P_MESSAGE_SIZE).await?;

        if let Ok(message) = M::consensus_decode_whole(&bytes, &ModuleDecoderRegistry::default()) {
            return Ok(message);
        }

        Ok(bincode::deserialize_from(Cursor::new(&bytes))?)
    }
}

/// Whether the peer agreed to [`compact`] frames on `connection`.
fn is_compact(connection: &IrohV1Connection) -> bool {
    connection.alpn() == FEDIMINT_P2P_ALPN_COMPACT
}

/// A frame on a connection that negotiated [`compact`] frames.
struct CompactFrame(IrohV1RecvStream);

#[async_trait]
impl<M> IP2PFrame<M> for CompactFrame
where
    M: Decodable + Send + 'static,
{
    async fn read_to_end(&mut self) -> anyhow::Result<M> {
        let frame = self.0.read_to_end(MAX_P2P_MESSAGE_SIZE).await?;

        Ok(M::consensus_decode_whole(
            &compact::decode(&frame)?,
            &ModuleDecoderRegistry::default(),
        )?)
    }
}

#[async_trait]
impl<M> IP2PConnection<M> for IrohV1Connection
where
    M: Encodable + Decodable + Serialize + DeserializeOwned + Send + 'static,
{
    async fn send(&self, message: M) -> anyhow::Result<()> {
        // Every guardian that speaks P2P over Iroh 1.0 reads the consensus
        // encoding first, so it can replace bincode here. It is shorter: an
        // AlephBFT unit, the bulk of P2P traffic, frames in 3 bytes instead of
        // bincode's 12, since the stream end already delimits the message.
        let bytes = message.consensus_encode_to_vec();
        let bytes = if is_compact(self) {
            compact::encode(bytes)
        } else {
            bytes
        };

        let mut sink = self.open_uni().await?;

        sink.write_all(&bytes).await?;

        sink.finish()?;

        Ok(())
    }

    async fn receive(&self) -> anyhow::Result<DynIP2PFrame<M>> {
        let stream = self.accept_uni().await?;

        Ok(if is_compact(self) {
            CompactFrame(stream).into_dyn()
        } else {
            stream.into_dyn()
        })
    }

    fn close_kind(&self) -> Option<&'static str> {
        use iroh_next::endpoint::ConnectionError as E;
        Some(match self.close_reason()? {
            E::TimedOut => "idle_timeout",
            E::ApplicationClosed(_) => "peer_closed",
            E::ConnectionClosed(_) => "transport_closed",
            E::Reset => "reset",
            E::LocallyClosed => "locally_closed",
            E::VersionMismatch | E::TransportError(_) | E::CidsExhausted => "transport_error",
        })
    }

    fn rtt(&self) -> Option<Duration> {
        self.paths()
            .iter()
            .find(iroh_next::endpoint::Path::is_selected)
            .and_then(|path| IrohV1Connection::rtt(self, path.id()))
    }

    fn transport_stats(&self) -> Option<P2PTransportStats> {
        let stats = IrohV1Connection::stats(self);
        let mut congestion_events = BTreeMap::new();
        let mut congestion_window_bytes = None;
        for path in self.paths().iter() {
            let path_stats = path.stats();
            congestion_events.insert(P2PPathKey::IrohV1(path.id()), path_stats.congestion_events);
            if path.is_selected() {
                congestion_window_bytes = Some(path_stats.cwnd);
            }
        }
        Some(P2PTransportStats {
            sent_bytes: stats.udp_tx.bytes,
            received_bytes: stats.udp_rx.bytes,
            lost_packets: stats.lost_packets,
            congestion_events,
            congestion_window_bytes,
        })
    }

    fn connection_type(&self) -> Option<ConnectionType> {
        connection_type_from_paths(self.paths().iter().map(|path| IrohPath {
            selected: path.is_selected(),
            kind: if path.is_ip() {
                IrohPathKind::Direct
            } else if path.is_relay() {
                IrohPathKind::Relay
            } else {
                IrohPathKind::Unknown
            },
        }))
    }

    fn connection_status_updates(&self) -> Option<DynConnectionStatusUpdates> {
        Some(Box::pin(self.path_events().map(|_| ())))
    }
}

#[derive(Clone, Copy)]
enum IrohPathKind {
    Direct,
    Relay,
    Unknown,
}

#[derive(Clone, Copy)]
struct IrohPath {
    selected: bool,
    kind: IrohPathKind,
}

fn connection_type_from_paths(paths: impl IntoIterator<Item = IrohPath>) -> Option<ConnectionType> {
    let mut direct = false;
    let mut relay = false;
    for path in paths {
        if path.selected {
            direct |= matches!(path.kind, IrohPathKind::Direct);
            relay |= matches!(path.kind, IrohPathKind::Relay);
        }
    }

    match (direct, relay) {
        (true, true) => Some(ConnectionType::Mixed),
        (true, false) => Some(ConnectionType::Direct),
        (false, true) => Some(ConnectionType::Relay),
        (false, false) => None,
    }
}
