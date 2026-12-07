//! Bytes each guardian Iroh endpoint moved, by path and direction.
//!
//! Each endpoint already counts the UDP payload bytes it sends and receives
//! on direct IPv4 and IPv6 paths and over its relay. This exports those
//! counters, read at scrape time, as one counter family per guardian, so
//! a guardian's traffic can be split between peer-to-peer consensus and the
//! client API, and between relayed and direct paths.

#![allow(clippy::disallowed_types)]
// Prometheus collectors return `HashMap`-backed descriptors.

use std::sync::{Arc, LazyLock, Mutex};

use fedimint_metrics::prometheus::core::{Collector, Desc};
use fedimint_metrics::prometheus::proto::MetricFamily;
use fedimint_metrics::prometheus::{self, IntCounterVec, Registry, opts};
use fedimint_metrics::{MetricsScope, REGISTRY};

/// Which guardian endpoint moved the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IrohEndpointRole {
    /// Peer-to-peer consensus (Iroh 1.0).
    P2p,
    /// The client API on Iroh 1.0.
    Api,
    /// The client API on Iroh 0.35.
    ApiV0,
}

impl IrohEndpointRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::P2p => "p2p",
            Self::Api => "api",
            Self::ApiV0 => "api_v0",
        }
    }
}

/// The socket counters of one endpoint.
enum Counters {
    V0(Arc<iroh::metrics::MagicsockMetrics>),
    V1(Arc<iroh_next::metrics::SocketMetrics>),
}

impl Counters {
    /// `(path, direction, bytes)` for every path and direction.
    fn read(&self) -> [(&'static str, &'static str, u64); 6] {
        let (relay_out, relay_in, v4_out, v4_in, v6_out, v6_in) = match self {
            Self::V0(m) => (
                m.send_relay.get(),
                m.recv_data_relay.get(),
                m.send_ipv4.get(),
                m.recv_data_ipv4.get(),
                m.send_ipv6.get(),
                m.recv_data_ipv6.get(),
            ),
            Self::V1(m) => (
                m.send_relay.get(),
                m.recv_data_relay.get(),
                m.send_ipv4.get(),
                m.recv_data_ipv4.get(),
                m.send_ipv6.get(),
                m.recv_data_ipv6.get(),
            ),
        };
        [
            ("relay", "outgoing", relay_out),
            ("relay", "incoming", relay_in),
            ("ipv4", "outgoing", v4_out),
            ("ipv4", "incoming", v4_in),
            ("ipv6", "outgoing", v6_out),
            ("ipv6", "incoming", v6_in),
        ]
    }
}

/// Every endpoint this process has built. An endpoint that a restart within
/// the process replaced stays, so each series only ever grows.
struct IrohEndpointBytes {
    template: IntCounterVec,
    endpoints: Mutex<Vec<(IrohEndpointRole, Counters)>>,
}

/// A fresh, unregistered vector of the exported family.
fn counter_vec() -> IntCounterVec {
    IntCounterVec::new(
        opts!(
            "iroh_endpoint_bytes_total",
            "UDP payload bytes of the guardian's Iroh endpoint, by path and direction",
        ),
        &["endpoint", "path", "direction"],
    )
    .expect("valid metric")
}

impl IrohEndpointBytes {
    fn new() -> Self {
        Self {
            template: counter_vec(),
            endpoints: Mutex::new(Vec::new()),
        }
    }
}

impl Collector for IrohEndpointBytes {
    fn desc(&self) -> Vec<&Desc> {
        self.template.desc()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let snapshot = counter_vec();
        let endpoints = self.endpoints.lock().expect("lock poisoned");
        for (role, counters) in endpoints.iter() {
            for (path, direction, bytes) in counters.read() {
                snapshot
                    .with_label_values(&[role.as_str(), path, direction])
                    .inc_by(bytes);
            }
        }
        snapshot.collect()
    }
}

struct SharedCollector(Arc<IrohEndpointBytes>);

impl Collector for SharedCollector {
    fn desc(&self) -> Vec<&Desc> {
        self.0.desc()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        self.0.collect()
    }
}

/// The Iroh endpoint byte family of one guardian, or of the process.
#[derive(Clone)]
pub struct IrohEndpointMetrics(Arc<IrohEndpointBytes>);

impl std::fmt::Debug for IrohEndpointMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrohEndpointMetrics")
    }
}

static PROCESS_WIDE: LazyLock<IrohEndpointMetrics> =
    LazyLock::new(|| IrohEndpointMetrics::register(&REGISTRY).expect("metric registers once"));

impl IrohEndpointMetrics {
    /// Register the family in `registry`.
    pub fn register(registry: &Registry) -> prometheus::Result<Self> {
        let collector = Arc::new(IrohEndpointBytes::new());
        registry.register(Box::new(SharedCollector(collector.clone())))?;
        Ok(Self(collector))
    }

    /// The instance of `scope`.
    pub fn new(scope: &MetricsScope) -> Self {
        scope.instance(&PROCESS_WIDE, Self::register)
    }

    fn add(&self, role: IrohEndpointRole, counters: Counters) {
        self.0
            .endpoints
            .lock()
            .expect("lock poisoned")
            .push((role, counters));
    }

    /// Export the byte counters of an Iroh 0.35 endpoint.
    pub(crate) fn add_v0(&self, role: IrohEndpointRole, endpoint: &iroh::Endpoint) {
        self.add(role, Counters::V0(endpoint.metrics().magicsock.clone()));
    }

    /// Export the byte counters of an Iroh 1.0 endpoint.
    pub(crate) fn add_v1(&self, role: IrohEndpointRole, endpoint: &iroh_next::Endpoint) {
        self.add(role, Counters::V1(endpoint.metrics().socket.clone()));
    }
}

#[cfg(test)]
mod tests;
