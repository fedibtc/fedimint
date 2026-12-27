//! What each Iroh endpoint of this process moved, by path, and how its DNS
//! lookups ended.
//!
//! Each endpoint already counts the UDP payload bytes and datagrams it sends
//! and receives on direct IPv4 and IPv6 paths and over its relay, and the
//! bytes of its QUIC address discovery (QAD) connections to relays. This
//! exports those counters, read at scrape time, so a process's traffic can be
//! split between guardian peer-to-peer consensus, the guardian client API and
//! the endpoints of an API client, between relayed and direct paths, and the
//! IP and UDP header overhead estimated from the datagram counts.
//!
//! DNS is counted as lookups the endpoint asked for, not as queries on the
//! wire: the resolver answers repeated lookups from its cache, and retries a
//! failing lookup itself. The counts show whether DNS works, which is what
//! sends a failing resolver's query rate up.
//!
//! Iroh 1.x replaces the task that serves a relay connection if it stops
//! answering. This also exports how often that happened to each kind of
//! endpoint.

#![allow(clippy::disallowed_types)]
// Prometheus collectors return `HashMap`-backed descriptors.

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex};

use fedimint_metrics::prometheus::core::{Collector, Desc};
use fedimint_metrics::prometheus::proto::MetricFamily;
use fedimint_metrics::prometheus::{IntCounterVec, Registry, opts};
use fedimint_metrics::{MetricsScope, REGISTRY};

/// Which endpoint moved the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IrohEndpointRole {
    /// Guardian peer-to-peer consensus (Iroh 1.0).
    P2p,
    /// The guardian client API on Iroh 1.0.
    Api,
    /// The guardian client API on Iroh 0.35.
    ApiV0,
    /// An API client's endpoint on Iroh 1.0.
    Client,
    /// An API client's endpoint on Iroh 0.35.
    ClientV0,
}

impl IrohEndpointRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::P2p => "p2p",
            Self::Api => "api",
            Self::ApiV0 => "api_v0",
            Self::Client => "client",
            Self::ClientV0 => "client_v0",
        }
    }
}

/// The `(path, direction)` of each entry of a per-path reading.
const PATHS: [(&str, &str); 6] = [
    ("relay", "outgoing"),
    ("relay", "incoming"),
    ("ipv4", "outgoing"),
    ("ipv4", "incoming"),
    ("ipv6", "outgoing"),
    ("ipv6", "incoming"),
];

/// The direction of each entry of a QAD reading.
const DIRECTIONS: [&str; 2] = ["outgoing", "incoming"];

/// The counters of one endpoint, or the sum of several of one role.
///
/// Iroh 0.35 endpoints count bytes only.
#[derive(Clone, Copy, Debug, Default)]
struct Reading {
    /// Per [`PATHS`] entry.
    bytes: [u64; 6],
    /// Per [`PATHS`] entry.
    datagrams: Option<[u64; 6]>,
    /// Per [`DIRECTIONS`] entry.
    qad_bytes: Option<[u64; 2]>,
    /// Relay connection tasks replaced because they stopped answering.
    relay_tasks_replaced: Option<u64>,
}

impl Reading {
    fn add(&mut self, other: &Self) {
        fn add_all<const N: usize>(sum: &mut [u64; N], other: &[u64; N]) {
            for (sum, other) in sum.iter_mut().zip(other) {
                *sum += other;
            }
        }
        fn add_some<const N: usize>(sum: &mut Option<[u64; N]>, other: Option<&[u64; N]>) {
            if let Some(other) = other {
                add_all(sum.get_or_insert([0; N]), other);
            }
        }
        add_all(&mut self.bytes, &other.bytes);
        add_some(&mut self.datagrams, other.datagrams.as_ref());
        add_some(&mut self.qad_bytes, other.qad_bytes.as_ref());
        if let Some(replaced) = other.relay_tasks_replaced {
            *self.relay_tasks_replaced.get_or_insert(0) += replaced;
        }
    }
}

/// The metrics of one endpoint.
enum Counters {
    V0(Arc<iroh::metrics::MagicsockMetrics>),
    V1 {
        socket: Arc<iroh_next::metrics::SocketMetrics>,
        net_report: Arc<iroh_next::metrics::NetReportMetrics>,
    },
}

impl Counters {
    fn read(&self) -> Reading {
        match self {
            Self::V0(m) => Reading {
                bytes: [
                    m.send_relay.get(),
                    m.recv_data_relay.get(),
                    m.send_ipv4.get(),
                    m.recv_data_ipv4.get(),
                    m.send_ipv6.get(),
                    m.recv_data_ipv6.get(),
                ],
                datagrams: None,
                qad_bytes: None,
                relay_tasks_replaced: None,
            },
            Self::V1 { socket, net_report } => Reading {
                bytes: [
                    socket.send_relay.get(),
                    socket.recv_data_relay.get(),
                    socket.send_ipv4.get(),
                    socket.recv_data_ipv4.get(),
                    socket.send_ipv6.get(),
                    socket.recv_data_ipv6.get(),
                ],
                datagrams: Some([
                    socket.send_datagrams_relay.get(),
                    socket.recv_datagrams_relay.get(),
                    socket.send_datagrams_ipv4.get(),
                    socket.recv_datagrams_ipv4.get(),
                    socket.send_datagrams_ipv6.get(),
                    socket.recv_datagrams_ipv6.get(),
                ]),
                qad_bytes: Some([
                    net_report.qad_send_bytes.get(),
                    net_report.qad_recv_bytes.get(),
                ]),
                relay_tasks_replaced: Some(socket.relay_actors_replaced.get()),
            },
        }
    }

    /// Whether the endpoint is gone, so nothing counts into these any more.
    fn is_orphaned(&self) -> bool {
        match self {
            Self::V0(m) => Arc::strong_count(m) == 1,
            Self::V1 { socket, net_report } => {
                Arc::strong_count(socket) == 1 && Arc::strong_count(net_report) == 1
            }
        }
    }
}

#[derive(Default)]
struct Endpoints {
    live: Vec<(IrohEndpointRole, Counters)>,
    /// What endpoints that are gone moved, so each series only ever grows
    /// while a process that keeps building endpoints holds no more of them.
    retired: BTreeMap<IrohEndpointRole, Reading>,
}

impl Endpoints {
    /// Every role's total, after retiring the endpoints that are gone.
    fn totals(&mut self) -> BTreeMap<IrohEndpointRole, Reading> {
        self.retire_orphaned();
        let mut totals = self.retired.clone();
        for (role, counters) in &self.live {
            totals.entry(*role).or_default().add(&counters.read());
        }
        totals
    }

    fn retire_orphaned(&mut self) {
        let retired = &mut self.retired;
        self.live.retain(|(role, counters)| {
            if counters.is_orphaned() {
                retired.entry(*role).or_default().add(&counters.read());
                false
            } else {
                true
            }
        });
    }
}

/// Fresh, unregistered vectors of the exported families.
struct Families {
    bytes: IntCounterVec,
    datagrams: IntCounterVec,
    qad_bytes: IntCounterVec,
    relay_tasks_replaced: IntCounterVec,
}

impl Families {
    fn new() -> Self {
        Self {
            bytes: IntCounterVec::new(
                opts!(
                    "iroh_endpoint_bytes_total",
                    "UDP payload bytes of the process's Iroh endpoints, by path and direction",
                ),
                &["endpoint", "path", "direction"],
            )
            .expect("valid metric"),
            datagrams: IntCounterVec::new(
                opts!(
                    "iroh_endpoint_datagrams_total",
                    "UDP datagrams of the process's Iroh endpoints, by path and direction",
                ),
                &["endpoint", "path", "direction"],
            )
            .expect("valid metric"),
            qad_bytes: IntCounterVec::new(
                opts!(
                    "iroh_endpoint_qad_bytes_total",
                    "UDP payload bytes of the Iroh endpoints' address discovery connections to relays, also in the direct-path bytes",
                ),
                &["endpoint", "direction"],
            )
            .expect("valid metric"),
            relay_tasks_replaced: IntCounterVec::new(
                opts!(
                    "iroh_relay_tasks_replaced_total",
                    "Relay connection tasks of the process's Iroh 1.x endpoints replaced because they stopped answering",
                ),
                &["endpoint"],
            )
            .expect("valid metric"),
        }
    }
}

fn dns_lookups_vec() -> IntCounterVec {
    IntCounterVec::new(
        opts!(
            "iroh_endpoint_dns_lookups_total",
            "DNS lookups the process's Iroh endpoints asked for, not queries on the wire, by result",
        ),
        &["endpoint", "result"],
    )
    .expect("valid metric")
}

struct IrohEndpointCollector {
    descs: Families,
    endpoints: Mutex<Endpoints>,
    dns_lookups: IntCounterVec,
}

impl Collector for IrohEndpointCollector {
    fn desc(&self) -> Vec<&Desc> {
        [
            &self.descs.bytes,
            &self.descs.datagrams,
            &self.descs.qad_bytes,
            &self.descs.relay_tasks_replaced,
            &self.dns_lookups,
        ]
        .into_iter()
        .flat_map(Collector::desc)
        .collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let totals = self.endpoints.lock().expect("lock poisoned").totals();
        let snapshot = Families::new();
        for (role, reading) in totals {
            let role = role.as_str();
            if let Some(replaced) = reading.relay_tasks_replaced {
                snapshot
                    .relay_tasks_replaced
                    .with_label_values(&[role])
                    .inc_by(replaced);
            }
            for ((path, direction), bytes) in PATHS.into_iter().zip(reading.bytes) {
                snapshot
                    .bytes
                    .with_label_values(&[role, path, direction])
                    .inc_by(bytes);
            }
            for ((path, direction), datagrams) in PATHS
                .into_iter()
                .zip(reading.datagrams.into_iter().flatten())
            {
                snapshot
                    .datagrams
                    .with_label_values(&[role, path, direction])
                    .inc_by(datagrams);
            }
            for (direction, bytes) in DIRECTIONS
                .into_iter()
                .zip(reading.qad_bytes.into_iter().flatten())
            {
                snapshot
                    .qad_bytes
                    .with_label_values(&[role, direction])
                    .inc_by(bytes);
            }
        }
        [
            snapshot.bytes,
            snapshot.datagrams,
            snapshot.qad_bytes,
            snapshot.relay_tasks_replaced,
            self.dns_lookups.clone(),
        ]
        .iter()
        .flat_map(Collector::collect)
        .collect()
    }
}

/// Exports the counters of the Iroh endpoints added to it into one registry.
///
/// A process that hosts several guardians gives each its own, registered in
/// that guardian's registry.
#[derive(Clone)]
pub struct IrohEndpointMetrics(Arc<IrohEndpointCollector>);

impl std::fmt::Debug for IrohEndpointMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrohEndpointMetrics")
    }
}

struct SharedCollector(Arc<IrohEndpointCollector>);

impl Collector for SharedCollector {
    fn desc(&self) -> Vec<&Desc> {
        self.0.desc()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        self.0.collect()
    }
}

static PROCESS_WIDE: LazyLock<IrohEndpointMetrics> =
    LazyLock::new(|| IrohEndpointMetrics::register(&REGISTRY).expect("metric registers once"));

impl IrohEndpointMetrics {
    /// Registers the families in `registry`, which must not hold them yet.
    pub fn register(registry: &Registry) -> fedimint_metrics::prometheus::Result<Self> {
        let collector = Arc::new(IrohEndpointCollector {
            descs: Families::new(),
            endpoints: Mutex::default(),
            dns_lookups: dns_lookups_vec(),
        });
        registry.register(Box::new(SharedCollector(collector.clone())))?;
        Ok(Self(collector))
    }

    /// The instance in the process-wide [`REGISTRY`].
    pub fn process_wide() -> &'static Self {
        &PROCESS_WIDE
    }

    /// The instance of `scope`.
    pub fn new(scope: &MetricsScope) -> Self {
        scope.instance(&PROCESS_WIDE, Self::register)
    }

    fn add(&self, role: IrohEndpointRole, counters: Counters) {
        let mut endpoints = self.0.endpoints.lock().expect("lock poisoned");
        // Also here, for a process that replaces endpoints but is never scraped
        endpoints.retire_orphaned();
        endpoints.live.push((role, counters));
    }

    /// Exports the byte counters of an Iroh 0.35 endpoint.
    pub fn add_v0(&self, role: IrohEndpointRole, endpoint: &iroh::Endpoint) {
        self.add(role, Counters::V0(endpoint.metrics().magicsock.clone()));
    }

    /// Exports the counters of an Iroh 1.0 endpoint.
    ///
    /// Build it with [`Self::dns_resolver`] of the same role to count its DNS
    /// lookups.
    pub fn add_v1(&self, role: IrohEndpointRole, endpoint: &iroh_next::Endpoint) {
        let metrics = endpoint.metrics();
        self.add(
            role,
            Counters::V1 {
                socket: metrics.socket.clone(),
                net_report: metrics.net_report.clone(),
            },
        );
    }

    /// A resolver for an Iroh 1.0 endpoint's builder that counts the
    /// endpoint's lookups by result, with Iroh's default configuration.
    pub fn dns_resolver(&self, role: IrohEndpointRole) -> iroh_next::dns::DnsResolver {
        dns::CountingResolver::wrap(
            iroh_next::dns::DnsResolver::builder()
                .with_system_defaults()
                .build(),
            dns::Lookups::new(&self.0.dns_lookups, role),
        )
    }
}

mod dns;

#[cfg(test)]
mod tests;
