use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use fedimint_metrics::prometheus::Registry;
use fedimint_metrics::prometheus::core::Collector as _;
use fedimint_metrics::prometheus::proto::MetricFamily;
use iroh_next::dns::{BoxIter, DnsError, DnsResolver, Resolver, TxtRecordData};
use n0_error::e;

use super::{Counters, Endpoints, IrohEndpointMetrics, IrohEndpointRole};

/// The value of the series of `family` with exactly these labels.
fn value(families: &[MetricFamily], family: &str, labels: &[(&str, &str)]) -> Option<f64> {
    families
        .iter()
        .find(|f| f.name() == family)?
        .get_metric()
        .iter()
        .find(|metric| {
            let have: Vec<_> = metric
                .get_label()
                .iter()
                .map(|label| (label.name(), label.value()))
                .collect();
            have.len() == labels.len() && labels.iter().all(|label| have.contains(label))
        })
        .map(|metric| metric.get_counter().value())
}

fn v1() -> (
    Arc<iroh_next::metrics::SocketMetrics>,
    Arc<iroh_next::metrics::NetReportMetrics>,
    Counters,
) {
    let socket = Arc::new(iroh_next::metrics::SocketMetrics::default());
    let net_report = Arc::new(iroh_next::metrics::NetReportMetrics::default());
    let counters = Counters::V1 {
        socket: socket.clone(),
        net_report: net_report.clone(),
    };
    (socket, net_report, counters)
}

fn metrics_with(endpoints: Vec<(IrohEndpointRole, Counters)>) -> IrohEndpointMetrics {
    let metrics = IrohEndpointMetrics::register(&Registry::new()).unwrap();
    metrics.0.endpoints.lock().unwrap().live.extend(endpoints);
    metrics
}

#[test]
fn exports_each_counter_under_its_own_path_and_direction() {
    let (socket, net_report, counters) = v1();
    let legacy = Arc::new(iroh::metrics::MagicsockMetrics::default());
    let metrics = metrics_with(vec![
        (IrohEndpointRole::P2p, counters),
        (IrohEndpointRole::ApiV0, Counters::V0(legacy.clone())),
    ]);
    socket.send_relay.inc_by(1);
    socket.recv_data_relay.inc_by(2);
    socket.send_ipv4.inc_by(3);
    socket.recv_data_ipv4.inc_by(4);
    socket.send_ipv6.inc_by(5);
    socket.recv_data_ipv6.inc_by(6);
    socket.send_datagrams_relay.inc_by(11);
    socket.recv_datagrams_relay.inc_by(12);
    socket.send_datagrams_ipv4.inc_by(13);
    socket.recv_datagrams_ipv4.inc_by(14);
    socket.send_datagrams_ipv6.inc_by(15);
    socket.recv_datagrams_ipv6.inc_by(16);
    net_report.qad_send_bytes.inc_by(21);
    net_report.qad_recv_bytes.inc_by(22);
    legacy.recv_data_ipv4.inc_by(31);

    let families = metrics.0.collect();
    let expected = [
        ("relay", "outgoing", 1.0, 11.0),
        ("relay", "incoming", 2.0, 12.0),
        ("ipv4", "outgoing", 3.0, 13.0),
        ("ipv4", "incoming", 4.0, 14.0),
        ("ipv6", "outgoing", 5.0, 15.0),
        ("ipv6", "incoming", 6.0, 16.0),
    ];
    for (path, direction, bytes, datagrams) in expected {
        let labels = [
            ("endpoint", "p2p"),
            ("path", path),
            ("direction", direction),
        ];
        assert_eq!(
            value(&families, "iroh_endpoint_bytes_total", &labels),
            Some(bytes)
        );
        assert_eq!(
            value(&families, "iroh_endpoint_datagrams_total", &labels),
            Some(datagrams)
        );
    }
    for (direction, bytes) in [("outgoing", 21.0), ("incoming", 22.0)] {
        assert_eq!(
            value(
                &families,
                "iroh_endpoint_qad_bytes_total",
                &[("endpoint", "p2p"), ("direction", direction)]
            ),
            Some(bytes)
        );
    }

    // Iroh 0.35 counts bytes only, and a role without endpoints has no series.
    let v0 = [
        ("endpoint", "api_v0"),
        ("path", "ipv4"),
        ("direction", "incoming"),
    ];
    assert_eq!(
        value(&families, "iroh_endpoint_bytes_total", &v0),
        Some(31.0)
    );
    assert_eq!(value(&families, "iroh_endpoint_datagrams_total", &v0), None);
    assert_eq!(
        value(
            &families,
            "iroh_endpoint_qad_bytes_total",
            &[("endpoint", "api_v0"), ("direction", "incoming")]
        ),
        None
    );
    assert_eq!(
        value(
            &families,
            "iroh_endpoint_bytes_total",
            &[
                ("endpoint", "api"),
                ("path", "relay"),
                ("direction", "outgoing")
            ]
        ),
        None
    );
}

#[test]
fn keeps_what_a_dropped_endpoint_moved_without_holding_it() {
    let (first_socket, first_net_report, first) = v1();
    let (second_socket, _second_net_report, second) = v1();
    let mut endpoints = Endpoints::default();
    endpoints.live.extend([
        (IrohEndpointRole::Client, first),
        (IrohEndpointRole::Client, second),
    ]);
    first_socket.send_ipv4.inc_by(10);
    second_socket.send_ipv4.inc_by(5);
    assert_eq!(endpoints.totals()[&IrohEndpointRole::Client].bytes[2], 15);
    assert_eq!(endpoints.live.len(), 2);

    // The endpoint still holds one half of its metrics: still live.
    drop(first_socket);
    endpoints.totals();
    assert_eq!(endpoints.live.len(), 2);

    drop(first_net_report);
    second_socket.send_ipv4.inc_by(1);
    assert_eq!(endpoints.totals()[&IrohEndpointRole::Client].bytes[2], 16);
    assert_eq!(endpoints.live.len(), 1);

    // A replacement endpoint adds on top of what the dropped one moved.
    let (third_socket, _third_net_report, third) = v1();
    endpoints.live.push((IrohEndpointRole::Client, third));
    third_socket.send_ipv4.inc_by(100);
    assert_eq!(endpoints.totals()[&IrohEndpointRole::Client].bytes[2], 116);
}

/// Counted per kind of endpoint, so that a scrape of several registries has no
/// series twice, and kept when an endpoint is dropped.
#[test]
fn counts_replaced_relay_tasks_per_endpoint_kind() {
    const FAMILY: &str = "iroh_relay_tasks_replaced_total";
    let (guardian, process) = (Registry::new(), Registry::new());
    let guardian_metrics = IrohEndpointMetrics::register(&guardian).unwrap();
    let process_metrics = IrohEndpointMetrics::register(&process).unwrap();
    let add = |metrics: &IrohEndpointMetrics, role, counters| {
        let mut endpoints = metrics.0.endpoints.lock().unwrap();
        endpoints.live.push((role, counters));
    };
    let (api_socket, api_net_report, api) = v1();
    let (client_socket, _client_net_report, client) = v1();
    let legacy = Arc::new(iroh::metrics::MagicsockMetrics::default());
    add(&guardian_metrics, IrohEndpointRole::Api, api);
    add(
        &guardian_metrics,
        IrohEndpointRole::ApiV0,
        Counters::V0(legacy),
    );
    add(&process_metrics, IrohEndpointRole::Client, client);
    api_socket.relay_actors_replaced.inc();
    client_socket.relay_actors_replaced.inc_by(2);

    let samples = || {
        let text = fedimint_metrics::encode(&[&guardian, &process]).unwrap();
        let mut samples: Vec<_> = text
            .lines()
            .filter(|line| line.starts_with(FAMILY))
            .map(str::to_owned)
            .collect();
        samples.sort();
        samples
    };
    let expected = [
        format!("{FAMILY}{{endpoint=\"api\"}} 1"),
        format!("{FAMILY}{{endpoint=\"client\"}} 2"),
    ];
    assert_eq!(samples(), expected);

    drop((api_socket, api_net_report));
    assert_eq!(samples(), expected);
}

#[test]
fn each_registry_sees_only_its_own_endpoints() {
    let first = Registry::new();
    let second = Registry::new();
    let first_metrics = IrohEndpointMetrics::register(&first).unwrap();
    IrohEndpointMetrics::register(&second).unwrap();
    assert!(IrohEndpointMetrics::register(&first).is_err());

    let (socket, _net_report, counters) = v1();
    first_metrics.add(IrohEndpointRole::P2p, counters);
    socket.send_relay.inc_by(7);

    let labels = [
        ("endpoint", "p2p"),
        ("path", "relay"),
        ("direction", "outgoing"),
    ];
    assert_eq!(
        value(&first.gather(), "iroh_endpoint_bytes_total", &labels),
        Some(7.0)
    );
    assert_eq!(
        value(&second.gather(), "iroh_endpoint_bytes_total", &labels),
        None
    );
}

type BoxFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'static>>;

/// Answers each host name with the outcome it names.
#[derive(Debug)]
struct Scripted;

impl Resolver for Scripted {
    fn lookup_ipv4(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv4Addr>, DnsError>> {
        Box::pin(async move {
            match host.as_str() {
                "ok" => {
                    let addrs: BoxIter<Ipv4Addr> =
                        Box::new([Ipv4Addr::new(192, 0, 2, 1)].into_iter());
                    Ok(addrs)
                }
                "nxdomain" => Err(e!(DnsError::NxDomain)),
                "no-response" => Err(e!(DnsError::NoResponse)),
                "hang" => std::future::pending().await,
                other => panic!("unexpected host {other}"),
            }
        })
    }

    fn lookup_ipv6(
        &self,
        _host: String,
    ) -> BoxFuture<Result<BoxIter<std::net::Ipv6Addr>, DnsError>> {
        Box::pin(std::future::pending())
    }

    fn lookup_txt(&self, _host: String) -> BoxFuture<Result<BoxIter<TxtRecordData>, DnsError>> {
        Box::pin(std::future::pending())
    }

    fn clear_cache(&self) {}

    fn reset(&self) -> Box<dyn Resolver> {
        Box::new(Self)
    }
}

#[tokio::test(start_paused = true)]
async fn counts_each_dns_lookup_by_how_it_ended() {
    let registry = Registry::new();
    let metrics = IrohEndpointMetrics::register(&registry).unwrap();
    let resolver = super::dns::CountingResolver::wrap(
        DnsResolver::custom(Scripted),
        super::dns::Lookups::new(&metrics.0.dns_lookups, IrohEndpointRole::Client),
    );
    let short = Duration::from_secs(5);

    let addrs: Vec<_> = resolver.lookup_ipv4("ok", short).await.unwrap().collect();
    assert_eq!(addrs, [Ipv4Addr::new(192, 0, 2, 1)]);
    assert_eq!(resolver.lookup_ipv4("ok", short).await.unwrap().count(), 1);
    assert!(matches!(
        resolver.lookup_ipv4("nxdomain", short).await,
        Err(DnsError::NxDomain { .. })
    ));
    assert!(matches!(
        resolver.lookup_ipv4("no-response", short).await,
        Err(DnsError::NoResponse { .. })
    ));
    // The endpoint's timeout runs out first: the lookup is abandoned.
    assert!(matches!(
        resolver.lookup_ipv4("hang", short).await,
        Err(DnsError::Timeout { .. })
    ));
    // Given longer than the inner timeout, the inner resolver gives up.
    assert!(matches!(
        resolver
            .lookup_ipv4("hang", Duration::from_secs(2 * 60 * 60))
            .await,
        Err(DnsError::Timeout { .. })
    ));

    let families = registry.gather();
    let count = |result| {
        value(
            &families,
            "iroh_endpoint_dns_lookups_total",
            &[("endpoint", "client"), ("result", result)],
        )
    };
    assert_eq!(count("ok"), Some(2.0));
    assert_eq!(count("nxdomain"), Some(1.0));
    assert_eq!(count("error"), Some(1.0));
    assert_eq!(count("cancelled"), Some(1.0));
    assert_eq!(count("timeout"), Some(1.0));
}
