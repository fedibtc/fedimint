use std::sync::Arc;

use fedimint_metrics::prometheus::core::Collector as _;

use super::{Counters, IrohEndpointBytes, IrohEndpointRole};

#[test]
fn sums_endpoints_of_one_role_and_reads_at_collect_time() {
    let collector = IrohEndpointBytes::new();
    let first = Arc::new(iroh_next::metrics::SocketMetrics::default());
    let second = Arc::new(iroh_next::metrics::SocketMetrics::default());
    let legacy = Arc::new(iroh::metrics::MagicsockMetrics::default());
    collector.endpoints.lock().unwrap().extend([
        (IrohEndpointRole::P2p, Counters::V1(first.clone())),
        (IrohEndpointRole::P2p, Counters::V1(second.clone())),
        (IrohEndpointRole::ApiV0, Counters::V0(legacy.clone())),
    ]);
    first.send_relay.inc_by(10);
    second.send_relay.inc_by(5);
    second.recv_data_ipv6.inc_by(7);
    legacy.recv_data_ipv4.inc_by(3);

    let value = |endpoint: &str, path: &str, direction: &str| {
        let families = collector.collect();
        assert_eq!(families.len(), 1);
        families[0]
            .get_metric()
            .iter()
            .find(|metric| {
                let labels: Vec<_> = metric
                    .get_label()
                    .iter()
                    .map(|label| (label.name(), label.value()))
                    .collect();
                labels.contains(&("endpoint", endpoint))
                    && labels.contains(&("path", path))
                    && labels.contains(&("direction", direction))
            })
            .map(|metric| metric.get_counter().value())
    };
    assert_eq!(value("p2p", "relay", "outgoing"), Some(15.0));
    assert_eq!(value("p2p", "ipv6", "incoming"), Some(7.0));
    assert_eq!(value("api_v0", "ipv4", "incoming"), Some(3.0));
    assert_eq!(value("api_v0", "relay", "outgoing"), Some(0.0));
    assert_eq!(value("api", "relay", "outgoing"), None);

    first.send_relay.inc_by(1);
    assert_eq!(value("p2p", "relay", "outgoing"), Some(16.0));
}
