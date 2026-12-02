use fedimint_connectors::iroh_metrics::IrohEndpointMetrics;
use fedimint_metrics::{MetricsScope, encode};

use super::GuardianMetrics;

/// Two guardians in one process keep their metrics apart: each registers
/// every family in its own registry, and a count one records is not in the
/// other's.
#[test]
fn guardians_in_one_process_keep_their_metrics_apart() {
    let first = GuardianMetrics::new(MetricsScope::new_guardian());
    let second = GuardianMetrics::new(MetricsScope::new_guardian());

    first.server.consensus_session_count.set(7);
    second.server.consensus_session_count.set(3);
    first
        .server
        .peer_messages_count
        .with_label_values(&["0", "1", "outgoing"])
        .inc();

    let first_text = encode(&[first.scope.registry()]).unwrap();
    let second_text = encode(&[second.scope.registry()]).unwrap();
    assert!(
        first_text.contains("fm_consensus_session_count 7"),
        "{first_text}"
    );
    assert!(
        second_text.contains("fm_consensus_session_count 3"),
        "{second_text}"
    );
    assert!(first_text.contains("fm_peer_messages_total{"));
    assert!(!second_text.contains("fm_peer_messages_total{"));
    // Each guardian's registry holds its own Iroh endpoint families, so a
    // second registration there is refused.
    assert!(IrohEndpointMetrics::register(first.scope.registry()).is_err());
    assert!(IrohEndpointMetrics::register(second.scope.registry()).is_err());
}
