#![allow(clippy::disallowed_types)]
// Prometheus registration macros use `HashMap` internally.

pub(crate) mod jsonrpsee;

use std::sync::LazyLock;
use std::time::Duration;

use fedimint_core::backup::ClientBackupKeyPrefix;
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::task::{TaskGroup, sleep};
use fedimint_metrics::prometheus::{
    self, GaugeVec, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Registry,
    register_gauge_vec_with_registry, register_histogram_vec_with_registry,
    register_int_counter_with_registry, register_int_gauge_vec_with_registry,
    register_int_gauge_with_registry,
};
use fedimint_metrics::{
    Histogram, MetricsScope, REGISTRY, histogram_opts, opts, register_histogram_with_registry,
    register_int_counter_vec_with_registry,
};
use futures::StreamExt as _;

use crate::consensus::api::backup_statistics_static;
use fedimint_connectors::iroh_metrics::IrohEndpointMetrics;

const BACKUP_STATS_REFRESH_INTERVAL: Duration = Duration::from_mins(1);

pub static TX_ELEMS_BUCKETS: LazyLock<Vec<f64>> = LazyLock::new(|| {
    vec![
        1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0, 2000.0, 5000.0,
    ]
});

/// The metrics of one guardian, registered in its own registry so that
/// several guardians in one process keep them apart.
#[derive(Clone)]
pub struct ServerMetrics {
    pub(crate) consensus_tx_processed_inputs: Histogram,
    pub(crate) consensus_tx_processed_outputs: Histogram,
    pub(crate) consensus_items_processed_total: IntCounterVec,
    pub(crate) consensus_item_processing_duration_seconds: HistogramVec,
    pub(crate) consensus_item_processing_module_audit_duration_seconds: HistogramVec,
    /// Duration of committing the database transaction of one consensus item.
    pub(crate) consensus_item_commit_duration_seconds: Histogram,
    /// Sessions this guardian completed, by how it obtained the signed outcome.
    pub(crate) consensus_sessions_completed: IntCounterVec,
    pub(crate) consensus_ordering_latency_seconds: Histogram,
    /// Clients submit a transaction to every guardian at once, so the ordering
    /// latency of our batches that carry one measures how far we lag behind our
    /// peers. With Aleph quiescence, a batch of votes that only we propose
    /// waits for our peers to wake instead, which says nothing about this
    /// guardian.
    pub(crate) consensus_transaction_ordering_latency_seconds: Histogram,
    pub(crate) iroh_api_connections_active: IntGauge,
    pub(crate) iroh_api_connection_duration_seconds: Histogram,
    pub(crate) iroh_api_connection_idle_timeout_total: IntCounter,
    pub(crate) iroh_api_request_duration_seconds: HistogramVec,
    pub(crate) iroh_api_request_response_code: IntCounterVec,
    pub(crate) jsonrpc_api_request_duration_seconds: HistogramVec,
    pub(crate) jsonrpc_api_request_response_code: IntCounterVec,
    pub(crate) consensus_session_count: IntGauge,
    pub(crate) consensus_peer_contribution_session_idx: IntGaugeVec,
    pub(crate) backup_write_size_bytes: Histogram,
    pub(crate) stored_backups_count: IntGauge,
    pub(crate) backup_counts: IntGaugeVec,
    pub(crate) total_backup_size: IntGauge,
    pub(crate) peer_connect_count: IntCounterVec,
    pub(crate) peer_disconnect_count: IntCounterVec,
    pub(crate) peer_messages_count: IntCounterVec,
    /// Messages to or from the peer that a full queue dropped, by direction.
    /// Outgoing drops happen while the connection cannot keep up with what
    /// consensus sends, incoming drops while consensus cannot keep up with what
    /// the peer sends; the networking layer is unreliable by design.
    pub(crate) peer_messages_dropped: IntCounterVec,
    /// Time a single message to the peer took to send, including transport
    /// backpressure, up to the send timeout.
    pub(crate) peer_send_duration_seconds: HistogramVec,
    /// UDP payload bytes of the transport connection to the peer, by direction.
    pub(crate) peer_transport_bytes: IntCounterVec,
    pub(crate) peer_transport_lost_packets: IntCounterVec,
    pub(crate) peer_transport_congestion_events: IntCounterVec,
    pub(crate) peer_transport_congestion_window_bytes: IntGaugeVec,
    pub(crate) peer_transport_rtt_seconds: GaugeVec,
}

/// Every metric family a guardian exports, each in the guardian's
/// [`MetricsScope`]. Built once per guardian run: a guardian registry holds
/// each family once.
#[derive(Clone)]
pub struct GuardianMetrics {
    pub scope: MetricsScope,
    pub server: ServerMetrics,
    pub(crate) iroh: IrohEndpointMetrics,
}

impl GuardianMetrics {
    pub fn new(scope: MetricsScope) -> Self {
        Self {
            server: ServerMetrics::new(&scope),
            iroh: IrohEndpointMetrics::new(&scope),
            scope,
        }
    }
}

impl std::fmt::Debug for ServerMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerMetrics")
    }
}

static PROCESS_WIDE: LazyLock<ServerMetrics> =
    LazyLock::new(|| ServerMetrics::register(&REGISTRY).expect("server metrics register once"));

impl ServerMetrics {
    /// The server metrics of `scope`.
    pub fn new(scope: &MetricsScope) -> Self {
        scope.instance(&PROCESS_WIDE, Self::register)
    }

    /// Register every metric in `registry`.
    pub fn register(registry: &Registry) -> prometheus::Result<Self> {
        Ok(Self {
            consensus_tx_processed_inputs: register_histogram_with_registry!(
                histogram_opts!(
                    "consensus_tx_processed_inputs",
                    "Number of inputs processed in a transaction",
                    TX_ELEMS_BUCKETS.clone()
                ),
                registry
            )?,
            consensus_tx_processed_outputs: register_histogram_with_registry!(
                histogram_opts!(
                    "consensus_tx_processed_outputs",
                    "Number of outputs processed in a transaction",
                    TX_ELEMS_BUCKETS.clone()
                ),
                registry
            )?,
            consensus_items_processed_total: register_int_counter_vec_with_registry!(
                opts!(
                    "consensus_items_processed_total",
                    "Number of consensus items processed in the consensus",
                ),
                &["peer_id"],
                registry
            )?,
            consensus_item_processing_duration_seconds: register_histogram_vec_with_registry!(
                histogram_opts!(
                    "consensus_item_processing_duration_seconds",
                    "Duration of processing a consensus item",
                ),
                &["peer_id"],
                registry
            )?,
            consensus_item_processing_module_audit_duration_seconds: register_histogram_vec_with_registry!(
                histogram_opts!(
                    "consensus_item_processing_module_audit_duration_seconds",
                    "Duration of processing a consensus item",
                ),
                &["module_id", "module_kind"],
                registry
            )?,
            consensus_item_commit_duration_seconds: register_histogram_with_registry!(
                histogram_opts!(
                    "consensus_item_commit_duration_seconds",
                    "Duration of committing the database transaction of a consensus item",
                    vec![
                        0.000_01, 0.000_03, 0.000_1, 0.000_3, 0.001, 0.003, 0.01, 0.1, 1.0
                    ]
                ),
                registry
            )?,
            consensus_sessions_completed: register_int_counter_vec_with_registry!(
                opts!(
                    "consensus_sessions_completed_total",
                    "Completed sessions by how the signed session outcome was obtained",
                ),
                &["path"],
                registry
            )?,
            consensus_ordering_latency_seconds: register_histogram_with_registry!(
                histogram_opts!(
                    "consensus_ordering_latency_seconds",
                    "Duration of ordering a batch of consensus items",
                ),
                registry
            )?,
            consensus_transaction_ordering_latency_seconds: register_histogram_with_registry!(
                histogram_opts!(
                    "consensus_transaction_ordering_latency_seconds",
                    "Duration of ordering a batch of consensus items that carries a transaction",
                ),
                registry
            )?,
            iroh_api_connections_active: register_int_gauge_with_registry!(
                opts!(
                    "iroh_api_connections_active",
                    "Number of currently active iroh API connections",
                ),
                registry
            )?,
            iroh_api_connection_duration_seconds: register_histogram_with_registry!(
                histogram_opts!(
                    "iroh_api_connection_duration_seconds",
                    "Duration of iroh API connections",
                ),
                registry
            )?,
            iroh_api_connection_idle_timeout_total: register_int_counter_with_registry!(
                opts!(
                    "iroh_api_connection_idle_timeout_total",
                    "Number of iroh API connections closed by the server after being idle",
                ),
                registry
            )?,
            iroh_api_request_duration_seconds: register_histogram_vec_with_registry!(
                histogram_opts!(
                    "iroh_api_request_duration_seconds",
                    "Duration of processing an iroh API request",
                ),
                &["method"],
                registry
            )?,
            iroh_api_request_response_code: register_int_counter_vec_with_registry!(
                opts!(
                    "iroh_api_request_response_code_total",
                    "Count of iroh API response codes and types",
                ),
                &["method", "code", "type"],
                registry
            )?,
            jsonrpc_api_request_duration_seconds: register_histogram_vec_with_registry!(
                histogram_opts!(
                    "jsonrpc_api_request_duration_seconds",
                    "Duration of processing an rpc request",
                ),
                &["method"],
                registry
            )?,
            jsonrpc_api_request_response_code: register_int_counter_vec_with_registry!(
                opts!(
                    "jsonrpc_api_request_response_code_total",
                    "Count of response counts and types",
                ),
                &["method", "code", "type"],
                registry
            )?,
            consensus_session_count: register_int_gauge_with_registry!(
                opts!(
                    "consensus_session_count",
                    "Fedimint consensus session count",
                ),
                registry
            )?,
            consensus_peer_contribution_session_idx: register_int_gauge_vec_with_registry!(
                opts!(
                    "consensus_peer_contribution_session_idx",
                    "Latest contribution session idx by peer_id",
                ),
                &["self_id", "peer_id"],
                registry
            )?,
            backup_write_size_bytes: register_histogram_with_registry!(
                histogram_opts!(
                    "backup_write_size_bytes",
                    "Size of every backup being written",
                    vec![
                        1.0, 10., 100., 1_000., 5_000., 10_000., 50_000., 100_000., 1_000_000.
                    ]
                ),
                registry
            )?,
            stored_backups_count: register_int_gauge_with_registry!(
                opts!("stored_backups_count", "Total amount of backups stored",),
                registry
            )?,
            backup_counts: register_int_gauge_vec_with_registry!(
                opts!(
                    "backup_counts",
                    "Backups refreshed at least once in a given timeframe",
                ),
                &["timeframe"],
                registry
            )?,
            total_backup_size: register_int_gauge_with_registry!(
                opts!("total_backup_size", "Total size og backups in the DB",),
                registry
            )?,
            peer_connect_count: register_int_counter_vec_with_registry!(
                opts!("peer_connect_total", "Number of times peer (re/)connected",),
                &["self_id", "peer_id", "direction"],
                registry
            )?,
            peer_disconnect_count: register_int_counter_vec_with_registry!(
                opts!(
                    "peer_disconnect_total",
                    "Number of times peer (re/)connected",
                ),
                &["self_id", "peer_id"],
                registry
            )?,
            peer_messages_count: register_int_counter_vec_with_registry!(
                opts!("peer_messages_total", "Messages with the peer",),
                &["self_id", "peer_id", "direction"],
                registry
            )?,
            peer_messages_dropped: register_int_counter_vec_with_registry!(
                opts!(
                    "peer_messages_dropped_total",
                    "Messages with the peer dropped because their queue was full",
                ),
                &["self_id", "peer_id", "direction"],
                registry
            )?,
            peer_send_duration_seconds: register_histogram_vec_with_registry!(
                histogram_opts!(
                    "peer_send_duration_seconds",
                    "Duration of sending one message to the peer",
                    vec![0.001, 0.01, 0.1, 1.0, 10.0, 60.0]
                ),
                &["self_id", "peer_id"],
                registry
            )?,
            peer_transport_bytes: register_int_counter_vec_with_registry!(
                opts!(
                    "peer_transport_bytes_total",
                    "UDP bytes on the connection to the peer",
                ),
                &["self_id", "peer_id", "direction"],
                registry
            )?,
            peer_transport_lost_packets: register_int_counter_vec_with_registry!(
                opts!(
                    "peer_transport_lost_packets_total",
                    "Packets sent to the peer that the transport declared lost",
                ),
                &["self_id", "peer_id"],
                registry
            )?,
            peer_transport_congestion_events: register_int_counter_vec_with_registry!(
                opts!(
                    "peer_transport_congestion_events_total",
                    "Congestion events on the selected path to the peer",
                ),
                &["self_id", "peer_id"],
                registry
            )?,
            peer_transport_congestion_window_bytes: register_int_gauge_vec_with_registry!(
                opts!(
                    "peer_transport_congestion_window_bytes",
                    "Congestion window of the selected path to a connected peer",
                ),
                &["self_id", "peer_id"],
                registry
            )?,
            peer_transport_rtt_seconds: register_gauge_vec_with_registry!(
                opts!(
                    "peer_transport_rtt_seconds",
                    "Round-trip time estimate of the connection to a connected peer",
                ),
                &["self_id", "peer_id"],
                registry
            )?,
        })
    }
}

/// Initialize gauges or other metrics that need eager initialization on start,
/// e.g. because they are triggered infrequently.
pub(crate) async fn initialize_gauge_metrics(metrics: &ServerMetrics, db: &Database) {
    metrics.stored_backups_count.set(
        db.begin_transaction_nc()
            .await
            .find_by_prefix(&ClientBackupKeyPrefix)
            .await
            .count()
            .await as i64,
    );
}

/// Refresh the backup gauges, which are computed from the database rather
/// than updated incrementally, for as long as `tg` runs. Called once per
/// guardian, when its consensus starts, so a guardian restarted in the same
/// process refreshes them again.
pub(crate) fn spawn_backup_statistics(tg: &TaskGroup, db: &Database, metrics: &ServerMetrics) {
    let db = db.clone();
    let metrics = metrics.clone();
    tg.spawn_cancellable("prometheus_backup_stats", async move {
        loop {
            let backup_counts =
                backup_statistics_static(&mut db.begin_transaction_nc().await).await;

            metrics.backup_counts.with_label_values(&["1d"]).set(
                backup_counts
                    .refreshed_1d
                    .try_into()
                    .expect("u64 to i64 overflow"),
            );
            metrics.backup_counts.with_label_values(&["1w"]).set(
                backup_counts
                    .refreshed_1w
                    .try_into()
                    .expect("u64 to i64 overflow"),
            );
            metrics.backup_counts.with_label_values(&["1m"]).set(
                backup_counts
                    .refreshed_1m
                    .try_into()
                    .expect("u64 to i64 overflow"),
            );
            metrics.backup_counts.with_label_values(&["3m"]).set(
                backup_counts
                    .refreshed_3m
                    .try_into()
                    .expect("u64 to i64 overflow"),
            );
            metrics.backup_counts.with_label_values(&["all_time"]).set(
                backup_counts
                    .num_backups
                    .try_into()
                    .expect("u64 to i64 overflow"),
            );

            metrics.total_backup_size.set(
                backup_counts
                    .total_size
                    .try_into()
                    .expect("u64 to i64 overflow"),
            );

            sleep(BACKUP_STATS_REFRESH_INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests;
