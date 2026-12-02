#![allow(clippy::disallowed_types)]
// Prometheus registration macros use `HashMap` internally.

use std::sync::LazyLock;

use fedimint_metrics::prometheus::{
    self, IntCounterVec, Registry, register_histogram_vec_with_registry,
    register_int_counter_vec_with_registry,
};
use fedimint_metrics::{
    AMOUNTS_BUCKETS_SATS, HistogramVec, MetricsScope, REGISTRY, histogram_opts, opts,
};

/// The metrics of one lnv2 module instance, in its guardian's registry.
#[derive(Clone)]
pub struct LightningMetrics {
    pub(crate) funded_contract_sats: HistogramVec,
    pub(crate) outgoing_contract_settled: IntCounterVec,
}

impl std::fmt::Debug for LightningMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LightningMetrics")
    }
}

static PROCESS_WIDE: LazyLock<LightningMetrics> =
    LazyLock::new(|| LightningMetrics::register(&REGISTRY).expect("metrics register once"));

impl LightningMetrics {
    /// The metrics of `scope`.
    pub fn new(scope: &MetricsScope) -> Self {
        scope.instance(&PROCESS_WIDE, Self::register)
    }

    /// Register every metric in `registry`.
    pub fn register(registry: &Registry) -> prometheus::Result<Self> {
        Ok(Self {
            funded_contract_sats: register_histogram_vec_with_registry!(
                histogram_opts!(
                    "lnv2_funded_contract_sats",
                    "Funded (with outgoing or incoming direction) contract amount in sats",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                &["direction"],
                registry
            )?,
            outgoing_contract_settled: register_int_counter_vec_with_registry!(
                opts!(
                    "lnv2_outgoing_contract_settled_total",
                    "Settled outgoing contracts by outcome (claim, refund or cancel)"
                ),
                &["outcome"],
                registry
            )?,
        })
    }
}
