#![allow(clippy::disallowed_types)]
// Prometheus registration macros use `HashMap` internally.

use std::sync::LazyLock;

use fedimint_metrics::prometheus::{
    self, IntGauge, Registry, register_histogram_vec_with_registry,
    register_histogram_with_registry, register_int_gauge_with_registry,
};
use fedimint_metrics::{
    AMOUNTS_BUCKETS_SATS, Histogram, HistogramVec, MetricsScope, REGISTRY, histogram_opts, opts,
};

/// The metrics of one walletv2 module instance, in its guardian's registry.
#[derive(Clone)]
pub struct WalletMetrics {
    pub(crate) inout_sats: HistogramVec,
    pub(crate) inout_fees_sats: HistogramVec,
    pub(crate) pegin_sats: Histogram,
    pub(crate) pegin_fees_sats: Histogram,
    pub(crate) pegout_sats: Histogram,
    pub(crate) pegout_fees_sats: Histogram,
    pub(crate) block_count: IntGauge,
}

impl std::fmt::Debug for WalletMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WalletMetrics")
    }
}

static PROCESS_WIDE: LazyLock<WalletMetrics> =
    LazyLock::new(|| WalletMetrics::register(&REGISTRY).expect("metrics register once"));

impl WalletMetrics {
    /// The metrics of `scope`.
    pub fn new(scope: &MetricsScope) -> Self {
        scope.instance(&PROCESS_WIDE, Self::register)
    }

    /// Register every metric in `registry`.
    pub fn register(registry: &Registry) -> prometheus::Result<Self> {
        Ok(Self {
            inout_sats: register_histogram_vec_with_registry!(
                histogram_opts!(
                    "walletv2_inout_sats",
                    "Value of wallet input/out in sats",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                &["direction"],
                registry
            )?,
            inout_fees_sats: register_histogram_vec_with_registry!(
                histogram_opts!(
                    "walletv2_inout_fees_sats",
                    "Value of wallet input/output fees in sats",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                &["direction"],
                registry
            )?,
            pegin_sats: register_histogram_with_registry!(
                histogram_opts!(
                    "walletv2_pegin_sats",
                    "Value of peg-in transactions in sats (deprecated - prefer walletv2_inout_sats)",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                registry
            )?,
            pegin_fees_sats: register_histogram_with_registry!(
                histogram_opts!(
                    "walletv2_pegin_fees_sats",
                    "Value of peg-in fees in sats (deprecated - prefer walletv2_inout_fees_sats)",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                registry
            )?,
            pegout_sats: register_histogram_with_registry!(
                histogram_opts!(
                    "walletv2_pegout_sats",
                    "Value of peg-out transactions in sats (deprecated - prefer walletv2_inout_sats)",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                registry
            )?,
            pegout_fees_sats: register_histogram_with_registry!(
                histogram_opts!(
                    "walletv2_pegout_fees_sats",
                    "Value of peg-out fees in sats (deprecated - prefer walletv2_inout_fees_sats)",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                registry
            )?,
            block_count: register_int_gauge_with_registry!(
                opts!(
                    "walletv2_block_count",
                    "Blockchain block count as monitored by wallet module",
                ),
                registry
            )?,
        })
    }
}
