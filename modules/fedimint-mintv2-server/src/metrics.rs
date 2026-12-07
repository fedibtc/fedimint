#![allow(clippy::disallowed_types)]
// Prometheus registration macros use `HashMap` internally.

use std::sync::LazyLock;

use fedimint_metrics::prometheus::{
    self, Registry, register_histogram_vec_with_registry, register_histogram_with_registry,
};
use fedimint_metrics::{
    AMOUNTS_BUCKETS_SATS, Histogram, HistogramVec, MetricsScope, REGISTRY, histogram_opts,
};

/// The metrics of one mintv2 module instance, in its guardian's registry.
// Field names follow the metric family names.
#[allow(clippy::struct_field_names)]
#[derive(Clone)]
pub struct MintMetrics {
    pub(crate) inout_sats: HistogramVec,
    pub(crate) inout_fees_sats: HistogramVec,
    pub(crate) redeemed_ecash_sats: Histogram,
    pub(crate) redeemed_ecash_fees_sats: Histogram,
    pub(crate) issued_ecash_sats: Histogram,
    pub(crate) issued_ecash_fees_sats: Histogram,
}

impl std::fmt::Debug for MintMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MintMetrics")
    }
}

static PROCESS_WIDE: LazyLock<MintMetrics> =
    LazyLock::new(|| MintMetrics::register(&REGISTRY).expect("metrics register once"));

impl MintMetrics {
    /// The metrics of `scope`.
    pub fn new(scope: &MetricsScope) -> Self {
        scope.instance(&PROCESS_WIDE, Self::register)
    }

    /// Register every metric in `registry`.
    pub fn register(registry: &Registry) -> prometheus::Result<Self> {
        Ok(Self {
            inout_sats: register_histogram_vec_with_registry!(
                histogram_opts!(
                    "mintv2_inout_sats",
                    "Value of input/output e-cash notes in sats",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                &["direction"],
                registry
            )?,
            inout_fees_sats: register_histogram_vec_with_registry!(
                histogram_opts!(
                    "mintv2_inout_fees_sats",
                    "Value of input/output e-cash fees in sats",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                &["direction"],
                registry
            )?,
            redeemed_ecash_sats: register_histogram_with_registry!(
                histogram_opts!(
                    "mintv2_redeemed_ecash_sats",
                    "Value of redeemed e-cash notes in sats (deprecated - prefer mintv2_inout_sats)",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                registry
            )?,
            redeemed_ecash_fees_sats: register_histogram_with_registry!(
                histogram_opts!(
                    "mintv2_redeemed_ecash_fees_sats",
                    "Value of e-cash fees during reissue in sats (deprecated - prefer mintv2_inout_fees_sats)",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                registry
            )?,
            issued_ecash_sats: register_histogram_with_registry!(
                histogram_opts!(
                    "mintv2_issued_ecash_sats",
                    "Value of issued e-cash notes in sats (deprecated - prefer mintv2_inout_sats)",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                registry
            )?,
            issued_ecash_fees_sats: register_histogram_with_registry!(
                histogram_opts!(
                    "mintv2_issued_ecash_fees_sats",
                    "Value of e-cash fees during issue in sats (deprecated - prefer mintv2_inout_fees_sats)",
                    AMOUNTS_BUCKETS_SATS.clone()
                ),
                registry
            )?,
        })
    }
}
