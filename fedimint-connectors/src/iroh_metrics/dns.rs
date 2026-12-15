//! A resolver that counts an Iroh 1.0 endpoint's DNS lookups by result.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::time::Duration;

use fedimint_metrics::prometheus::{IntCounter, IntCounterVec};
use iroh_next::dns::{BoxIter, DnsError, DnsResolver, Resolver, TxtRecordData};

use super::IrohEndpointRole;

/// Longer than any timeout the endpoint puts on a lookup, so the endpoint's
/// own timeout ends it, not this one.
const INNER_TIMEOUT: Duration = Duration::from_secs(60 * 60);

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// The lookup counters of one role.
#[derive(Clone, Debug)]
pub(super) struct Lookups {
    /// An answer with records.
    ok: IntCounter,
    /// The name does not exist: an answer, so DNS works.
    nxdomain: IntCounter,
    /// The resolver gave up after its own timeouts.
    timeout: IntCounter,
    /// Any other failure.
    error: IntCounter,
    /// The endpoint stopped waiting before the resolver finished: its own
    /// timeout ran out, or another lookup of a staggered set answered first.
    cancelled: IntCounter,
}

impl Lookups {
    pub(super) fn new(vec: &IntCounterVec, role: IrohEndpointRole) -> Self {
        let counter = |result| vec.with_label_values(&[role.as_str(), result]);
        Self {
            ok: counter("ok"),
            nxdomain: counter("nxdomain"),
            timeout: counter("timeout"),
            error: counter("error"),
            cancelled: counter("cancelled"),
        }
    }

    /// Runs `lookup` and counts how it ended.
    async fn count<T>(
        &self,
        lookup: impl Future<Output = Result<T, DnsError>>,
    ) -> Result<T, DnsError> {
        /// Counts the lookup as cancelled unless it finished.
        struct Pending<'a>(Option<&'a IntCounter>);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                if let Some(cancelled) = self.0 {
                    cancelled.inc();
                }
            }
        }

        let mut pending = Pending(Some(&self.cancelled));
        let result = lookup.await;
        pending.0 = None;
        match &result {
            Ok(_) => &self.ok,
            Err(DnsError::NxDomain { .. }) => &self.nxdomain,
            Err(DnsError::Timeout { .. }) => &self.timeout,
            Err(_) => &self.error,
        }
        .inc();
        result
    }
}

/// Answers each lookup from `inner` and counts its result.
#[derive(Debug)]
pub(super) struct CountingResolver {
    inner: DnsResolver,
    lookups: Lookups,
}

impl CountingResolver {
    pub(super) fn wrap(inner: DnsResolver, lookups: Lookups) -> DnsResolver {
        DnsResolver::custom(Self { inner, lookups })
    }
}

impl Resolver for CountingResolver {
    fn lookup_ipv4(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv4Addr>, DnsError>> {
        let inner = self.inner.clone();
        let lookups = self.lookups.clone();
        Box::pin(async move {
            let addrs = lookups
                .count(inner.lookup_ipv4(host, INNER_TIMEOUT))
                .await?;
            let addrs: BoxIter<Ipv4Addr> = Box::new(addrs.filter_map(|addr| match addr {
                IpAddr::V4(addr) => Some(addr),
                IpAddr::V6(_) => None,
            }));
            Ok(addrs)
        })
    }

    fn lookup_ipv6(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv6Addr>, DnsError>> {
        let inner = self.inner.clone();
        let lookups = self.lookups.clone();
        Box::pin(async move {
            let addrs = lookups
                .count(inner.lookup_ipv6(host, INNER_TIMEOUT))
                .await?;
            let addrs: BoxIter<Ipv6Addr> = Box::new(addrs.filter_map(|addr| match addr {
                IpAddr::V6(addr) => Some(addr),
                IpAddr::V4(_) => None,
            }));
            Ok(addrs)
        })
    }

    fn lookup_txt(&self, host: String) -> BoxFuture<Result<BoxIter<TxtRecordData>, DnsError>> {
        let inner = self.inner.clone();
        let lookups = self.lookups.clone();
        Box::pin(async move {
            let records: Vec<_> = lookups
                .count(async { Ok(inner.lookup_txt(host, INNER_TIMEOUT).await?.collect()) })
                .await?;
            let records: BoxIter<TxtRecordData> = Box::new(records.into_iter());
            Ok(records)
        })
    }

    fn clear_cache(&self) {
        self.inner.clear_cache();
    }

    fn reset(&self) -> Box<dyn Resolver> {
        // The inner resolver swaps in its own replacement, without IO, and
        // keeps its cache across.
        self.inner.reset();
        Box::new(Self {
            inner: self.inner.clone(),
            lookups: self.lookups.clone(),
        })
    }
}
