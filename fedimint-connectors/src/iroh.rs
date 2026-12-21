use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use async_trait::async_trait;
use fedimint_core::config::ALEPH_BFT_UNIT_BYTE_LIMIT;
use fedimint_core::envs::{
    FM_GW_IROH_CONNECT_OVERRIDES_PLAIN_ENV, FM_IROH_CONNECT_OVERRIDES_PLAIN_ENV,
    FM_IROH_N0_DISCOVERY_ENABLE_ENV, FM_IROH_PKARR_RESOLVER_ENABLE_ENV, is_env_var_set_opt,
    parse_kv_list_from_env,
};
use fedimint_core::module::{
    ApiError, ApiMethod, ApiRequestErased, FEDIMINT_API_ALPN, FEDIMINT_GATEWAY_ALPN,
    IrohApiRequest, IrohGatewayRequest, IrohGatewayResponse,
};
use fedimint_core::net::iroh::{
    DEFAULT_IROH_V1_RELAYS, IROH_IDLE_TIMEOUT, IROH_KEEP_ALIVE_INTERVAL,
};

/// The maximum number of bytes we are willing to buffer when reading an API
/// response from an iroh QUIC stream. This must be large enough to accommodate
/// the largest possible signed session outcome. A session can contain up to
/// `broadcast_rounds_per_session` (default 3600) rounds, each peer produces one
/// unit per round, and each unit can be up to `ALEPH_BFT_UNIT_BYTE_LIMIT`
/// bytes. The response is JSON-serialized which hex-encodes the consensus
/// bytes, roughly doubling the size. We use 2x the raw max as a conservative
/// upper bound. For a 4-peer federation this is ~1.44 GB.
const IROH_MAX_RESPONSE_BYTES: usize = ALEPH_BFT_UNIT_BYTE_LIMIT * 3600 * 4 * 2;

/// Wall-clock budget for a single iroh API request to make it through the QUIC
/// bi-stream (open + write + finish + read response). If exceeded we close the
/// underlying [`Connection`], which causes [`IConnection::is_connected`] to
/// return false on the next pool lookup so a fresh connection is established
/// for the retry. Used for endpoints that respond promptly (`block_count`,
/// `status`, etc).
const IROH_REQUEST_TIMEOUT_DEFAULT: Duration = Duration::from_secs(60);

/// Wall-clock budget for an iroh API request to a server-side long-poll
/// endpoint (`await_*` / `wait_*`). These wait on the server until an event
/// fires (block height reached, contract cancelled, etc.) before responding,
/// so they need a generous bound. Set well above realistic mainnet block
/// intervals; if a long-poll legitimately needs longer than this the upstream
/// `request_current_consensus_retry` loop will reconnect and retry.
const IROH_REQUEST_TIMEOUT_LONG_POLL: Duration = Duration::from_secs(60 * 60);

/// Application-level QUIC error code we use when closing a [`Connection`]
/// after a request timeout. Recorded by the peer as the close reason; chosen
/// arbitrarily but stable across stable and `iroh_next` impls so the two
/// emit identical telemetry. The value 1 distinguishes us from a graceful
/// close (0).
const IROH_REQUEST_TIMEOUT_ERROR_CODE: u32 = 1;
const IROH_REQUEST_TIMEOUT_ERROR_REASON: &[u8] = b"request timeout";

/// An iroh API request that outlived its budget. A typed source, so that
/// [`ServerError::failure_kind`] can name it without reading error text.
#[derive(Debug, thiserror::Error)]
#[error("iroh request {method} timed out after {timeout:?}")]
pub(crate) struct RequestTimedOut {
    pub(crate) method: String,
    pub(crate) timeout: Duration,
}

/// The fixed failure kind of an iroh connection error: whether no address
/// was known for the peer, the handshake timed out, or it failed otherwise.
pub(crate) fn connection_failure_kind(error: &anyhow::Error) -> &'static str {
    use iroh_next::endpoint::{ConnectError, ConnectWithOptsError, ConnectionError};
    for cause in error.chain() {
        if let Some(error) = cause.downcast_ref::<ConnectError>() {
            return match error {
                ConnectError::Connect {
                    source: ConnectWithOptsError::NoAddress { .. },
                    ..
                } => "no_address",
                ConnectError::Connection {
                    source: ConnectionError::TimedOut,
                    ..
                } => "connect_timeout",
                _ => "connect_failed",
            };
        }
        if let Some(iroh::endpoint::ConnectionError::TimedOut) =
            cause.downcast_ref::<iroh::endpoint::ConnectionError>()
        {
            return "connect_timeout";
        }
    }
    // The stable endpoint reports a missing address only as text; the text
    // selects a fixed code and is never passed on.
    if error
        .chain()
        .any(|cause| cause.to_string().starts_with("No addressing information"))
    {
        return "no_address";
    }
    "connect_failed"
}

/// Request timeout strategy: long-poll endpoints (`await_*` / `wait_*`)
/// get the long bound, everything else gets the default. The string match
/// is a heuristic; it covers all currently-defined fedimint long-poll
/// endpoints and stays correct if new ones follow the existing naming
/// convention. False positives (a non-long-poll endpoint that happens to
/// match the prefix) just give that one method a longer leash; the worse
/// case is a false negative — a long-poll method that doesn't match
/// either prefix would get the 60s default and fail fast on legitimate
/// waits, but the upstream retry loop would reconnect and try again.
fn request_timeout_for_method(method: &ApiMethod) -> Duration {
    let name = match method {
        ApiMethod::Core(name) => name.as_str(),
        ApiMethod::Module(_, name) => name.as_str(),
    };
    if name.starts_with("await_") || name.starts_with("wait_") {
        IROH_REQUEST_TIMEOUT_LONG_POLL
    } else {
        IROH_REQUEST_TIMEOUT_DEFAULT
    }
}
use fedimint_core::task::spawn;
use fedimint_core::util::{FmtCompact as _, SafeUrl};
use fedimint_core::{apply, async_trait_maybe_send};
use fedimint_logging::LOG_NET_IROH;
use futures::stream::StreamExt;
use futures::{Future, FutureExt as _};
use iroh::discovery::pkarr::PkarrResolver;
use iroh::endpoint::Connection;
use iroh::{Endpoint, NodeAddr, NodeId, PublicKey};
use reqwest::{Method, StatusCode};
use serde_json::Value;
use tokio::sync::watch;
use tracing::{debug, trace, warn};

use super::{DynGuaridianConnection, IGuardianConnection, ServerError, ServerResult};
use crate::{Connectivity, DynGatewayConnection, IConnection, IGatewayConnection, IrohPeerInfo};

#[derive(Clone)]
pub(crate) struct IrohConnector {
    stable: iroh::endpoint::Endpoint,
    next: iroh_next::endpoint::Endpoint,

    /// List of overrides to use when attempting to connect to given
    /// `NodeId`
    ///
    /// This is useful for testing, or forcing non-default network
    /// connectivity.
    connection_overrides: BTreeMap<NodeId, NodeAddr>,

    /// Registry-owned signal bumped whenever any per-connection monitoring
    /// task observes a transport-level path change (e.g. iroh relay →
    /// direct). Consumers of [`crate::ConnectorRegistry`] subscribe via
    /// [`crate::ConnectorRegistry::connectivity_change_notifier`].
    path_change: Arc<watch::Sender<u64>>,

    /// Live connections dialed over the next stack, kept so
    /// [`crate::Connector::connectivity`] can read their paths back.
    ///
    /// Iroh 1.0 exposes path state per connection rather than per endpoint,
    /// so unlike the stable stack there is no `endpoint.conn_type(node_id)`
    /// to consult after the fact. Entries are keyed by the stable [`NodeId`]
    /// because that is what callers derive from a peer url, and are replaced
    /// on redial, so the map stays bounded by the number of distinct peers.
    next_connections: Arc<Mutex<BTreeMap<NodeId, iroh_next::endpoint::Connection>>>,
}

impl fmt::Debug for IrohConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohEndpoint")
            .field("stable-id", &self.stable.node_id())
            .field("next-id", &self.next.id())
            .finish_non_exhaustive()
    }
}

impl IrohConnector {
    pub async fn new(
        iroh_dns: Option<SafeUrl>,
        iroh_enable_dht: bool,
        iroh_p2p: bool,
        path_change: Arc<watch::Sender<u64>>,
    ) -> anyhow::Result<Self> {
        let mut s =
            Self::new_no_overrides(iroh_dns, iroh_enable_dht, iroh_p2p, path_change).await?;

        // Overrides are `<node-id>=<socket-addr>` pairs: the node id is the key
        // and the value is a single direct address. iroh 1.0 no longer ships
        // the `NodeTicket` format, so we keep the override wire format version
        // agnostic and build the (legacy) `NodeAddr` from its parts. Pre-0.12
        // binaries read the `NodeTicket`-format `FM_IROH_CONNECT_OVERRIDES`
        // instead; devimint emits both side by side.
        for env_var in [
            FM_IROH_CONNECT_OVERRIDES_PLAIN_ENV,
            FM_GW_IROH_CONNECT_OVERRIDES_PLAIN_ENV,
        ] {
            for (k, v) in parse_kv_list_from_env::<NodeId, SocketAddr>(env_var)? {
                s = s.with_connection_override(k, NodeAddr::new(k).with_direct_addresses([v]));
            }
        }

        Ok(s)
    }

    #[allow(clippy::too_many_lines)]
    pub async fn new_no_overrides(
        iroh_dns: Option<SafeUrl>,
        iroh_enable_dht: bool,
        iroh_p2p: bool,
        path_change: Arc<watch::Sender<u64>>,
    ) -> anyhow::Result<Self> {
        let endpoint_stable = Box::pin({
            let iroh_dns = iroh_dns.clone();
            async {
                let mut builder = Endpoint::builder();

                if let Some(iroh_dns) = iroh_dns.map(SafeUrl::to_unsafe) {
                    builder = builder.add_discovery(|_| Some(PkarrResolver::new(iroh_dns)));
                }

                // As a client, we don't need to register on any relays
                let mut builder = builder.relay_mode(iroh::RelayMode::Disabled);

                #[cfg(not(target_family = "wasm"))]
                if iroh_enable_dht {
                    builder = builder.discovery_dht();
                }

                // Add only resolver services here; the stable n0 convenience also
                // installs a publisher.
                {
                    if is_env_var_set_opt(FM_IROH_PKARR_RESOLVER_ENABLE_ENV).unwrap_or(true) {
                        builder = builder.add_discovery(move |_| Some(PkarrResolver::n0_dns()));
                    } else {
                        warn!(
                            target: LOG_NET_IROH,
                            "Iroh pkarr resolver is disabled"
                        );
                    }

                    if is_env_var_set_opt(FM_IROH_N0_DISCOVERY_ENABLE_ENV).unwrap_or(true) {
                        #[cfg(not(target_family = "wasm"))]
                        {
                            builder = builder.add_discovery(move |_| {
                                Some(iroh::discovery::dns::DnsDiscovery::n0_dns())
                            });
                        }
                    } else {
                        warn!(
                            target: LOG_NET_IROH,
                            "Iroh n0 discovery is disabled"
                        );
                    }
                }

                let endpoint = builder
                    .transport_config(quic_transport_config())
                    .bind()
                    .await?;
                debug!(
                    target: LOG_NET_IROH,
                    node_id = %endpoint.node_id(),
                    node_id_pkarr = %z32::encode(endpoint.node_id().as_bytes()),
                    "Iroh api client endpoint (stable)"
                );
                Ok::<_, anyhow::Error>(endpoint)
            }
        });
        let endpoint_next = Box::pin(async {
            // Browsers cannot build aws-lc-rs, so wasm keeps iroh's ring provider.
            #[cfg(not(target_family = "wasm"))]
            let mut builder = iroh_next::Endpoint::builder(iroh_next::endpoint::presets::Empty)
                .crypto_provider(Arc::new(fedimint_core::rustls::crypto_provider()));
            #[cfg(target_family = "wasm")]
            let mut builder = iroh_next::Endpoint::builder(iroh_next::endpoint::presets::Minimal);

            if let Some(iroh_dns) = iroh_dns.map(SafeUrl::to_unsafe) {
                builder = builder
                    .address_lookup(iroh_next::address_lookup::PkarrResolver::builder(iroh_dns));
            }

            // Server iroh-next endpoints publish relay-only address records by
            // default (the iroh 1.0 publishers filter out direct addresses), so
            // the client must be able to dial via relays; `RelayMode::Disabled`
            // would disable dialing them, not just registration.
            let mut builder = builder.relay_mode(default_iroh_v1_relay_mode());

            // Browsers have no IP transports to clear: wasm is always relay-only.
            #[cfg(not(target_family = "wasm"))]
            if !iroh_p2p {
                builder = builder.clear_ip_transports();
            }
            #[cfg(target_family = "wasm")]
            let _ = iroh_p2p;

            // iOS prompts for Local Network access when the port mapper probes
            // the router, and another crate can turn iroh's `portmapper` on.
            #[cfg(target_os = "ios")]
            {
                builder =
                    builder.portmapper_config(iroh_next::endpoint::PortmapperConfig::Disabled);
            }

            #[cfg(not(target_family = "wasm"))]
            if iroh_enable_dht {
                builder = builder
                    .address_lookup(iroh_mainline_address_lookup::DhtAddressLookup::builder());
            }

            // Add only resolver services here; the iroh preset convenience also
            // installs a publisher.
            {
                // Resolve using HTTPS requests to our DNS server's /pkarr path.
                builder =
                    builder.address_lookup(iroh_next::address_lookup::PkarrResolver::n0_dns());
                // Resolve using DNS queries outside browsers.
                #[cfg(not(target_family = "wasm"))]
                {
                    builder = builder
                        .address_lookup(iroh_next::address_lookup::DnsAddressLookup::n0_dns());
                }
            }

            let endpoint = builder
                .transport_config(quic_transport_config_next())
                .bind()
                .await?;
            debug!(
                target: LOG_NET_IROH,
                node_id = %endpoint.id(),
                node_id_pkarr = %z32::encode(endpoint.id().as_bytes()),
                "Iroh api client endpoint (next)"
            );
            Ok(endpoint)
        });

        let (endpoint_stable, endpoint_next) = tokio::try_join!(endpoint_stable, endpoint_next)?;

        Ok(Self {
            stable: endpoint_stable,
            next: endpoint_next,
            connection_overrides: BTreeMap::new(),
            path_change,
            next_connections: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    pub fn with_connection_override(mut self, node: NodeId, addr: NodeAddr) -> Self {
        self.connection_overrides.insert(node, addr);
        self
    }

    pub fn node_id_from_url(url: &SafeUrl) -> anyhow::Result<NodeId> {
        if url.scheme() != "iroh" {
            bail!(
                "Unsupported scheme: {}, passed to iroh endpoint handler",
                url.scheme()
            );
        }
        let host = url.host_str().context("Missing host string in Iroh URL")?;

        let node_id = PublicKey::from_str(host).context("Failed to parse node id")?;

        Ok(node_id)
    }
}

#[async_trait::async_trait]
impl crate::Connector for IrohConnector {
    async fn connect_guardian(
        &self,
        url: &SafeUrl,
        api_secret: Option<&str>,
    ) -> ServerResult<DynGuaridianConnection> {
        if api_secret.is_some() {
            // There seem to be no way to pass secret over current Iroh calling
            // convention. Connecting anyway would silently drop the credential and
            // talk to an API that never authenticates us, so refuse instead.
            return Err(ServerError::Connection(anyhow::format_err!(
                "Iroh api secrets currently not supported"
            )));
        }
        let route =
            crate::IrohRoute::from_url(url).map_err(|source| ServerError::InvalidPeerUrl {
                source,
                url: url.to_owned(),
            })?;

        match route {
            // A plain URL is raced over both stacks: guardians that serve
            // Iroh 1.0 under their plain API identity are reached over 1.0,
            // all others over 0.35.
            crate::IrohRoute::Stable(node_id) => {
                let node_id = stable_node_id(node_id);
                let connection_override = self.connection_overrides.get(&node_id).cloned();
                let stable = {
                    let connection_override = connection_override.clone();
                    async move {
                        self.make_new_connection_stable(node_id, connection_override)
                            .await
                            .map(super::IGuardianConnection::into_dyn)
                    }
                };
                let next = async move {
                    self.make_new_connection_next(&self.next, node_id, connection_override)
                        .await
                        .map(super::IGuardianConnection::into_dyn)
                };
                connect_with_fallback(stable, next, Duration::ZERO).await
            }
            crate::IrohRoute::Next { endpoint, fallback } => {
                let endpoint = stable_node_id(endpoint);
                let next = {
                    let connection_override = self.connection_overrides.get(&endpoint).cloned();
                    async move {
                        self.make_new_connection_next(&self.next, endpoint, connection_override)
                            .await
                            .map(super::IGuardianConnection::into_dyn)
                    }
                };
                let Some(fallback) = fallback
                    .map(stable_node_id)
                    .filter(|fallback| *fallback != endpoint)
                else {
                    return next.await;
                };
                let stable = {
                    let connection_override = self.connection_overrides.get(&fallback).cloned();
                    async move {
                        self.make_new_connection_stable(fallback, connection_override)
                            .await
                            .map(super::IGuardianConnection::into_dyn)
                    }
                };
                connect_with_fallback(next, stable, crate::IROH_NEXT_FALLBACK_DELAY).await
            }
        }
    }

    async fn connect_gateway(&self, url: &SafeUrl) -> anyhow::Result<DynGatewayConnection> {
        let node_id = Self::node_id_from_url(url)?;
        if let Some(node_addr) = self.connection_overrides.get(&node_id).cloned() {
            let conn = self
                .stable
                .connect(node_addr.clone(), FEDIMINT_GATEWAY_ALPN)
                .await?;

            #[cfg(not(target_family = "wasm"))]
            Self::spawn_connection_monitoring_stable(
                &self.stable,
                node_id,
                self.path_change.clone(),
            );

            Ok(IGatewayConnection::into_dyn(conn))
        } else {
            let conn = self.stable.connect(node_id, FEDIMINT_GATEWAY_ALPN).await?;
            Ok(IGatewayConnection::into_dyn(conn))
        }
    }

    fn connectivity(&self, url: &SafeUrl) -> Connectivity {
        let Ok(route) = crate::IrohRoute::from_url(url) else {
            return Connectivity::Unknown;
        };
        let node_id = match route {
            crate::IrohRoute::Stable(id) | crate::IrohRoute::Next { endpoint: id, .. } => {
                stable_node_id(id)
            }
        };

        // The next stack is consulted first: a peer reached over an advertised
        // Iroh 1.0 endpoint never has a stable connection to report, and when
        // both stacks were raced the next connection is the live one. The
        // stable stack is then asked under the guardian's Iroh 0.35 identity,
        // which for an advertised endpoint is its fallback.
        if let Some(connectivity) = self.connectivity_next(node_id) {
            return connectivity;
        }
        let Some(node_id) = route.stable_id().map(stable_node_id) else {
            return Connectivity::Unknown;
        };

        let Ok(watcher) = self.stable.conn_type(node_id) else {
            return Connectivity::Unknown;
        };
        match watcher.get() {
            Ok(iroh::endpoint::ConnectionType::Direct(_)) => Connectivity::Direct,
            Ok(iroh::endpoint::ConnectionType::Relay(_)) => Connectivity::Relay,
            Ok(iroh::endpoint::ConnectionType::Mixed(..)) => Connectivity::Mixed,
            Ok(iroh::endpoint::ConnectionType::None) | Err(_) => Connectivity::Unknown,
        }
    }

    async fn iroh_peer_info(
        &self,
        url: &SafeUrl,
        path_timeout: Duration,
    ) -> ServerResult<Option<IrohPeerInfo>> {
        let route =
            crate::IrohRoute::from_url(url).map_err(|source| ServerError::InvalidPeerUrl {
                source,
                url: url.to_owned(),
            })?;
        // Path details come from the stable stack, so they are only known for
        // a guardian's Iroh 0.35 identity.
        let Some(node_id) = route.stable_id().map(stable_node_id) else {
            return Ok(None);
        };
        let connection_override = self.connection_overrides.get(&node_id).cloned();
        let _connection = self
            .make_new_connection_stable(node_id, connection_override)
            .await?;

        let mut conn_type_watcher = self
            .stable
            .conn_type(node_id)
            .map_err(ServerError::Connection)?;
        let mut conn_type = conn_type_watcher
            .get()
            .unwrap_or(iroh::endpoint::ConnectionType::None);

        if path_timeout > Duration::ZERO {
            let timeout = fedimint_core::runtime::sleep(path_timeout);
            tokio::pin!(timeout);

            while !matches!(
                conn_type,
                iroh::endpoint::ConnectionType::Direct(_)
                    | iroh::endpoint::ConnectionType::Mixed(..)
            ) {
                tokio::select! {
                    () = &mut timeout => break,
                    updated = conn_type_watcher.updated() => {
                        match updated {
                            Ok(updated) => conn_type = updated,
                            Err(_) => break,
                        }
                    }
                }
            }
        }

        Ok(Some(self.iroh_peer_info_from_conn_type(node_id, conn_type)))
    }
}

impl IrohConnector {
    /// Report how a retained next-stack connection is reaching `node_id`.
    ///
    /// Returns `None` when the next stack has nothing to say about the peer,
    /// so the caller can fall back to the stable stack: no connection held,
    /// one that has since closed, or one whose paths cannot be classified.
    /// None of those mean "disconnected", which is what answering
    /// [`Connectivity::Unknown`] would tell callers.
    fn connectivity_next(&self, node_id: NodeId) -> Option<Connectivity> {
        let connections = self
            .next_connections
            .lock()
            .expect("Next connection mutex is never held across a panic");

        let connection = connections.get(&node_id)?;

        if connection.close_reason().is_some() {
            return None;
        }

        // A path carries application data over either an IP or a relay
        // address, so holding one of each is the next-stack spelling of the
        // stable stack's `Mixed`.
        let paths = connection.paths();
        let direct = paths.iter().any(|path| path.is_ip());
        let relay = paths.iter().any(|path| path.is_relay());

        Some(match (direct, relay) {
            (true, true) => Connectivity::Mixed,
            (true, false) => Connectivity::Direct,
            (false, true) => Connectivity::Relay,
            // Nothing to classify. Fall back to the stable stack rather than
            // answering `Unknown`, which callers render as a disconnected
            // peer — the very thing this lookup exists to avoid.
            (false, false) => return None,
        })
    }

    fn iroh_peer_info_from_conn_type(
        &self,
        node_id: NodeId,
        conn_type: iroh::endpoint::ConnectionType,
    ) -> IrohPeerInfo {
        let remote_info = self.stable.remote_info(node_id);

        let direct_addr = match &conn_type {
            iroh::endpoint::ConnectionType::Direct(addr)
            | iroh::endpoint::ConnectionType::Mixed(addr, _) => Some(*addr),
            iroh::endpoint::ConnectionType::Relay(_) | iroh::endpoint::ConnectionType::None => None,
        };

        let mut known_direct_addrs = remote_info
            .as_ref()
            .map(|info| {
                info.addrs
                    .iter()
                    .map(|addr_info| addr_info.addr)
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default();
        if let Some(direct_addr) = direct_addr {
            known_direct_addrs.insert(direct_addr);
        }

        let relay_url = match &conn_type {
            iroh::endpoint::ConnectionType::Relay(relay_url)
            | iroh::endpoint::ConnectionType::Mixed(_, relay_url) => Some(relay_url.to_string()),
            iroh::endpoint::ConnectionType::Direct(_) | iroh::endpoint::ConnectionType::None => {
                remote_info.and_then(|info| info.relay_url.map(|relay| relay.relay_url.to_string()))
            }
        };

        IrohPeerInfo {
            node_id: node_id.to_string(),
            connectivity: connectivity_from_iroh_conn_type(&conn_type),
            direct_addr,
            known_direct_addrs: known_direct_addrs.into_iter().collect(),
            relay_url,
        }
    }

    #[cfg(not(target_family = "wasm"))]
    fn spawn_connection_monitoring_stable(
        endpoint: &Endpoint,
        node_id: NodeId,
        path_change: Arc<watch::Sender<u64>>,
    ) {
        if let Ok(mut conn_type_watcher) = endpoint.conn_type(node_id) {
            #[allow(clippy::let_underscore_future)]
            let _ = spawn("iroh connection (stable)", async move {
                if let Ok(conn_type) = conn_type_watcher.get() {
                    debug!(target: LOG_NET_IROH, %node_id, type = %conn_type, "Connection type (initial)");
                }
                while let Ok(event) = conn_type_watcher.updated().await {
                    debug!(target: LOG_NET_IROH, %node_id, type = %event, "Connection type (changed)");
                    path_change.send_modify(|c| *c = c.wrapping_add(1));
                }
            });
        }
    }

    #[cfg(not(target_family = "wasm"))]
    fn spawn_connection_monitoring_next(
        conn: &iroh_next::endpoint::Connection,
        node_id: iroh_next::EndpointId,
        path_change: Arc<watch::Sender<u64>>,
    ) {
        let conn = conn.clone();
        #[allow(clippy::let_underscore_future)]
        let _ = spawn("iroh connection (next)", async move {
            let mut paths = conn.paths_stream();
            if let Some(paths) = paths.next().await {
                debug!(target: LOG_NET_IROH, %node_id, ?paths, "Connection paths (initial)");
            }
            while let Some(paths) = paths.next().await {
                debug!(target: LOG_NET_IROH, %node_id, ?paths, "Connection paths changed");
                path_change.send_modify(|c| *c = c.wrapping_add(1));
            }
        });
    }

    async fn make_new_connection_stable(
        &self,
        node_id: NodeId,
        node_addr: Option<NodeAddr>,
    ) -> ServerResult<Connection> {
        trace!(target: LOG_NET_IROH, %node_id, "Creating new stable connection");
        let conn = match node_addr.clone() {
            Some(node_addr) => {
                trace!(target: LOG_NET_IROH, %node_id, "Using a connectivity override for connection");
                let conn = self.stable
                    .connect(node_addr.clone(), FEDIMINT_API_ALPN)
                    .await;

                #[cfg(not(target_family = "wasm"))]
                if conn.is_ok() {
                    Self::spawn_connection_monitoring_stable(
                        &self.stable,
                        node_id,
                        self.path_change.clone(),
                    );
                }
                conn
            }
            None => self.stable.connect(node_id, FEDIMINT_API_ALPN).await,
        }.map_err(ServerError::Connection)?;

        Ok(conn)
    }

    async fn make_new_connection_next(
        &self,
        endpoint_next: &iroh_next::Endpoint,
        node_id: NodeId,
        node_addr: Option<NodeAddr>,
    ) -> ServerResult<iroh_next::endpoint::Connection> {
        let next_node_id =
            iroh_next::EndpointId::from_bytes(node_id.as_bytes()).expect("Can't fail");

        let endpoint_next = endpoint_next.clone();

        trace!(target: LOG_NET_IROH, %node_id, "Creating new next connection");
        let conn = match node_addr.clone() {
            Some(node_addr) => {
                trace!(target: LOG_NET_IROH, %node_id, "Using a connectivity override for connection");
                let node_addr = node_addr_stable_to_next(&node_addr);
                let conn = endpoint_next
                    .connect(node_addr.clone(), FEDIMINT_API_ALPN)
                    .await;

                #[cfg(not(target_family = "wasm"))]
                if let Ok(conn) = &conn {
                    Self::spawn_connection_monitoring_next(
                        conn,
                        node_addr.id,
                        self.path_change.clone(),
                    );
                }

                conn
            }
            None => endpoint_next.connect(
                next_node_id,
                FEDIMINT_API_ALPN
            ).await,
        }
        .map_err(Into::into)
        .map_err(ServerError::Connection)?;

        // Retain the connection so `connectivity` can read its paths back;
        // iroh 1.0 offers no endpoint-level lookup to recover it from.
        self.next_connections
            .lock()
            .expect("Next connection mutex is never held across a panic")
            .insert(node_id, conn.clone());

        Ok(conn)
    }
}

/// QUIC transport config with explicit idle timeout and keep-alive
/// for the stable iroh endpoint.
fn quic_transport_config() -> iroh::endpoint::TransportConfig {
    let mut config = iroh::endpoint::TransportConfig::default();
    config.max_idle_timeout(Some(
        IROH_IDLE_TIMEOUT
            .try_into()
            .expect("idle timeout fits in IdleTimeout"),
    ));
    config.keep_alive_interval(Some(IROH_KEEP_ALIVE_INTERVAL));
    config
}

/// QUIC transport config with explicit idle timeout and keep-alive
/// for the next iroh endpoint.
fn quic_transport_config_next() -> iroh_next::endpoint::QuicTransportConfig {
    iroh_next::endpoint::QuicTransportConfig::builder()
        .max_idle_timeout(Some(
            IROH_IDLE_TIMEOUT
                .try_into()
                .expect("idle timeout fits in IdleTimeout"),
        ))
        .keep_alive_interval(IROH_KEEP_ALIVE_INTERVAL)
        .build()
}

/// Relay mode selecting the Fedimint-operated Iroh 1.0 relays.
///
/// `RelayMode::Default` would pick n0's public relays instead, so every
/// `iroh_next` endpoint that has no operator-configured relay list uses this.
/// Only the home-relay selection is constrained: iroh still dials peers via
/// whatever relay URL their address record advertises, including relays absent
/// from this map.
pub fn default_iroh_v1_relay_mode() -> iroh_next::RelayMode {
    iroh_next::RelayMode::Custom(
        DEFAULT_IROH_V1_RELAYS
            .into_iter()
            .map(|url| {
                iroh_next::RelayUrl::from_str(url).expect("default Iroh 1.0 relay URL is valid")
            })
            .collect(),
    )
}

fn connectivity_from_iroh_conn_type(conn_type: &iroh::endpoint::ConnectionType) -> Connectivity {
    match conn_type {
        iroh::endpoint::ConnectionType::Direct(_) => Connectivity::Direct,
        iroh::endpoint::ConnectionType::Relay(_) => Connectivity::Relay,
        iroh::endpoint::ConnectionType::Mixed(..) => Connectivity::Mixed,
        iroh::endpoint::ConnectionType::None => Connectivity::Unknown,
    }
}

/// The Iroh 0.35 spelling of an Iroh node id.
fn stable_node_id(id: iroh_next::EndpointId) -> NodeId {
    NodeId::from_bytes(id.as_bytes()).expect("Iroh 0.35 and 1.0 share the key format")
}

/// Dial `primary`, and also dial `fallback` once `primary` has failed or has
/// not connected within `delay` (at once for a zero `delay`). Returns the first
/// connection made, or the last error if both fail.
///
/// The losing dial is dropped, which cancels it.
async fn connect_with_fallback<T>(
    primary: impl Future<Output = ServerResult<T>>,
    fallback: impl Future<Output = ServerResult<T>>,
    delay: Duration,
) -> ServerResult<T> {
    let primary = primary.fuse();
    let fallback = fallback.fuse();
    let staggered = !delay.is_zero();
    let delay = fedimint_core::runtime::sleep(delay).fuse();
    futures::pin_mut!(primary, fallback, delay);

    // Phase 1: only the primary dial runs.
    let primary_err = futures::select! {
        result = primary => match result {
            Ok(connection) => return Ok(connection),
            Err(err) => {
                debug!(
                    target: LOG_NET_IROH,
                    err = %err.fmt_compact(),
                    "First Iroh dial failed, starting the other"
                );
                Some(err)
            }
        },
        () = delay => {
            if staggered {
                debug!(
                    target: LOG_NET_IROH,
                    "Iroh 1.0 dial still pending, also dialing the Iroh 0.35 identity"
                );
            }
            None
        },
    };

    let Some(primary_err) = primary_err else {
        // Phase 2: both dials race; the first connection wins.
        let mut last_err = None;
        loop {
            let result = futures::select! {
                result = primary => result,
                result = fallback => result,
                complete => break,
            };
            match result {
                Ok(connection) => return Ok(connection),
                Err(err) => last_err = Some(err),
            }
        }
        return Err(last_err.expect("both dials ran and failed"));
    };

    fallback.await.inspect_err(|err| {
        warn!(
            target: LOG_NET_IROH,
            primary_err = %primary_err.fmt_compact(),
            err = %err.fmt_compact(),
            "Both Iroh 1.0 and Iroh 0.35 dials failed"
        );
    })
}

fn node_addr_stable_to_next(stable: &iroh::NodeAddr) -> iroh_next::EndpointAddr {
    let next_node_id =
        iroh_next::EndpointId::from_bytes(stable.node_id.as_bytes()).expect("Can't fail");
    let relay_addrs = stable.relay_url.iter().map(|u| {
        iroh_next::TransportAddr::Relay(
            iroh_next::RelayUrl::from_str(&u.to_string()).expect("Can't fail"),
        )
    });
    let direct_addrs = stable
        .direct_addresses
        .iter()
        .copied()
        .map(iroh_next::TransportAddr::Ip);

    iroh_next::EndpointAddr::from_parts(next_node_id, relay_addrs.chain(direct_addrs))
}

#[apply(async_trait_maybe_send!)]
impl IConnection for Connection {
    async fn await_disconnection(&self) {
        self.closed().await;
    }

    fn is_connected(&self) -> bool {
        self.close_reason().is_none()
    }
}

#[async_trait]
impl IGuardianConnection for Connection {
    async fn request(&self, method: ApiMethod, request: ApiRequestErased) -> ServerResult<Value> {
        let timeout = request_timeout_for_method(&method);
        let method_str = method.to_string();
        let json = serde_json::to_vec(&IrohApiRequest { method, request })
            .expect("Serialization to vec can't fail");

        let result = fedimint_core::runtime::timeout(timeout, async {
            let (mut sink, mut stream) = self
                .open_bi()
                .await
                .map_err(|e| ServerError::Transport(e.into()))?;

            sink.write_all(&json)
                .await
                .map_err(|e| ServerError::Transport(e.into()))?;

            sink.finish()
                .map_err(|e| ServerError::Transport(e.into()))?;

            stream
                .read_to_end(IROH_MAX_RESPONSE_BYTES)
                .await
                .map_err(|e| ServerError::Transport(e.into()))
        })
        .await;

        let response = match result {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                // The bi-stream stalled past our budget. Close the QUIC
                // connection so [`Self::is_connected`] (which reads
                // `close_reason`) starts returning false; the connection
                // pool's `get_or_init_pool_entry` will then evict this
                // entry on the next access and the upstream retry loop
                // will get a fresh connection.
                warn!(
                    target: LOG_NET_IROH,
                    method = %method_str,
                    timeout_secs = timeout.as_secs(),
                    "iroh request timed out, closing connection",
                );
                self.close(
                    iroh::endpoint::VarInt::from_u32(IROH_REQUEST_TIMEOUT_ERROR_CODE),
                    IROH_REQUEST_TIMEOUT_ERROR_REASON,
                );
                return Err(ServerError::Transport(
                    RequestTimedOut {
                        method: method_str,
                        timeout,
                    }
                    .into(),
                ));
            }
        };

        // TODO: We should not be serializing Results on the wire
        let response = serde_json::from_slice::<Result<Value, ApiError>>(&response)
            .map_err(|e| ServerError::InvalidResponse(e.into()))?;

        response.map_err(|e| ServerError::InvalidResponse(anyhow::anyhow!("Api Error: {:?}", e)))
    }
}

#[apply(async_trait_maybe_send!)]
impl IConnection for iroh_next::endpoint::Connection {
    async fn await_disconnection(&self) {
        self.closed().await;
    }

    fn is_connected(&self) -> bool {
        self.close_reason().is_none()
    }
}

#[async_trait]
impl IGuardianConnection for iroh_next::endpoint::Connection {
    async fn request(&self, method: ApiMethod, request: ApiRequestErased) -> ServerResult<Value> {
        let timeout = request_timeout_for_method(&method);
        let method_str = method.to_string();
        let json = serde_json::to_vec(&IrohApiRequest { method, request })
            .expect("Serialization to vec can't fail");

        let result = fedimint_core::runtime::timeout(timeout, async {
            let (mut sink, mut stream) = self
                .open_bi()
                .await
                .map_err(|e| ServerError::Transport(e.into()))?;

            sink.write_all(&json)
                .await
                .map_err(|e| ServerError::Transport(e.into()))?;

            sink.finish()
                .map_err(|e| ServerError::Transport(e.into()))?;

            stream
                .read_to_end(IROH_MAX_RESPONSE_BYTES)
                .await
                .map_err(|e| ServerError::Transport(e.into()))
        })
        .await;

        let response = match result {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                warn!(
                    target: LOG_NET_IROH,
                    method = %method_str,
                    timeout_secs = timeout.as_secs(),
                    "iroh request timed out, closing connection",
                );
                self.close(
                    iroh_next::endpoint::VarInt::from_u32(IROH_REQUEST_TIMEOUT_ERROR_CODE),
                    IROH_REQUEST_TIMEOUT_ERROR_REASON,
                );
                return Err(ServerError::Transport(
                    RequestTimedOut {
                        method: method_str,
                        timeout,
                    }
                    .into(),
                ));
            }
        };

        // TODO: We should not be serializing Results on the wire
        let response = serde_json::from_slice::<Result<Value, ApiError>>(&response)
            .map_err(|e| ServerError::InvalidResponse(e.into()))?;

        response.map_err(|e| ServerError::InvalidResponse(anyhow::anyhow!("Api Error: {:?}", e)))
    }
}

#[apply(async_trait_maybe_send!)]
impl IGatewayConnection for Connection {
    async fn request(
        &self,
        password: Option<String>,
        _method: Method,
        route: &str,
        payload: Option<Value>,
    ) -> ServerResult<Value> {
        let iroh_request = IrohGatewayRequest {
            route: route.to_string(),
            params: payload,
            password,
        };
        let json = serde_json::to_vec(&iroh_request).expect("serialization cant fail");

        let (mut sink, mut stream) = self
            .open_bi()
            .await
            .map_err(|e| ServerError::Transport(e.into()))?;

        sink.write_all(&json)
            .await
            .map_err(|e| ServerError::Transport(e.into()))?;

        sink.finish()
            .map_err(|e| ServerError::Transport(e.into()))?;

        let response = stream
            .read_to_end(IROH_MAX_RESPONSE_BYTES)
            .await
            .map_err(|e| ServerError::Transport(e.into()))?;

        let response = serde_json::from_slice::<IrohGatewayResponse>(&response)
            .map_err(|e| ServerError::InvalidResponse(e.into()))?;
        match StatusCode::from_u16(response.status).map_err(|e| {
            ServerError::InvalidResponse(anyhow::anyhow!("Invalid status code: {}", e))
        })? {
            StatusCode::OK => Ok(response.body),
            status => Err(ServerError::ServerError(anyhow::anyhow!(
                "Server returned status code: {}",
                status
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use fedimint_core::PeerId;
    use fedimint_core::config::FederationId;
    use fedimint_core::invite_code::InviteCode;
    use fedimint_core::module::ApiMethod;
    use fedimint_core::util::SafeUrl;

    use super::{
        IROH_REQUEST_TIMEOUT_DEFAULT, IROH_REQUEST_TIMEOUT_LONG_POLL, request_timeout_for_method,
    };
    use crate::{iroh_next_endpoint_url, is_iroh_next_endpoint_url, preserve_iroh_next_marker};

    const TEST_ENDPOINT_ID: &str =
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    #[test]
    fn advertised_iroh_next_url_selects_only_the_next_stack() {
        let next_url = iroh_next_endpoint_url(TEST_ENDPOINT_ID).expect("valid endpoint ID");
        assert!(is_iroh_next_endpoint_url(&next_url).expect("valid Iroh API URL path"));

        let invite = InviteCode::new(next_url, PeerId::from(0), FederationId::dummy(), None);
        let round_tripped =
            InviteCode::from_str(&invite.to_string()).expect("invite code round-trips");
        assert!(is_iroh_next_endpoint_url(&round_tripped.url()).expect("valid Iroh API URL path"));

        let stable_url =
            SafeUrl::parse(&format!("iroh://{TEST_ENDPOINT_ID}")).expect("valid Iroh URL");
        assert!(!is_iroh_next_endpoint_url(&stable_url).expect("valid Iroh API URL path"));

        let replacement = SafeUrl::parse(
            "iroh://d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .expect("valid replacement URL");
        let replacement = preserve_iroh_next_marker(&round_tripped.url(), &replacement);
        assert!(is_iroh_next_endpoint_url(&replacement).expect("valid Iroh API URL path"));
    }

    /// Plain URLs route to the Iroh 0.35 stack only; `/v1` URLs to Iroh 1.0,
    /// with the 0.35 identity from `fallback` when present.
    #[test]
    fn iroh_url_routes() {
        use crate::{IrohRoute, iroh_next_endpoint_url_with_fallback};

        let stable_id = iroh_next::EndpointId::from_str(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        let next_id = iroh_next::EndpointId::from_str(TEST_ENDPOINT_ID).unwrap();
        let stable_url = SafeUrl::parse(&format!("iroh://{stable_id}")).unwrap();

        assert_eq!(
            IrohRoute::from_url(&stable_url).unwrap(),
            IrohRoute::Stable(stable_id)
        );
        assert_eq!(
            IrohRoute::from_url(&iroh_next_endpoint_url(TEST_ENDPOINT_ID).unwrap()).unwrap(),
            IrohRoute::Next {
                endpoint: next_id,
                fallback: None
            }
        );

        let with_fallback =
            iroh_next_endpoint_url_with_fallback(TEST_ENDPOINT_ID, &stable_url).unwrap();
        assert_eq!(
            with_fallback.as_str(),
            format!("iroh://{next_id}/v1?fallback={stable_id}")
        );
        let route = IrohRoute::from_url(&with_fallback).unwrap();
        assert_eq!(
            route,
            IrohRoute::Next {
                endpoint: next_id,
                fallback: Some(stable_id)
            }
        );
        assert_eq!(route.stable_id(), Some(stable_id));

        // URLs are encoded without their query, so the fallback is only ever
        // held in memory: an invite code built from such a URL loses it, and
        // invite codes must keep using the plain URLs.
        let invite = InviteCode::new(
            with_fallback.clone(),
            PeerId::from(0),
            FederationId::dummy(),
            None,
        );
        let round_tripped = InviteCode::from_str(&invite.to_string()).unwrap();
        assert_eq!(
            IrohRoute::from_url(&round_tripped.url()).unwrap(),
            IrohRoute::Next {
                endpoint: next_id,
                fallback: None
            }
        );

        // Only a plain Iroh URL can be a fallback.
        for not_a_fallback in [
            iroh_next_endpoint_url(TEST_ENDPOINT_ID).unwrap(),
            SafeUrl::parse("wss://guardian.example/").unwrap(),
            SafeUrl::parse("iroh://not-a-node-id").unwrap(),
        ] {
            assert_eq!(
                iroh_next_endpoint_url_with_fallback(TEST_ENDPOINT_ID, &not_a_fallback).unwrap(),
                iroh_next_endpoint_url(TEST_ENDPOINT_ID).unwrap(),
                "{not_a_fallback}"
            );
        }

        for invalid in [
            format!("iroh://{next_id}/v1?fallback=not-a-node-id"),
            format!("iroh://{next_id}/v1?fallback={stable_id}&fallback={stable_id}"),
            format!("iroh://{next_id}/v1?relay=https://relay.example/"),
        ] {
            assert!(
                IrohRoute::from_url(&SafeUrl::parse(&invalid).unwrap()).is_err(),
                "{invalid}"
            );
        }

        // An Iroh-to-Iroh override keeps the `/v1` marker but not the
        // fallback, which would dial the guardian the override replaces.
        let replacement = SafeUrl::parse(&format!("iroh://{stable_id}")).unwrap();
        assert_eq!(
            preserve_iroh_next_marker(&with_fallback, &replacement).as_str(),
            format!("iroh://{stable_id}/v1")
        );
    }

    /// The primary dial gets [`crate::IROH_NEXT_FALLBACK_DELAY`] to itself;
    /// after that, or as soon as it fails, the fallback dial runs too and the
    /// first connection wins.
    #[tokio::test(start_paused = true)]
    async fn fallback_dial_starts_after_delay_or_primary_failure() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        use fedimint_core::runtime::{Instant, sleep};

        use super::connect_with_fallback;
        use crate::{IROH_NEXT_FALLBACK_DELAY, ServerError, ServerResult};

        let delay = IROH_NEXT_FALLBACK_DELAY;
        let ok = |name: &'static str, after: Duration| async move {
            sleep(after).await;
            ServerResult::Ok(name)
        };
        let fail = |after: Duration| async move {
            sleep(after).await;
            ServerResult::<&'static str>::Err(ServerError::Connection(anyhow::anyhow!("blocked")))
        };
        let never = || std::future::pending::<ServerResult<&'static str>>();

        // A fast primary wins and the fallback is never polled.
        let polled = Arc::new(AtomicBool::new(false));
        let fallback = {
            let polled = polled.clone();
            async move {
                polled.store(true, Ordering::SeqCst);
                ServerResult::Ok("fallback")
            }
        };
        let start = Instant::now();
        assert_eq!(
            connect_with_fallback(ok("primary", Duration::from_secs(1)), fallback, delay)
                .await
                .unwrap(),
            "primary"
        );
        assert_eq!(Instant::now().duration_since(start), Duration::from_secs(1));
        assert!(!polled.load(Ordering::SeqCst));

        // A blocked primary: the fallback starts after the delay.
        let start = Instant::now();
        assert_eq!(
            connect_with_fallback(never(), ok("fallback", Duration::from_secs(2)), delay)
                .await
                .unwrap(),
            "fallback"
        );
        assert_eq!(
            Instant::now().duration_since(start),
            delay + Duration::from_secs(2)
        );

        // A primary that fails fast: the fallback starts at once.
        let start = Instant::now();
        assert_eq!(
            connect_with_fallback(
                fail(Duration::from_secs(1)),
                ok("fallback", Duration::from_secs(2)),
                delay
            )
            .await
            .unwrap(),
            "fallback"
        );
        assert_eq!(Instant::now().duration_since(start), Duration::from_secs(3));

        // A slow primary still wins the race against a slower fallback.
        let start = Instant::now();
        assert_eq!(
            connect_with_fallback(
                ok("primary", delay + Duration::from_secs(1)),
                ok("fallback", Duration::from_secs(5)),
                delay
            )
            .await
            .unwrap(),
            "primary"
        );
        assert_eq!(
            Instant::now().duration_since(start),
            delay + Duration::from_secs(1)
        );

        // A slow primary that fails leaves the race to the fallback.
        assert_eq!(
            connect_with_fallback(
                fail(delay + Duration::from_secs(1)),
                ok("fallback", Duration::from_secs(5)),
                delay
            )
            .await
            .unwrap(),
            "fallback"
        );

        // Both fail: an error, in either phase.
        assert!(
            connect_with_fallback(fail(Duration::ZERO), fail(Duration::ZERO), delay)
                .await
                .is_err()
        );
        assert!(
            connect_with_fallback(fail(delay * 2), fail(Duration::from_secs(1)), delay)
                .await
                .is_err()
        );
    }

    /// Real endpoints on localhost: an advertised Iroh 1.0 endpoint is used
    /// when it answers, the Iroh 0.35 fallback when it does not, and a plain
    /// URL reaches a 0.35 guardian.
    #[tokio::test]
    async fn advertised_endpoint_falls_back_to_the_iroh_0_35_identity() {
        use std::net::SocketAddr;

        use fedimint_core::module::FEDIMINT_API_ALPN;
        use fedimint_core::runtime::Instant;
        use iroh::{NodeAddr, NodeId};

        use super::IrohConnector;
        use crate::{
            Connector as _, IROH_NEXT_FALLBACK_DELAY, iroh_next_endpoint_url_with_fallback,
        };

        let localhost = SocketAddr::from(([127, 0, 0, 1], 0));
        let stable_server = iroh::Endpoint::builder()
            .relay_mode(iroh::RelayMode::Disabled)
            .bind_addr_v4("127.0.0.1:0".parse().unwrap())
            .alpns(vec![FEDIMINT_API_ALPN.to_vec()])
            .bind()
            .await
            .expect("0.35 server binds");
        let next_server = iroh_next::Endpoint::builder(iroh_next::endpoint::presets::Minimal)
            .relay_mode(iroh_next::RelayMode::Disabled)
            .bind_addr(localhost)
            .expect("valid bind address")
            .alpns(vec![FEDIMINT_API_ALPN.to_vec()])
            .bind()
            .await
            .expect("1.0 server binds");
        let stable_accept = fedimint_core::runtime::spawn("test 0.35 accept loop", {
            let server = stable_server.clone();
            async move {
                while let Some(incoming) = server.accept().await {
                    if let Ok(connection) = incoming.await {
                        fedimint_core::runtime::spawn("test 0.35 connection", async move {
                            connection.closed().await
                        });
                    }
                }
            }
        });
        let next_accept = fedimint_core::runtime::spawn("test 1.0 accept loop", {
            let server = next_server.clone();
            async move {
                while let Some(incoming) = server.accept().await {
                    if let Ok(connection) = incoming.await {
                        fedimint_core::runtime::spawn("test 1.0 connection", async move {
                            connection.closed().await
                        });
                    }
                }
            }
        });

        let stable_id = stable_server.node_id();
        let stable_addr = stable_server.bound_sockets().0;
        let next_id = NodeId::from_bytes(next_server.id().as_bytes()).unwrap();
        let next_addr = *next_server
            .bound_sockets()
            .first()
            .expect("1.0 server has a socket");
        // An endpoint id with no server behind it: its packets go to a UDP
        // port nothing answers on, like a network that blocks Iroh 1.0.
        let blocked_id = NodeId::from_str(TEST_ENDPOINT_ID).unwrap();
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let blocked_addr = blackhole.local_addr().unwrap();

        let connector = IrohConnector::new_no_overrides(
            None,
            false,
            true,
            std::sync::Arc::new(tokio::sync::watch::channel(0).0),
        )
        .await
        .expect("client endpoints bind")
        .with_connection_override(
            stable_id,
            NodeAddr::new(stable_id).with_direct_addresses([stable_addr]),
        )
        .with_connection_override(
            next_id,
            NodeAddr::new(next_id).with_direct_addresses([next_addr]),
        )
        .with_connection_override(
            blocked_id,
            NodeAddr::new(blocked_id).with_direct_addresses([blocked_addr]),
        );
        let stable_url = SafeUrl::parse(&format!("iroh://{stable_id}")).unwrap();
        let next_connected = |id: NodeId| {
            connector
                .next_connections
                .lock()
                .unwrap()
                .get(&id)
                .is_some_and(|connection| connection.close_reason().is_none())
        };

        // A plain URL reaches a guardian that serves its API identity only on
        // Iroh 1.0, through the race of both stacks.
        let plain_next_url = SafeUrl::parse(&format!("iroh://{next_id}")).unwrap();
        let connection = connector
            .connect_guardian(&plain_next_url, None)
            .await
            .unwrap();
        // Either stack may win here: a direct 0.35 QUIC handshake is accepted
        // by the Iroh 1.0 listener as well; only the relay protocols differ.
        assert!(connection.is_connected());

        // Iroh 1.0 answers: it is used, without waiting for the fallback.
        let url = iroh_next_endpoint_url_with_fallback(&next_id.to_string(), &stable_url).unwrap();
        let start = Instant::now();
        let connection = connector.connect_guardian(&url, None).await.unwrap();
        assert!(connection.is_connected());
        assert!(
            Instant::now().duration_since(start) < IROH_NEXT_FALLBACK_DELAY,
            "{:?}",
            Instant::now().duration_since(start)
        );
        assert!(next_connected(next_id));

        // Iroh 1.0 is blocked: the 0.35 identity is dialed after the delay.
        let url =
            iroh_next_endpoint_url_with_fallback(&blocked_id.to_string(), &stable_url).unwrap();
        let start = Instant::now();
        let connection = connector.connect_guardian(&url, None).await.unwrap();
        assert!(connection.is_connected());
        let elapsed = Instant::now().duration_since(start);
        assert!(
            IROH_NEXT_FALLBACK_DELAY <= elapsed && elapsed < IROH_NEXT_FALLBACK_DELAY * 2,
            "{elapsed:?}"
        );
        assert!(!next_connected(blocked_id));
        assert!(
            stable_server
                .remote_info(connector.stable.node_id())
                .is_some()
        );

        // Without a fallback, a blocked Iroh 1.0 endpoint is not reached.
        let url = crate::iroh_next_endpoint_url(&blocked_id.to_string()).unwrap();
        assert!(
            tokio::time::timeout(
                IROH_NEXT_FALLBACK_DELAY * 2,
                connector.connect_guardian(&url, None)
            )
            .await
            .map_or(true, |result| result.is_err())
        );

        // A plain URL reaches a 0.35 guardian.
        let connection = connector.connect_guardian(&stable_url, None).await.unwrap();
        assert!(connection.is_connected());

        connector.next.close().await;
        connector.stable.close().await;
        stable_server.close().await;
        next_server.close().await;
        stable_accept.abort();
        next_accept.abort();
    }

    /// The client's Iroh 1.0 endpoint only homes on Fedimint relays, and still
    /// reaches a guardian homed on a relay outside that map (here n0's public
    /// relays) through the relay URL in the guardian's address. Relay-only on
    /// both sides, like a phone. Needs internet access.
    #[tokio::test]
    #[ignore = "needs internet access"]
    async fn custom_relay_client_reaches_peer_homed_on_another_relay() {
        use std::sync::Arc;
        use std::time::Duration;

        use iroh_next::endpoint::presets::Minimal;
        use iroh_next::{Endpoint, RelayMode};

        use super::{IrohConnector, default_iroh_v1_relay_mode};

        const ALPN: &[u8] = b"test-api";

        let server = Endpoint::builder(Minimal)
            .relay_mode(RelayMode::Default)
            .clear_ip_transports()
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .expect("server binds");
        tokio::time::timeout(Duration::from_secs(30), server.online())
            .await
            .expect("server finds a home relay");
        let server_addr = server.addr();
        let server_relays: Vec<_> = server_addr.relay_urls().cloned().collect();
        let iroh_next::RelayMode::Custom(fedimint_relays) = default_iroh_v1_relay_mode() else {
            panic!("Fedimint relays are a custom map");
        };
        assert!(!server_relays.is_empty());
        for relay in &server_relays {
            assert!(
                !fedimint_relays.contains(relay),
                "server homed on a Fedimint relay: {relay}"
            );
        }
        let accept = fedimint_core::runtime::spawn("test iroh accept loop", {
            let server = server.clone();
            async move {
                while let Some(incoming) = server.accept().await {
                    if let Ok(connection) = incoming.await {
                        fedimint_core::runtime::spawn("test iroh connection", async move {
                            connection.closed().await
                        });
                    }
                }
            }
        });

        let connector = IrohConnector::new_no_overrides(
            None,
            false,
            false,
            Arc::new(tokio::sync::watch::channel(0).0),
        )
        .await
        .expect("client endpoints bind");
        tokio::time::timeout(Duration::from_secs(30), connector.next.online())
            .await
            .expect("client finds a home relay");
        let client_relays: Vec<_> = connector.next.addr().relay_urls().cloned().collect();
        assert!(
            client_relays
                .iter()
                .all(|relay| fedimint_relays.contains(relay)),
            "client homed outside the Fedimint relays: {client_relays:?}"
        );

        let connection = tokio::time::timeout(
            Duration::from_secs(30),
            connector.next.connect(server_addr, ALPN),
        )
        .await
        .expect("connects in time")
        .expect("connects");
        let paths = connection.paths();
        assert!(paths.iter().all(|path| path.is_relay()), "{paths:?}");
        println!("client home relays {client_relays:?} reached server homed on {server_relays:?}");

        connector.next.close().await;
        server.close().await;
        accept.abort();
    }

    /// Turning direct connections off leaves the iroh 1.x endpoint without IP
    /// sockets, so it can only send through relays. Leaving them on keeps them.
    #[tokio::test]
    async fn disabling_p2p_binds_no_ip_sockets_on_the_next_endpoint() {
        for direct in [true, false] {
            let connector = super::IrohConnector::new_no_overrides(
                None,
                false,
                direct,
                std::sync::Arc::new(tokio::sync::watch::channel(0).0),
            )
            .await
            .expect("endpoints bind");
            assert_eq!(
                !connector.next.bound_sockets().is_empty(),
                direct,
                "direct = {direct}"
            );
        }
    }

    #[test]
    fn unknown_iroh_api_version_path_is_rejected() {
        let url = SafeUrl::parse(&format!("iroh://{TEST_ENDPOINT_ID}/v2")).expect("valid Iroh URL");
        assert!(is_iroh_next_endpoint_url(&url).is_err());
    }

    /// Every `await_*` endpoint currently exposed by fedimint modules
    /// should be classified as long-poll. If a new endpoint is added
    /// without the prefix it will silently fall through to the default
    /// 60s budget — this list documents the contract and will surface
    /// renames as test churn.
    const AWAIT_ENDPOINTS: &[&str] = &[
        // fedimint-core
        "await_output_outcome",
        "await_outputs_outcomes",
        "await_session_outcome",
        "await_signed_session_outcome",
        "await_transaction",
        // fedimint-ln-common
        "await_account",
        "await_block_height",
        "await_offer",
        "await_outgoing_contract_cancelled",
        "await_preimage_decryption",
        // fedimint-lnv2-common
        "await_incoming_contract",
        "await_incoming_contracts",
        "await_preimage",
    ];

    /// A representative sample of prompt endpoints — anything that is
    /// expected to respond without server-side blocking.
    const PROMPT_ENDPOINTS: &[&str] = &[
        "block_count",
        "session_count",
        "session_status",
        "status",
        "version",
        "client_config",
        "audit",
        "account",
        "offer",
        "list_gateways",
        "submit_transaction",
        "consensus_block_count",
    ];

    #[test]
    fn await_prefix_gets_long_poll_timeout() {
        for name in AWAIT_ENDPOINTS {
            assert_eq!(
                request_timeout_for_method(&ApiMethod::Core((*name).to_owned())),
                IROH_REQUEST_TIMEOUT_LONG_POLL,
                "core endpoint {name} should map to the long-poll timeout"
            );
            assert_eq!(
                request_timeout_for_method(&ApiMethod::Module(0, (*name).to_owned())),
                IROH_REQUEST_TIMEOUT_LONG_POLL,
                "module endpoint {name} should map to the long-poll timeout"
            );
        }
    }

    #[test]
    fn wait_prefix_also_gets_long_poll_timeout() {
        // No fedimint endpoint currently uses this prefix, but the
        // selector accepts it so future additions following the
        // alternate naming convention don't silently get the default.
        assert_eq!(
            request_timeout_for_method(&ApiMethod::Core("wait_for_event".to_owned())),
            IROH_REQUEST_TIMEOUT_LONG_POLL,
        );
    }

    #[test]
    fn prompt_endpoints_get_default_timeout() {
        for name in PROMPT_ENDPOINTS {
            assert_eq!(
                request_timeout_for_method(&ApiMethod::Core((*name).to_owned())),
                IROH_REQUEST_TIMEOUT_DEFAULT,
                "endpoint {name} should map to the default timeout"
            );
        }
    }

    #[test]
    fn endpoints_that_merely_contain_await_are_not_misclassified() {
        // The selector is prefix-based, so an endpoint name with
        // "await" elsewhere in the string must not get the long
        // budget by accident.
        assert_eq!(
            request_timeout_for_method(&ApiMethod::Core("submit_await_thing".to_owned())),
            IROH_REQUEST_TIMEOUT_DEFAULT,
        );
    }

    /// The client's Iroh 1.0 endpoint offers the hybrid post-quantum key
    /// exchange, and still reaches guardians that only offer classical
    /// groups.
    #[tokio::test]
    async fn iroh_next_client_offers_post_quantum_key_exchange() {
        use std::net::SocketAddr;
        use std::sync::Arc;
        use std::time::Duration;

        use iroh_next::endpoint::presets::{Empty, Minimal};
        use iroh_next::{Endpoint, RelayMode};
        use tokio_rustls::rustls::crypto::CryptoProvider;
        use tokio_rustls::rustls::crypto::aws_lc_rs::kx_group;

        use super::IrohConnector;

        const ALPN: &[u8] = b"test-api";

        // `None` is iroh's ring provider, which only offers classical groups: the
        // key exchange of current guardian releases.
        let server = async |provider: Option<CryptoProvider>| {
            let builder = match provider {
                Some(provider) => Endpoint::builder(Empty).crypto_provider(Arc::new(provider)),
                None => Endpoint::builder(Minimal),
            };
            let server = builder
                .relay_mode(RelayMode::Disabled)
                .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
                .expect("valid bind address")
                .alpns(vec![ALPN.to_vec()])
                .bind()
                .await
                .expect("test server binds");
            let listener = server.clone();
            let task = fedimint_core::runtime::spawn("test iroh accept loop", async move {
                while let Some(incoming) = listener.accept().await {
                    if let Ok(connection) = incoming.await {
                        fedimint_core::runtime::spawn("test iroh connection", async move {
                            connection.closed().await
                        });
                    }
                }
            });
            (server, task)
        };
        let (ml_kem_only, ml_kem_task) = server(Some(CryptoProvider {
            kx_groups: vec![kx_group::X25519MLKEM768],
            ..fedimint_core::rustls::crypto_provider()
        }))
        .await;
        let (classical, classical_task) = server(None).await;

        let connector = IrohConnector::new_no_overrides(
            None,
            false,
            true,
            Arc::new(tokio::sync::watch::channel(0).0),
        )
        .await
        .expect("client endpoints bind");
        for server in [&ml_kem_only, &classical] {
            let connection = tokio::time::timeout(
                Duration::from_secs(10),
                connector.next.connect(server.addr(), ALPN),
            )
            .await;
            assert!(
                matches!(connection, Ok(Ok(_))),
                "{:?}",
                connection.map(|result| result.map(|_| ()))
            );
        }

        connector.next.close().await;
        for server in [ml_kem_only, classical] {
            server.close().await;
        }
        ml_kem_task.await.expect("server task ends");
        classical_task.await.expect("server task ends");
    }
}
