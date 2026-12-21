pub mod error;
pub mod http;
pub mod iroh;
pub mod metrics;
#[cfg(all(feature = "tor", not(target_family = "wasm")))]
pub mod tor;
pub mod ws;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{self, Debug};
use std::net::SocketAddr;
use std::pin::Pin;
use std::str::FromStr as _;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use async_trait::async_trait;
use fedimint_core::envs::{
    FM_WS_API_CONNECT_OVERRIDES_ENV, is_running_in_test_env, parse_kv_list_from_env,
};
use fedimint_core::module::{ApiMethod, ApiRequestErased};
use fedimint_core::util::backoff_util::{FibonacciBackoff, custom_backoff};
use fedimint_core::util::{FmtCompact, FmtCompactAnyhow, SafeUrl};
use fedimint_core::{apply, async_trait_maybe_send};
use fedimint_logging::{LOG_CLIENT_NET_API, LOG_NET};
use fedimint_metrics::HistogramExt as _;
use reqwest::Method;
use serde_json::Value;
use tokio::sync::{OnceCell, SetOnce, broadcast, watch};
use tracing::trace;

use crate::error::ServerError;
use crate::metrics::{CONNECTION_ATTEMPTS_TOTAL, CONNECTION_DURATION_SECONDS};
use crate::ws::WebsocketConnector;

const IROH_NEXT_PATH: &str = "/v1";
const IROH_NEXT_FALLBACK_QUERY: &str = "fallback";

const LEGACY_API_REDIRECTS: &[(&str, &str)] = &[
    (
        "wss://fedimintd.fedimint.freedommint.xyz/",
        "wss://fedimintd.fedimint.tigerboat21.com/",
    ),
    ("wss://api.bitcoinprinciples.xyz/", "wss://api.d6o.org/"),
    (
        "wss://outlying-mouse-4ex5u4hthfuo44e6z7gb.wnext.app/ws/",
        "wss://api.m0na.org/",
    ),
    (
        "wss://third-alligator-vrj3e2jue57qllu7ktje.wnext.app/ws/",
        "wss://api.boc0.net/",
    ),
    (
        "wss://blank-orc-e6o4bhwtlrasdrmfpend.wnext.app/ws/",
        "wss://api.og0n.io/",
    ),
    (
        "wss://dependable-distribution-rc47wuqts5mdhq35v7x6.wnext.app/ws/",
        "wss://api.dac0.com/",
    ),
];

fn legacy_api_redirects() -> BTreeMap<SafeUrl, SafeUrl> {
    LEGACY_API_REDIRECTS
        .iter()
        .map(|(original, replacement)| {
            (
                SafeUrl::parse(original).expect("hardcoded legacy API URL is valid"),
                SafeUrl::parse(replacement).expect("hardcoded replacement API URL is valid"),
            )
        })
        .collect()
}

/// Parse an advertised Iroh 1.0 endpoint ID into its API URL.
///
/// The `/v1` path is an internal transport-selection marker. It prevents the
/// connector from attempting Iroh 0.35 against an Iroh 1.0-only identity,
/// avoiding both an inappropriate connection attempt and its overhead.
pub fn iroh_next_endpoint_url(endpoint: &str) -> anyhow::Result<SafeUrl> {
    let endpoint_id =
        iroh_next::EndpointId::from_str(endpoint).context("Invalid Iroh 1.0 endpoint ID")?;
    SafeUrl::parse(&format!("iroh://{endpoint_id}{IROH_NEXT_PATH}"))
        .context("Invalid Iroh 1.0 endpoint URL")
}

/// Parse an advertised Iroh 1.0 endpoint ID into its API URL, keeping the
/// guardian's Iroh 0.35 identity from `fallback` as a second route.
///
/// The connector dials the Iroh 1.0 endpoint first and also dials the Iroh
/// 0.35 identity if the first has not connected within
/// [`IROH_NEXT_FALLBACK_DELAY`]. The 0.35 identity is carried in the
/// `fallback` query parameter, so the URL stays the single value that
/// guardian selection, connection pools and overrides already pass around.
///
/// `fallback` is only used when it is a plain `iroh://<node-id>` URL; any
/// other URL gives the same result as [`iroh_next_endpoint_url`].
pub fn iroh_next_endpoint_url_with_fallback(
    endpoint: &str,
    fallback: &SafeUrl,
) -> anyhow::Result<SafeUrl> {
    let url = iroh_next_endpoint_url(endpoint)?;
    let Some(fallback_id) = iroh_stable_node_id(fallback) else {
        return Ok(url);
    };
    let mut url = url.to_unsafe();
    url.query_pairs_mut()
        .append_pair(IROH_NEXT_FALLBACK_QUERY, &fallback_id.to_string());
    Ok(url.into())
}

/// `url` without the Iroh fallback query of
/// [`iroh_next_endpoint_url_with_fallback`].
///
/// The connector dials the fallback in an `iroh://` URL's query, but URL
/// encoding drops the query, so a federation id or any other encoding-based
/// commitment does not cover it. Pass every Iroh URL taken from an
/// unauthenticated source, such as the config one invite peer sends, through
/// this before dialing it.
pub fn without_iroh_fallback(url: &SafeUrl) -> SafeUrl {
    if url.scheme() != "iroh" || url.clone().to_unsafe().query().is_none() {
        return url.clone();
    }
    let mut url = url.clone().to_unsafe();
    url.set_query(None);
    url.into()
}

/// The Iroh 0.35 node id of a plain `iroh://<node-id>` URL.
fn iroh_stable_node_id(url: &SafeUrl) -> Option<iroh_next::EndpointId> {
    if url.scheme() != "iroh" || !matches!(is_iroh_next_endpoint_url(url), Ok(false)) {
        return None;
    }
    iroh_next::EndpointId::from_str(url.host_str()?).ok()
}

/// The Iroh 0.35 node id carried by an advertised Iroh 1.0 URL built by
/// [`iroh_next_endpoint_url_with_fallback`], if any.
fn iroh_next_fallback_node_id(url: &SafeUrl) -> anyhow::Result<Option<iroh_next::EndpointId>> {
    let mut fallback = None;
    for (key, value) in url.clone().to_unsafe().query_pairs() {
        if key != IROH_NEXT_FALLBACK_QUERY {
            bail!("Unsupported Iroh API URL query parameter: {key}");
        }
        if fallback.is_some() {
            bail!("Duplicate Iroh fallback node id");
        }
        fallback =
            Some(iroh_next::EndpointId::from_str(&value).context("Invalid Iroh fallback node id")?);
    }
    Ok(fallback)
}

/// How long the connector waits for an advertised Iroh 1.0 endpoint before it
/// also dials the guardian's Iroh 0.35 identity.
pub const IROH_NEXT_FALLBACK_DELAY: Duration = Duration::from_secs(5);

/// Which Iroh stack(s) a guardian API URL is dialed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IrohRoute {
    /// Plain `iroh://<node-id>`: dialed over both stacks at once, since a
    /// guardian may serve either under its plain API identity.
    Stable(iroh_next::EndpointId),
    /// `iroh://<endpoint-id>/v1[?fallback=<node-id>]`: an advertised Iroh 1.0
    /// endpoint, with the guardian's 0.35 identity as fallback if known.
    Next {
        endpoint: iroh_next::EndpointId,
        fallback: Option<iroh_next::EndpointId>,
    },
}

impl IrohRoute {
    fn from_url(url: &SafeUrl) -> anyhow::Result<Self> {
        if url.scheme() != "iroh" {
            bail!(
                "Unsupported scheme: {}, passed to iroh endpoint handler",
                url.scheme()
            );
        }
        let id = iroh_next::EndpointId::from_str(
            url.host_str().context("Missing host string in Iroh URL")?,
        )
        .context("Failed to parse node id")?;
        if is_iroh_next_endpoint_url(url)? {
            Ok(Self::Next {
                endpoint: id,
                fallback: iroh_next_fallback_node_id(url)?,
            })
        } else {
            Ok(Self::Stable(id))
        }
    }

    /// The Iroh 0.35 identity this route can dial, if any.
    fn stable_id(self) -> Option<iroh_next::EndpointId> {
        match self {
            Self::Stable(id) => Some(id),
            Self::Next { fallback, .. } => fallback,
        }
    }
}

fn is_iroh_next_endpoint_url(url: &SafeUrl) -> anyhow::Result<bool> {
    match url.path() {
        "" | "/" => Ok(false),
        IROH_NEXT_PATH => Ok(true),
        path => bail!("Unsupported Iroh API URL path: {path}"),
    }
}

fn preserve_iroh_next_marker(original: &SafeUrl, replacement: &SafeUrl) -> SafeUrl {
    // An Iroh-to-Iroh override changes the destination, not the selected wire
    // version. Cross-protocol overrides deliberately replace the whole route.
    if original.scheme() == "iroh"
        && original.path() == IROH_NEXT_PATH
        && replacement.scheme() == "iroh"
    {
        let mut replacement = replacement.clone().to_unsafe();
        replacement.set_path(IROH_NEXT_PATH);
        replacement.into()
    } else {
        replacement.clone()
    }
}

pub type ServerResult<T> = Result<T, ServerError>;

/// Type for connector initialization functions
type ConnectorInitFn = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = anyhow::Result<DynConnector>> + Send>> + Send + Sync,
>;

/// Builder for [`ConnectorRegistry`]
///
/// See [`ConnectorRegistry::build_from_client_env`] and similar
/// to create.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // Shut up, Clippy
pub struct ConnectorRegistryBuilder {
    /// List of overrides to use when attempting to connect to given url
    ///
    /// This is useful for testing, or forcing non-default network
    /// connectivity.
    connection_overrides: BTreeMap<SafeUrl, SafeUrl>,

    /// Enable Iroh endpoints at all?
    iroh_enable: bool,
    /// Override the Iroh DNS server to use
    iroh_dns: Option<SafeUrl>,
    /// Enable Pkarr DHT discovery
    iroh_pkarr_dht: bool,
    /// Enable compatible iroh-next endpoint preference from guardian metadata
    iroh_next: bool,
    /// Allow direct IP connections, not only relayed ones, on iroh 1.x
    iroh_p2p: bool,

    /// Enable Websocket API handling at all?
    ws_enable: bool,
    ws_force_tor: bool,

    // Enable HTTP
    http_enable: bool,
}

impl ConnectorRegistryBuilder {
    #[allow(clippy::unused_async)] // Leave room for async in the future
    pub async fn bind(self) -> anyhow::Result<ConnectorRegistry> {
        let iroh_next = self.iroh_next && self.iroh_enable;

        // Create initialization functions for each connector type
        let mut connectors_lazy: BTreeMap<String, (ConnectorInitFn, OnceCell<DynConnector>)> =
            BTreeMap::new();

        // Eagerly created so consumers can subscribe before the Iroh
        // connector is lazily initialized. Only Iroh bumps it today
        // (on transport-level path changes like relay → direct).
        let path_change = Arc::new(watch::channel(0u64).0);

        // WS connector init function
        let builder_ws = self.clone();
        let ws_connector_init = Arc::new(move || {
            let builder = builder_ws.clone();
            Box::pin(async move { builder.build_ws_connector().await })
                as Pin<Box<dyn Future<Output = anyhow::Result<DynConnector>> + Send>>
        });
        connectors_lazy.insert("ws".into(), (ws_connector_init.clone(), OnceCell::new()));
        connectors_lazy.insert("wss".into(), (ws_connector_init.clone(), OnceCell::new()));

        // Iroh connector init function
        let builder_iroh = self.clone();
        let path_change_iroh = path_change.clone();
        connectors_lazy.insert(
            "iroh".into(),
            (
                Arc::new(move || {
                    let builder = builder_iroh.clone();
                    let path_change = path_change_iroh.clone();
                    Box::pin(async move { builder.build_iroh_connector(path_change).await })
                        as Pin<Box<dyn Future<Output = anyhow::Result<DynConnector>> + Send>>
                }),
                OnceCell::new(),
            ),
        );

        let builder_http = self.clone();
        let http_connector_init = Arc::new(move || {
            let builder = builder_http.clone();
            Box::pin(async move { builder.build_http_connector() })
                as Pin<Box<dyn Future<Output = anyhow::Result<DynConnector>> + Send>>
        });

        connectors_lazy.insert(
            "http".into(),
            (http_connector_init.clone(), OnceCell::new()),
        );
        connectors_lazy.insert(
            "https".into(),
            (http_connector_init.clone(), OnceCell::new()),
        );

        Ok(ConnectorRegistry {
            inner: ConnectorRegistryInner {
                connectors_lazy,
                guardian_pools: Mutex::new(HashMap::new()),
                connection_overrides: self.connection_overrides,
                initialized: SetOnce::new(),
                path_change,
                iroh_next,
            }
            .into(),
        })
    }

    pub async fn build_iroh_connector(
        &self,
        path_change: Arc<watch::Sender<u64>>,
    ) -> anyhow::Result<DynConnector> {
        if !self.iroh_enable {
            bail!("Iroh connector not enabled");
        }
        Ok(Arc::new(
            iroh::IrohConnector::new(
                self.iroh_dns.clone(),
                self.iroh_pkarr_dht,
                self.iroh_p2p,
                path_change,
            )
            .await?,
        ) as DynConnector)
    }

    pub async fn build_ws_connector(&self) -> anyhow::Result<DynConnector> {
        if !self.ws_enable {
            bail!("Websocket connector not enabled");
        }

        match self.ws_force_tor {
            #[cfg(all(feature = "tor", not(target_family = "wasm")))]
            true => {
                use crate::tor::TorConnector;

                Ok(Arc::new(TorConnector::bootstrap().await?) as DynConnector)
            }

            false => Ok(Arc::new(WebsocketConnector::new()) as DynConnector),
            #[allow(unreachable_patterns)]
            _ => bail!("Tor requested, but not support not compiled in"),
        }
    }

    pub fn build_http_connector(&self) -> anyhow::Result<DynConnector> {
        if !self.http_enable {
            bail!("Http connector not enabled");
        }

        Ok(Arc::new(crate::http::HttpConnector::default()) as DynConnector)
    }

    pub fn iroh_pkarr_dht(self, enable: bool) -> Self {
        Self {
            iroh_pkarr_dht: enable,
            ..self
        }
    }

    /// Enable use of compatible iroh-next endpoints advertised in guardian
    /// metadata.
    pub fn iroh_next(self, enable: bool) -> Self {
        Self {
            iroh_next: enable,
            ..self
        }
    }

    /// Allow Iroh to reach guardians directly over IP, not only through
    /// relays.
    ///
    /// When disabled, the iroh 1.x endpoint sends only through relays:
    /// guardians never learn the client's IP address, and the client never
    /// probes the direct candidates guardians advertise, which on iOS can
    /// include addresses on the user's own network and raise the Local
    /// Network prompt. Connection overrides that carry a direct address
    /// then stop working. The iroh 0.35 endpoint has no runtime switch;
    /// build iroh with its `no_holepunch` feature for the same effect
    /// there.
    pub fn iroh_p2p(self, enable: bool) -> Self {
        Self {
            iroh_p2p: enable,
            ..self
        }
    }

    pub fn ws_force_tor(self, enable: bool) -> Self {
        Self {
            ws_force_tor: enable,
            ..self
        }
    }

    pub fn http(self, enable: bool) -> Self {
        Self {
            http_enable: enable,
            ..self
        }
    }

    pub fn set_iroh_dns(self, url: SafeUrl) -> Self {
        Self {
            iroh_dns: Some(url),
            ..self
        }
    }

    /// Apply overrides from env variables
    pub fn with_env_var_overrides(mut self) -> anyhow::Result<Self> {
        // TODO: read rest of the env
        for (k, v) in parse_kv_list_from_env::<_, SafeUrl>(FM_WS_API_CONNECT_OVERRIDES_ENV)? {
            self = self.with_connection_override(k, v);
        }

        // Disable iroh-next endpoint preference in test/devimint environments
        // where iroh-next server endpoints are not running.
        if is_running_in_test_env() {
            self.iroh_next = false;
        }

        Ok(Self { ..self })
    }

    pub fn with_connection_override(
        mut self,
        original_url: SafeUrl,
        replacement_url: SafeUrl,
    ) -> Self {
        self.connection_overrides
            .insert(original_url, replacement_url);
        self
    }
}

/// Actual data shared between copies of [`ConnectorRegistry`] handle
struct ConnectorRegistryInner {
    /// Pools are scoped to the exact transport authentication context. Weak
    /// references avoid a cycle: each pool retains its connector registry.
    #[allow(clippy::type_complexity)]
    guardian_pools: Mutex<HashMap<Option<String>, Weak<ConnectionPool<dyn IGuardianConnection>>>>,
    /// Lazily initialized [`Connector`]s per protocol supported
    connectors_lazy: BTreeMap<String, (ConnectorInitFn, OnceCell<DynConnector>)>,
    /// Connection URL overrides for testing/custom routing
    connection_overrides: BTreeMap<SafeUrl, SafeUrl>,
    /// Set on first connection attempt
    ///
    /// This is used for functionality that wants to avoid making
    /// network connections if nothing else did network request.
    initialized: tokio::sync::SetOnce<()>,
    /// Ticks whenever a connector observes a transport-level path change
    /// (e.g. iroh relay → direct). Only Iroh bumps this today.
    path_change: Arc<watch::Sender<u64>>,
    /// Whether compatible iroh-next endpoints advertised in guardian metadata
    /// are used.
    iroh_next: bool,
}

/// A set of available connectivity protocols a client can use to make
/// network API requests (typically to federation).
///
/// Maps from connection URL schema to [`Connector`] to use to connect to it.
///
/// See [`ConnectorRegistry::build_from_client_env`] and similar
/// to create.
///
/// [`ConnectorRegistry::connect_guardian`] is the main entry point for making
/// mixed-networking stack connection.
///
/// Responsibilities:
#[derive(Clone)]
pub struct ConnectorRegistry {
    inner: Arc<ConnectorRegistryInner>,
}

impl fmt::Debug for ConnectorRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorRegistry")
            .field("connectors_lazy", &self.inner.connectors_lazy.len())
            .field("connection_overrides", &self.inner.connection_overrides)
            .field("iroh_next", &self.inner.iroh_next)
            .finish()
    }
}

impl ConnectorRegistry {
    /// Share guardian connections between API views with the same
    /// authentication context. The pool keys connections by full URL;
    /// callers must use it only with this `api_secret`. Separate registries
    /// never share pools.
    pub fn guardian_connection_pool(
        &self,
        api_secret: Option<&str>,
    ) -> Arc<ConnectionPool<dyn IGuardianConnection>> {
        let mut pools = self
            .inner
            .guardian_pools
            .lock()
            .expect("Guardian pool cache mutex is not poisoned");
        pools.retain(|_, pool| pool.strong_count() > 0);
        let key = api_secret.map(str::to_owned);
        if let Some(pool) = pools.get(&key).and_then(Weak::upgrade) {
            return pool;
        }
        let pool = Arc::new(ConnectionPool::new(self.clone()));
        pools.insert(key, Arc::downgrade(&pool));
        pool
    }

    /// Whether compatible iroh-next endpoints advertised in guardian metadata
    /// are used.
    pub fn iroh_next_enabled(&self) -> bool {
        self.inner.iroh_next
    }

    /// Create a builder with recommended defaults intended for client-side
    /// usage
    ///
    /// In particular mobile devices are considered.
    pub fn build_from_client_defaults() -> ConnectorRegistryBuilder {
        ConnectorRegistryBuilder {
            iroh_enable: true,
            iroh_dns: None,
            iroh_pkarr_dht: false,
            iroh_next: false,
            iroh_p2p: true,
            ws_enable: true,
            ws_force_tor: false,
            http_enable: true,

            connection_overrides: legacy_api_redirects(),
        }
    }

    /// Create a builder with recommended defaults intended for the server-side
    /// usage
    pub fn build_from_server_defaults() -> ConnectorRegistryBuilder {
        ConnectorRegistryBuilder {
            iroh_enable: true,
            iroh_dns: None,
            iroh_pkarr_dht: false,
            iroh_next: false,
            iroh_p2p: true,
            ws_enable: true,
            ws_force_tor: false,
            http_enable: false,

            connection_overrides: legacy_api_redirects(),
        }
    }

    /// Create a builder with recommended defaults intended for testing
    /// usage
    pub fn build_from_testing_defaults() -> ConnectorRegistryBuilder {
        ConnectorRegistryBuilder {
            iroh_enable: true,
            iroh_dns: None,
            iroh_pkarr_dht: false,
            iroh_next: false,
            iroh_p2p: true,
            ws_enable: true,
            ws_force_tor: false,
            http_enable: true,

            connection_overrides: BTreeMap::default(),
        }
    }

    /// Like [`Self::build_from_client_defaults`] build will apply
    /// environment-provided overrides.
    pub fn build_from_client_env() -> anyhow::Result<ConnectorRegistryBuilder> {
        let builder = Self::build_from_client_defaults().with_env_var_overrides()?;
        Ok(builder)
    }

    /// Like [`Self::build_from_server_defaults`] build will apply
    /// environment-provided overrides.
    pub fn build_from_server_env() -> anyhow::Result<ConnectorRegistryBuilder> {
        let builder = Self::build_from_server_defaults().with_env_var_overrides()?;
        Ok(builder)
    }

    /// Like [`Self::build_from_testing_defaults`] build will apply
    /// environment-provided overrides.
    pub fn build_from_testing_env() -> anyhow::Result<ConnectorRegistryBuilder> {
        let builder = Self::build_from_testing_defaults().with_env_var_overrides()?;
        Ok(builder)
    }

    /// Wait until some connections have been made
    pub async fn wait_for_initialized_connections(&self) {
        self.inner.initialized.wait().await;
    }

    /// The connectivity override for a guardian `url`, if one is configured.
    ///
    /// Overrides are keyed by the URL without the internal Iroh fallback
    /// query, and an Iroh-to-Iroh override keeps the `/v1` marker but not the
    /// fallback, which would dial the guardian the override replaces.
    fn guardian_override(&self, url: &SafeUrl) -> Option<SafeUrl> {
        self.inner
            .connection_overrides
            .get(&without_iroh_fallback(url))
            .map(|replacement| preserve_iroh_next_marker(url, replacement))
    }

    /// Connect to a given `url` using matching [`Connector`]
    ///
    /// This is the main function consumed by the downstream use for making
    /// connection.
    pub async fn connect_guardian(
        &self,
        url: &SafeUrl,
        api_secret: Option<&str>,
    ) -> ServerResult<DynGuaridianConnection> {
        trace!(
            target: LOG_NET,
            %url,
            "Connection requested to guardian"
        );
        let _ = self.inner.initialized.set(());

        let replacement = self.guardian_override(url);
        let url = match replacement.as_ref() {
            Some(replacement) => {
                trace!(
                    target: LOG_NET,
                    original_url = %url,
                    replacement_url = %replacement,
                    "Using a connectivity override for connection"
                );

                replacement
            }
            None => url,
        };

        let scheme = url.scheme().to_string();

        let Some(connector_lazy) = self.inner.connectors_lazy.get(&scheme) else {
            return Err(ServerError::InvalidEndpoint(anyhow!(
                "Unsupported scheme: {}; missing endpoint handler",
                url.scheme()
            )));
        };

        // Clone the init function to use in the async block
        let init_fn = connector_lazy.0.clone();

        let timer = CONNECTION_DURATION_SECONDS
            .with_label_values(&[&scheme])
            .start_timer_ext();

        let result = connector_lazy
            .1
            .get_or_try_init(|| async move { init_fn().await })
            .await
            .map_err(|e| {
                ServerError::Transport(anyhow!(
                    "Connector failed to initialize: {}",
                    e.fmt_compact_anyhow()
                ))
            })?
            .connect_guardian(url, api_secret)
            .await;

        timer.observe_duration();

        let result_label = if result.is_ok() { "success" } else { "error" }.to_string();
        CONNECTION_ATTEMPTS_TOTAL
            .with_label_values(&[&scheme, &result_label])
            .inc();

        let conn = result.inspect_err(|err| {
            trace!(
                target: LOG_NET,
                %url,
                err = %err.fmt_compact(),
                "Connection failed"
            );
        })?;

        trace!(
            target: LOG_NET,
            %url,
            "Connection returned"
        );
        Ok(conn)
    }

    /// Connect to a given `url` using matching [`Connector`] to a gateway
    ///
    /// This is the main function consumed by the downstream use for making
    /// connection.
    pub async fn connect_gateway(&self, url: &SafeUrl) -> anyhow::Result<DynGatewayConnection> {
        trace!(
            target: LOG_NET,
            %url,
            "Connection requested to gateway"
        );
        let _ = self.inner.initialized.set(());

        let url = match self.inner.connection_overrides.get(url) {
            Some(replacement) => {
                trace!(
                    target: LOG_NET,
                    original_url = %url,
                    replacement_url = %replacement,
                    "Using a connectivity override for connection"
                );

                replacement
            }
            None => url,
        };

        let scheme = url.scheme().to_string();

        let Some(connector_lazy) = self.inner.connectors_lazy.get(&scheme) else {
            return Err(anyhow!(
                "Unsupported scheme: {}; missing endpoint handler",
                url.scheme()
            ));
        };

        // Clone the init function to use in the async block
        let init_fn = connector_lazy.0.clone();

        let timer = CONNECTION_DURATION_SECONDS
            .with_label_values(&[&scheme])
            .start_timer_ext();

        let result = connector_lazy
            .1
            .get_or_try_init(|| async move { init_fn().await })
            .await
            .map_err(|e| {
                ServerError::Transport(anyhow!(
                    "Connector failed to initialize: {}",
                    e.fmt_compact_anyhow()
                ))
            })?
            .connect_gateway(url)
            .await;

        timer.observe_duration();

        let result_label = if result.is_ok() { "success" } else { "error" }.to_string();
        CONNECTION_ATTEMPTS_TOTAL
            .with_label_values(&[&scheme, &result_label])
            .inc();

        result
    }

    /// Report how a connection to `url` is currently reaching its peer.
    ///
    /// Returns [`Connectivity::Unknown`] if no connector for the url's scheme
    /// is registered, or if the matching connector has not been initialized
    /// yet (i.e. no connection attempt has been made).
    pub fn connectivity(&self, url: &SafeUrl) -> Connectivity {
        let replacement = self.guardian_override(url);
        let url = replacement.as_ref().unwrap_or(url);

        let Some((_, connector_cell)) = self.inner.connectors_lazy.get(url.scheme()) else {
            return Connectivity::Unknown;
        };

        match connector_cell.get() {
            Some(connector) => connector.connectivity(url),
            None => Connectivity::Unknown,
        }
    }

    /// Return iroh-specific peer details if `url` is handled by the iroh
    /// connector.
    pub async fn iroh_peer_info(
        &self,
        url: &SafeUrl,
        path_timeout: Duration,
    ) -> ServerResult<Option<IrohPeerInfo>> {
        let replacement = self.guardian_override(url);
        let url = replacement.as_ref().unwrap_or(url);

        let Some((init_fn, connector_cell)) = self.inner.connectors_lazy.get(url.scheme()) else {
            return Ok(None);
        };

        let init_fn = init_fn.clone();
        connector_cell
            .get_or_try_init(|| async move { init_fn().await })
            .await
            .map_err(|e| {
                ServerError::Transport(anyhow!(
                    "Connector failed to initialize: {}",
                    e.fmt_compact_anyhow()
                ))
            })?
            .iroh_peer_info(url, path_timeout)
            .await
    }

    /// Subscribe to transport-level connectivity changes across all
    /// connectors managed by this registry.
    ///
    /// The receiver ticks whenever a connector observes a path change on
    /// an existing connection (for example an iroh connection upgrading
    /// from relay to direct). The carried `u64` is an opaque counter —
    /// consumers should treat each update as a "re-read connectivity"
    /// signal.
    pub fn connectivity_change_notifier(&self) -> watch::Receiver<u64> {
        self.inner.path_change.subscribe()
    }
}
pub type DynConnector = Arc<dyn Connector>;

#[async_trait]
pub trait Connector: Send + Sync + 'static + Debug {
    async fn connect_guardian(
        &self,
        url: &SafeUrl,
        api_secret: Option<&str>,
    ) -> ServerResult<DynGuaridianConnection>;

    async fn connect_gateway(&self, url: &SafeUrl) -> anyhow::Result<DynGatewayConnection>;

    /// Report how a connection to `url` is currently reaching its peer.
    fn connectivity(&self, url: &SafeUrl) -> Connectivity;

    /// Return iroh-specific peer details if this connector supports them.
    async fn iroh_peer_info(
        &self,
        _url: &SafeUrl,
        _path_timeout: Duration,
    ) -> ServerResult<Option<IrohPeerInfo>> {
        Ok(None)
    }
}

/// How a connection is currently reaching its peer.
///
/// Transports without a relay concept (WS, HTTP) are always
/// [`Connectivity::Direct`]. Tor-routed connections report
/// [`Connectivity::Tor`]. Iroh connections may be [`Connectivity::Direct`]
/// (peer-to-peer), [`Connectivity::Relay`] (routed through a relay
/// server), or [`Connectivity::Mixed`] (both paths active); for Iroh this
/// can change at runtime as hole-punching succeeds or falls back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Connectivity {
    Direct,
    Relay,
    Mixed,
    Tor,
    Unknown,
}

/// Per-peer connection state reported by the federation API.
///
/// [`PeerStatus::Connected`] carries the current [`Connectivity`] of the
/// active connection; for Iroh this reflects the path at the moment of the
/// emission and may be stale until the next pool-level change (relay→direct
/// upgrades on an existing connection are not yet streamed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerStatus {
    Disconnected,
    Connected(Connectivity),
}

/// Iroh-specific reachability details for a guardian endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrohPeerInfo {
    pub node_id: String,
    pub connectivity: Connectivity,
    pub direct_addr: Option<SocketAddr>,
    pub known_direct_addrs: Vec<SocketAddr>,
    pub relay_url: Option<String>,
}

/// Generic connection trait shared between [`IGuardianConnection`] and
/// [`IGatewayConnection`]
#[apply(async_trait_maybe_send!)]
pub trait IConnection: Debug + Send + Sync + 'static {
    fn is_connected(&self) -> bool;

    async fn await_disconnection(&self);
}

/// A connection from api client to a federation guardian (type erased)
pub type DynGuaridianConnection = Arc<dyn IGuardianConnection>;

/// A connection from api client to a federation guardian
#[async_trait]
pub trait IGuardianConnection: IConnection + Debug + Send + Sync + 'static {
    async fn request(&self, method: ApiMethod, request: ApiRequestErased) -> ServerResult<Value>;

    fn into_dyn(self) -> DynGuaridianConnection
    where
        Self: Sized,
    {
        Arc::new(self)
    }
}

/// A connection from api client to a gateway (type erased)
pub type DynGatewayConnection = Arc<dyn IGatewayConnection>;

/// A connection from a client to a gateway
#[apply(async_trait_maybe_send!)]
pub trait IGatewayConnection: IConnection + Debug + Send + Sync + 'static {
    async fn request(
        &self,
        password: Option<String>,
        method: Method,
        route: &str,
        payload: Option<Value>,
    ) -> ServerResult<Value>;

    fn into_dyn(self) -> DynGatewayConnection
    where
        Self: Sized,
    {
        Arc::new(self)
    }
}

#[derive(Debug)]
pub struct ConnectionPool<T: IConnection + ?Sized> {
    /// Available connectors which we can make connections
    connectors: ConnectorRegistry,

    active_connections: watch::Sender<BTreeSet<SafeUrl>>,

    /// Connection pool
    ///
    /// Every entry in this map will be created on demand and correspond to a
    /// single outgoing connection to a certain URL that is in the process
    /// of being established, or we already established.
    #[allow(clippy::type_complexity)]
    connections: Arc<std::sync::Mutex<HashMap<SafeUrl, Arc<ConnectionState<T>>>>>,
}

impl<T: IConnection + ?Sized> Clone for ConnectionPool<T> {
    fn clone(&self) -> Self {
        Self {
            connectors: self.connectors.clone(),
            connections: self.connections.clone(),
            active_connections: self.active_connections.clone(),
        }
    }
}

impl<T: IConnection + ?Sized> ConnectionPool<T> {
    pub fn new(connectors: ConnectorRegistry) -> Self {
        Self {
            connectors,
            connections: Arc::new(std::sync::Mutex::new(HashMap::new())),
            active_connections: watch::channel(BTreeSet::new()).0,
        }
    }

    fn get_or_init_pool_entry(&self, url: &SafeUrl) -> Arc<ConnectionState<T>> {
        let mut pool_locked = self.connections.lock().expect("locking error");
        pool_locked
            .entry(url.to_owned())
            .and_modify(|entry_arc| {
                // Check if existing connection is disconnected and reset the whole entry.
                //
                // This resets the state (like connectivity backoff), which is what we want.
                // Since the (`OnceCell`) was already initialized, it means connection was
                // successfully before, and disconnected afterwards.
                if let Some(existing_conn) = entry_arc.connection.get()
                    && !existing_conn.is_connected()
                {
                    trace!(
                        target: LOG_CLIENT_NET_API,
                        %url,
                        "Existing connection is disconnected, removing from pool"
                    );
                    self.active_connections.send_modify(|v| {
                        v.remove(url);
                    });
                    *entry_arc = Arc::new(ConnectionState::new_reconnecting());
                }
            })
            .or_insert_with(|| Arc::new(ConnectionState::new_initial()))
            .clone()
    }

    pub async fn get_or_create_connection<F, Fut>(
        &self,
        url: &SafeUrl,
        api_secret: Option<&str>,
        create_connection: F,
    ) -> ServerResult<Arc<T>>
    where
        F: Fn(SafeUrl, Option<String>, ConnectorRegistry) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = ServerResult<Arc<T>>> + Send + 'static,
    {
        let pool_entry_arc = self.get_or_init_pool_entry(url);

        let leader_tx = loop {
            let mut leader_rx = {
                let mut chan_locked = pool_entry_arc
                    .merge_connection_attempts_chan
                    .lock()
                    .expect("locking error");

                if chan_locked.is_closed() {
                    let (leader_tx, leader_rx) = broadcast::channel(1);
                    *chan_locked = leader_rx;
                    // whoever was trying to connect last time is gone
                    // we're out of this lame loop for followers
                    break leader_tx;
                }

                // lets piggyback on the existing leader
                chan_locked.resubscribe()
            };

            if let Ok(res) = leader_rx.recv().await {
                match res {
                    Ok(o) => return Ok(o),
                    Err(err) => {
                        return Err(ServerError::Connection(anyhow::format_err!("{}", err)));
                    }
                }
            }
        };

        let conn = pool_entry_arc
            .connection
            .get_or_try_init(|| async {
                let retry_delay = pool_entry_arc.pre_reconnect_delay();
                fedimint_core::runtime::sleep(retry_delay).await;
                pool_entry_arc
                    .inner
                    .lock()
                    .expect("Locking failed")
                    .retry_at = None;

                trace!(target: LOG_CLIENT_NET_API, %url, "Attempting to create a new connection");
                let res = create_connection(
                    url.clone(),
                    api_secret.map(std::string::ToString::to_string),
                    self.connectors.clone(),
                )
                .await;

                // If any other task was also waiting to connect, send them the connection
                // result.
                //
                // Note: we want to send both Ok or Err, so `res?` is used only afterwards.
                let _ = leader_tx.send(
                    res.as_ref()
                        .map(|o| o.clone())
                        .map_err(|err| err.to_string()),
                );

                let conn = res?;

                self.active_connections.send_modify(|v| {
                    v.insert(url.clone());
                });

                fedimint_core::runtime::spawn("connection disconnect watch", {
                    let conn = conn.clone();
                    let s = self.clone();
                    let url = url.clone();
                    async move {
                        // wait for this connection to disconnect
                        conn.await_disconnection().await;
                        // And afterwards, update `active_connections`.
                        //
                        // This will update the `active_connections` just like calling
                        // `get_or_create_connection` normally do, but we will
                        // not attempt to do anything with the result (i.e. try to connect).
                        s.get_or_init_pool_entry(&url);
                    }
                });

                Ok(conn)
            })
            .await?;

        trace!(target: LOG_CLIENT_NET_API, %url, "Connection ready");
        Ok(conn.clone())
    }
    /// Get receiver for changes in the active connections
    pub fn get_active_connection_receiver(&self) -> watch::Receiver<BTreeSet<SafeUrl>> {
        self.active_connections.subscribe()
    }

    pub async fn wait_for_initialized_connections(&self) {
        self.connectors.wait_for_initialized_connections().await
    }

    /// Report how a connection to `url` is currently reaching its peer.
    pub fn connectivity(&self, url: &SafeUrl) -> Connectivity {
        self.connectors.connectivity(url)
    }

    /// Subscribe to transport-level connectivity changes observed by
    /// the connectors underlying this pool.
    pub fn connectivity_change_notifier(&self) -> watch::Receiver<u64> {
        self.connectors.connectivity_change_notifier()
    }
}

/// Inner part of [`ConnectionState`] preserving state between attempts to
/// initialize [`ConnectionState::connection`]
#[derive(Debug)]
struct ConnectionStateInner {
    fresh: bool,
    backoff: FibonacciBackoff,
    retry_at: Option<fedimint_core::runtime::Instant>,
}

#[derive(Debug)]
pub struct ConnectionState<T: ?Sized> {
    /// Connection we are trying to or already established
    pub connection: tokio::sync::OnceCell<Arc<T>>,

    /// When tasks attempt to connect at the same time,
    /// this is the receiving end of the channel where
    /// the "leader" sends a result.
    merge_connection_attempts_chan:
        std::sync::Mutex<broadcast::Receiver<std::result::Result<Arc<T>, String>>>,

    /// State that technically is protected every time by
    /// the serialization of `OnceCell::get_or_try_init`, but
    /// for Rust purposes needs to be locked.
    inner: std::sync::Mutex<ConnectionStateInner>,
}

impl<T: ?Sized> ConnectionState<T> {
    /// Create a new connection state for a first time connection
    pub fn new_initial() -> Self {
        Self {
            connection: OnceCell::new(),
            inner: std::sync::Mutex::new(ConnectionStateInner {
                fresh: true,
                retry_at: None,
                backoff: custom_backoff(
                    // First time connections start quick
                    Duration::from_millis(5),
                    Duration::from_secs(30),
                    None,
                ),
            }),
            merge_connection_attempts_chan: std::sync::Mutex::new(broadcast::channel(1).1),
        }
    }

    /// Create a new connection state for a connection that already failed, and
    /// is being reset
    pub fn new_reconnecting() -> Self {
        Self {
            connection: OnceCell::new(),
            inner: std::sync::Mutex::new(ConnectionStateInner {
                // set the attempts to 1, indicating that
                fresh: false,
                retry_at: None,
                backoff: custom_backoff(
                    // Connections after a disconnect start with some minimum delay
                    Duration::from_millis(500),
                    Duration::from_secs(30),
                    None,
                ),
            }),
            merge_connection_attempts_chan: std::sync::Mutex::new(broadcast::channel(1).1),
        }
    }

    /// Return the remaining wait, preserving its deadline across cancellation.
    pub fn pre_reconnect_delay(&self) -> Duration {
        let mut backoff_locked = self.inner.lock().expect("Locking failed");
        let now = fedimint_core::runtime::Instant::now();
        if let Some(retry_at) = backoff_locked.retry_at {
            return retry_at.saturating_duration_since(now);
        }
        let fresh = backoff_locked.fresh;

        backoff_locked.fresh = false;

        let delay = if fresh {
            Duration::default()
        } else {
            backoff_locked.backoff.next().expect("Keeps retrying")
        };
        backoff_locked.retry_at = Some(now + delay);
        delay
    }
}

#[cfg(test)]
mod reconnect_tests;

#[cfg(test)]
mod pool_tests {
    use super::*;

    #[derive(Debug)]
    struct TestConnection {
        connected: watch::Sender<bool>,
    }

    #[apply(async_trait_maybe_send!)]
    impl IConnection for TestConnection {
        async fn await_disconnection(&self) {
            self.connected
                .subscribe()
                .wait_for(|connected| !connected)
                .await
                .expect("test sender remains alive");
        }

        fn is_connected(&self) -> bool {
            *self.connected.borrow()
        }
    }

    #[apply(async_trait_maybe_send!)]
    impl IGuardianConnection for TestConnection {
        async fn request(
            &self,
            _method: ApiMethod,
            _request: ApiRequestErased,
        ) -> ServerResult<Value> {
            Ok(Value::Null)
        }
    }

    #[tokio::test]
    async fn shared_pool_single_flights_and_reconnects_by_full_url() {
        let registry = ConnectorRegistry::build_from_server_defaults()
            .bind()
            .await
            .unwrap();
        let first_pool = registry.guardian_connection_pool(None);
        let second_pool = registry.guardian_connection_pool(None);
        let connections = Arc::new(Mutex::new(Vec::<Arc<TestConnection>>::new()));
        let create = {
            let connections = connections.clone();
            move |_: SafeUrl, _: Option<String>, _: ConnectorRegistry| {
                let connections = connections.clone();
                async move {
                    let conn = Arc::new(TestConnection {
                        connected: watch::channel(true).0,
                    });
                    connections.lock().unwrap().push(conn.clone());
                    tokio::task::yield_now().await;
                    Ok(conn as Arc<dyn IGuardianConnection>)
                }
            }
        };
        let url: SafeUrl = "ws://guardian.example/".parse().unwrap();
        let (first, second) = tokio::join!(
            first_pool.get_or_create_connection(&url, None, create.clone()),
            second_pool.get_or_create_connection(&url, None, create.clone()),
        );
        let first = first.unwrap();
        assert!(Arc::ptr_eq(&first, &second.unwrap()));
        assert_eq!(connections.lock().unwrap().len(), 1);

        connections.lock().unwrap()[0].connected.send_replace(false);
        let (replacement, same_replacement) = tokio::join!(
            first_pool.get_or_create_connection(&url, None, create.clone()),
            second_pool.get_or_create_connection(&url, None, create.clone()),
        );
        let replacement = replacement.unwrap();
        assert!(!Arc::ptr_eq(&first, &replacement));
        assert!(Arc::ptr_eq(&replacement, &same_replacement.unwrap()));
        assert_eq!(connections.lock().unwrap().len(), 2);

        let other_url: SafeUrl = "ws://guardian.example/v1".parse().unwrap();
        let other = second_pool
            .get_or_create_connection(&other_url, None, create)
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&replacement, &other));
        assert_eq!(connections.lock().unwrap().len(), 3);

        for conn in connections.lock().unwrap().iter() {
            conn.connected.send_replace(false);
        }
    }

    // A parked mint recovery request must not block requests to other guardians.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn unpolled_request_does_not_block_the_pool() {
        use std::future::Future as _;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::Context;

        let registry = ConnectorRegistry::build_from_server_defaults()
            .bind()
            .await
            .unwrap();
        let pool = registry.guardian_connection_pool(None);
        let create = |_: SafeUrl, _: Option<String>, _: ConnectorRegistry| async {
            Ok(Arc::new(TestConnection {
                connected: watch::channel(true).0,
            }) as Arc<dyn IGuardianConnection>)
        };
        let urls: Vec<SafeUrl> = (0..8)
            .map(|i| format!("ws://guardian{i}.example/").parse().unwrap())
            .collect();
        for url in &urls {
            pool.get_or_create_connection(url, None, create)
                .await
                .unwrap();
        }

        let stop = Arc::new(AtomicBool::new(false));
        let others: Vec<_> = urls[1..]
            .iter()
            .map(|url| {
                let pool = pool.clone();
                let url = url.clone();
                let stop = stop.clone();
                fedimint_core::runtime::spawn("test pool user", async move {
                    while !stop.load(Ordering::Relaxed) {
                        pool.get_or_create_connection(&url, None, create)
                            .await
                            .unwrap();
                    }
                })
            })
            .collect();

        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut unpolled = Vec::new();
        let started = fedimint_core::time::now();
        while unpolled.is_empty()
            && fedimint_core::time::now()
                .duration_since(started)
                .unwrap_or_default()
                < Duration::from_secs(2)
        {
            let mut request = Box::pin(pool.get_or_create_connection(&urls[0], None, create));
            if request.as_mut().poll(&mut cx).is_pending() {
                unpolled.push(request);
            }
        }

        stop.store(true, Ordering::Relaxed);
        for other in others {
            tokio::time::timeout(Duration::from_secs(5), other)
                .await
                .expect("requests to other guardians finish")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn guardian_pool_cache_is_weak_and_does_not_expose_secrets() {
        let registry = ConnectorRegistry::build_from_server_defaults()
            .bind()
            .await
            .unwrap();
        let pool = registry.guardian_connection_pool(Some("private-test-secret"));
        let weak_pool = Arc::downgrade(&pool);
        assert!(!format!("{registry:?} {pool:?}").contains("private-test-secret"));
        drop(pool);
        assert!(weak_pool.upgrade().is_none());

        let replacement = registry.guardian_connection_pool(None);
        assert_eq!(registry.inner.guardian_pools.lock().unwrap().len(), 1);
        let weak_registry = Arc::downgrade(&registry.inner);
        drop(replacement);
        drop(registry);
        assert!(weak_registry.upgrade().is_none());
    }

    #[tokio::test]
    async fn client_and_server_defaults_redirect_legacy_apis() {
        let client = ConnectorRegistry::build_from_client_defaults()
            .bind()
            .await
            .expect("client connector defaults bind");
        let server = ConnectorRegistry::build_from_server_defaults()
            .bind()
            .await
            .expect("server connector defaults bind");

        let expected = [
            (
                "wss://fedimintd.fedimint.freedommint.xyz/",
                "wss://fedimintd.fedimint.tigerboat21.com/",
            ),
            ("wss://api.bitcoinprinciples.xyz/", "wss://api.d6o.org/"),
            (
                "wss://outlying-mouse-4ex5u4hthfuo44e6z7gb.wnext.app/ws/",
                "wss://api.m0na.org/",
            ),
            (
                "wss://third-alligator-vrj3e2jue57qllu7ktje.wnext.app/ws/",
                "wss://api.boc0.net/",
            ),
            (
                "wss://blank-orc-e6o4bhwtlrasdrmfpend.wnext.app/ws/",
                "wss://api.og0n.io/",
            ),
            (
                "wss://dependable-distribution-rc47wuqts5mdhq35v7x6.wnext.app/ws/",
                "wss://api.dac0.com/",
            ),
        ];

        for (original, replacement) in expected {
            let original = SafeUrl::parse(original).expect("test URL is valid");
            let replacement = SafeUrl::parse(replacement).expect("test URL is valid");

            assert_eq!(
                client.inner.connection_overrides.get(&original),
                Some(&replacement)
            );
            assert_eq!(
                server.inner.connection_overrides.get(&original),
                Some(&replacement)
            );
        }

        let unrelated = SafeUrl::parse("wss://unrelated.example/").expect("test URL is valid");
        assert!(!client.inner.connection_overrides.contains_key(&unrelated));
        assert!(!server.inner.connection_overrides.contains_key(&unrelated));
    }

    #[tokio::test]
    async fn explicit_override_wins_over_legacy_api_redirect() {
        let original = SafeUrl::parse("wss://fedimintd.fedimint.freedommint.xyz/")
            .expect("hardcoded legacy API URL is valid");
        let explicit =
            SafeUrl::parse("wss://explicit.example/").expect("explicit override URL is valid");
        let registry = ConnectorRegistry::build_from_client_defaults()
            .with_connection_override(original.clone(), explicit.clone())
            .bind()
            .await
            .expect("connector defaults bind");

        assert_eq!(
            registry.inner.connection_overrides.get(&original),
            Some(&explicit)
        );
    }

    /// An override for an advertised Iroh 1.0 URL still applies once the URL
    /// carries the internal fallback, keeps the `/v1` marker, and drops the
    /// fallback.
    #[tokio::test]
    async fn override_matches_advertised_url_with_fallback() {
        let next_id = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
        let stable: SafeUrl =
            "iroh://d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
                .parse()
                .unwrap();
        let advertised = iroh_next_endpoint_url(next_id).unwrap();
        let with_fallback = iroh_next_endpoint_url_with_fallback(next_id, &stable).unwrap();
        assert_ne!(
            advertised.clone().to_unsafe(),
            with_fallback.clone().to_unsafe()
        );

        let target: SafeUrl =
            "iroh://0f2fe4bea7e5e5a5cd60d9a8e7cfbd9c35f4f1b0f4d4c0a1db6b4c8d8e0a5b4c"
                .parse()
                .unwrap();
        let ws_target: SafeUrl = "ws://override.example/".parse().unwrap();
        for (replacement, expected) in [
            (target.clone(), {
                let mut expected = target.clone().to_unsafe();
                expected.set_path("/v1");
                expected
            }),
            (ws_target.clone(), ws_target.clone().to_unsafe()),
        ] {
            let registry = ConnectorRegistry::build_from_client_defaults()
                .with_connection_override(advertised.clone(), replacement)
                .bind()
                .await
                .unwrap();
            for url in [&advertised, &with_fallback] {
                assert_eq!(
                    registry.guardian_override(url).map(SafeUrl::to_unsafe),
                    Some(expected.clone()),
                    "{}",
                    url.clone().to_unsafe()
                );
            }
        }
    }

    #[test]
    fn connector_builder_equality_includes_routing_overrides() {
        let defaults = ConnectorRegistry::build_from_server_defaults();
        assert_eq!(defaults, defaults.clone());
        let overridden = defaults.clone().with_connection_override(
            "ws://guardian.example/".parse().unwrap(),
            "ws://override.example/".parse().unwrap(),
        );
        assert_ne!(defaults, overridden);
    }
}
