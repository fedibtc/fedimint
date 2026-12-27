pub mod error;
pub mod http;
pub mod iroh;
#[cfg(not(all(target_family = "wasm", not(target_os = "wasi"))))]
pub mod iroh_metrics;
pub mod metrics;
#[cfg(all(
    feature = "tor",
    not(all(target_family = "wasm", not(target_os = "wasi")))
))]
pub mod tor;
pub mod ws;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{self, Debug};
use std::net::SocketAddr;
use std::pin::Pin;
use std::str::FromStr as _;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use fedimint_core::envs::{
    FM_WS_API_CONNECT_OVERRIDES_ENV, is_running_in_test_env, parse_kv_list_from_env,
};
use fedimint_core::module::{ApiMethod, ApiRequestErased};
use fedimint_core::util::backoff_util::{FibonacciBackoff, custom_backoff};
use fedimint_core::util::{FmtCompact, SafeUrl};
use fedimint_core::{apply, async_trait_maybe_send};
use fedimint_logging::{LOG_CLIENT_NET_API, LOG_NET};
use fedimint_metrics::HistogramExt as _;
use reqwest::Method;
use serde_json::Value;
use tokio::sync::{OnceCell, SetOnce, broadcast, watch};
use tracing::trace;

use crate::error::{ConnectorError, ServerError};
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
pub fn iroh_next_endpoint_url(endpoint: &str) -> Result<SafeUrl, ConnectorError> {
    let endpoint_id = parse_iroh_id(endpoint)?;
    let url = format!("iroh://{endpoint_id}{IROH_NEXT_PATH}");
    SafeUrl::parse(&url).map_err(|source| ConnectorError::InvalidUrl {
        url,
        source: Box::new(source),
    })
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
) -> Result<SafeUrl, ConnectorError> {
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
fn iroh_next_fallback_node_id(
    url: &SafeUrl,
) -> Result<Option<iroh_next::EndpointId>, ConnectorError> {
    let mut fallback = None;
    for (key, value) in url.clone().to_unsafe().query_pairs() {
        if key != IROH_NEXT_FALLBACK_QUERY || fallback.is_some() {
            return Err(ConnectorError::UnsupportedUrlQuery {
                key: key.into_owned(),
            });
        }
        fallback = Some(parse_iroh_id(&value)?);
    }
    Ok(fallback)
}

fn parse_iroh_id(id: &str) -> Result<iroh_next::EndpointId, ConnectorError> {
    iroh_next::EndpointId::from_str(id).map_err(|source| ConnectorError::InvalidNodeId {
        host: id.to_owned(),
        source: Box::new(source),
    })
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
    fn from_url(url: &SafeUrl) -> Result<Self, ConnectorError> {
        if url.scheme() != "iroh" {
            return Err(ConnectorError::UnsupportedScheme {
                scheme: url.scheme().to_owned(),
            });
        }
        let id = parse_iroh_id(url.host_str().ok_or_else(|| ConnectorError::MissingHost {
            url: url.to_owned(),
        })?)?;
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

fn is_iroh_next_endpoint_url(url: &SafeUrl) -> Result<bool, ConnectorError> {
    match url.path() {
        "" | "/" => Ok(false),
        IROH_NEXT_PATH => Ok(true),
        path => Err(ConnectorError::UnsupportedUrlPath {
            path: path.to_owned(),
        }),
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
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<DynConnector, ConnectorError>> + Send>>
        + Send
        + Sync,
>;

/// A [`Connector`] that is initialized on first use
struct LazyConnector {
    init: ConnectorInitFn,
    /// Replaced by [`Self::reset`]
    cell: Mutex<Arc<OnceCell<DynConnector>>>,
}

impl LazyConnector {
    fn new(init: ConnectorInitFn) -> Self {
        Self {
            init,
            cell: Mutex::default(),
        }
    }

    fn cell(&self) -> Arc<OnceCell<DynConnector>> {
        self.cell.lock().expect("Locking failed").clone()
    }

    fn get(&self) -> Option<DynConnector> {
        self.cell().get().cloned()
    }

    async fn get_or_init(&self) -> Result<DynConnector, ConnectorError> {
        self.cell().get_or_try_init(|| (self.init)()).await.cloned()
    }

    /// Have the next use initialize a new connector, if this one can't be
    /// relied on after a suspension. Returns the replaced one.
    fn reset(&self) -> Option<DynConnector> {
        let mut cell = self.cell.lock().expect("Locking failed");
        let old = cell
            .get()
            .filter(|connector| connector.is_stale_after_suspension())
            .cloned()?;
        *cell = Arc::default();
        Some(old)
    }
}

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
    pub async fn bind(self) -> ConnectorRegistry {
        let iroh_next = self.iroh_next && self.iroh_enable;

        // Create initialization functions for each connector type
        let mut connectors_lazy = BTreeMap::new();

        // Eagerly created so consumers can subscribe before the Iroh
        // connector is lazily initialized. Only Iroh bumps it today
        // (on transport-level path changes like relay → direct).
        let path_change = Arc::new(watch::channel(0u64).0);

        // WS connector init function
        let builder_ws = self.clone();
        let ws_connector_init: ConnectorInitFn = Arc::new(move || {
            let builder = builder_ws.clone();
            Box::pin(async move { builder.build_ws_connector().await })
                as Pin<Box<dyn Future<Output = Result<DynConnector, ConnectorError>> + Send>>
        });
        connectors_lazy.insert("ws".into(), LazyConnector::new(ws_connector_init.clone()));
        connectors_lazy.insert("wss".into(), LazyConnector::new(ws_connector_init.clone()));

        // Iroh connector init function
        let builder_iroh = self.clone();
        let path_change_iroh = path_change.clone();
        connectors_lazy.insert(
            "iroh".into(),
            LazyConnector::new(Arc::new(move || {
                let builder = builder_iroh.clone();
                let path_change = path_change_iroh.clone();
                Box::pin(async move { builder.build_iroh_connector(path_change).await })
                    as Pin<Box<dyn Future<Output = Result<DynConnector, ConnectorError>> + Send>>
            })),
        );

        let builder_http = self.clone();
        let http_connector_init: ConnectorInitFn = Arc::new(move || {
            let builder = builder_http.clone();
            Box::pin(async move { builder.build_http_connector() })
                as Pin<Box<dyn Future<Output = Result<DynConnector, ConnectorError>> + Send>>
        });

        connectors_lazy.insert(
            "http".into(),
            LazyConnector::new(http_connector_init.clone()),
        );
        connectors_lazy.insert(
            "https".into(),
            LazyConnector::new(http_connector_init.clone()),
        );

        ConnectorRegistry {
            inner: ConnectorRegistryInner {
                connectors_lazy,
                guardian_pools: Mutex::new(HashMap::new()),
                connection_overrides: self.connection_overrides,
                initialized: SetOnce::new(),
                path_change,
                connection_epoch: watch::channel(0).0,
                iroh_next,
            }
            .into(),
        }
    }

    pub async fn build_iroh_connector(
        &self,
        path_change: Arc<watch::Sender<u64>>,
    ) -> Result<DynConnector, ConnectorError> {
        if !self.iroh_enable {
            return Err(ConnectorError::NotEnabled { scheme: "iroh" });
        }
        let connector = iroh::IrohConnector::new(
            self.iroh_dns.clone(),
            self.iroh_pkarr_dht,
            self.iroh_p2p,
            path_change,
        )
        .await?;

        Ok(Arc::new(connector) as DynConnector)
    }

    pub async fn build_ws_connector(&self) -> Result<DynConnector, ConnectorError> {
        if !self.ws_enable {
            return Err(ConnectorError::NotEnabled { scheme: "ws" });
        }

        match self.ws_force_tor {
            #[cfg(all(
                feature = "tor",
                not(all(target_family = "wasm", not(target_os = "wasi")))
            ))]
            true => {
                use crate::tor::TorConnector;

                Ok(Arc::new(TorConnector::bootstrap().await?) as DynConnector)
            }

            false => Ok(Arc::new(WebsocketConnector::new()) as DynConnector),
            #[allow(unreachable_patterns)]
            _ => Err(ConnectorError::TorNotCompiledIn),
        }
    }

    pub fn build_http_connector(&self) -> Result<DynConnector, ConnectorError> {
        if !self.http_enable {
            return Err(ConnectorError::NotEnabled { scheme: "http" });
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
    pub fn with_env_var_overrides(mut self) -> Self {
        // TODO: read rest of the env
        for (k, v) in parse_kv_list_from_env::<_, SafeUrl>(FM_WS_API_CONNECT_OVERRIDES_ENV) {
            self = self.with_connection_override(k, v);
        }

        // Disable iroh-next endpoint preference in test/devimint environments
        // where iroh-next server endpoints are not running.
        if is_running_in_test_env() {
            self.iroh_next = false;
        }

        self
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
    connectors_lazy: BTreeMap<String, LazyConnector>,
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
    /// Counts the calls to [`ConnectorRegistry::reset_connections`]. Pools
    /// don't reuse a connection from before the last one.
    connection_epoch: watch::Sender<u64>,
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
    pub fn build_from_client_env() -> ConnectorRegistryBuilder {
        Self::build_from_client_defaults().with_env_var_overrides()
    }

    /// Like [`Self::build_from_server_defaults`] build will apply
    /// environment-provided overrides.
    pub fn build_from_server_env() -> ConnectorRegistryBuilder {
        Self::build_from_server_defaults().with_env_var_overrides()
    }

    /// Like [`Self::build_from_testing_defaults`] build will apply
    /// environment-provided overrides.
    pub fn build_from_testing_env() -> ConnectorRegistryBuilder {
        Self::build_from_testing_defaults().with_env_var_overrides()
    }

    /// Wait until some connections have been made
    pub async fn wait_for_initialized_connections(&self) {
        self.inner.initialized.wait().await;
    }

    /// Take every connection made so far out of the pools, so that new
    /// requests dial fresh ones, and replace the connectors whose own network
    /// state may be dead as well.
    ///
    /// For an application that was suspended: its connections, also the one to
    /// a relay, may have died without it noticing, and a request over them
    /// fails or waits for a timeout.
    ///
    /// Requests to guardians in flight fail; those that retry go on over a new
    /// connection. Requests to gateways in flight are left to finish: one can
    /// be waiting for the result of a payment, which the client asks for only
    /// during a limited time.
    pub fn reset_connections(&self) {
        // The connectors first: once the pools let go of a connection, the next
        // request must not dial over an old connector.
        let replaced: Vec<_> = self
            .inner
            .connectors_lazy
            .values()
            .filter_map(LazyConnector::reset)
            .collect();
        self.inner
            .connection_epoch
            .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
        // Only now, so that an attempt to connect that this ends starts over
        for connector in replaced {
            // Can wait for peers that don't answer
            fedimint_core::runtime::spawn("close replaced connector", async move {
                connector.close().await;
            });
        }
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
            return Err(ServerError::InvalidEndpoint(
                format!(
                    "Unsupported scheme: {}; missing endpoint handler",
                    url.scheme()
                )
                .into(),
            ));
        };

        let timer = CONNECTION_DURATION_SECONDS
            .with_label_values(&[&scheme])
            .start_timer_ext();

        let result = connector_lazy
            .get_or_init()
            .await
            .map_err(|e| {
                // `Transport` is printed, not walked, by its consumers, so the whole chain
                // goes into the text on purpose.
                ServerError::Transport(
                    format!("Connector failed to initialize: {}", e.fmt_compact()).into(),
                )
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
    pub async fn connect_gateway(
        &self,
        url: &SafeUrl,
    ) -> Result<DynGatewayConnection, ConnectorError> {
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
            return Err(ConnectorError::UnsupportedScheme { scheme });
        };

        let timer = CONNECTION_DURATION_SECONDS
            .with_label_values(&[&scheme])
            .start_timer_ext();

        let result = connector_lazy
            .get_or_init()
            .await?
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

        let Some(connector_lazy) = self.inner.connectors_lazy.get(url.scheme()) else {
            return Connectivity::Unknown;
        };

        match connector_lazy.get() {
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

        let Some(connector_lazy) = self.inner.connectors_lazy.get(url.scheme()) else {
            return Ok(None);
        };

        connector_lazy
            .get_or_init()
            .await
            .map_err(|e| {
                // `Transport` is printed, not walked, by its consumers, so the whole chain
                // goes into the text on purpose.
                ServerError::Transport(
                    format!("Connector failed to initialize: {}", e.fmt_compact()).into(),
                )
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

    async fn connect_gateway(&self, url: &SafeUrl) -> Result<DynGatewayConnection, ConnectorError>;

    /// Report how a connection to `url` is currently reaching its peer.
    fn connectivity(&self, url: &SafeUrl) -> Connectivity;

    /// Whether the connector keeps network state that can die unnoticed while
    /// the application is suspended.
    fn is_stale_after_suspension(&self) -> bool {
        false
    }

    /// Close the connector and every connection it made, once the requests to
    /// gateways in flight are finished.
    async fn close(&self) {}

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

    /// Close the connection, failing the requests in flight on it.
    ///
    /// Connections that keep this default close once the last handle is
    /// dropped, after the requests in flight.
    fn close(&self) {}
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

    state: Arc<PoolState<T>>,
}

#[derive(Debug)]
struct PoolState<T: IConnection + ?Sized> {
    active_connections: watch::Sender<BTreeSet<SafeUrl>>,
    /// Never sent to. Dropping the last pool handle closes this channel,
    /// waking even watchers for transports that never disconnect (HTTP).
    lifetime: watch::Sender<()>,
    /// One shared entry per URL, including attempts still in progress.
    connections: Mutex<HashMap<SafeUrl, Arc<ConnectionState<T>>>>,
    /// See [`ConnectorRegistryInner::connection_epoch`]
    connection_epoch: watch::Receiver<u64>,
}

impl<T: IConnection + ?Sized> Clone for ConnectionPool<T> {
    fn clone(&self) -> Self {
        Self {
            connectors: self.connectors.clone(),
            state: self.state.clone(),
        }
    }
}

impl<T: IConnection + ?Sized> PoolState<T> {
    fn get_or_init_pool_entry(&self, url: &SafeUrl) -> Arc<ConnectionState<T>> {
        let mut pool_locked = self.connections.lock().expect("locking error");
        let epoch = *self.connection_epoch.borrow();
        pool_locked
            .entry(url.to_owned())
            .and_modify(|entry_arc| {
                if entry_arc.connection_epoch != epoch {
                    trace!(
                        target: LOG_CLIENT_NET_API,
                        %url,
                        "Entry is from before a reset, removing from pool"
                    );
                    if let Some(existing_conn) = entry_arc.connection.get() {
                        existing_conn.close();
                    }
                    self.active_connections.send_modify(|v| {
                        v.remove(url);
                    });
                    *entry_arc = Arc::new(ConnectionState::new_initial(epoch));
                }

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
                    *entry_arc = Arc::new(ConnectionState::new_reconnecting(epoch));
                }
            })
            .or_insert_with(|| Arc::new(ConnectionState::new_initial(epoch)))
            .clone()
    }

    /// Report the connection of `entry` as active, unless a reset has replaced
    /// the entry meanwhile.
    fn mark_active(&self, url: &SafeUrl, entry: &Arc<ConnectionState<T>>) {
        let pool_locked = self.connections.lock().expect("locking error");
        if pool_locked
            .get(url)
            .is_some_and(|current| Arc::ptr_eq(current, entry))
        {
            self.active_connections.send_modify(|v| {
                v.insert(url.clone());
            });
        }
    }
}

impl<T: IConnection + ?Sized> ConnectionPool<T> {
    pub fn new(connectors: ConnectorRegistry) -> Self {
        let connection_epoch = connectors.inner.connection_epoch.subscribe();
        Self {
            connectors,
            state: Arc::new(PoolState {
                active_connections: watch::channel(BTreeSet::new()).0,
                lifetime: watch::channel(()).0,
                connections: Mutex::new(HashMap::new()),
                connection_epoch,
            }),
        }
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
        let mut connection_epoch = self.state.connection_epoch.clone();
        loop {
            connection_epoch.mark_unchanged();
            let attempt = self.connect_pool_entry(
                self.state.get_or_init_pool_entry(url),
                connection_epoch.clone(),
                url,
                api_secret,
                create_connection.clone(),
            );
            tokio::select! {
                biased;
                // The attempt goes over a connector that the reset replaced
                Ok(()) = connection_epoch.changed() => {}
                res = attempt => return res,
            }
        }
    }

    /// Connect `pool_entry_arc`, or wait for whoever is doing that already.
    async fn connect_pool_entry<F, Fut>(
        &self,
        pool_entry_arc: Arc<ConnectionState<T>>,
        mut connection_epoch: watch::Receiver<u64>,
        url: &SafeUrl,
        api_secret: Option<&str>,
        create_connection: F,
    ) -> ServerResult<Arc<T>>
    where
        F: Fn(SafeUrl, Option<String>, ConnectorRegistry) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = ServerResult<Arc<T>>> + Send + 'static,
    {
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
                        return Err(ServerError::Connection(err.into()));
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
                        .map_err(|err| err.fmt_compact().to_string()),
                );

                let conn = res?;

                self.state.mark_active(url, &pool_entry_arc);

                fedimint_core::runtime::spawn("connection disconnect watch", {
                    let conn = conn.clone();
                    let state = Arc::downgrade(&self.state);
                    let mut lifetime = self.state.lifetime.subscribe();
                    let url = url.clone();
                    async move {
                        tokio::select! {
                            _ = lifetime.changed() => return,
                            Ok(()) = connection_epoch.changed() => conn.close(),
                            _ = conn.await_disconnection() => {}
                        }
                        // Only a live pool needs the disconnect notification.
                        if let Some(state) = state.upgrade() {
                            state.get_or_init_pool_entry(&url);
                        }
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
        self.state.active_connections.subscribe()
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

    /// The [`ConnectorRegistryInner::connection_epoch`] this entry belongs to
    connection_epoch: u64,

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
    pub fn new_initial(connection_epoch: u64) -> Self {
        Self {
            connection_epoch,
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
    pub fn new_reconnecting(connection_epoch: u64) -> Self {
        Self {
            connection_epoch,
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
mod pool_tests;
