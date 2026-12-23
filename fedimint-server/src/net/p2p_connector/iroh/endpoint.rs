//! Guardian P2P endpoint construction for Iroh 1.0.
//!
//! This server-private builder is intentionally additive. The shared
//! `fedimint_core::net::iroh` builder remains on Iroh 0.35 for guardian API and
//! gateway callers while guardian P2P migrates independently.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use fedimint_connectors::iroh::default_iroh_v1_relay_mode;
use fedimint_connectors::iroh_metrics::{IrohEndpointMetrics, IrohEndpointRole};
use fedimint_core::envs::{
    FM_IROH_DHT_ENABLE_ENV, FM_IROH_N0_DISCOVERY_ENABLE_ENV, FM_IROH_PKARR_PUBLISHER_ENABLE_ENV,
    FM_IROH_PKARR_RESOLVER_ENABLE_ENV, FM_IROH_RELAYS_ENABLE_ENV, is_env_var_set,
    is_env_var_set_opt,
};
use fedimint_core::util::SafeUrl;
use fedimint_logging::LOG_NET_IROH;
use iroh_next::address_lookup::{AddrFilter, DnsAddressLookup, PkarrPublisher, PkarrResolver};
use iroh_next::endpoint::presets::Empty;
use iroh_next::endpoint::{AckFrequencyConfig, Builder, QuicTransportConfig, VarInt};
use iroh_next::{Endpoint, RelayMode, RelayUrl, SecretKey, TransportAddr};
use tracing::{debug, info, warn};

/// Fedi: QUIC idle timeout of the guardian P2P endpoint, fedimint 0.12's.
///
/// The API endpoints use 0.13's 5s so that clients fail over to another
/// guardian quickly. Guardian P2P keeps 0.12's 60s: the endpoint dials as well
/// as accepts, and until a handshake completes a dialer waits only its own
/// idle timeout for an answer. Iroh needs longer than 5s to recover a path
/// that went quiet (15s for a direct path, 30s for a relayed one), so with 5s
/// a guardian can fail every dial to a peer whose first answer is late, retry
/// into the same state, and never reconnect, while a peer waiting 60s gets
/// through. Consensus has no use for a faster failover between guardians:
/// it already tolerates a missing peer.
pub(super) const P2P_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Fedi: QUIC keep-alive interval of the guardian P2P endpoint, fedimint
/// 0.12's, see [`P2P_IDLE_TIMEOUT`].
pub(super) const P2P_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Converts a configured relay URL, warning about what Iroh 1.5 dials
/// differently: before 1.5 it dialed the relay at `/relay` whatever path the
/// URL had and kept its query, while 1.5 keeps the path, appends `relay` to it
/// and drops the query.
///
/// The query is removed here already. Iroh would not send it to the relay, but
/// it would log it and publish it in the guardian's address record, and it may
/// be an access token.
pub(super) fn relay_url(url: SafeUrl) -> RelayUrl {
    // We only log the host, since the rest of the URL may carry credentials.
    let host = url.host_str().unwrap_or_default().to_owned();

    if !matches!(url.path(), "" | "/") {
        warn!(
            target: LOG_NET_IROH,
            %host,
            "Iroh relay URL has a path, which Iroh 1.5 keeps and appends `relay` to; \
             configure the relay's origin if it is served at `/relay`"
        );
    }

    let mut url = url.to_unsafe();

    if url.query().is_some() {
        warn!(
            target: LOG_NET_IROH,
            %host,
            "Iroh relay URL has a query, which is ignored: Iroh 1.5 does not send it to the relay"
        );
        url.set_query(None);
    }

    // RelayUrl adds a missing trailing slash itself but logs the complete URL
    // when doing so, hence we add it here.
    if !url.cannot_be_a_base() && !url.path().ends_with('/') {
        let path = format!("{}/", url.path());

        url.set_path(&path);
    }

    RelayUrl::from(url)
}

/// Build and bind an Iroh 1.0 endpoint using guardian P2P policy.
pub(super) async fn build_iroh_endpoint(
    secret_key: SecretKey,
    bind_addr: SocketAddr,
    iroh_dns: Option<SafeUrl>,
    iroh_relays: Vec<SafeUrl>,
    alpn: &[u8],
    metrics: &IrohEndpointMetrics,
) -> anyhow::Result<Endpoint> {
    let relay_mode = if !is_env_var_set_opt(FM_IROH_RELAYS_ENABLE_ENV).unwrap_or(true) {
        warn!(target: LOG_NET_IROH, "Iroh relays are disabled");
        RelayMode::Disabled
    } else if iroh_relays.is_empty() {
        default_iroh_v1_relay_mode()
    } else {
        RelayMode::Custom(iroh_relays.into_iter().map(relay_url).collect())
    };

    let mut builder = Endpoint::builder(Empty)
        .crypto_provider(Arc::new(fedimint_core::rustls::crypto_provider()));

    if let Some(iroh_dns) = iroh_dns.map(SafeUrl::to_unsafe) {
        if is_env_var_set_opt(FM_IROH_PKARR_PUBLISHER_ENABLE_ENV).unwrap_or(true) {
            builder = builder.address_lookup(
                PkarrPublisher::builder(iroh_dns.clone()).addr_filter(guardian_pkarr_addr_filter()),
            );
        } else {
            warn!(target: LOG_NET_IROH, "Iroh pkarr publisher is disabled");
        }

        if is_env_var_set_opt(FM_IROH_PKARR_RESOLVER_ENABLE_ENV).unwrap_or(true) {
            builder = builder.address_lookup(PkarrResolver::builder(iroh_dns));
        } else {
            warn!(target: LOG_NET_IROH, "Iroh pkarr resolver is disabled");
        }
    }

    if is_env_var_set(FM_IROH_DHT_ENABLE_ENV) {
        debug!(target: LOG_NET_IROH, "Iroh DHT is enabled");
        builder = builder.address_lookup(iroh_mainline_address_lookup::DhtAddressLookup::builder());
    } else {
        info!(target: LOG_NET_IROH, "Iroh DHT is disabled");
    }

    builder = add_n0_discovery(builder);

    builder = builder.dns_resolver(metrics.dns_resolver(IrohEndpointRole::P2p));

    let transport_config = QuicTransportConfig::builder()
        .max_idle_timeout(Some(
            P2P_IDLE_TIMEOUT
                .try_into()
                .expect("idle timeout fits in IdleTimeout"),
        ))
        .keep_alive_interval(P2P_KEEP_ALIVE_INTERVAL)
        .ack_frequency_config(Some(p2p_ack_frequency()))
        .build();

    let endpoint = Box::pin(
        builder
            .relay_mode(relay_mode)
            .secret_key(secret_key)
            .alpns(vec![alpn.to_vec()])
            .transport_config(transport_config)
            // The Iroh builder defaults to wildcard IPv4 and IPv6 sockets.
            // Clear both so the configured bind address remains authoritative.
            .clear_ip_transports()
            .bind_addr(bind_addr)
            .context("Invalid Iroh bind address")?
            .bind(),
    )
    .await
    .context("Failed to bind Iroh endpoint")?;

    info!(
        target: LOG_NET_IROH,
        %bind_addr,
        endpoint_id = %endpoint.id(),
        endpoint_id_pkarr = %z32::encode(endpoint.id().as_bytes()),
        "Iroh P2P server endpoint"
    );
    metrics.add_v1(IrohEndpointRole::P2p, &endpoint);

    Ok(endpoint)
}

/// Ask P2P peers to acknowledge every [`P2P_ACK_ELICITING_THRESHOLD`]th
/// packet, or after [`P2P_MAX_ACK_DELAY`], instead of every other packet.
///
/// Guardians send each other a small AlephBFT unit every round, so without
/// this almost every packet they send is answered by an ACK-only packet of its
/// own: in a lab federation of ten guardians, about half of all P2P packets.
/// With it, a peer sends one ACK for all the units it received within the
/// delay. noq does not add a delayed ACK to packets it sends anyway, so the
/// ACK still goes in a packet of its own; there are just fewer of them. The
/// requested delay also counts towards the probe timeout, so a lost tail
/// packet is resent up to that much later. The QUIC ACK frequency extension
/// is a transport parameter, so a peer without it keeps acknowledging as
/// before.
fn p2p_ack_frequency() -> AckFrequencyConfig {
    let mut config = AckFrequencyConfig::default();
    config
        .ack_eliciting_threshold(VarInt::from_u32(P2P_ACK_ELICITING_THRESHOLD))
        .max_ack_delay(Some(P2P_MAX_ACK_DELAY));
    config
}

/// See [`p2p_ack_frequency`].
const P2P_ACK_ELICITING_THRESHOLD: u32 = 32;

/// See [`p2p_ack_frequency`]. noq caps the delay it asks for at the larger of
/// the round trip time and 25 ms, so on most links the delay is one round
/// trip.
const P2P_MAX_ACK_DELAY: Duration = Duration::from_millis(300);

fn add_n0_discovery(mut builder: Builder) -> Builder {
    if !is_env_var_set_opt(FM_IROH_N0_DISCOVERY_ENABLE_ENV).unwrap_or(true) {
        warn!(target: LOG_NET_IROH, "Iroh n0 discovery is disabled");
        return builder;
    }

    // Publish our address as well as resolving peer addresses. Starting from
    // `Empty` installs neither half automatically.
    builder = builder
        .address_lookup(PkarrPublisher::n0_dns().addr_filter(guardian_pkarr_addr_filter()))
        .address_lookup(DnsAddressLookup::n0_dns());

    if is_env_var_set_opt(FM_IROH_PKARR_RESOLVER_ENABLE_ENV).unwrap_or(true) {
        builder.address_lookup(PkarrResolver::n0_dns())
    } else {
        warn!(target: LOG_NET_IROH, "Iroh pkarr resolver is disabled");
        builder
    }
}

/// Preserve Iroh 0.35's Pkarr publication policy for guardian connectivity.
///
/// Prefer relays when available to avoid publishing direct IP addresses. When
/// no relay is available, direct addresses must be published so relay-disabled
/// guardians remain discoverable by endpoint ID.
pub(super) fn guardian_pkarr_addr_filter() -> AddrFilter {
    AddrFilter::new(|addrs| {
        let publish_relay = addrs.iter().any(TransportAddr::is_relay);
        Cow::Owned(
            addrs
                .iter()
                .filter(|addr| {
                    if publish_relay {
                        addr.is_relay()
                    } else {
                        matches!(addr, TransportAddr::Ip(_))
                    }
                })
                .cloned()
                .collect(),
        )
    })
}
