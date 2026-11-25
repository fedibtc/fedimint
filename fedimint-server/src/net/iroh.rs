use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context as _;
use fedimint_connectors::iroh::default_iroh_v1_relay_mode;
use fedimint_core::envs::{
    FM_IROH_DHT_ENABLE_ENV, FM_IROH_N0_DISCOVERY_ENABLE_ENV, FM_IROH_PKARR_PUBLISHER_ENABLE_ENV,
    FM_IROH_PKARR_RESOLVER_ENABLE_ENV, FM_IROH_RELAYS_ENABLE_ENV, is_env_var_set,
    is_env_var_set_opt,
};
use fedimint_core::net::iroh::{IROH_IDLE_TIMEOUT, IROH_KEEP_ALIVE_INTERVAL};
use fedimint_core::secp256k1::SecretKey;
use fedimint_core::util::SafeUrl;
use fedimint_derive_secret::{ChildId, DerivableSecret};
use fedimint_logging::LOG_NET_IROH;
use iroh_next::address_lookup::{DnsAddressLookup, PkarrPublisher, PkarrResolver};
use iroh_next::endpoint::QuicTransportConfig;
use iroh_next::endpoint::presets::Empty;
use iroh_next::{Endpoint, RelayMode};
use tracing::{debug, info, warn};

/// Child key used for the Iroh 1.0 API endpoint.
const IROH_V1_API_CHILD_ID: ChildId = ChildId(0);

/// Derive the Iroh 1.0 API secret key from the guardian broadcast key.
pub(crate) fn derive_iroh_v1_api_secret_key(broadcast_sk: &SecretKey) -> iroh_next::SecretKey {
    let root = DerivableSecret::new_root(&broadcast_sk.secret_bytes(), b"fedimint-iroh-next");
    let seed: [u8; 32] = root.child_key(IROH_V1_API_CHILD_ID).to_random_bytes();
    iroh_next::SecretKey::from_bytes(&seed)
}

/// Build an Iroh 1.0 server endpoint.
pub(crate) async fn build_iroh_v1_endpoint(
    secret_key: iroh_next::SecretKey,
    bind_addr: SocketAddr,
    iroh_dns: Option<SafeUrl>,
    alpn: &[u8],
) -> anyhow::Result<Endpoint> {
    let relay_mode = if is_env_var_set_opt(FM_IROH_RELAYS_ENABLE_ENV).unwrap_or(true) {
        default_iroh_v1_relay_mode()
    } else {
        warn!(target: LOG_NET_IROH, "Iroh 1.0 relays are disabled");
        RelayMode::Disabled
    };

    let mut builder = Endpoint::builder(Empty)
        .crypto_provider(Arc::new(fedimint_core::rustls::crypto_provider()));

    if let Some(iroh_dns) = iroh_dns.map(SafeUrl::to_unsafe) {
        if is_env_var_set_opt(FM_IROH_PKARR_PUBLISHER_ENABLE_ENV).unwrap_or(true) {
            builder = builder.address_lookup(PkarrPublisher::builder(iroh_dns.clone()));
        } else {
            warn!(target: LOG_NET_IROH, "Iroh 1.0 pkarr publisher is disabled");
        }

        if is_env_var_set_opt(FM_IROH_PKARR_RESOLVER_ENABLE_ENV).unwrap_or(true) {
            builder = builder.address_lookup(PkarrResolver::builder(iroh_dns));
        } else {
            warn!(target: LOG_NET_IROH, "Iroh 1.0 pkarr resolver is disabled");
        }
    }

    if is_env_var_set(FM_IROH_DHT_ENABLE_ENV) {
        debug!(target: LOG_NET_IROH, "Iroh 1.0 DHT is enabled");
        builder = builder.address_lookup(iroh_mainline_address_lookup::DhtAddressLookup::builder());
    } else {
        info!(target: LOG_NET_IROH, "Iroh 1.0 DHT is disabled");
    }

    if is_env_var_set_opt(FM_IROH_N0_DISCOVERY_ENABLE_ENV).unwrap_or(true) {
        if is_env_var_set_opt(FM_IROH_PKARR_PUBLISHER_ENABLE_ENV).unwrap_or(true) {
            builder = builder.address_lookup(PkarrPublisher::n0_dns());
        }
        builder = builder.address_lookup(DnsAddressLookup::n0_dns());

        if is_env_var_set_opt(FM_IROH_PKARR_RESOLVER_ENABLE_ENV).unwrap_or(true) {
            builder = builder.address_lookup(PkarrResolver::n0_dns());
        }
    } else {
        warn!(target: LOG_NET_IROH, "Iroh 1.0 n0 discovery is disabled");
    }

    let transport_config = QuicTransportConfig::builder()
        .max_idle_timeout(Some(
            IROH_IDLE_TIMEOUT
                .try_into()
                .expect("idle timeout fits in IdleTimeout"),
        ))
        .keep_alive_interval(IROH_KEEP_ALIVE_INTERVAL)
        .build();

    let endpoint = Box::pin(
        builder
            .relay_mode(relay_mode)
            .secret_key(secret_key)
            .alpns(vec![alpn.to_vec()])
            .transport_config(transport_config)
            .clear_ip_transports()
            .bind_addr(bind_addr)
            .context("Invalid Iroh 1.0 bind address")?
            .bind(),
    )
    .await
    .context("Failed to bind Iroh 1.0 endpoint")?;

    info!(
        target: LOG_NET_IROH,
        %bind_addr,
        endpoint_id = %endpoint.id(),
        endpoint_id_pkarr = %z32::encode(endpoint.id().as_bytes()),
        "Iroh 1.0 API server endpoint"
    );

    Ok(endpoint)
}

#[cfg(test)]
mod tests {
    use fedimint_core::secp256k1::SecretKey;

    use super::derive_iroh_v1_api_secret_key;

    #[test]
    fn iroh_v1_api_key_derivation_is_stable() {
        let broadcast_sk = SecretKey::from_slice(&[1; 32]).expect("valid test key");
        assert_eq!(
            derive_iroh_v1_api_secret_key(&broadcast_sk)
                .public()
                .to_string(),
            "e4b678498c23a7444ac2daf4aed336e88c2fa51c10e973f4ec57ae493e25fcf3"
        );
    }

    /// Guardian Iroh 1.0 endpoints, API and P2P, accept the hybrid post-quantum
    /// key exchange, and still accept clients that only offer classical
    /// groups.
    #[tokio::test]
    async fn guardian_iroh_endpoints_accept_post_quantum_and_classical_clients()
    -> anyhow::Result<()> {
        use std::collections::BTreeMap;
        use std::net::SocketAddr;
        use std::sync::Arc;
        use std::time::Duration;

        use iroh_next::endpoint::presets::{Empty, Minimal};
        use iroh_next::{Endpoint, RelayMode};
        use tokio_rustls::rustls::crypto::CryptoProvider;
        use tokio_rustls::rustls::crypto::aws_lc_rs::kx_group;

        use super::build_iroh_v1_endpoint;
        use crate::net::p2p_connector::{FEDIMINT_P2P_ALPN, IrohConnector};

        const API_ALPN: &[u8] = b"test-api";
        let bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));

        // `None` is iroh's ring provider, which only offers classical groups: the
        // key exchange of current releases.
        let client = async |provider: Option<CryptoProvider>| {
            let builder = match provider {
                Some(provider) => Endpoint::builder(Empty).crypto_provider(Arc::new(provider)),
                None => Endpoint::builder(Minimal),
            };
            builder
                .relay_mode(RelayMode::Disabled)
                .bind_addr(bind_addr)?
                .bind()
                .await
                .map_err(anyhow::Error::from)
        };
        let ml_kem_only = || CryptoProvider {
            kx_groups: vec![kx_group::X25519MLKEM768],
            ..fedimint_core::rustls::crypto_provider()
        };
        let serve = |server: Endpoint| {
            fedimint_core::runtime::spawn("test iroh accept loop", async move {
                while let Some(incoming) = server.accept().await {
                    if let Ok(connection) = incoming.await {
                        fedimint_core::runtime::spawn("test iroh connection", async move {
                            connection.closed().await
                        });
                    }
                }
            })
        };
        let connects = async |client: &Endpoint, server: &Endpoint, alpn: &[u8]| {
            tokio::time::timeout(Duration::from_secs(10), client.connect(server.addr(), alpn))
                .await
                .is_ok_and(|connection| connection.is_ok())
        };

        let api = build_iroh_v1_endpoint(
            iroh_next::SecretKey::from_bytes(&[43; 32]),
            bind_addr,
            None,
            API_ALPN,
        )
        .await?;
        let p2p_secret = iroh::SecretKey::from_bytes(&[42; 32]);
        let p2p = IrohConnector::new_no_overrides(
            p2p_secret.clone(),
            bind_addr,
            None,
            Vec::new(),
            BTreeMap::from([(fedimint_core::PeerId::from(0), p2p_secret.public())]),
        )
        .await?
        .endpoint;
        // A server that only offers classical groups. The classical client reaches
        // it and the ML-KEM-only client does not, so the key exchange decides.
        let classical = Endpoint::builder(Minimal)
            .relay_mode(RelayMode::Disabled)
            .bind_addr(bind_addr)?
            .alpns(vec![API_ALPN.to_vec()])
            .bind()
            .await?;
        let servers = [&api, &p2p, &classical].map(|server| serve(server.clone()));

        let ml_kem_client = client(Some(ml_kem_only())).await?;
        let classical_client = client(None).await?;
        assert!(connects(&ml_kem_client, &api, API_ALPN).await);
        assert!(connects(&ml_kem_client, &p2p, FEDIMINT_P2P_ALPN).await);
        assert!(connects(&classical_client, &api, API_ALPN).await);
        assert!(connects(&classical_client, &p2p, FEDIMINT_P2P_ALPN).await);
        assert!(connects(&classical_client, &classical, API_ALPN).await);
        assert!(!connects(&ml_kem_client, &classical, API_ALPN).await);

        for endpoint in [ml_kem_client, classical_client, api, p2p, classical] {
            endpoint.close().await;
        }
        for server in servers {
            server.await?;
        }
        Ok(())
    }
}
