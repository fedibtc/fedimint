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

/// Guardian Iroh 1.0 endpoints, API and P2P, accept the hybrid post-quantum key
/// exchange, and still accept clients that only offer classical groups.
#[tokio::test]
async fn guardian_iroh_endpoints_accept_post_quantum_and_classical_clients() -> anyhow::Result<()> {
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use fedimint_connectors::iroh_metrics::IrohEndpointMetrics;
    use iroh_next::endpoint::presets::Empty;
    use iroh_next::{Endpoint, RelayMode};
    use tokio_rustls::rustls::crypto::CryptoProvider;
    use tokio_rustls::rustls::crypto::aws_lc_rs::kx_group;

    use super::build_iroh_v1_endpoint;
    use crate::net::p2p_connector::{FEDIMINT_P2P_ALPN, IrohConnector};

    const API_ALPN: &[u8] = b"test-api";
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));

    let client = async |provider: CryptoProvider| {
        Endpoint::builder(Empty)
            .crypto_provider(Arc::new(provider))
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
    // The key exchange of releases before ML-KEM. The groups are explicit because
    // iroh's own provider offers ML-KEM when a crate enables its default features.
    let classical_only = || CryptoProvider {
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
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

    let metrics = IrohEndpointMetrics::process_wide();
    let api = build_iroh_v1_endpoint(
        iroh_next::SecretKey::from_bytes(&[43; 32]),
        bind_addr,
        None,
        API_ALPN,
        metrics,
    )
    .await?;
    let p2p_secret = iroh::SecretKey::from_bytes(&[42; 32]);
    let p2p = IrohConnector::new_no_overrides(
        p2p_secret.clone(),
        bind_addr,
        None,
        Vec::new(),
        BTreeMap::from([(fedimint_core::PeerId::from(0), p2p_secret.public())]),
        metrics,
    )
    .await?
    .endpoint;
    // A server that only offers classical groups. The classical client reaches
    // it and the ML-KEM-only client does not, so the key exchange decides.
    let classical = Endpoint::builder(Empty)
        .crypto_provider(Arc::new(classical_only()))
        .relay_mode(RelayMode::Disabled)
        .bind_addr(bind_addr)?
        .alpns(vec![API_ALPN.to_vec()])
        .bind()
        .await?;
    let servers = [&api, &p2p, &classical].map(|server| serve(server.clone()));

    let ml_kem_client = client(ml_kem_only()).await?;
    let classical_client = client(classical_only()).await?;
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
