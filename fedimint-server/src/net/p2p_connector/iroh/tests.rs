use std::collections::BTreeMap;
use std::net::SocketAddr;

use fedimint_connectors::iroh_metrics::IrohEndpointMetrics;
use fedimint_core::PeerId;
use fedimint_metrics::MetricsScope;
use fedimint_server_core::dashboard_ui::ConnectionType;
use iroh::{NodeAddr, SecretKey};
use iroh_next::{RelayUrl, TransportAddr};

use super::endpoint::{guardian_pkarr_addr_filter, relay_url};
use super::{IP2PConnector, IrohConnector, endpoint_id_stable_to_next, secret_key_stable_to_next};

#[test]
fn stable_identity_converts_to_same_iroh_v1_identity() {
    let stable_secret = SecretKey::from_bytes(&[42; 32]);
    let next_secret = secret_key_stable_to_next(&stable_secret);
    let next_id =
        endpoint_id_stable_to_next(stable_secret.public()).expect("generated public key is valid");

    assert_eq!(next_secret.to_bytes(), stable_secret.to_bytes());
    assert_eq!(next_secret.public(), next_id);
    assert_eq!(
        next_secret.public().to_string(),
        stable_secret.public().to_string()
    );
}

/// The relay URL is logged and published, so it must not keep a query, which
/// may be an access token. Iroh dials the path, so that stays.
#[test]
fn relay_url_keeps_the_path_but_not_the_query() {
    for (configured, expected) in [
        ("https://relay.example.com", "https://relay.example.com/"),
        (
            "https://relay.example.com/?token=secret",
            "https://relay.example.com/",
        ),
        (
            "https://relay.example.com:8443/iroh?token=secret",
            "https://relay.example.com:8443/iroh/",
        ),
    ] {
        let configured = configured.parse().expect("test relay URL is valid");
        assert_eq!(relay_url(configured).to_string(), expected);
    }
}

#[test]
fn pkarr_prefers_relay_but_keeps_direct_addresses_without_one() {
    let direct_a = TransportAddr::Ip(SocketAddr::from(([192, 0, 2, 1], 8173)));
    let direct_b = TransportAddr::Ip(SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 8173)));
    let relay = TransportAddr::Relay(
        "https://relay.example.com"
            .parse::<RelayUrl>()
            .expect("test relay URL is valid"),
    );
    let filter = guardian_pkarr_addr_filter();

    assert_eq!(
        filter
            .apply(&vec![direct_a.clone(), relay.clone(), direct_b.clone()])
            .as_ref(),
        &[relay]
    );
    assert_eq!(
        filter
            .apply(&vec![direct_a.clone(), direct_b.clone()])
            .as_ref(),
        &[direct_a, direct_b]
    );
    assert!(filter.apply(&Vec::new()).is_empty());
}

#[tokio::test]
async fn production_connectors_exchange_messages_over_direct_override() -> anyhow::Result<()> {
    let secret_a = SecretKey::from_bytes(&[1; 32]);
    let secret_b = SecretKey::from_bytes(&[2; 32]);
    let node_id_b = secret_b.public();
    let peer_a = PeerId::from(0);
    let peer_b = PeerId::from(1);
    let node_ids = BTreeMap::from([(peer_a, secret_a.public()), (peer_b, secret_b.public())]);
    let connector_a = IrohConnector::new_no_overrides(
        secret_a,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        None,
        Vec::new(),
        node_ids.clone(),
        &IrohEndpointMetrics::new(&MetricsScope::ProcessWide),
    )
    .await?;
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let connector_b = IrohConnector::new_no_overrides(
        secret_b,
        bind_addr,
        None,
        Vec::new(),
        node_ids,
        &IrohEndpointMetrics::new(&MetricsScope::ProcessWide),
    )
    .await?;
    let bound_sockets = connector_b.endpoint.bound_sockets();
    assert_eq!(bound_sockets.len(), 1);
    assert_eq!(bound_sockets[0].ip(), bind_addr.ip());
    assert_ne!(bound_sockets[0].port(), 0);
    let connector_a = connector_a.with_connection_override(
        node_id_b,
        NodeAddr::new(node_id_b).with_direct_addresses(bound_sockets),
    );

    let (outgoing, incoming) = tokio::try_join!(
        <IrohConnector as IP2PConnector<u64>>::connect(&connector_a, peer_b),
        <IrohConnector as IP2PConnector<u64>>::accept(&connector_b),
    )?;
    let (authenticated_peer, incoming) = incoming;
    assert_eq!(authenticated_peer, peer_a);

    outgoing.send(42).await?;
    assert_eq!(incoming.receive().await?.read_to_end().await?, 42);
    assert_eq!(outgoing.connection_type(), Some(ConnectionType::Direct));

    // The disconnect event's close kind: none while open, a peer close on
    // the side that did not close.
    assert_eq!(outgoing.close_kind(), None);
    assert_eq!(incoming.close_kind(), None);
    drop(outgoing);
    assert!(incoming.receive().await.is_err());
    assert_eq!(incoming.close_kind(), Some("peer_closed"));

    Ok(())
}

/// A dialer waits only its own idle timeout for a handshake. Guardian P2P keeps
/// 0.12's 60s so that a peer whose first answer is late by more than 0.13's 5s
/// is still reached, see [`super::endpoint::P2P_IDLE_TIMEOUT`].
#[tokio::test]
async fn guardian_dial_survives_a_peer_answering_late() -> anyhow::Result<()> {
    const STALL: std::time::Duration = std::time::Duration::from_secs(8);

    let secret_a = SecretKey::from_bytes(&[3; 32]);
    let secret_b = SecretKey::from_bytes(&[4; 32]);
    let node_id_b = secret_b.public();
    let peer_a = PeerId::from(0);
    let peer_b = PeerId::from(1);
    let node_ids = BTreeMap::from([(peer_a, secret_a.public()), (peer_b, secret_b.public())]);
    let connector_a = IrohConnector::new_no_overrides(
        secret_a,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        None,
        Vec::new(),
        node_ids.clone(),
        &IrohEndpointMetrics::new(&MetricsScope::ProcessWide),
    )
    .await?;

    // Peer B runs alone on a single-threaded runtime, so blocking that thread
    // stalls everything B's endpoint does, as a peer that cannot answer.
    let (sockets_tx, sockets_rx) = tokio::sync::oneshot::channel();
    let (stall_tx, stall_rx) = tokio::sync::oneshot::channel::<()>();
    let peer_b_thread = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime builds")
            .block_on(async move {
                let connector_b = IrohConnector::new_no_overrides(
                    secret_b,
                    SocketAddr::from(([127, 0, 0, 1], 0)),
                    None,
                    Vec::new(),
                    node_ids,
                    &IrohEndpointMetrics::new(&MetricsScope::ProcessWide),
                )
                .await?;
                sockets_tx
                    .send(connector_b.endpoint.bound_sockets())
                    .expect("test waits for the sockets");
                stall_rx.await?;
                std::thread::sleep(STALL);
                let (peer, incoming) =
                    <IrohConnector as IP2PConnector<u64>>::accept(&connector_b).await?;
                anyhow::ensure!(peer == peer_a, "accepted {peer}, expected {peer_a}");
                incoming.receive().await?.read_to_end().await
            })
    });
    let connector_a = connector_a.with_connection_override(
        node_id_b,
        NodeAddr::new(node_id_b).with_direct_addresses(sockets_rx.await?),
    );

    stall_tx.send(()).expect("peer B waits for the stall");
    let started = std::time::Instant::now();
    let outgoing = <IrohConnector as IP2PConnector<u64>>::connect(&connector_a, peer_b).await?;
    assert!(
        started.elapsed() > std::time::Duration::from_secs(5),
        "peer B answered before the stall ended"
    );
    outgoing.send(42).await?;

    let received = tokio::task::spawn_blocking(move || peer_b_thread.join())
        .await?
        .expect("peer B does not panic")?;
    assert_eq!(received, 42);
    Ok(())
}
