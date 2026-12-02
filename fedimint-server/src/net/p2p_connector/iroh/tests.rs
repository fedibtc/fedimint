use std::collections::BTreeMap;
use std::net::SocketAddr;

use fedimint_core::PeerId;
use fedimint_core::config::P2PMessage;
use fedimint_core::encoding::Encodable as _;
use fedimint_server_core::dashboard_ui::ConnectionType;
use iroh::{NodeAddr, SecretKey};
use iroh_next::{RelayUrl, TransportAddr};

use super::endpoint::guardian_pkarr_addr_filter;
use super::{
    FEDIMINT_P2P_ALPN, FEDIMINT_P2P_ALPN_COMPACT, IP2PConnector, IrohConnector,
    endpoint_id_stable_to_next, secret_key_stable_to_next,
};
use crate::net::p2p_connection::{IP2PConnection, MAX_P2P_MESSAGE_SIZE, compact};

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
    )
    .await?;
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let connector_b =
        IrohConnector::new_no_overrides(secret_b, bind_addr, None, Vec::new(), node_ids).await?;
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

#[tokio::test]
async fn iroh_v1_sends_consensus_encoding_and_reads_bincode() -> anyhow::Result<()> {
    let secret_a = SecretKey::from_bytes(&[3; 32]);
    let secret_b = SecretKey::from_bytes(&[4; 32]);
    let node_ids = BTreeMap::from([
        (PeerId::from(0), secret_a.public()),
        (PeerId::from(1), secret_b.public()),
    ]);
    let localhost = SocketAddr::from(([127, 0, 0, 1], 0));
    let connector_a =
        IrohConnector::new_no_overrides(secret_a, localhost, None, Vec::new(), node_ids.clone())
            .await?;
    let connector_b =
        IrohConnector::new_no_overrides(secret_b, localhost, None, Vec::new(), node_ids).await?;
    let addr_b = iroh_next::EndpointAddr::from_parts(
        connector_b.endpoint.id(),
        connector_b
            .endpoint
            .bound_sockets()
            .into_iter()
            .map(TransportAddr::Ip),
    );

    let (outgoing, incoming) = tokio::try_join!(
        async {
            Ok::<_, anyhow::Error>(
                connector_a
                    .endpoint
                    .connect(addr_b, FEDIMINT_P2P_ALPN)
                    .await?,
            )
        },
        async {
            Ok::<_, anyhow::Error>(
                connector_b
                    .endpoint
                    .accept()
                    .await
                    .expect("endpoint is open")
                    .accept()?
                    .await?,
            )
        },
    )?;

    // A unit-sized Aleph message goes out in the consensus encoding: variant,
    // variant length and vector length take a byte each, where bincode spends
    // a four byte variant and an eight byte length.
    let unit = P2PMessage::Aleph(vec![7; 124]);
    IP2PConnection::<P2PMessage>::send(&outgoing, unit.clone()).await?;
    let bytes = incoming
        .accept_uni()
        .await?
        .read_to_end(MAX_P2P_MESSAGE_SIZE)
        .await?;
    assert_eq!(bytes.len(), 3 + 124);
    assert_eq!(bytes, unit.consensus_encode_to_vec());

    // A peer that still sends bincode is understood, as before.
    let mut bincode_bytes = Vec::new();
    bincode::serialize_into(&mut bincode_bytes, &unit)?;
    assert_eq!(bincode_bytes.len(), 12 + 124);
    let mut sink = outgoing.open_uni().await?;
    sink.write_all(&bincode_bytes).await?;
    sink.finish()?;
    let received = IP2PConnection::<P2PMessage>::receive(&incoming)
        .await?
        .read_to_end()
        .await?;
    assert_eq!(received, unit);

    // And so is a message in the encoding sent above.
    IP2PConnection::<P2PMessage>::send(&outgoing, P2PMessage::SessionIndex(5)).await?;
    let received = IP2PConnection::<P2PMessage>::receive(&incoming)
        .await?
        .read_to_end()
        .await?;
    assert_eq!(received, P2PMessage::SessionIndex(5));

    Ok(())
}

#[tokio::test]
async fn guardians_negotiate_compact_frames_and_fall_back_for_older_peers() -> anyhow::Result<()> {
    let secrets = [5, 6, 7].map(|byte| SecretKey::from_bytes(&[byte; 32]));
    let node_ids = secrets
        .iter()
        .enumerate()
        .map(|(peer, secret)| (PeerId::from(peer as u16), secret.public()))
        .collect::<BTreeMap<_, _>>();
    let localhost = SocketAddr::from(([127, 0, 0, 1], 0));
    let [secret_a, secret_b, secret_old] = secrets;
    let connector_a =
        IrohConnector::new_no_overrides(secret_a, localhost, None, Vec::new(), node_ids.clone())
            .await?;
    let connector_b =
        IrohConnector::new_no_overrides(secret_b, localhost, None, Vec::new(), node_ids.clone())
            .await?;
    // An older guardian only offers and accepts the plain protocol.
    let mut old = IrohConnector::new_no_overrides(
        secret_old.clone(),
        localhost,
        None,
        Vec::new(),
        node_ids.clone(),
    )
    .await?;
    old.endpoint = super::endpoint::build_iroh_endpoint(
        secret_key_stable_to_next(&secret_old),
        localhost,
        None,
        Vec::new(),
        vec![FEDIMINT_P2P_ALPN.to_vec()],
    )
    .await?;
    let addr = |connector: &IrohConnector| {
        NodeAddr::new(iroh::PublicKey::from_bytes(connector.endpoint.id().as_bytes()).unwrap())
            .with_direct_addresses(connector.endpoint.bound_sockets())
    };
    let node_b = secrets_public(&node_ids, 1);
    let node_old = secrets_public(&node_ids, 2);
    let connector_a = connector_a
        .with_connection_override(node_b, addr(&connector_b))
        .with_connection_override(node_old, addr(&old));

    let unit = P2PMessage::Aleph(compact_test_unit());

    // Two current guardians: compact frames.
    let (outgoing, incoming) = tokio::try_join!(
        <IrohConnector as IP2PConnector<P2PMessage>>::connect(&connector_a, PeerId::from(1)),
        async {
            Ok(connector_b
                .endpoint
                .accept()
                .await
                .expect("endpoint is open")
                .accept()?
                .await?)
        },
    )?;
    assert_eq!(incoming.alpn(), FEDIMINT_P2P_ALPN_COMPACT);
    outgoing.send(unit.clone()).await?;
    let frame = incoming
        .accept_uni()
        .await?
        .read_to_end(MAX_P2P_MESSAGE_SIZE)
        .await?;
    assert_eq!(frame.len(), 107);
    assert_eq!(compact::decode(&frame)?, unit.consensus_encode_to_vec());
    outgoing.send(unit.clone()).await?;
    assert_eq!(
        IP2PConnection::<P2PMessage>::receive(&incoming)
            .await?
            .read_to_end()
            .await?,
        unit
    );

    // An older guardian accepting: the plain protocol.
    let (outgoing_old, incoming_old) = tokio::try_join!(
        <IrohConnector as IP2PConnector<P2PMessage>>::connect(&connector_a, PeerId::from(2)),
        async {
            Ok(old
                .endpoint
                .accept()
                .await
                .expect("endpoint is open")
                .accept()?
                .await?)
        },
    )?;
    assert_eq!(incoming_old.alpn(), FEDIMINT_P2P_ALPN);
    outgoing_old.send(unit.clone()).await?;
    let bytes = incoming_old
        .accept_uni()
        .await?
        .read_to_end(MAX_P2P_MESSAGE_SIZE)
        .await?;
    assert_eq!(bytes, unit.consensus_encode_to_vec());

    // An older guardian connecting: the plain protocol, too.
    let addr_b = iroh_next::EndpointAddr::from_parts(
        connector_b.endpoint.id(),
        connector_b
            .endpoint
            .bound_sockets()
            .into_iter()
            .map(TransportAddr::Ip),
    );
    let (outgoing_old, incoming_new) = tokio::try_join!(
        async { Ok::<_, anyhow::Error>(old.endpoint.connect(addr_b, FEDIMINT_P2P_ALPN).await?) },
        <IrohConnector as IP2PConnector<P2PMessage>>::accept(&connector_b),
    )?;
    let (_, incoming_new) = incoming_new;
    IP2PConnection::<P2PMessage>::send(&outgoing_old, unit.clone()).await?;
    assert_eq!(incoming_new.receive().await?.read_to_end().await?, unit);

    Ok(())
}

fn secrets_public(node_ids: &BTreeMap<PeerId, iroh::PublicKey>, peer: u16) -> iroh::PublicKey {
    node_ids[&PeerId::from(peer)]
}

/// A `NewUnit` AlephBFT message of ten guardians without data.
fn compact_test_unit() -> Vec<u8> {
    let mut scale = vec![0, 0];
    scale.extend(7u16.to_le_bytes());
    scale.extend(4u64.to_le_bytes());
    scale.extend(10u32.to_le_bytes());
    scale.extend([2 << 2, 0xff, 0x03]);
    scale.extend([0x11; 32]);
    scale.push(0);
    scale.extend(300u64.to_le_bytes());
    scale.extend([0x22; 64]);
    scale
}
