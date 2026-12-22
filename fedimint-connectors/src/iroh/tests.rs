use std::str::FromStr as _;

use fedimint_core::PeerId;
use fedimint_core::config::FederationId;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::module::ApiMethod;
use fedimint_core::util::SafeUrl;

use super::{
    IROH_REQUEST_TIMEOUT_DEFAULT, IROH_REQUEST_TIMEOUT_LONG_POLL, IrohConnector, connect_next,
    connect_stable, request_timeout_for_method,
};
use crate::error::ConnectorError;
use crate::{iroh_next_endpoint_url, is_iroh_next_endpoint_url, preserve_iroh_next_marker};

const TEST_ENDPOINT_ID: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

#[test]
fn advertised_iroh_next_url_selects_only_the_next_stack() {
    let next_url = iroh_next_endpoint_url(TEST_ENDPOINT_ID).expect("valid endpoint ID");
    assert!(is_iroh_next_endpoint_url(&next_url).expect("valid Iroh API URL path"));

    let invite = InviteCode::new(next_url, PeerId::from(0), FederationId::dummy(), None);
    let round_tripped = InviteCode::from_str(&invite.to_string()).expect("invite code round-trips");
    assert!(is_iroh_next_endpoint_url(&round_tripped.url()).expect("valid Iroh API URL path"));

    let stable_url = SafeUrl::parse(&format!("iroh://{TEST_ENDPOINT_ID}")).expect("valid Iroh URL");
    assert!(!is_iroh_next_endpoint_url(&stable_url).expect("valid Iroh API URL path"));

    let replacement =
        SafeUrl::parse("iroh://d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .expect("valid replacement URL");
    let replacement = preserve_iroh_next_marker(&round_tripped.url(), &replacement);
    assert!(is_iroh_next_endpoint_url(&replacement).expect("valid Iroh API URL path"));
}

#[test]
fn unsupported_iroh_url_path_is_typed() {
    let url = SafeUrl::parse("iroh://someendpoint/v2").expect("valid url");
    assert!(
        matches!(
            is_iroh_next_endpoint_url(&url),
            Err(ConnectorError::UnsupportedUrlPath { .. })
        ),
        "{:?}",
        is_iroh_next_endpoint_url(&url)
    );
}

#[test]
fn garbage_endpoint_id_is_an_invalid_node_id() {
    let err =
        iroh_next_endpoint_url("not-an-endpoint-id").expect_err("garbage is not an endpoint id");
    assert!(
        matches!(err, ConnectorError::InvalidNodeId { .. }),
        "{err:?}"
    );
}

#[test]
fn a_non_iroh_url_has_an_unsupported_scheme() {
    let url = SafeUrl::parse("ws://example.com").expect("valid url");
    let err = IrohConnector::node_id_from_url(&url).expect_err("ws is not iroh");
    assert!(
        matches!(err, ConnectorError::UnsupportedScheme { .. }),
        "{err:?}"
    );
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

/// Both client endpoints refuse an incoming connection attempt instead of
/// queueing it unaccepted, where it and its peer's retransmitted Initials
/// would stay buffered for the life of the endpoint.
#[tokio::test(flavor = "multi_thread")]
async fn client_endpoints_refuse_incoming_connections() {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    // Long enough for a refusal to arrive over loopback, well short of the
    // handshake timeout an unanswered attempt would wait for.
    const REFUSAL: Duration = Duration::from_secs(5);

    let (path_change, _) = tokio::sync::watch::channel(0);
    let connector = IrohConnector::new_no_overrides(None, false, true, Arc::new(path_change))
        .await
        .expect("connector binds");
    let loopback = |addr: SocketAddr| SocketAddr::from((Ipv4Addr::LOCALHOST, addr.port()));

    let dialer = iroh_next::Endpoint::builder(iroh_next::endpoint::presets::Minimal)
        .relay_mode(iroh_next::RelayMode::Disabled)
        .bind()
        .await
        .expect("dialer binds");
    let target = connector.next.bound_sockets().into_iter().fold(
        iroh_next::EndpointAddr::new(connector.next.id()),
        |target, addr| target.with_ip_addr(loopback(addr)),
    );
    let next = tokio::time::timeout(REFUSAL, dialer.connect(target, b"test")).await;
    assert!(
        matches!(next, Ok(Err(_))),
        "next endpoint did not refuse: {next:?}"
    );

    let dialer = iroh::Endpoint::builder()
        .relay_mode(iroh::RelayMode::Disabled)
        .bind()
        .await
        .expect("dialer binds");
    let (v4, _) = connector.stable.bound_sockets();
    let target =
        iroh::NodeAddr::new(connector.stable.node_id()).with_direct_addresses([loopback(v4)]);
    let stable = tokio::time::timeout(REFUSAL, dialer.connect(target, b"test")).await;
    assert!(
        matches!(stable, Ok(Err(_))),
        "stable endpoint did not refuse: {stable:?}"
    );
}

const TIMEOUT_TEST_ALPN: &[u8] = b"fedimint-iroh-timeout-test";

/// How long the test server stops answering. Longer than 0.13's 5s idle
/// timeout, shorter than 0.12's 60s.
const PEER_STALL: std::time::Duration = std::time::Duration::from_secs(8);

/// How long the test watches a connection while its peer is stalled: past
/// 0.13's 5s idle timeout, ending before the peer answers again.
const OBSERVE: std::time::Duration = std::time::Duration::from_secs(7);

/// Run `peer` on a thread of its own with a single-threaded runtime, so a
/// blocking sleep inside it silences everything its endpoint does.
fn spawn_peer<F, Fut>(peer: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = anyhow::Result<()>>,
{
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime builds")
            .block_on(peer())
            .expect("test peer runs");
    });
}

/// Whether a connection made while the iroh timeouts are `legacy` outlives a
/// server that stops answering for [`PEER_STALL`], on iroh 1.0.
async fn v1_connection_outlives_stalled_server(
    client: &iroh_next::Endpoint,
    legacy: bool,
) -> anyhow::Result<bool> {
    use iroh_next::endpoint::presets::Minimal;

    fedimint_core::net::iroh::set_legacy_timeouts(legacy);
    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel();
    spawn_peer(move || async move {
        // The server never times out first and sends no keep-alives of its
        // own, so only the client's idle timeout can end the connection.
        let server = iroh_next::Endpoint::builder(Minimal)
            .relay_mode(iroh_next::RelayMode::Disabled)
            .alpns(vec![TIMEOUT_TEST_ALPN.to_vec()])
            .transport_config(
                iroh_next::endpoint::QuicTransportConfig::builder()
                    .max_idle_timeout(Some(std::time::Duration::from_secs(120).try_into()?))
                    .keep_alive_interval(std::time::Duration::from_secs(600))
                    .build(),
            )
            .bind_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))?
            .bind()
            .await?;
        let addr = iroh_next::EndpointAddr::from_parts(
            server.id(),
            server
                .bound_sockets()
                .into_iter()
                .map(iroh_next::TransportAddr::Ip),
        );
        addr_tx.send(addr).expect("test waits for the address");
        let connection = server
            .accept()
            .await
            .ok_or_else(|| anyhow::anyhow!("server endpoint closed"))?
            .await?;
        fedimint_core::runtime::sleep(std::time::Duration::from_millis(200)).await;
        std::thread::sleep(PEER_STALL);
        drop(connection);
        server.close().await;
        Ok(())
    });
    let connection = connect_next(client, addr_rx.await?, TIMEOUT_TEST_ALPN).await?;
    let closed = tokio::time::timeout(OBSERVE, connection.closed())
        .await
        .ok();
    if let Some(reason) = &closed {
        anyhow::ensure!(
            matches!(reason, iroh_next::endpoint::ConnectionError::TimedOut),
            "connection ended with {reason:?}, expected an idle timeout"
        );
    }
    Ok(closed.is_none())
}

/// As [`v1_connection_outlives_stalled_server`], on iroh 0.35.
async fn v035_connection_outlives_stalled_server(
    client: &iroh::Endpoint,
    legacy: bool,
) -> anyhow::Result<bool> {
    fedimint_core::net::iroh::set_legacy_timeouts(legacy);
    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel();
    spawn_peer(move || async move {
        let mut transport = iroh::endpoint::TransportConfig::default();
        transport.max_idle_timeout(Some(std::time::Duration::from_secs(120).try_into()?));
        transport.keep_alive_interval(None);
        let server = iroh::Endpoint::builder()
            .relay_mode(iroh::RelayMode::Disabled)
            .alpns(vec![TIMEOUT_TEST_ALPN.to_vec()])
            .transport_config(transport)
            .bind_addr_v4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))
            .bind()
            .await?;
        let addr =
            iroh::NodeAddr::new(server.node_id()).with_direct_addresses([server.bound_sockets().0]);
        addr_tx.send(addr).expect("test waits for the address");
        let connection = server
            .accept()
            .await
            .ok_or_else(|| anyhow::anyhow!("server endpoint closed"))?
            .await?;
        fedimint_core::runtime::sleep(std::time::Duration::from_millis(200)).await;
        std::thread::sleep(PEER_STALL);
        drop(connection);
        server.close().await;
        Ok(())
    });
    let connection = connect_stable(client, addr_rx.await?, TIMEOUT_TEST_ALPN)
        .await
        .map_err(|err| anyhow::anyhow!(err))?;
    let closed = tokio::time::timeout(OBSERVE, connection.closed())
        .await
        .ok();
    if let Some(reason) = &closed {
        anyhow::ensure!(
            matches!(reason, iroh::endpoint::ConnectionError::TimedOut),
            "connection ended with {reason:?}, expected an idle timeout"
        );
    }
    Ok(closed.is_none())
}

/// Each new connection takes the iroh timeouts current when it is made, not
/// the ones its endpoint was built with: flipping the switch on running
/// endpoints changes the idle timeout of the connections made after the flip.
#[tokio::test]
async fn connections_take_the_current_iroh_timeouts() -> anyhow::Result<()> {
    // Built while the switch is on, used with it off and then on again.
    fedimint_core::net::iroh::set_legacy_timeouts(true);
    let v1_client = iroh_next::Endpoint::builder(iroh_next::endpoint::presets::Minimal)
        .relay_mode(iroh_next::RelayMode::Disabled)
        .transport_config(super::iroh_next_transport_config(true))
        .bind()
        .await?;
    let v035_client = iroh::Endpoint::builder()
        .relay_mode(iroh::RelayMode::Disabled)
        .transport_config(fedimint_core::net::iroh::iroh_transport_config(true))
        .bind()
        .await?;

    let (v1_off, v035_off) = tokio::try_join!(
        v1_connection_outlives_stalled_server(&v1_client, false),
        v035_connection_outlives_stalled_server(&v035_client, false),
    )?;
    assert!(
        !v1_off,
        "0.13's 5s idle timeout ends the iroh 1.0 connection"
    );
    assert!(
        !v035_off,
        "0.13's 5s idle timeout ends the iroh 0.35 connection"
    );

    let (v1_legacy, v035_legacy) = tokio::try_join!(
        v1_connection_outlives_stalled_server(&v1_client, true),
        v035_connection_outlives_stalled_server(&v035_client, true),
    )?;
    assert!(
        v1_legacy,
        "0.12's 60s idle timeout keeps the iroh 1.0 connection"
    );
    assert!(
        v035_legacy,
        "0.12's 60s idle timeout keeps the iroh 0.35 connection"
    );

    fedimint_core::net::iroh::set_legacy_timeouts(false);
    v1_client.close().await;
    v035_client.close().await;
    Ok(())
}

/// The client's Iroh 1.0 endpoint offers the hybrid post-quantum key exchange,
/// and still reaches guardians that only offer classical groups.
#[tokio::test]
async fn iroh_next_client_offers_post_quantum_key_exchange() {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use iroh_next::endpoint::presets::{Empty, Minimal};
    use iroh_next::{Endpoint, RelayMode};
    use tokio_rustls::rustls::crypto::CryptoProvider;
    use tokio_rustls::rustls::crypto::aws_lc_rs::kx_group;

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
