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

    use iroh_next::endpoint::presets::Empty;
    use iroh_next::{Endpoint, RelayMode};
    use tokio_rustls::rustls::crypto::CryptoProvider;
    use tokio_rustls::rustls::crypto::aws_lc_rs::kx_group;

    const ALPN: &[u8] = b"test-api";

    let server = async |provider: CryptoProvider| {
        let server = Endpoint::builder(Empty)
            .crypto_provider(Arc::new(provider))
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
    let (ml_kem_only, ml_kem_task) = server(CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..fedimint_core::rustls::crypto_provider()
    })
    .await;
    // The groups are explicit because iroh's own provider offers ML-KEM when a
    // crate enables its default features.
    let (classical, classical_task) = server(CryptoProvider {
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        ..fedimint_core::rustls::crypto_provider()
    })
    .await;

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
        ServerResult::<&'static str>::Err(ServerError::Connection("blocked".into()))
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
    use crate::{Connector as _, IROH_NEXT_FALLBACK_DELAY, iroh_next_endpoint_url_with_fallback};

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
    let url = iroh_next_endpoint_url_with_fallback(&blocked_id.to_string(), &stable_url).unwrap();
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

/// A replaced connector lets a request to a gateway finish before it closes.
#[tokio::test(flavor = "multi_thread")]
async fn closing_waits_for_requests_to_gateways() -> anyhow::Result<()> {
    use std::sync::Arc;
    use std::time::Duration;

    use fedimint_core::module::{FEDIMINT_GATEWAY_ALPN, IrohGatewayResponse};
    use tokio::sync::oneshot;

    use crate::Connector as _;

    let gateway = iroh::Endpoint::builder()
        .relay_mode(iroh::RelayMode::Disabled)
        .bind_addr_v4("127.0.0.1:0".parse()?)
        .alpns(vec![FEDIMINT_GATEWAY_ALPN.to_vec()])
        .bind()
        .await?;
    let id = gateway.node_id();
    let addr = gateway.bound_sockets().0;
    let (asked_tx, asked) = oneshot::channel();
    let (answer, answer_rx) = oneshot::channel::<()>();
    fedimint_core::runtime::spawn("test gateway", async move {
        let connection = gateway.accept().await.expect("dialed").await.unwrap();
        let (mut sink, mut stream) = connection.accept_bi().await.unwrap();
        stream.read_to_end(1000).await.unwrap();
        asked_tx.send(()).unwrap();
        answer_rx.await.unwrap();
        let response = IrohGatewayResponse {
            status: 200,
            body: "preimage".into(),
        };
        sink.write_all(&serde_json::to_vec(&response).unwrap())
            .await
            .unwrap();
        sink.finish().unwrap();
        connection.closed().await;
    });

    let connector = Arc::new(
        IrohConnector::new_no_overrides(
            None,
            false,
            true,
            Arc::new(tokio::sync::watch::channel(0).0),
        )
        .await?
        .with_connection_override(id, iroh::NodeAddr::new(id).with_direct_addresses([addr])),
    );
    let connection = connector
        .connect_gateway(&SafeUrl::parse(&format!("iroh://{id}"))?)
        .await?;
    let request = fedimint_core::runtime::spawn("test request", async move {
        connection
            .request(None, reqwest::Method::POST, "/pay_invoice", None)
            .await
    });
    asked.await?;

    let mut closing = fedimint_core::runtime::spawn("test close", {
        let connector = connector.clone();
        async move { connector.close().await }
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut closing)
            .await
            .is_err(),
        "closed under a request"
    );
    answer.send(()).expect("the gateway waits");
    assert_eq!(request.await??, "preimage");
    tokio::time::timeout(Duration::from_secs(10), closing).await??;
    Ok(())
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
