use std::collections::BTreeSet;
use std::future::Future;
use std::net::SocketAddr;

use anyhow::Context as _;
use fedimint_metrics::prometheus::core::Collector;
use fedimint_metrics::prometheus::proto::Metric;
use futures::future::pending;
use futures::{pin_mut, poll};
use iroh_next::endpoint::presets::Minimal;
use iroh_next::{EndpointAddr, RelayMode, SecretKey, TransportAddr};

use super::{
    ApiError, ApiMethod, Arc, BTreeMap, Duration, ModuleInstanceId, Semaphore, UNKNOWN_METHOD,
    VersionedIrohConnection, acquire_iroh_api_permit, api_server_config, api_server_config_next,
    current_server_config, metric_method, record_request_metrics, run_handler,
};
use crate::net::api::API_ENDPOINT_TIMEOUT;

const TEST_ALPN: &[u8] = b"fedimint-iroh-api-adapter-test";

fn has_method_label(metric: &Metric, method: &str) -> bool {
    metric
        .get_label()
        .iter()
        .any(|label| label.name() == "method" && label.value() == method)
}

fn duration_count(method: &str) -> u64 {
    test_metrics()
        .iroh_api_request_duration_seconds
        .collect()
        .into_iter()
        .flat_map(|family| family.metric)
        .filter(|metric| has_method_label(metric, method))
        .map(|metric| metric.histogram.sample_count())
        .sum()
}

fn response_count(method: &str) -> u64 {
    test_metrics()
        .iroh_api_request_response_code
        .collect()
        .into_iter()
        .flat_map(|family| family.metric)
        .filter(|metric| has_method_label(metric, method))
        .map(|metric| metric.counter.value() as u64)
        .sum()
}

fn method_series(metrics: Vec<Metric>, method: &str) -> BTreeSet<Vec<(String, String)>> {
    metrics
        .into_iter()
        .filter(|metric| has_method_label(metric, method))
        .map(|metric| {
            metric
                .label
                .into_iter()
                .map(|label| (label.name().to_owned(), label.value().to_owned()))
                .collect()
        })
        .collect()
}

fn duration_series(method: &str) -> BTreeSet<Vec<(String, String)>> {
    method_series(
        test_metrics()
            .iroh_api_request_duration_seconds
            .collect()
            .into_iter()
            .flat_map(|family| family.metric)
            .collect(),
        method,
    )
}

fn response_series(method: &str) -> BTreeSet<Vec<(String, String)>> {
    method_series(
        test_metrics()
            .iroh_api_request_response_code
            .collect()
            .into_iter()
            .flat_map(|family| family.metric)
            .collect(),
        method,
    )
}

#[tokio::test]
async fn bounds_method_labels_for_all_iroh_request_metrics() {
    const CORE_METHOD: &str = "metrics_test_core";
    const MODULE_ID: ModuleInstanceId = 42;
    const MODULE_METHOD: &str = "metrics_test_module";
    const MODULE_LABEL: &str = "42-metrics_test_module";

    let core = BTreeMap::from([(CORE_METHOD.to_owned(), true)]);
    let modules = BTreeMap::from([(
        MODULE_ID,
        BTreeMap::from([(MODULE_METHOD.to_owned(), true)]),
    )]);
    let hostile_methods = [
        ApiMethod::Core("metrics_test_unknown_core".to_owned()),
        ApiMethod::Core("metrics_test_unknown_core_!@#$%^&*()".to_owned()),
        ApiMethod::Module(MODULE_ID, "metrics_test_unknown_module_method".to_owned()),
        ApiMethod::Module(
            MODULE_ID,
            "metrics_test_unknown_module_method_with_a_long_suffix".to_owned(),
        ),
        ApiMethod::Module(43, "metrics_test_unknown_module".to_owned()),
        ApiMethod::Module(44, "metrics_test_unknown_module_!@#$%^&*()".to_owned()),
    ];

    assert_eq!(
        metric_method(&core, &modules, &ApiMethod::Core(CORE_METHOD.to_owned())),
        CORE_METHOD
    );
    assert_eq!(
        metric_method(
            &core,
            &modules,
            &ApiMethod::Module(MODULE_ID, MODULE_METHOD.to_owned())
        ),
        MODULE_LABEL
    );
    for method in &hostile_methods {
        assert_eq!(metric_method(&core, &modules, method), UNKNOWN_METHOD);
    }

    let duration_before = [
        duration_count(CORE_METHOD),
        duration_count(MODULE_LABEL),
        duration_count(UNKNOWN_METHOD),
    ];
    let response_before = [
        response_count(CORE_METHOD),
        response_count(MODULE_LABEL),
        response_count(UNKNOWN_METHOD),
    ];

    record_request_metrics(
        test_metrics(),
        &core,
        &modules,
        &ApiMethod::Core(CORE_METHOD.to_owned()),
        "default",
        async { Ok::<_, ApiError>(()) },
    )
    .await
    .expect("registered core request succeeds");
    record_request_metrics(
        test_metrics(),
        &core,
        &modules,
        &ApiMethod::Module(MODULE_ID, MODULE_METHOD.to_owned()),
        "next",
        async { Ok::<_, ApiError>(()) },
    )
    .await
    .expect("registered module request succeeds");
    for method in &hostile_methods {
        record_request_metrics(test_metrics(), &core, &modules, method, "default", async {
            Err::<(), _>(ApiError::not_found("test rejection".to_owned()))
        })
        .await
        .expect_err("unregistered request is rejected");
    }

    {
        let cancelled_method = ApiMethod::Core("metrics_test_cancelled_attacker_input".to_owned());
        let cancelled = record_request_metrics(
            test_metrics(),
            &core,
            &modules,
            &cancelled_method,
            "default",
            pending::<Result<(), ApiError>>(),
        );
        pin_mut!(cancelled);
        assert!(poll!(cancelled.as_mut()).is_pending());
    }

    assert_eq!(duration_count(CORE_METHOD) - duration_before[0], 1);
    assert_eq!(duration_count(MODULE_LABEL) - duration_before[1], 1);
    assert_eq!(
        duration_count(UNKNOWN_METHOD) - duration_before[2],
        hostile_methods.len() as u64 + 1
    );
    assert_eq!(response_count(CORE_METHOD) - response_before[0], 1);
    assert_eq!(response_count(MODULE_LABEL) - response_before[1], 1);
    assert_eq!(
        response_count(UNKNOWN_METHOD) - response_before[2],
        hostile_methods.len() as u64
    );
    assert_eq!(duration_series(UNKNOWN_METHOD).len(), 1);
    let unknown_response_series = response_series(UNKNOWN_METHOD);
    assert_eq!(unknown_response_series.len(), 1);
    assert!(unknown_response_series.iter().any(|labels| {
        labels
            .iter()
            .any(|(name, value)| name == "code" && value == "404")
            && labels
                .iter()
                .any(|(name, value)| name == "type" && value == "default")
    }));
    assert!(response_series(CORE_METHOD).iter().any(|labels| {
        labels
            .iter()
            .any(|(name, value)| name == "code" && value == "0")
            && labels
                .iter()
                .any(|(name, value)| name == "type" && value == "default")
    }));
    assert!(response_series(MODULE_LABEL).iter().any(|labels| {
        labels
            .iter()
            .any(|(name, value)| name == "code" && value == "0")
            && labels
                .iter()
                .any(|(name, value)| name == "type" && value == "next")
    }));

    for method in hostile_methods
        .iter()
        .map(ToString::to_string)
        .chain(["metrics_test_cancelled_attacker_input".to_owned()])
    {
        assert!(duration_series(&method).is_empty());
        assert!(response_series(&method).is_empty());
    }
}

#[tokio::test]
async fn panicking_handler_returns_an_error_instead_of_unwinding() {
    let error = run_handler(None, "test_endpoint", async { panic!("handler panic") })
        .await
        .expect_err("a panicking handler is reported as a server error");

    assert_eq!(error.code, 500);

    let error = run_handler(Some(3), "test_endpoint", async {
        panic!("module handler panic")
    })
    .await
    .expect_err("a panicking module handler is reported as a server error");

    assert_eq!(error.code, 500);
}

#[tokio::test(start_paused = true)]
async fn handler_results_before_deadline_are_preserved() {
    for module_id in [None, Some(3)] {
        let response = run_handler(module_id, "test_endpoint", async {
            fedimint_core::runtime::sleep(API_ENDPOINT_TIMEOUT / 2).await;
            Ok(serde_json::json!({"answer": 42}))
        })
        .await
        .expect("a handler that completes within the budget succeeds");
        assert_eq!(response, serde_json::json!({"answer": 42}));

        let error = run_handler(module_id, "test_endpoint", async {
            Err(ApiError::unauthorized())
        })
        .await
        .expect_err("endpoint errors are not replaced by a timeout");
        assert_eq!(error.code, 401);
        assert_eq!(error.message, "Invalid authorization");
    }
}

#[tokio::test(start_paused = true)]
async fn handler_deadline_returns_timeout_and_drops_pending_work() {
    for module_id in [None, Some(3)] {
        let limit = Arc::new(Semaphore::new(1));
        let permit = limit.clone().acquire_owned().await.unwrap();
        let (dropped_tx, mut dropped_rx) = tokio::sync::oneshot::channel::<()>();
        let handler = async move {
            // Model resources owned by a parked endpoint, independently of its
            // transport's response-writing lifetime.
            let _permit = permit;
            let _dropped = dropped_tx;
            pending().await
        };
        let mut response = Box::pin(run_handler(module_id, "test_endpoint", handler));

        assert!(poll!(response.as_mut()).is_pending());
        tokio::time::advance(
            API_ENDPOINT_TIMEOUT
                .checked_sub(Duration::from_millis(1))
                .expect("the endpoint deadline exceeds one millisecond"),
        )
        .await;
        assert!(poll!(response.as_mut()).is_pending());
        assert_eq!(limit.available_permits(), 0);
        assert!(matches!(
            dropped_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));

        tokio::time::advance(Duration::from_millis(1)).await;
        let std::task::Poll::Ready(response) = poll!(response.as_mut()) else {
            panic!("the handler must stop when its request budget expires");
        };
        let error = response.expect_err("the handler budget is exhausted");
        assert_eq!(error.code, -32000);
        assert_eq!(error.message, "Request timeout");
        assert_eq!(
            serde_json::to_value(&error).unwrap(),
            serde_json::json!({"code": -32000, "message": "Request timeout"})
        );
        assert_eq!(limit.available_permits(), 1);
        assert!(matches!(
            dropped_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn dropping_handler_wrapper_before_deadline_drops_pending_work() {
    let limit = Arc::new(Semaphore::new(1));
    let permit = limit.clone().acquire_owned().await.unwrap();
    let (dropped_tx, mut dropped_rx) = tokio::sync::oneshot::channel::<()>();
    let handler = async move {
        let _permit = permit;
        let _dropped = dropped_tx;
        pending().await
    };
    let mut response = Box::pin(run_handler(None, "test_endpoint", handler));

    assert!(poll!(response.as_mut()).is_pending());
    assert_eq!(limit.available_permits(), 0);
    drop(response);

    assert_eq!(limit.available_permits(), 1);
    assert!(matches!(
        dropped_rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Closed)
    ));
}

#[tokio::test]
async fn shared_connection_limit_applies_across_versions() {
    let limit = Arc::new(Semaphore::new(1));
    let legacy_permit = acquire_iroh_api_permit(&limit, 1, "0.35", "connection").await;

    assert!(
        tokio::time::timeout(
            Duration::from_millis(20),
            acquire_iroh_api_permit(&limit, 1, "1.0", "connection"),
        )
        .await
        .is_err()
    );

    drop(legacy_permit);
    let _permit = tokio::time::timeout(
        Duration::from_secs(1),
        acquire_iroh_api_permit(&limit, 1, "1.0", "connection"),
    )
    .await
    .expect("v1 acquires the shared permit after the legacy connection releases it");
}

#[tokio::test]
async fn iroh_v1_request_uses_shared_stream_adapter() -> anyhow::Result<()> {
    let server = iroh_next::Endpoint::builder(Minimal)
        .relay_mode(RelayMode::Disabled)
        .secret_key(SecretKey::from_bytes(&[11; 32]))
        .alpns(vec![TEST_ALPN.to_vec()])
        .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))?
        .bind()
        .await?;
    let client = iroh_next::Endpoint::builder(Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await?;
    let server_addr = EndpointAddr::from_parts(
        server.id(),
        server.bound_sockets().into_iter().map(TransportAddr::Ip),
    );
    let (client_done_tx, client_done_rx) = tokio::sync::oneshot::channel();

    let server_request = async {
        let incoming = server.accept().await.context("server endpoint closed")?;
        let connection = incoming.accept()?.await?;
        let (send, mut recv) = VersionedIrohConnection::Next(connection)
            .accept_bi()
            .await?;
        assert_eq!(recv.read_request().await?, b"request");
        send.write_response(b"response").await?;
        client_done_rx.await?;
        anyhow::Ok(())
    };
    let client_request = async {
        let connection = client.connect(server_addr, TEST_ALPN).await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(b"request").await?;
        send.finish()?;
        let response = recv.read_to_end(100_000).await?;
        anyhow::ensure!(response == b"response");
        client_done_tx.send(()).expect("server is still running");
        anyhow::Ok(())
    };

    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(server_request, client_request)
    })
    .await
    .context("Iroh v1 adapter test timed out")??;
    client.close().await;
    server.close().await;
    Ok(())
}

/// How long the test peer stops answering. Longer than 0.13's 5s idle timeout,
/// shorter than 0.12's 60s.
const PEER_STALL: Duration = Duration::from_secs(8);

/// How long the test watches a connection while its peer is stalled: past
/// 0.13's 5s idle timeout, ending before the peer answers again.
const OBSERVE: Duration = Duration::from_secs(7);

/// Run `peer` on a thread of its own with a single-threaded runtime, so a
/// blocking sleep inside it silences everything its endpoint does.
fn spawn_peer<F, Fut>(peer: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = anyhow::Result<()>>,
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

/// Whether an API connection accepted while the iroh timeouts are `legacy`
/// outlives a client that stops answering for [`PEER_STALL`], on iroh 1.0.
async fn v1_api_connection_outlives_stalled_client(
    server: &iroh_next::Endpoint,
    server_configs: &[Arc<iroh_next::endpoint::ServerConfig>; 2],
    legacy: bool,
) -> anyhow::Result<bool> {
    fedimint_core::net::iroh::set_legacy_timeouts(legacy);
    let server_addr = EndpointAddr::from_parts(
        server.id(),
        server.bound_sockets().into_iter().map(TransportAddr::Ip),
    );
    spawn_peer(move || async move {
        // The client never times out first and sends no keep-alives of its
        // own, so only the server's idle timeout can end the connection.
        let client = iroh_next::Endpoint::builder(Minimal)
            .relay_mode(RelayMode::Disabled)
            .transport_config(
                iroh_next::endpoint::QuicTransportConfig::builder()
                    .max_idle_timeout(Some(Duration::from_secs(120).try_into()?))
                    .keep_alive_interval(Duration::from_secs(600))
                    .build(),
            )
            .bind()
            .await?;
        let connection = client.connect(server_addr, TEST_ALPN).await?;
        fedimint_core::runtime::sleep(Duration::from_millis(200)).await;
        std::thread::sleep(PEER_STALL);
        drop(connection);
        client.close().await;
        Ok(())
    });
    let connection = server
        .accept()
        .await
        .context("server endpoint closed")?
        .accept_with(current_server_config(server_configs))?
        .await?;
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

/// As [`v1_api_connection_outlives_stalled_client`], on iroh 0.35.
async fn v035_api_connection_outlives_stalled_client(
    server: &iroh::Endpoint,
    server_configs: &[Arc<iroh::endpoint::ServerConfig>; 2],
    legacy: bool,
) -> anyhow::Result<bool> {
    fedimint_core::net::iroh::set_legacy_timeouts(legacy);
    let server_addr =
        iroh::NodeAddr::new(server.node_id()).with_direct_addresses([server.bound_sockets().0]);
    spawn_peer(move || async move {
        let mut transport = iroh::endpoint::TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(120).try_into()?));
        transport.keep_alive_interval(None);
        let client = iroh::Endpoint::builder()
            .relay_mode(iroh::RelayMode::Disabled)
            .transport_config(transport)
            .bind()
            .await?;
        let connection = client.connect(server_addr, TEST_ALPN).await?;
        fedimint_core::runtime::sleep(Duration::from_millis(200)).await;
        std::thread::sleep(PEER_STALL);
        drop(connection);
        client.close().await;
        Ok(())
    });
    let connection = server
        .accept()
        .await
        .context("server endpoint closed")?
        .accept_with(current_server_config(server_configs))?
        .await?;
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

/// The API accepts each connection with the iroh timeouts current at that
/// moment: flipping the switch on a running process changes the idle timeout
/// of the connections accepted after the flip.
#[tokio::test]
async fn api_accepts_new_connections_with_the_current_iroh_timeouts() -> anyhow::Result<()> {
    let _switch = crate::config::driven::FEATURES_SWITCH.lock().await;
    // Built while the switch is on, used with it off and then on again.
    fedimint_core::net::iroh::set_legacy_timeouts(true);
    let v1_server = iroh_next::Endpoint::builder(Minimal)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![TEST_ALPN.to_vec()])
        .transport_config(fedimint_connectors::iroh::iroh_next_transport_config(true))
        .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))?
        .bind()
        .await?;
    let v035_server = iroh::Endpoint::builder()
        .relay_mode(iroh::RelayMode::Disabled)
        .alpns(vec![TEST_ALPN.to_vec()])
        .transport_config(fedimint_core::net::iroh::iroh_transport_config(true))
        .bind_addr_v4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            0,
        ))
        .bind()
        .await?;
    // Built once, as the API listeners do.
    let v1_configs =
        [false, true].map(|legacy| api_server_config_next(&v1_server, TEST_ALPN, legacy));
    let v035_configs =
        [false, true].map(|legacy| api_server_config(&v035_server, TEST_ALPN, legacy));

    let (v1_off, v035_off) = tokio::try_join!(
        v1_api_connection_outlives_stalled_client(&v1_server, &v1_configs, false),
        v035_api_connection_outlives_stalled_client(&v035_server, &v035_configs, false),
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
        v1_api_connection_outlives_stalled_client(&v1_server, &v1_configs, true),
        v035_api_connection_outlives_stalled_client(&v035_server, &v035_configs, true),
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
    v1_server.close().await;
    v035_server.close().await;
    Ok(())
}

/// The process-wide server metrics, which these tests observe.
fn test_metrics() -> &'static crate::metrics::ServerMetrics {
    static METRICS: std::sync::LazyLock<crate::metrics::ServerMetrics> =
        std::sync::LazyLock::new(|| {
            crate::metrics::ServerMetrics::new(&fedimint_metrics::MetricsScope::ProcessWide)
        });
    &METRICS
}

/// Bytes of a request of `len` bytes that the server reads over iroh 1.0, or
/// the error it gives up with.
async fn v1_read_request_of(len: usize) -> anyhow::Result<anyhow::Result<usize>> {
    let server = iroh_next::Endpoint::builder(Minimal)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![TEST_ALPN.to_vec()])
        .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))?
        .bind()
        .await?;
    let client = iroh_next::Endpoint::builder(Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await?;
    let server_addr = EndpointAddr::from_parts(
        server.id(),
        server.bound_sockets().into_iter().map(TransportAddr::Ip),
    );
    let (read_tx, read_rx) = tokio::sync::oneshot::channel();
    let server_side = async {
        let connection = server
            .accept()
            .await
            .context("server endpoint closed")?
            .accept()?
            .await?;
        let (_send, mut recv) = VersionedIrohConnection::Next(connection)
            .accept_bi()
            .await?;
        let read = recv.read_request().await.map(|request| request.len());
        read_tx.send(()).expect("client is still running");
        anyhow::Ok(read)
    };
    let client_side = async {
        let connection = client.connect(server_addr, TEST_ALPN).await?;
        let (mut send, _recv) = connection.open_bi().await?;
        // The server stops reading an oversized request, which fails the
        // rest of this write; only the server's verdict matters.
        let _ = send.write_all(&vec![b'a'; len]).await;
        let _ = send.finish();
        // Keep the connection open until the server has read.
        let _ = read_rx.await;
        anyhow::Ok(())
    };
    let (read, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(server_side, client_side)
    })
    .await
    .context("iroh 1.0 request test timed out")??;
    client.close().await;
    server.close().await;
    Ok(read)
}

/// As [`v1_read_request_of`], on iroh 0.35.
async fn v035_read_request_of(len: usize) -> anyhow::Result<anyhow::Result<usize>> {
    let server = iroh::Endpoint::builder()
        .relay_mode(iroh::RelayMode::Disabled)
        .alpns(vec![TEST_ALPN.to_vec()])
        .bind_addr_v4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            0,
        ))
        .bind()
        .await?;
    let client = iroh::Endpoint::builder()
        .relay_mode(iroh::RelayMode::Disabled)
        .bind()
        .await?;
    let server_addr =
        iroh::NodeAddr::new(server.node_id()).with_direct_addresses([server.bound_sockets().0]);
    let (read_tx, read_rx) = tokio::sync::oneshot::channel();
    let server_side = async {
        let connection = server
            .accept()
            .await
            .context("server endpoint closed")?
            .accept()?
            .await?;
        let (_send, mut recv) = VersionedIrohConnection::Legacy(connection)
            .accept_bi()
            .await?;
        let read = recv.read_request().await.map(|request| request.len());
        read_tx.send(()).expect("client is still running");
        anyhow::Ok(read)
    };
    let client_side = async {
        let connection = client.connect(server_addr, TEST_ALPN).await?;
        let (mut send, _recv) = connection.open_bi().await?;
        let _ = send.write_all(&vec![b'a'; len]).await;
        let _ = send.finish();
        let _ = read_rx.await;
        anyhow::Ok(())
    };
    let (read, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(server_side, client_side)
    })
    .await
    .context("iroh 0.35 request test timed out")??;
    client.close().await;
    server.close().await;
    Ok(read)
}

/// The Iroh API reads a request up to the websocket API's 10 MiB limit, on
/// both iroh versions, and refuses one byte more. A `fedi-social` recovery
/// request carries its verification video and runs far past the 100 kB this
/// limit used to be.
#[tokio::test]
async fn iroh_api_reads_requests_up_to_the_api_limit() -> anyhow::Result<()> {
    const TEN_MIB: usize = 10 * 1024 * 1024;

    assert_eq!(v1_read_request_of(TEN_MIB).await?.ok(), Some(TEN_MIB));
    assert_eq!(v035_read_request_of(TEN_MIB).await?.ok(), Some(TEN_MIB));

    assert!(
        v1_read_request_of(TEN_MIB + 1).await?.is_err(),
        "iroh 1.0 reads a request past the limit"
    );
    assert!(
        v035_read_request_of(TEN_MIB + 1).await?.is_err(),
        "iroh 0.35 reads a request past the limit"
    );
    Ok(())
}
