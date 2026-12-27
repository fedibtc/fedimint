use super::{
    ApiMethod, ApiRequestErased, Arc, ConnectorRegistry, IConnection, IGuardianConnection, Mutex,
    SafeUrl, ServerResult, Value, apply, async_trait_maybe_send, iroh_next_endpoint_url,
    iroh_next_endpoint_url_with_fallback, watch,
};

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

    fn close(&self) {
        self.connected.send_replace(false);
    }
}

#[apply(async_trait_maybe_send!)]
impl IGuardianConnection for TestConnection {
    async fn request(&self, _method: ApiMethod, _request: ApiRequestErased) -> ServerResult<Value> {
        Ok(Value::Null)
    }
}

#[tokio::test]
async fn http_gateway_connection_is_cached_but_does_not_outlive_the_pool() {
    use std::time::Duration;

    use fedimint_core::runtime::timeout;

    for url in ["http://gateway.example/", "https://gateway.example/"] {
        let registry = ConnectorRegistry::build_from_client_defaults().bind().await;
        let pool = super::ConnectionPool::new(registry);
        let url: SafeUrl = url.parse().unwrap();
        // Creating the real HTTP wrapper needs no server until the first request.
        let create = |url, _, registry: ConnectorRegistry| async move {
            Ok(registry.connect_gateway(&url).await.unwrap())
        };
        let first = pool
            .get_or_create_connection(&url, None, create)
            .await
            .unwrap();
        let other = pool.clone();
        let active = pool.get_active_connection_receiver();
        assert!(active.borrow().contains(&url));
        assert!(first.is_connected());
        let weak = Arc::downgrade(&first);
        drop(first);

        drop(pool);
        let cached = other
            .get_or_create_connection(&url, None, create)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&cached, &weak.upgrade().unwrap()));
        drop(cached);
        drop(other);
        assert!(active.has_changed().is_err(), "pool sender still alive");
        // The spawned task may still have to run to release its connection.
        timeout(Duration::from_secs(1), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("disconnect watcher retained the gateway connection");
    }
}

#[tokio::test]
async fn shared_pool_single_flights_and_reconnects_by_full_url() {
    let registry = ConnectorRegistry::build_from_server_defaults().bind().await;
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

    let mut active = second_pool.get_active_connection_receiver();
    assert!(active.borrow().contains(&url));
    connections.lock().unwrap()[0].connected.send_replace(false);
    // Without any further request, the watcher must remove this connection.
    fedimint_core::runtime::timeout(
        std::time::Duration::from_secs(1),
        active.wait_for(|urls| urls.is_empty()),
    )
    .await
    .expect("no disconnect notification")
    .expect("the pool is still alive");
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

#[tokio::test(start_paused = true)]
async fn reset_closes_connections_and_dials_fresh_ones() {
    let registry = ConnectorRegistry::build_from_server_defaults().bind().await;
    let guardians = registry.guardian_connection_pool(None);
    let other = super::ConnectionPool::<dyn IGuardianConnection>::new(registry.clone());
    let create = |_: SafeUrl, _: Option<String>, _: ConnectorRegistry| async {
        Ok(Arc::new(TestConnection {
            connected: watch::channel(true).0,
        }) as Arc<dyn IGuardianConnection>)
    };
    let used: SafeUrl = "ws://used.example/".parse().unwrap();
    let idle: SafeUrl = "ws://idle.example/".parse().unwrap();
    let old_used = guardians
        .get_or_create_connection(&used, None, create)
        .await
        .unwrap();
    let old_idle = other
        .get_or_create_connection(&idle, None, create)
        .await
        .unwrap();

    registry.reset_connections();

    // The very next request gets a new connection, without the pause that
    // follows a lost one.
    let started = fedimint_core::runtime::Instant::now();
    let fresh = guardians
        .get_or_create_connection(&used, None, create)
        .await
        .unwrap();
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);
    assert!(!Arc::ptr_eq(&old_used, &fresh));
    assert!(!old_used.is_connected());

    // A connection nobody asks for is closed too, in every pool.
    let mut active = other.get_active_connection_receiver();
    fedimint_core::runtime::timeout(
        std::time::Duration::from_secs(1),
        active.wait_for(|urls| urls.is_empty()),
    )
    .await
    .expect("idle connection is dropped")
    .expect("the pool is still alive");
    assert!(!old_idle.is_connected());

    // The fresh connection outlives the watcher of the old one.
    fedimint_core::runtime::sleep(std::time::Duration::from_secs(1)).await;
    let same = guardians
        .get_or_create_connection(&used, None, create)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&fresh, &same));
    assert!(fresh.is_connected());
}

/// An attempt to connect that is under way during a reset goes over a replaced
/// connector. Nobody may wait for it any more, neither those who already did
/// nor a later request.
#[tokio::test(start_paused = true)]
async fn reset_starts_attempts_under_way_over() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let registry = ConnectorRegistry::build_from_server_defaults().bind().await;
    let pool = registry.guardian_connection_pool(None);
    let url: SafeUrl = "ws://guardian.example/".parse().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let create = {
        let attempts = attempts.clone();
        move |_: SafeUrl, _: Option<String>, _: ConnectorRegistry| {
            let attempts = attempts.clone();
            async move {
                if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                    std::future::pending::<()>().await;
                }
                Ok(Arc::new(TestConnection {
                    connected: watch::channel(true).0,
                }) as Arc<dyn IGuardianConnection>)
            }
        }
    };
    let (leader, follower, later) = fedimint_core::runtime::timeout(
        Duration::from_secs(1),
        futures::future::join3(
            pool.get_or_create_connection(&url, None, create.clone()),
            pool.get_or_create_connection(&url, None, create.clone()),
            async {
                fedimint_core::runtime::sleep(Duration::from_millis(500)).await;
                registry.reset_connections();
                pool.get_or_create_connection(&url, None, create.clone())
                    .await
            },
        ),
    )
    .await
    .expect("nobody waits for the attempt from before the reset");
    let leader = leader.unwrap();
    assert!(Arc::ptr_eq(&leader, &follower.unwrap()));
    assert!(Arc::ptr_eq(&leader, &later.unwrap()));
    assert!(leader.is_connected());
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    assert!(
        pool.get_active_connection_receiver()
            .borrow()
            .contains(&url)
    );
}

/// A reset hands out a new connection to a gateway but leaves the old one open
/// for the requests in flight on it, like any connection without an explicit
/// close.
#[tokio::test]
async fn reset_leaves_requests_to_gateways_in_flight() {
    let registry = ConnectorRegistry::build_from_client_defaults().bind().await;
    let pool = super::ConnectionPool::new(registry.clone());
    let url: SafeUrl = "https://gateway.example/".parse().unwrap();
    let create = |url, _, registry: ConnectorRegistry| async move {
        Ok(registry.connect_gateway(&url).await.unwrap())
    };
    let in_flight = pool
        .get_or_create_connection(&url, None, create)
        .await
        .unwrap();
    registry.reset_connections();
    let fresh = pool
        .get_or_create_connection(&url, None, create)
        .await
        .unwrap();
    assert!(!Arc::ptr_eq(&in_flight, &fresh));
    assert!(in_flight.is_connected());
}

// A parked mint recovery request must not block requests to other guardians.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn unpolled_request_does_not_block_the_pool() {
    use std::future::Future as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Context;
    use std::time::Duration;

    let registry = ConnectorRegistry::build_from_server_defaults().bind().await;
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
            fedimint_core::runtime::spawn("pool test request loop", async move {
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
    let registry = ConnectorRegistry::build_from_server_defaults().bind().await;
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

/// An override for an advertised Iroh 1.0 URL still applies once the URL
/// carries the internal fallback, keeps the `/v1` marker, and drops the
/// fallback.
#[tokio::test]
async fn override_matches_advertised_url_with_fallback() {
    let next_id = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    let stable: SafeUrl = "iroh://d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        .parse()
        .unwrap();
    let advertised = iroh_next_endpoint_url(next_id).unwrap();
    let with_fallback = iroh_next_endpoint_url_with_fallback(next_id, &stable).unwrap();
    assert_ne!(
        advertised.clone().to_unsafe(),
        with_fallback.clone().to_unsafe()
    );

    let target: SafeUrl = "iroh://0f2fe4bea7e5e5a5cd60d9a8e7cfbd9c35f4f1b0f4d4c0a1db6b4c8d8e0a5b4c"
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
            .await;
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
