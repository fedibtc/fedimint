use super::{
    ApiMethod, ApiRequestErased, Arc, ConnectorRegistry, IConnection, IGuardianConnection, Mutex,
    SafeUrl, ServerResult, Value, apply, async_trait_maybe_send, watch,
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
