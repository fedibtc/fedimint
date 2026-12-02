use super::{Duration, JoinAllError, TaskGroup, sleep};

#[test_log::test(tokio::test)]
async fn shutdown_task_group_after() -> Result<(), JoinAllError> {
    let tg = TaskGroup::new();
    tg.spawn("shutdown waiter", |handle| async move {
        handle.make_shutdown_rx().await;
    });
    sleep(Duration::from_millis(10)).await;
    tg.shutdown_join_all(None).await?;
    Ok(())
}

#[test_log::test(tokio::test)]
async fn shutdown_task_group_before() -> Result<(), JoinAllError> {
    let tg = TaskGroup::new();
    tg.spawn("shutdown waiter", |handle| async move {
        sleep(Duration::from_millis(10)).await;
        handle.make_shutdown_rx().await;
    });
    tg.shutdown_join_all(None).await?;
    Ok(())
}

#[test_log::test(tokio::test)]
async fn shutdown_task_subgroup_after() -> Result<(), JoinAllError> {
    let tg = TaskGroup::new();
    tg.make_subgroup()
        .spawn("shutdown waiter", |handle| async move {
            handle.make_shutdown_rx().await;
        });
    sleep(Duration::from_millis(10)).await;
    tg.shutdown_join_all(None).await?;
    Ok(())
}

#[test_log::test(tokio::test)]
async fn shutdown_task_subgroup_before() -> Result<(), JoinAllError> {
    let tg = TaskGroup::new();
    tg.make_subgroup()
        .spawn("shutdown waiter", |handle| async move {
            sleep(Duration::from_millis(10)).await;
            handle.make_shutdown_rx().await;
        });
    tg.shutdown_join_all(None).await?;
    Ok(())
}

#[test_log::test(tokio::test)]
async fn join_all_reports_tasks_that_did_not_finish_cleanly() {
    let tg = TaskGroup::new();
    tg.spawn("panics", |_handle| async { panic!("boom") });
    // Join immediately: a task that has already finished (or panicked) removes its
    // own join handle from the group, so it must still be pending when
    // `join_all` collects. `#[tokio::test]` runs single-threaded and `join_all`
    // drains the handle map before its first await, so the panicking task is
    // still registered.
    let err: JoinAllError = tg
        .join_all(None)
        .await
        .expect_err("a panicked task is not a clean finish");
    assert_eq!(err.errors.len(), 1);
    assert!(
        err.to_string()
            .starts_with("1 tasks did not finish cleanly")
    );
}

/// The name of the span that parents the spawn span of a task spawned in `tg`.
async fn spawn_parent(tg: &TaskGroup) -> Option<&'static str> {
    use tracing_subscriber::registry::LookupSpan as _;
    tg.spawn("probe", |_| async {
        let id = tracing::Span::current().id()?;
        tracing::dispatcher::get_default(|dispatch| {
            let registry = dispatch.downcast_ref::<tracing_subscriber::Registry>()?;
            let spawn = registry.span(&id)?;
            Some(spawn.parent()?.name())
        })
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn tasks_of_a_group_in_a_span_run_under_it_and_so_do_its_subgroups() {
    let _subscriber = tracing::subscriber::set_default(tracing_subscriber::Registry::default());
    let seat = tracing::info_span!("seat");
    let tg = TaskGroup::new_in_span(seat);

    assert_eq!(spawn_parent(&tg).await, Some("seat"));
    assert_eq!(spawn_parent(&tg.make_subgroup()).await, Some("seat"));
    // An explicit span still wins.
    let explicit = tg
        .spawn_with_span(tracing::info_span!("explicit"), "probe", |_| async {
            use tracing_subscriber::registry::LookupSpan as _;
            let id = tracing::Span::current().id()?;
            tracing::dispatcher::get_default(|dispatch| {
                let registry = dispatch.downcast_ref::<tracing_subscriber::Registry>()?;
                Some(registry.span(&id)?.parent()?.name())
            })
        })
        .await
        .unwrap();
    assert_eq!(explicit, Some("explicit"));
    // A plain group keeps detaching its tasks from the spawner's span.
    let _entered = tracing::info_span!("spawner").entered();
    assert_eq!(spawn_parent(&TaskGroup::new()).await, None);
    drop(_entered);
    tg.shutdown_join_all(None).await.unwrap();
}
