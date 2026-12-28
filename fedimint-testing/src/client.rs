use std::time::Duration;

use fedimint_client::ClientHandleArc;
use fedimint_client::sm::executor::InactiveOperationStateKeyPrefix;
use fedimint_core::core::OperationId;
use fedimint_core::db::IDatabaseTransactionOpsCoreTyped as _;
use fedimint_core::task::sleep_in_test;
use futures::StreamExt as _;

/// Waits until an operation has ended, then dates its stored states in the
/// opposite order, as a device clock that was set back in between can do.
pub async fn end_with_reversed_states(client: &ClientHandleArc, operation_id: OperationId) {
    while client.has_active_states(operation_id).await {
        sleep_in_test("the operation to end", Duration::from_millis(100)).await;
    }

    let mut dbtx = client.db().begin_transaction().await;
    let mut states = dbtx
        .find_by_prefix(&InactiveOperationStateKeyPrefix { operation_id })
        .await
        .collect::<Vec<_>>()
        .await;
    states.sort_by_key(|(_, meta)| meta.created_at);
    let times = states
        .iter()
        .rev()
        .map(|(_, meta)| meta.created_at)
        .collect::<Vec<_>>();
    for ((key, mut meta), created_at) in states.into_iter().zip(times) {
        meta.created_at = created_at;
        dbtx.insert_entry(&key, &meta).await;
    }
    dbtx.commit_tx().await;
}
