use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use assert_matches::assert_matches;
use async_stream::stream;
use bitcoin::Amount;
use fedimint_api_client::api::FederationApiExt as _;
use fedimint_client::db::DbKeyPrefix;
use fedimint_client::error::OperationLookupError;
use fedimint_client::secret::{PlainRootSecretStrategy, RootSecretStrategy};
use fedimint_client::{ClientHandleArc, RootSecret};
use fedimint_core::core::{ModuleInstanceId, OperationId};
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped};
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::impl_db_record;
use fedimint_core::module::ApiRequestErased;
use fedimint_core::task::{sleep, sleep_in_test};
use fedimint_dummy_client::DummyClientInit;
use fedimint_dummy_server::DummyInit;
use fedimint_eventlog::{Event, EventLogEntry, EventLogId};
use fedimint_logging::LOG_TEST;
use fedimint_testing::API_AUTH;
use fedimint_testing::btc::BitcoinTest;
use fedimint_testing::fixtures::Fixtures;
use fedimint_walletv2_client::db::{
    AddressSearchProgressKey, NextOutputIndexKey, ValidAddressIndexKey, ValidAddressIndexPrefix,
};
use fedimint_walletv2_client::events::{
    ReceivePaymentEvent, ReceivePaymentUpdateEvent, SendPaymentEvent, SendPaymentStatus,
    SendPaymentUpdateEvent,
};
use fedimint_walletv2_client::{
    FinalReceiveOperationState, FinalSendOperationState, MempoolVisibility, ReceiveProgress,
    SendError, WalletClientInit, WalletClientModule, set_rescan_on_start,
};
use fedimint_walletv2_common::endpoint_constants::VOLUME_STATS_ENDPOINT;
use fedimint_walletv2_common::{KIND, WalletVolume, WalletVolumeStats};
use fedimint_walletv2_server::{BLOCK_COUNT_VOTE_DELAY, CONFIRMATION_FINALITY_DELAY, WalletInit};
use futures::StreamExt;
use tracing::{info, warn};

#[derive(Debug)]
enum WalletEvent {
    Send(SendPaymentEvent),
    SendStatus(SendPaymentUpdateEvent),
    Receive(ReceivePaymentEvent),
    ReceiveStatus(ReceivePaymentUpdateEvent),
}

fn wallet_event_stream(client: &ClientHandleArc) -> impl futures::Stream<Item = WalletEvent> {
    let client = client.clone();
    let mut log_rx = client.log_event_added_rx();
    let mut next_id = EventLogId::LOG_START;

    stream! {
        loop {
            let events = client.get_event_log(Some(next_id), 100).await;

            for entry in events {
                next_id = entry.id().saturating_add(1);

                if let Some(event) = try_parse_wallet_event(entry.as_raw()) {
                    yield event;
                }
            }

            let _ = log_rx.changed().await;
        }
    }
}

fn try_parse_wallet_event(entry: &EventLogEntry) -> Option<WalletEvent> {
    if entry.module_kind() != Some(&KIND) {
        return None;
    }

    if entry.kind == SendPaymentEvent::KIND {
        return entry.to_event().map(WalletEvent::Send);
    }

    if entry.kind == SendPaymentUpdateEvent::KIND {
        return entry.to_event().map(WalletEvent::SendStatus);
    }

    if entry.kind == ReceivePaymentEvent::KIND {
        return entry.to_event().map(WalletEvent::Receive);
    }

    if entry.kind == ReceivePaymentUpdateEvent::KIND {
        return entry.to_event().map(WalletEvent::ReceiveStatus);
    }

    None
}

fn fixtures() -> Fixtures {
    Fixtures::new_primary(DummyClientInit, DummyInit).with_module(WalletClientInit, WalletInit)
}

// We need the consensus block count to reach a non-zero value before we send in
// any funds such that the UTXO is tracked by the federation.
async fn initialize_consensus(
    client: &ClientHandleArc,
    bitcoin: &Arc<dyn BitcoinTest>,
) -> anyhow::Result<()> {
    info!("Wait for the consensus to reach block count one");

    bitcoin.mine_blocks(1 + BLOCK_COUNT_VOTE_DELAY).await;

    await_consensus_block_count(client, 1).await
}

async fn await_finality_delay(
    client: &ClientHandleArc,
    bitcoin: &Arc<dyn BitcoinTest>,
) -> anyhow::Result<()> {
    info!("Wait for the finality delay of six blocks...");

    let current_consensus = client
        .get_first_module::<WalletClientModule>()?
        .block_count()
        .await?;

    bitcoin.mine_blocks(BLOCK_COUNT_VOTE_DELAY).await;

    await_consensus_block_count(client, current_consensus + CONFIRMATION_FINALITY_DELAY).await
}

async fn await_consensus_block_count(
    client: &ClientHandleArc,
    block_count: u64,
) -> anyhow::Result<()> {
    loop {
        if client
            .get_first_module::<WalletClientModule>()?
            .block_count()
            .await?
            >= block_count
        {
            return Ok(());
        }

        sleep_in_test(
            format!("Waiting for consensus to reach block count {block_count}"),
            Duration::from_secs(1),
        )
        .await;
    }
}

async fn await_federation_total_value(
    client: &ClientHandleArc,
    min_value: bitcoin::Amount,
) -> anyhow::Result<()> {
    loop {
        let current_value = client
            .get_first_module::<WalletClientModule>()?
            .total_value()
            .await?;

        if current_value >= min_value {
            return Ok(());
        }

        sleep_in_test(
            format!("Waiting for federation total value of {current_value} to reach {min_value}"),
            Duration::from_secs(1),
        )
        .await;
    }
}

/// The Fedi kill switch for 0.13's vote delay brings back 0.12's: a guardian
/// votes the finality delay behind its backend, one block less than 0.13, so
/// the consensus block count gets one block closer to the backend's.
#[tokio::test(flavor = "multi_thread")]
async fn legacy_vote_delay_switch_votes_one_block_closer_to_the_tip() -> anyhow::Result<()> {
    assert_eq!(BLOCK_COUNT_VOTE_DELAY, CONFIRMATION_FINALITY_DELAY + 1);
    // Process-global, and nextest runs each test in its own process.
    fedimint_server_core::walletv2_vote_delay::set_legacy(true);

    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;
    let bitcoin = fixtures.bitcoin();

    bitcoin.mine_blocks(1 + BLOCK_COUNT_VOTE_DELAY).await;
    let backend_block_count = bitcoin.get_block_count().await;

    // 0.13's delay stops one block short of this.
    let legacy_consensus = backend_block_count - CONFIRMATION_FINALITY_DELAY;
    tokio::time::timeout(
        Duration::from_secs(60),
        await_consensus_block_count(&client, legacy_consensus),
    )
    .await
    .map_err(|_| anyhow::anyhow!("consensus did not reach {legacy_consensus}"))??;

    Ok(())
}

/// A peg-in should report progress while it waits out the finality delay,
/// rather than leaving the user with no feedback at all between broadcasting
/// and the ecash being issued.
///
/// Also covers an address paid twice: `receive` hands out the same address
/// until a deposit is detected at it, so two deposits to one address is an
/// ordinary flow and each must be tracked separately rather than one
/// overwriting the other.
#[tokio::test(flavor = "multi_thread")]
async fn receive_reports_confirmation_progress() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;
    let bitcoin = fixtures.bitcoin();

    initialize_consensus(&client, &bitcoin).await?;

    let module = client.get_first_module::<WalletClientModule>()?;

    // Read before handing out the address, so that the claims for both deposits
    // fall at or after this position.
    let position = client.get_next_event_log_id().await;

    let address = module.receive().await;

    assert!(
        module
            .address_receive_progress(&address)
            .await?
            .deposits
            .is_empty(),
        "An address with nothing sent to it has no deposits to report"
    );

    info!("Broadcast the first deposit without mining it...");

    let mined_tx = bitcoin
        .send_without_mining(&address, Amount::from_int_btc(1))
        .await;

    // Guardians report the unmined deposit straight out of their mempools,
    // which is the whole point: the user gets feedback before the first block.
    let mined_outpoint = await_receive_mempool(&client, &address, mined_tx.compute_txid()).await?;

    // The per-deposit lookup must agree with the address-wide one.
    assert_eq!(
        module.receive_progress(mined_outpoint).await?,
        ReceiveProgress::Mempool {
            value: Amount::from_int_btc(1)
        },
    );

    bitcoin.mine_blocks(1).await;

    // The tip is the block that just mined the deposit, and `get_block_count`
    // returns a count rather than a height.
    let mined_height = bitcoin.get_block_count().await - 1;

    // The deposit is now mined but still short of the finality delay, so the
    // federation has not recorded it and only the advisory view can see it.
    let confirmations = await_receive_confirmations(&client, &address, 1).await?;

    assert_eq!(
        confirmations,
        BLOCK_COUNT_VOTE_DELAY + 1,
        "Progress should count up to the depth at which the federation claims"
    );

    info!("Send a second deposit to the same address and leave it unmined...");

    let unmined_tx = bitcoin
        .send_without_mining(&address, Amount::from_int_btc(2))
        .await;

    let unmined_outpoint = await_deposit_count(&client, &address, 2)
        .await?
        .into_iter()
        .find_map(|(outpoint, _)| (outpoint.txid == unmined_tx.compute_txid()).then_some(outpoint))
        .expect("The second deposit must be reported against its own transaction");

    // The two deposits sit at different stages, so neither may mask the other.
    let progress = module.address_receive_progress(&address).await?.deposits;

    // The query across all addresses must agree, and keep the address.
    let all = module.all_receive_progress().await.deposits;
    assert!(all.iter().all(|(paid, _, _)| *paid == address));
    assert_eq!(
        all.into_iter()
            .map(|(_, outpoint, deposit)| (outpoint, deposit))
            .collect::<Vec<_>>(),
        progress
    );

    let mined = lookup_progress(&progress, mined_outpoint);
    let unmined = lookup_progress(&progress, unmined_outpoint);

    assert_eq!(
        unmined,
        ReceiveProgress::Mempool {
            value: Amount::from_int_btc(2)
        },
        "The unmined deposit must be reported from the mempool, with its own value"
    );

    match mined {
        ReceiveProgress::Confirming {
            value,
            height,
            confirmations,
            required,
        } => {
            assert_eq!(
                value,
                Amount::from_int_btc(1),
                "Each deposit reports its own value, not a combined one"
            );
            assert!(
                (1..required).contains(&confirmations),
                "The mined deposit is confirming, got {confirmations} of {required}"
            );
            assert_eq!(
                height, mined_height,
                "The deposit must report the height of the block that mined it"
            );
        }
        state => panic!("The mined deposit should still be confirming, got {state:?}"),
    }

    assert_eq!(
        module.receive_progress(mined_outpoint).await?,
        mined,
        "The per-deposit lookup must agree with the address-wide one"
    );

    info!("Mine both deposits to finality and confirm they are claimed...");

    // The second deposit is still unmined, so it is mined by the first of these
    // blocks and needs the full delay on top of that. Mining only the delay
    // would leave it one block short of claimable forever.
    let consensus_block_count = module.block_count().await?;

    bitcoin.mine_blocks(BLOCK_COUNT_VOTE_DELAY + 1).await;

    await_consensus_block_count(&client, consensus_block_count + BLOCK_COUNT_VOTE_DELAY + 1)
        .await?;

    // The advisory view cannot tell a claimed deposit from a reorged one, and
    // keeps reporting an output for a while after it turns final, so the receive
    // operations themselves settle it. Only these two deposits exist, so waiting
    // for two successful receives covers both.
    let (state, position) = module.await_receive(position).await?;

    assert_eq!(state, FinalReceiveOperationState::Success);

    let (state, _) = module.await_receive(position).await?;

    assert_eq!(state, FinalReceiveOperationState::Success);

    Ok(())
}

/// A guardian whose backend starts failing partway through a mempool scan must
/// keep reporting the deposits it had already cached.
///
/// The scan caches one transaction per mempool entry it has never seen, so
/// discarding the cache on a transient error would both hide deposits the
/// guardian can still account for and force the whole mempool to be refetched
/// on the next pass. A pass that fails is reported as far as it got instead,
/// but flagged as partial: the unfetched deposit is missing from it, so its
/// absence must not read as nothing having been sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_mempool_fetch_keeps_the_deposits_already_seen() -> anyhow::Result<()> {
    if Fixtures::is_real_test() {
        warn!(
            target: LOG_TEST,
            "Skipping test as only the mock bitcoin backend can fail a mempool fetch"
        );

        return Ok(());
    }

    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;
    let bitcoin = fixtures.bitcoin();

    initialize_consensus(&client, &bitcoin).await?;

    let module = client.get_first_module::<WalletClientModule>()?;

    let address = module.receive().await;

    info!("Broadcast a deposit and wait for the guardians to cache it...");

    let cached = bitcoin
        .send_without_mining(&address, Amount::from_int_btc(1))
        .await;

    let cached_outpoint = await_receive_mempool(&client, &address, cached.compute_txid()).await?;

    info!("Break every mempool fetch, then broadcast a second deposit...");

    // Listing the mempool keeps working, so from here each scan sees both
    // transactions, keeps the one it has already cached and fails to fetch the
    // new one.
    bitcoin.fail_mempool_tx_fetches(true);

    let unfetchable = bitcoin
        .send_without_mining(&address, Amount::from_int_btc(2))
        .await;

    await_mempool_visibility(&client, &address, MempoolVisibility::Partial).await?;

    // The guardians rescan on their bitcoin monitor's interval, which is 100ms
    // under test, so this covers many failing passes rather than a single one.
    for _ in 0..20 {
        let progress = module.address_receive_progress(&address).await?;

        assert_eq!(
            lookup_progress(&progress.deposits, cached_outpoint),
            ReceiveProgress::Mempool {
                value: Amount::from_int_btc(1)
            },
            "A failing scan must not drop the deposit the guardians had already cached"
        );

        assert_eq!(
            progress.mempool_visibility,
            MempoolVisibility::Partial,
            "A scan that fails partway through must not claim to have seen the whole mempool"
        );

        assert!(
            !progress
                .deposits
                .iter()
                .any(|(outpoint, _)| outpoint.txid == unfetchable.compute_txid()),
            "The deposit whose transaction could not be fetched must not be reported"
        );

        sleep_in_test(
            "Letting the guardians run failing mempool scans",
            Duration::from_millis(100),
        )
        .await;
    }

    info!("Let fetches succeed again and confirm the second deposit is picked up...");

    bitcoin.fail_mempool_tx_fetches(false);

    let deposits = await_deposit_count(&client, &address, 2).await?;

    assert_eq!(
        lookup_progress(&deposits, cached_outpoint),
        ReceiveProgress::Mempool {
            value: Amount::from_int_btc(1)
        },
        "The recovered scan must still report the originally cached deposit"
    );

    await_mempool_visibility(&client, &address, MempoolVisibility::Complete).await?;

    let recovered = deposits
        .iter()
        .find_map(|(outpoint, state)| {
            (outpoint.txid == unfetchable.compute_txid()).then(|| state.clone())
        })
        .expect("The second deposit is reported once its transaction can be fetched");

    assert_eq!(
        recovered,
        ReceiveProgress::Mempool {
            value: Amount::from_int_btc(2)
        }
    );

    Ok(())
}

/// Listing the mempool costs a guardian about 66 bytes per transaction in it on
/// every bitcoin monitor update, hundreds of megabytes an hour on mainnet for a
/// guardian whose bitcoind is remote. So guardians only scan their mempool
/// while clients ask for pending receives, and the first request after a quiet
/// period still gets the mempool view, by waiting for the scan it starts.
#[tokio::test(flavor = "multi_thread")]
async fn guardians_scan_the_mempool_only_while_clients_ask() -> anyhow::Result<()> {
    if Fixtures::is_real_test() {
        warn!(
            target: LOG_TEST,
            "Skipping test as only the mock bitcoin backend counts mempool listings"
        );

        return Ok(());
    }

    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;
    let bitcoin = fixtures.bitcoin();

    initialize_consensus(&client, &bitcoin).await?;

    let module = client.get_first_module::<WalletClientModule>()?;
    let address = module.receive().await;

    info!("Mine blocks so that every guardian scans for pending receives...");

    // A new chain tip is what makes a guardian scan. Waiting for consensus
    // to move past it ensures every guardian has seen the new blocks.
    let listings_before = bitcoin.mempool_listings();
    let block_count = module.block_count().await?;

    bitcoin.mine_blocks(BLOCK_COUNT_VOTE_DELAY + 1).await;

    await_consensus_block_count(&client, block_count + 1).await?;

    assert_eq!(
        bitcoin.mempool_listings(),
        listings_before,
        "No client asked, so no guardian may list its mempool"
    );

    let deposit = bitcoin
        .send_without_mining(&address, Amount::from_int_btc(1))
        .await;

    info!("Ask for the deposit after the quiet period...");

    let progress = module.address_receive_progress(&address).await?;

    assert_eq!(progress.mempool_visibility, MempoolVisibility::Complete);
    assert!(
        progress
            .deposits
            .iter()
            .any(|(outpoint, _)| outpoint.txid == deposit.compute_txid()),
        "The first request after a quiet period must already see the deposit"
    );
    assert!(bitcoin.mempool_listings() > listings_before);

    Ok(())
}

/// Polls receive progress until the federation reports `expected` mempool
/// visibility for `address`.
async fn await_mempool_visibility(
    client: &ClientHandleArc,
    address: &bitcoin::Address,
    expected: MempoolVisibility,
) -> anyhow::Result<()> {
    loop {
        let progress = client
            .get_first_module::<WalletClientModule>()?
            .address_receive_progress(address)
            .await?;

        if progress.mempool_visibility == expected {
            return Ok(());
        }

        sleep_in_test(
            format!("Waiting for {expected:?} mempool visibility"),
            Duration::from_millis(100),
        )
        .await;
    }
}

/// A mempool scan that outlasts its time budget must publish what it has
/// gathered so far, flagged as partial, instead of holding back the whole view
/// until every transaction has been fetched.
///
/// Every fetch is slowed past the test budget, so each pass fetches a single
/// transaction. Deposits must therefore show up a few at a time under `Partial`
/// before the view completes, rather than all at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_mempool_scan_publishes_partial_progress() -> anyhow::Result<()> {
    if Fixtures::is_real_test() {
        warn!(
            target: LOG_TEST,
            "Skipping test as only the mock bitcoin backend can slow a mempool fetch"
        );

        return Ok(());
    }

    const DEPOSITS: usize = 4;

    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;
    let bitcoin = fixtures.bitcoin();

    initialize_consensus(&client, &bitcoin).await?;

    let module = client.get_first_module::<WalletClientModule>()?;
    let address = module.receive().await;

    info!("Slow every mempool fetch past the budget, then broadcast the deposits...");

    bitcoin.delay_mempool_tx_fetches(Duration::from_millis(500));

    for btc in 1..=DEPOSITS {
        bitcoin
            .send_without_mining(&address, Amount::from_int_btc(btc as u64))
            .await;
    }

    let mut saw_partial_progress = false;

    for _ in 0..600 {
        let progress = module.address_receive_progress(&address).await?;

        match (progress.mempool_visibility, progress.deposits.len()) {
            (MempoolVisibility::Complete, DEPOSITS) => {
                assert!(
                    saw_partial_progress,
                    "The deposits only appeared once the whole mempool was fetched"
                );

                bitcoin.delay_mempool_tx_fetches(Duration::ZERO);

                return Ok(());
            }
            (MempoolVisibility::Partial, found) if 0 < found && found < DEPOSITS => {
                saw_partial_progress = true;
            }
            _ => {}
        }

        sleep_in_test(
            "Waiting for the slow mempool scan to complete",
            Duration::from_millis(50),
        )
        .await;
    }

    panic!("The slow mempool scan never completed");
}

/// Returns the progress reported for `outpoint`, panicking if it is absent.
fn lookup_progress(
    progress: &[(bitcoin::OutPoint, ReceiveProgress)],
    outpoint: bitcoin::OutPoint,
) -> ReceiveProgress {
    progress
        .iter()
        .find(|(reported, _)| *reported == outpoint)
        .map(|(_, state)| state.clone())
        .unwrap_or_else(|| panic!("No progress reported for {outpoint}, got {progress:?}"))
}

/// Polls until the address reports exactly `count` deposits.
async fn await_deposit_count(
    client: &ClientHandleArc,
    address: &bitcoin::Address,
    count: usize,
) -> anyhow::Result<Vec<(bitcoin::OutPoint, ReceiveProgress)>> {
    loop {
        let progress = client
            .get_first_module::<WalletClientModule>()?
            .address_receive_progress(address)
            .await?;

        assert!(
            progress.deposits.len() <= count,
            "More deposits reported than were sent: {progress:?}"
        );

        if progress.deposits.len() == count {
            return Ok(progress.deposits);
        }

        sleep_in_test(
            format!("Waiting for the address to report {count} deposits"),
            Duration::from_secs(1),
        )
        .await;
    }
}

/// Polls receive progress until the unmined peg-in is visible in the
/// guardians' mempools, returning its outpoint.
///
/// Asserts it is reported against the expected transaction and value, and as
/// exactly one deposit.
async fn await_receive_mempool(
    client: &ClientHandleArc,
    address: &bitcoin::Address,
    txid: bitcoin::Txid,
) -> anyhow::Result<bitcoin::OutPoint> {
    loop {
        let progress = client
            .get_first_module::<WalletClientModule>()?
            .address_receive_progress(address)
            .await?;

        assert_ne!(
            progress.mempool_visibility,
            MempoolVisibility::Unavailable,
            "The mock backend can enumerate its mempool, so the federation must see one"
        );

        match progress.deposits.as_slice() {
            [(outpoint, ReceiveProgress::Mempool { value })] => {
                assert_eq!(*value, Amount::from_int_btc(1));
                assert_eq!(outpoint.txid, txid);

                return Ok(*outpoint);
            }
            [] => {}
            states => panic!("Peg-in reached {states:?} while still unmined"),
        }

        sleep_in_test(
            "Waiting for the peg-in to appear in the mempool",
            Duration::from_secs(1),
        )
        .await;
    }
}

/// Polls receive progress until the peg-in is at least `min` confirmations
/// deep, returning the `required` depth it is counting towards.
///
/// Asserts along the way that a mined-but-not-final peg-in is never reported as
/// claimable, and that its reported value matches what was sent.
async fn await_receive_confirmations(
    client: &ClientHandleArc,
    address: &bitcoin::Address,
    min: u64,
) -> anyhow::Result<u64> {
    loop {
        let progress = client
            .get_first_module::<WalletClientModule>()?
            .address_receive_progress(address)
            .await?;

        match progress.deposits.as_slice() {
            [
                (
                    _,
                    ReceiveProgress::Confirming {
                        value,
                        confirmations,
                        required,
                        ..
                    },
                ),
            ] => {
                assert_eq!(*value, Amount::from_int_btc(1));

                if *confirmations >= min {
                    return Ok(*required);
                }
            }
            // Still legitimate here: the scanner may not have observed the new
            // block yet, so the peg-in can briefly read as unmined.
            [] | [(_, ReceiveProgress::Mempool { .. })] => {}
            states => panic!("Peg-in reached {states:?} before the finality delay elapsed"),
        }

        sleep_in_test(
            format!("Waiting for the peg-in to reach {min} confirmations"),
            Duration::from_secs(1),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fee_exceeds_one_bitcoin_with_many_pending_txs() -> anyhow::Result<()> {
    let fixtures = fixtures();

    let fed = fixtures.new_fed_not_degraded().await;

    let client = fed.new_client().await;

    let bitcoin = fixtures.bitcoin();

    initialize_consensus(&client, &bitcoin).await?;

    info!("Deposit funds into the federation...");

    let federation_address = client
        .get_first_module::<WalletClientModule>()?
        .receive()
        .await;

    bitcoin
        .send_and_mine_block(&federation_address, Amount::from_int_btc(100))
        .await;

    await_finality_delay(&client, &bitcoin).await?;

    info!("Wait for deposit to be auto-claimed...");

    await_federation_total_value(&client, Amount::from_sat(99_000_000)).await?;

    let address = bitcoin.get_new_address().await.as_unchecked().clone();

    let mut events = pin!(wallet_event_stream(&client));

    let Some(WalletEvent::Receive(receive)) = events.next().await else {
        panic!("Expected Receive event");
    };

    let Some(WalletEvent::ReceiveStatus(status)) = events.next().await else {
        panic!("Expected ReceiveStatus event");
    };
    assert_eq!(status.operation_id, receive.operation_id);

    for _ in 0..19 {
        let send_fee = client
            .get_first_module::<WalletClientModule>()?
            .send_fee()
            .await?;

        if send_fee >= Amount::from_int_btc(1) {
            return Ok(());
        }

        let send_op = client
            .get_first_module::<WalletClientModule>()?
            .send(
                address.clone(),
                Amount::from_sat(10_000),
                None,
                serde_json::Value::Null,
            )
            .await?;

        let state = client
            .get_first_module::<WalletClientModule>()?
            .await_final_send_operation_state(send_op)
            .await?;

        assert!(matches!(state, FinalSendOperationState::Success(_)));

        let Some(WalletEvent::Send(e)) = events.next().await else {
            panic!("Expected Send event");
        };
        assert_eq!(e.operation_id, send_op);

        let Some(WalletEvent::SendStatus(e)) = events.next().await else {
            panic!("Expected SendStatus event");
        };
        assert_eq!(e.operation_id, send_op);
        assert!(matches!(e.status, SendPaymentStatus::Success(_)));
    }

    panic!("Transaction fee did not exceed one bitcoin")
}

/// The guardians count a claimed deposit at its on-chain value and a
/// withdrawal at the value sent, neither including fees.
#[tokio::test(flavor = "multi_thread")]
async fn volume_stats_count_deposits_and_withdrawals() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;
    let bitcoin = fixtures.bitcoin();

    initialize_consensus(&client, &bitcoin).await?;

    let module = client.get_first_module::<WalletClientModule>()?;

    bitcoin
        .send_and_mine_block(&module.receive().await, Amount::from_int_btc(1))
        .await;

    await_finality_delay(&client, &bitcoin).await?;

    await_federation_total_value(&client, Amount::from_sat(99_000_000)).await?;

    let send = module
        .send(
            bitcoin.get_new_address().await.as_unchecked().clone(),
            Amount::from_sat(10_000),
            None,
            serde_json::Value::Null,
        )
        .await?;

    assert!(matches!(
        module.await_final_send_operation_state(send).await?,
        FinalSendOperationState::Success(_)
    ));

    let wallet_module_id = client
        .get_first_instance(&KIND)
        .expect("the fixture federation runs walletv2");

    let peer = fed
        .online_peer_ids()
        .next()
        .expect("fixture has an online peer");
    let api = fed.new_admin_api(peer).await?.with_module(wallet_module_id);
    let denied = api
        .request_single_peer::<WalletVolumeStats>(
            VOLUME_STATS_ENDPOINT.to_owned(),
            ApiRequestErased::default(),
            peer,
        )
        .await
        .unwrap_err();
    assert!(
        denied.to_string().contains("Invalid authorization"),
        "{denied}"
    );
    // The federation can reach a block count before this guardian does, so
    // wait for this guardian's own count.
    let stats_at = |min_block_count: u64| {
        let api = api.clone();
        async move {
            loop {
                let stats: WalletVolumeStats = api
                    .request_admin(
                        VOLUME_STATS_ENDPOINT,
                        ApiRequestErased::default(),
                        API_AUTH.clone(),
                    )
                    .await?;
                if stats.block_count >= min_block_count {
                    return Ok::<_, anyhow::Error>(stats);
                }
                sleep_in_test(
                    format!("Waiting for the guardian to reach block count {min_block_count}"),
                    Duration::from_millis(100),
                )
                .await;
            }
        }
    };
    let none = WalletVolume {
        deposited: Amount::ZERO,
        withdrawn: Amount::ZERO,
        complete: true,
    };

    // Both flows were processed in the current bucket, which no window
    // includes yet.
    let stats = stats_at(0).await?;
    assert_eq!(stats.last_1008_blocks, none);
    assert_eq!(stats.last_4320_blocks, none);

    // Once that bucket ends, both windows include it.
    let bucket_end = (stats.block_count / 144 + 1) * 144;
    bitcoin.mine_blocks(bucket_end - stats.block_count).await;
    let stats = stats_at(bucket_end).await?;
    let expected = WalletVolume {
        deposited: Amount::from_int_btc(1),
        withdrawn: Amount::from_sat(10_000),
        // The federation formed with the counting code.
        complete: true,
    };
    assert_eq!(stats.last_1008_blocks, expected);
    assert_eq!(stats.last_4320_blocks, expected);

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn send_to_a_mainnet_address_is_rejected() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;

    // A well-known mainnet P2PKH address. The federation runs on regtest.
    let mainnet_address: bitcoin::Address<bitcoin::address::NetworkUnchecked> =
        "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2".parse()?;

    assert_matches!(
        client
            .get_first_module::<WalletClientModule>()?
            .send(
                mainnet_address,
                Amount::from_sat(100_000),
                None,
                serde_json::Value::Null,
            )
            .await,
        Err(SendError::WrongNetwork)
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn send_below_the_dust_limit_is_rejected() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;
    let bitcoin = fixtures.bitcoin();

    let address = bitcoin.get_new_address().await.as_unchecked().clone();

    assert_matches!(
        client
            .get_first_module::<WalletClientModule>()?
            .send(address, Amount::from_sat(1), None, serde_json::Value::Null)
            .await,
        Err(SendError::DustValue)
    );

    Ok(())
}

#[derive(Debug, Encodable, Decodable)]
struct FillerKey(u32);

#[derive(Debug, Encodable, Decodable)]
struct FillerValue(Vec<u8>);

impl_db_record!(
    key = FillerKey,
    value = FillerValue,
    db_prefix = DbKeyPrefix::UserData,
);

#[tokio::test(flavor = "multi_thread")]
async fn first_address_search_survives_concurrent_db_writes() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    // the in-memory database keeps no write history, so only RocksDB can fail
    // a commit this way
    let client = fed.new_client_rocksdb().await;

    // the writes have to land while the scanner's first address search runs,
    // and that search starts as soon as the module is initialized
    let db = client.db().clone();
    let value = FillerValue(vec![0xab; 64 * 1024]);

    // 8 MiB is twice the write history RocksDB keeps. the pauses keep the
    // short transactions other client tasks commit from spanning that history
    for index in 0..128u32 {
        let mut dbtx = db.begin_transaction().await;
        dbtx.insert_entry(&FillerKey(index), &value).await;
        dbtx.commit_tx().await;
        sleep(Duration::from_millis(1)).await;
    }

    let wallet = client.get_first_module::<WalletClientModule>()?;
    let client_shutdown = client.task_group().make_handle().make_shutdown_rx();

    tokio::select! {
        address = wallet.receive() => info!("Received address {address}"),
        () = client_shutdown => {
            panic!("The client shut down before the output scanner stored an address index")
        }
    }

    Ok(())
}

mod db;

fn root_secret() -> RootSecret {
    RootSecret::StandardDoubleDerive(PlainRootSecretStrategy::to_root_secret(&[0x42; 64]))
}

/// Held by the tests that depend on [`set_rescan_on_start`], which applies to
/// the whole process.
static RESCAN_ON_START_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Turns the rescan off until dropped.
struct RescanOff;

impl RescanOff {
    fn new() -> Self {
        set_rescan_on_start(false);
        Self
    }
}

impl Drop for RescanOff {
    fn drop(&mut self) {
        set_rescan_on_start(true);
    }
}

async fn close(client: ClientHandleArc) {
    Arc::try_unwrap(client)
        .expect("no other owner")
        .shutdown()
        .await;
}

/// Moves the position of the output scanner past every output there is, as if
/// an earlier scan had passed over them all.
async fn pass_over_all_outputs(db: &Database, wallet_module_id: ModuleInstanceId) {
    let (module_db, _) = db.with_prefix_module_id(wallet_module_id);
    let mut dbtx = module_db.begin_transaction().await;
    dbtx.insert_entry(&NextOutputIndexKey, &1_000).await;
    dbtx.commit_tx().await;
}

async fn count_operations(client: &ClientHandleArc) -> usize {
    client
        .operation_log()
        .paginate_operations_rev(100, None)
        .await
        .len()
}

/// Waits until the search for the address index after `known` indices has saved
/// how far it has got, or has ended.
async fn await_address_search_progress(module_db: &Database, known: usize) {
    loop {
        let mut dbtx = module_db.begin_transaction_nc().await;

        if dbtx.get_value(&AddressSearchProgressKey).await.is_some()
            || known < address_indices(module_db).await.len()
        {
            return;
        }

        sleep(Duration::from_millis(10)).await;
    }
}

async fn await_address_indices(module_db: &Database, count: usize) -> Vec<u64> {
    loop {
        let indices = address_indices(module_db).await;

        if count <= indices.len() {
            return indices;
        }

        sleep(Duration::from_millis(100)).await;
    }
}

async fn address_indices(module_db: &Database) -> Vec<u64> {
    module_db
        .begin_transaction_nc()
        .await
        .find_by_prefix(&ValidAddressIndexPrefix)
        .await
        .map(|(ValidAddressIndexKey(index), ())| index)
        .collect()
        .await
}

/// A client that stops during the search for its first address, and again
/// during the one after a deposit, claims the deposits to both addresses.
#[tokio::test(flavor = "multi_thread")]
async fn an_address_search_survives_restarts() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let bitcoin = fixtures.bitcoin();
    let other_client = fed.new_client().await;

    initialize_consensus(&other_client, &bitcoin).await?;

    let db: Database = MemDatabase::new().into();
    let mut client = fed.join_client_with_db(db.clone(), root_secret()).await;
    let wallet_module_id = client
        .get_first_instance(&KIND)
        .expect("the fixture federation runs walletv2");
    let (module_db, _) = db.with_prefix_module_id(wallet_module_id);

    for deposits in 0..2 {
        await_address_search_progress(&module_db, deposits).await;
        close(client).await;

        client = fed.open_client_with_db(db.clone(), root_secret()).await;
        await_address_indices(&module_db, deposits + 1).await;
        assert_eq!(
            module_db
                .begin_transaction_nc()
                .await
                .get_value(&AddressSearchProgressKey)
                .await,
            None,
            "the progress is removed with the end of the search"
        );

        let address = client
            .get_first_module::<WalletClientModule>()?
            .receive()
            .await;
        bitcoin
            .send_and_mine_block(&address, Amount::from_int_btc(1))
            .await;
        await_finality_delay(&other_client, &bitcoin).await?;
        await_federation_total_value(
            &other_client,
            Amount::from_sat(99_000_000 * (deposits as u64 + 1)),
        )
        .await?;
    }

    client.wait_for_all_active_state_machines().await;
    assert_eq!(count_operations(&client).await, 2);

    Ok(())
}

/// A deposit that an earlier scan passed over without claiming it is claimed
/// the next time the client starts, and only once however often it starts.
#[tokio::test(flavor = "multi_thread")]
async fn a_passed_over_deposit_is_claimed_once_after_a_restart() -> anyhow::Result<()> {
    let _lock = RESCAN_ON_START_LOCK.lock().await;
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let bitcoin = fixtures.bitcoin();
    let other_client = fed.new_client().await;

    initialize_consensus(&other_client, &bitcoin).await?;

    let db: Database = MemDatabase::new().into();
    let client = fed.join_client_with_db(db.clone(), root_secret()).await;
    let wallet_module_id = client
        .get_first_instance(&KIND)
        .expect("the fixture federation runs walletv2");
    let address = client
        .get_first_module::<WalletClientModule>()?
        .receive()
        .await;
    close(client).await;

    // Nobody claims the deposit of a client that stays closed.
    let closed_client = fed.new_client().await;
    let closed_client_address = closed_client
        .get_first_module::<WalletClientModule>()?
        .receive()
        .await;
    close(closed_client).await;

    for address in [&address, &closed_client_address] {
        bitcoin
            .send_and_mine_block(address, Amount::from_int_btc(1))
            .await;
    }
    await_finality_delay(&other_client, &bitcoin).await?;

    pass_over_all_outputs(&db, wallet_module_id).await;

    // Without the rescan the client goes on from the stored position.
    let rescan_off = RescanOff::new();
    let client = fed.open_client_with_db(db.clone(), root_secret()).await;
    sleep_in_test("a claim would show up", Duration::from_secs(10)).await;
    assert_eq!(count_operations(&client).await, 0);
    close(client).await;
    drop(rescan_off);

    let client = fed.open_client_with_db(db.clone(), root_secret()).await;
    await_federation_total_value(&other_client, Amount::from_sat(99_000_000)).await?;
    client.wait_for_all_active_state_machines().await;

    let balance = client.get_balance_for_btc().await?;
    assert!(balance > fedimint_core::Amount::from_sats(99_000_000));
    close(client).await;

    let (module_db, _) = db.with_prefix_module_id(wallet_module_id);
    assert_eq!(
        module_db
            .begin_transaction_nc()
            .await
            .get_value(&NextOutputIndexKey)
            .await,
        Some(1_000),
        "the rescan must not move the stored position back"
    );

    for _ in 0..2 {
        pass_over_all_outputs(&db, wallet_module_id).await;

        let client = fed.open_client_with_db(db.clone(), root_secret()).await;
        sleep_in_test("a second claim would show up", Duration::from_secs(10)).await;

        assert_eq!(client.get_balance_for_btc().await?, balance);
        assert_eq!(count_operations(&client).await, 1);
        close(client).await;
    }

    assert_eq!(count_operations(&other_client).await, 0);

    Ok(())
}

/// Outputs that do not pay for their claim are left alone, also by a client
/// that could pay the difference from its balance, and do not hold up the
/// deposits after them.
#[tokio::test(flavor = "multi_thread")]
async fn outputs_that_do_not_cover_the_fees_are_passed_over() -> anyhow::Result<()> {
    if Fixtures::is_real_test() {
        info!("Skipping test as bitcoind refuses to send outputs below its dust limit");
        return Ok(());
    }

    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let bitcoin = fixtures.bitcoin();
    let other_client = fed.new_client().await;

    initialize_consensus(&other_client, &bitcoin).await?;

    let db: Database = MemDatabase::new().into();
    let client = fed.join_client_with_db(db.clone(), root_secret()).await;
    let address = client
        .get_first_module::<WalletClientModule>()?
        .receive()
        .await;

    bitcoin
        .send_and_mine_block(&address, Amount::from_int_btc(1))
        .await;
    await_finality_delay(&other_client, &bitcoin).await?;
    await_federation_total_value(&other_client, Amount::from_sat(99_000_000)).await?;
    client.wait_for_all_active_state_machines().await;

    let balance = client.get_balance_for_btc().await?;
    assert!(balance > fedimint_core::Amount::from_sats(99_000_000));
    close(client).await;

    let wallet = other_client.get_first_module::<WalletClientModule>()?;
    let fee = wallet.receive_fee().await?;

    // Nothing left after the on-chain fee, less left than the input fee of 100
    // sats, exactly that fee, and a deposit worth claiming.
    for value in [
        fee,
        fee + Amount::from_sat(34),
        fee + Amount::from_sat(100),
        Amount::from_int_btc(1),
    ] {
        bitcoin.send_and_mine_block(&address, value).await;
    }
    await_finality_delay(&other_client, &bitcoin).await?;
    assert_eq!(wallet.receive_fee().await?, fee);

    let client = fed.open_client_with_db(db, root_secret()).await;
    await_federation_total_value(&other_client, Amount::from_sat(199_000_000)).await?;
    client.wait_for_all_active_state_machines().await;

    assert_eq!(
        client.get_balance_for_btc().await?,
        fedimint_core::Amount::from_msats(2 * balance.msats)
    );
    assert_eq!(count_operations(&client).await, 2);

    Ok(())
}

/// A client that stops while its claim is under way ends up with the deposit
/// once, although it scans the outputs again when it starts.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_during_a_claim_does_not_claim_twice() -> anyhow::Result<()> {
    let _lock = RESCAN_ON_START_LOCK.lock().await;
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let bitcoin = fixtures.bitcoin();
    let other_client = fed.new_client().await;

    initialize_consensus(&other_client, &bitcoin).await?;

    let db: Database = MemDatabase::new().into();
    let client = fed.join_client_with_db(db.clone(), root_secret()).await;
    let address = client
        .get_first_module::<WalletClientModule>()?
        .receive()
        .await;
    close(client).await;

    bitcoin
        .send_and_mine_block(&address, Amount::from_int_btc(1))
        .await;
    await_finality_delay(&other_client, &bitcoin).await?;

    let client = fed.open_client_with_db(db.clone(), root_secret()).await;
    {
        let mut events = pin!(wallet_event_stream(&client));
        assert_matches!(events.next().await, Some(WalletEvent::Receive(_)));
    }
    let claim_under_way = !client.get_active_operations().await.is_empty();
    close(client).await;
    assert!(claim_under_way);

    let client = fed.open_client_with_db(db, root_secret()).await;
    await_federation_total_value(&other_client, Amount::from_sat(99_000_000)).await?;
    sleep_in_test("a second claim would show up", Duration::from_secs(10)).await;
    client.wait_for_all_active_state_machines().await;

    let balance = client.get_balance_for_btc().await?;
    assert!(balance > fedimint_core::Amount::from_sats(99_000_000));
    assert!(balance < fedimint_core::Amount::from_sats(100_000_000));
    info!("Operations: {}", count_operations(&client).await);

    Ok(())
}

/// Awaiting an operation that was never started reports the shared
/// operation-lookup error, not an opaque one.
#[tokio::test(flavor = "multi_thread")]
async fn awaiting_an_unknown_send_operation_reports_not_found() -> anyhow::Result<()> {
    let fixtures = fixtures();
    let fed = fixtures.new_fed_not_degraded().await;
    let client = fed.new_client().await;

    assert_matches!(
        client
            .get_first_module::<WalletClientModule>()?
            .await_final_send_operation_state(OperationId::new_random())
            .await,
        Err(OperationLookupError::NotFound(_))
    );

    Ok(())
}
