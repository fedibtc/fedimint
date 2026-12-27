use std::cell::RefCell;
use std::collections::BTreeMap;

use bitcoin::hashes::Hash;
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Txid, WScriptHash};
use fedimint_core::db::mem_impl::MemDatabase;
use fedimint_core::db::{Database, IDatabaseTransactionOpsCoreTyped};
use fedimint_walletv2_common::{MempoolVisibility, PendingOutput, PendingOutputs};

use super::db::{AddressSearchProgress, AddressSearchProgressKey};
use super::{ReceiveProgress, SEARCH_SAVE_INTERVAL, owned_receive_progress, search_valid_index};

fn script(byte: u8) -> ScriptBuf {
    ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([byte; 32]))
}

fn address(script: &ScriptBuf) -> Address {
    Address::from_script(script, Network::Regtest).expect("A P2WSH script has an address")
}

fn output(script: ScriptBuf, txid_byte: u8, height: Option<u64>) -> PendingOutput {
    PendingOutput {
        script,
        outpoint: OutPoint {
            txid: Txid::from_byte_array([txid_byte; 32]),
            vout: 0,
        },
        value: Amount::from_sat(50_000),
        height,
    }
}

#[test]
fn only_deposits_to_owned_addresses_are_reported() {
    let ours = BTreeMap::from([(script(1), address(&script(1)))]);
    let pending = PendingOutputs {
        block_count: 103,
        outputs: vec![
            output(script(2), 3, Some(100)),
            output(script(1), 2, None),
            output(script(1), 1, Some(100)),
        ],
        mempool_visibility: MempoolVisibility::Partial,
    };

    let progress = owned_receive_progress(&pending, &ours, Clone::clone);

    let reported: Vec<_> = progress
        .deposits
        .iter()
        .map(|(paid, outpoint, _)| (paid.clone(), outpoint.txid))
        .collect();
    assert_eq!(
        reported,
        vec![
            (address(&script(1)), Txid::from_byte_array([1; 32])),
            (address(&script(1)), Txid::from_byte_array([2; 32])),
        ],
        "Only our deposits are reported, ordered by outpoint"
    );
    assert!(matches!(
        progress.deposits[0].2,
        ReceiveProgress::Confirming {
            confirmations: 3,
            ..
        }
    ));
    assert!(matches!(
        progress.deposits[1].2,
        ReceiveProgress::Mempool { .. }
    ));
    assert_eq!(progress.mempool_visibility, MempoolVisibility::Partial);
}

#[test]
fn no_deposits_keep_the_mempool_visibility_they_were_read_with() {
    let ours = BTreeMap::from([(script(1), address(&script(1)))]);

    for mempool_visibility in [MempoolVisibility::Unavailable, MempoolVisibility::Complete] {
        let pending = PendingOutputs {
            block_count: 0,
            outputs: vec![output(script(2), 1, None)],
            mempool_visibility,
        };

        let progress = owned_receive_progress(&pending, &ours, Clone::clone);

        assert!(progress.deposits.is_empty());
        assert_eq!(progress.mempool_visibility, mempool_visibility);
    }
}

/// Searches for `valid` and stops after about `max_tries` tries. Returns the
/// index found and the ones tried.
async fn search(
    db: &Database,
    start_index: u64,
    valid: u64,
    max_tries: u64,
) -> (Option<u64>, Vec<u64>) {
    let tried = RefCell::new(Vec::new());

    let found = search_valid_index(
        db,
        start_index,
        |index| {
            tried.borrow_mut().push(index);
            index == valid
        },
        || max_tries <= tried.borrow().len() as u64,
    )
    .await;

    (found, tried.into_inner())
}

async fn saved_progress(db: &Database) -> Option<AddressSearchProgress> {
    db.begin_transaction_nc()
        .await
        .get_value(&AddressSearchProgressKey)
        .await
}

#[tokio::test]
async fn an_address_search_cut_short_goes_on_where_it_was_saved() {
    let start = 7;

    // At, right before and right after a save, and in between.
    for tries in [
        1,
        SEARCH_SAVE_INTERVAL,
        SEARCH_SAVE_INTERVAL + 1,
        SEARCH_SAVE_INTERVAL + 2,
        3 * SEARCH_SAVE_INTERVAL + 500,
    ] {
        let valid = start + tries - 1;
        let db: Database = MemDatabase::new().into();
        let mut runs = 0;

        loop {
            // Each run gets a bit further than one save.
            let (found, tried) = search(&db, start, valid, SEARCH_SAVE_INTERVAL + 300).await;

            assert_eq!(
                tried.first(),
                Some(&(start + runs * SEARCH_SAVE_INTERVAL)),
                "a run goes on from the last save"
            );
            assert!(tried.is_sorted_by(|a, b| a + 1 == *b));

            if let Some(found) = found {
                assert_eq!(found, valid);
                break;
            }

            runs += 1;
            assert_eq!(
                saved_progress(&db).await,
                Some(AddressSearchProgress {
                    start_index: start,
                    next_index: start + runs * SEARCH_SAVE_INTERVAL,
                })
            );
        }
    }
}

#[tokio::test]
async fn an_address_search_ignores_the_progress_of_another_one() {
    let db: Database = MemDatabase::new().into();

    let (found, _) = search(&db, 0, u64::MAX, 2 * SEARCH_SAVE_INTERVAL).await;
    assert_eq!(found, None);
    assert!(saved_progress(&db).await.is_some());

    let (found, tried) = search(&db, 10, 12, u64::MAX).await;
    assert_eq!(found, Some(12));
    assert_eq!(tried, vec![10, 11, 12]);
}
