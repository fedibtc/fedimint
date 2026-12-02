use std::time::Duration;

use aleph_bft::{CarriedUnit, DataProvider as _, Round};
use fedimint_core::PeerId;
use fedimint_core::encoding::{Decodable as _, Encodable as _};
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::secp256k1::schnorr;
use fedimint_core::session_outcome::ConsensusItem;
use fedimint_core::transaction::{Transaction, TransactionSignature};
use tokio::sync::watch;

use super::{
    DataProvider, Instant, PendingBatches, PendingBatchesState, ScheduledShutdown, UnitData,
};
use crate::consensus::engine::ShutdownRequest;

const WAITED: Duration = Duration::from_millis(300);

/// An idle round delay far beyond any test's duration.
const LONG: Option<Duration> = Some(Duration::from_secs(3600));

fn transaction(nonce: u8) -> ConsensusItem {
    ConsensusItem::Transaction(Transaction {
        inputs: vec![],
        outputs: vec![],
        nonce: [nonce; 8],
        signatures: TransactionSignature::NaiveMultisig(vec![]),
    })
}

fn batch_items(data: Option<UnitData>) -> Vec<ConsensusItem> {
    let Some(UnitData::Batch(bytes)) = data else {
        panic!("expected a batch, got {data:?}");
    };
    Vec::<ConsensusItem>::consensus_decode_whole(&bytes, &ModuleDecoderRegistry::default())
        .expect("a batch decodes")
}

struct Harness {
    provider: DataProvider,
    mempool: async_channel::Sender<ConsensusItem>,
    signature: watch::Sender<Option<schnorr::Signature>>,
    shutdown: watch::Sender<Option<ScheduledShutdown>>,
    drain: watch::Sender<bool>,
    batches: PendingBatches,
    _timestamps: async_channel::Receiver<Instant>,
}

fn harness() -> Harness {
    let (mempool, mempool_receiver) = async_channel::unbounded();
    let (signature, signature_receiver) = watch::channel(None);
    let (timestamp_sender, timestamps) = async_channel::unbounded();
    let (shutdown, shutdown_receiver) = watch::channel(None);
    let (drain, drain_receiver) = watch::channel(false);
    let batches = PendingBatches::new(SESSION, ROUNDS, ModuleDecoderRegistry::default());
    Harness {
        provider: DataProvider::new(
            mempool_receiver,
            signature_receiver,
            timestamp_sender,
            false,
            batches.clone(),
            shutdown_receiver,
            drain_receiver,
        ),
        mempool,
        signature,
        shutdown,
        drain,
        batches,
        _timestamps: timestamps,
    }
}

impl Harness {
    async fn get_data_within(&mut self, limit: Duration) -> Option<Option<UnitData>> {
        tokio::time::timeout(limit, self.provider.get_data())
            .await
            .ok()
    }

    async fn waits(&mut self) -> bool {
        self.get_data_within(WAITED).await.is_none()
    }

    async fn returns(&mut self) -> Option<UnitData> {
        self.get_data_within(WAITED)
            .await
            .expect("get_data returns without waiting")
    }

    /// Run `wake` shortly after `get_data` has started to wait, and return
    /// its result.
    async fn woken_by(&mut self, wake: impl FnOnce() + Send + 'static) -> Option<UnitData> {
        let waker = fedimint_core::runtime::spawn("data provider test waker", async move {
            fedimint_core::runtime::sleep(Duration::from_millis(100)).await;
            wake();
        });
        let data = self
            .get_data_within(WAITED * 3)
            .await
            .expect("the wake-up ends the wait");
        waker.await.expect("the waker does not panic");
        data
    }
}

/// The session the tests' providers run.
const SESSION: u64 = 7;

/// The rounds of the tests' sessions.
const ROUNDS: Round = 3600;

/// A vote as a guardian proposes it, `value` being what it votes for. Its
/// variant is unknown, so it decodes without module decoders.
fn vote(kind: u64, value: u8) -> ConsensusItem {
    ConsensusItem::Default {
        variant: 1000 + kind,
        bytes: vec![value],
    }
}

fn batch(items: &[ConsensusItem]) -> UnitData {
    UnitData::Batch(items.to_vec().consensus_encode_to_vec())
}

fn unit(creator: u16, round: Round, data: Option<UnitData>) -> CarriedUnit<UnitData> {
    CarriedUnit {
        session: SESSION,
        creator: aleph_bft::NodeIndex(creator.into()),
        round,
        data,
    }
}

fn pending() -> (PendingBatches, watch::Receiver<PendingBatchesState>) {
    let batches = PendingBatches::new(SESSION, ROUNDS, ModuleDecoderRegistry::default());
    let mut changes = batches.subscribe();
    assert!(changes.borrow_and_update().idle());
    (batches, changes)
}

#[test]
fn our_batches_with_transactions_count_until_ordered_without_waking_anyone() {
    let (batches, mut changes) = pending();
    let us = PeerId::from(0);

    // Ordering a batch of ours replayed from the backup must not underflow.
    batches.ordered(us, 1, true, &batch(&[transaction(1)]));
    assert!(changes.borrow().idle());

    batches.created(&[vote(1, 1), transaction(2)]);
    batches.created(&[transaction(3)]);
    assert!(!changes.has_changed().expect("sender alive"));
    batches.ordered(us, 2, true, &batch(&[vote(1, 1), transaction(2)]));
    assert!(!changes.borrow().idle());
    batches.ordered(us, 3, true, &batch(&[transaction(3)]));
    assert!(changes.borrow_and_update().idle());

    // A batch of ours with only votes is no work, and ordering it does not
    // count down a batch with a transaction.
    batches.created(&[vote(1, 2)]);
    assert!(changes.borrow().idle());
    batches.created(&[transaction(4)]);
    batches.ordered(us, 4, true, &batch(&[vote(1, 2)]));
    assert!(!changes.borrow().idle());
    batches.ordered(us, 5, true, &batch(&[transaction(4)]));
    assert!(changes.borrow().idle());
}

#[test]
fn a_peers_votes_are_no_work() {
    let (batches, changes) = pending();

    // Neither a peer's first votes of the session nor its changed votes
    // speed us up: they ride on the units we create at the idle pace.
    batches.heard(&unit(1, 4, Some(batch(&[vote(1, 100), vote(2, 7)]))));
    batches.heard(&unit(1, 5, Some(batch(&[vote(1, 101)]))));
    batches.heard(&unit(2, 5, Some(batch(&[vote(1, 100)]))));
    assert!(!changes.has_changed().expect("sender alive"));
    assert!(changes.borrow().idle());
}

#[test]
fn transactions_always_wake() {
    let (batches, mut changes) = pending();
    let peer = PeerId::from(1);
    let items = [vote(1, 1), transaction(1)];

    batches.heard(&unit(1, 4, Some(batch(&items))));
    assert!(!changes.borrow_and_update().idle());
    batches.ordered(peer, 4, false, &batch(&items));
    assert!(changes.borrow().idle());

    // The same transaction in a later unit of the same peer is work again.
    batches.heard(&unit(1, 5, Some(batch(&items))));
    assert!(changes.has_changed().expect("sender alive"));
    assert!(!changes.borrow_and_update().idle());
}

#[test]
fn ordering_a_peers_batch_clears_only_that_batch() {
    let (batches, mut changes) = pending();
    let peer = PeerId::from(1);

    batches.heard(&unit(1, 4, Some(batch(&[vote(1, 100)]))));
    batches.heard(&unit(1, 6, Some(batch(&[vote(1, 100), transaction(1)]))));
    batches.heard(&unit(2, 5, Some(batch(&[transaction(2)]))));
    assert!(!changes.borrow_and_update().idle());

    // Only the batches with a transaction await ordering, with just their
    // transactions as work.
    let state = changes.borrow_and_update();
    assert_eq!(
        state.peers.clone().into_iter().collect::<Vec<_>>(),
        vec![
            ((peer, 6), vec![transaction(1)]),
            ((PeerId::from(2), 5), vec![transaction(2)])
        ]
    );
    drop(state);

    batches.ordered(peer, 6, false, &batch(&[vote(1, 100), transaction(1)]));
    assert!(!changes.borrow().idle());
    batches.ordered(PeerId::from(2), 5, false, &batch(&[transaction(2)]));
    assert!(changes.borrow().idle());

    // A rebroadcast of an ordered unit is no new work.
    batches.heard(&unit(2, 5, Some(batch(&[transaction(2)]))));
    assert!(changes.borrow().idle());
}

#[test]
fn units_past_the_last_round_of_the_session_are_no_work() {
    let (batches, mut changes) = pending();

    // The session outcome takes no items from these rounds, and a peer
    // could name any of them to make us hold its batches.
    for round in [ROUNDS, ROUNDS + 1, Round::MAX] {
        batches.heard(&unit(1, round, Some(batch(&[transaction(1)]))));
    }
    assert!(!changes.has_changed().expect("sender alive"));
    assert!(changes.borrow().idle());

    // The last round that is ordered still counts.
    batches.heard(&unit(1, ROUNDS - 1, Some(batch(&[transaction(1)]))));
    assert!(changes.has_changed().expect("sender alive"));
    assert!(!changes.borrow_and_update().idle());
}

#[test]
fn units_without_work_of_this_session_are_ignored() {
    let (batches, changes) = pending();

    // A guardian without quiescence creates a unit every round. Those
    // units, however far ahead of ours, must not speed us up.
    batches.heard(&unit(1, 3, None));
    batches.heard(&unit(1, 500, None));
    batches.heard(&unit(2, 501, Some(UnitData::Signature([7; 64]))));

    // Units naming no possible peer are ignored.
    batches.heard(&CarriedUnit {
        session: SESSION,
        creator: aleph_bft::NodeIndex(usize::MAX),
        round: 6,
        data: Some(batch(&[transaction(1)])),
    });

    // Peers rebroadcast the last units of the session they just finished.
    for session in [SESSION - 1, SESSION + 1] {
        batches.heard(&CarriedUnit {
            session,
            ..unit(1, 3610, Some(batch(&[transaction(1)])))
        });
    }
    assert!(!changes.has_changed().expect("sender alive"));
    assert!(changes.borrow().idle());

    // A batch that does not decode carries no transaction.
    batches.heard(&unit(3, 7, Some(UnitData::Batch(vec![0xff; 3]))));
    assert!(!changes.has_changed().expect("sender alive"));
    assert!(changes.borrow().idle());
}

// A single test, since the switch is a process global.
#[tokio::test]
async fn quiescence_slows_down_only_without_work_and_only_while_switched_on() {
    use fedimint_server_core::quiescence::set_idle_round_delay;

    set_idle_round_delay(None);

    // Off: a unit every round, with or without data.
    let mut h = harness();
    assert_eq!(h.returns().await, None);
    assert_eq!(h.returns().await, None);

    set_idle_round_delay(LONG);

    // On and idle: no unit before the idle round delay.
    assert!(h.waits().await);

    // An item submitted while waiting is attached at once.
    let mempool = h.mempool.clone();
    let ours = h
        .woken_by(move || {
            mempool.try_send(transaction(1)).expect("unbounded");
        })
        .await;
    assert_eq!(batch_items(ours), vec![transaction(1)]);

    // Units without data continue at the normal pace while our batch awaits
    // ordering.
    assert_eq!(h.returns().await, None);
    assert_eq!(h.returns().await, None);

    // Once it is ordered, we wait again.
    h.batches
        .ordered(PeerId::from(0), 0, true, &batch(&[transaction(1)]));
    assert!(h.waits().await);

    // A transaction we already attached does not end the wait.
    h.mempool.try_send(transaction(1)).expect("unbounded");
    assert!(h.waits().await);

    // A peer's batch with work ends the wait, and we keep the normal pace
    // until it is ordered.
    let batches = h.batches.clone();
    let data = h
        .woken_by(move || {
            batches.heard(&unit(1, 3, Some(batch(&[transaction(2)]))));
        })
        .await;
    assert_eq!(data, None);
    assert_eq!(h.returns().await, None);
    h.batches
        .ordered(PeerId::from(1), 3, false, &batch(&[transaction(2)]));
    assert!(h.waits().await);

    // A peer's votes, and peer units without data, do not.
    h.batches.heard(&unit(1, 4, Some(batch(&[vote(1, 1)]))));
    h.batches.heard(&unit(2, 100, None));
    assert!(h.waits().await);

    // Turning the switch off ends the wait.
    let data = h
        .woken_by(|| {
            set_idle_round_delay(None);
        })
        .await;
    assert_eq!(data, None);
    assert_eq!(h.returns().await, None);

    // A shorter delay applies at once, counted from our last unit: the first
    // unit after a long wait is due right away, the next one after the delay.
    set_idle_round_delay(LONG);
    assert!(h.waits().await);
    let data = h
        .woken_by(|| {
            set_idle_round_delay(Some(Duration::from_millis(50)));
        })
        .await;
    assert_eq!(data, None);
    let start = Instant::now();
    assert_eq!(h.returns().await, None);
    assert!(Duration::from_millis(50) <= start.elapsed());
    set_idle_round_delay(Some(Duration::from_millis(500)));
    let start = Instant::now();
    let data = h
        .get_data_within(WAITED * 3)
        .await
        .expect("the idle round delay ends the wait");
    assert_eq!(data, None);
    assert!(Duration::from_millis(500) <= start.elapsed());

    // The session's signature ends the wait.
    set_idle_round_delay(LONG);
    assert!(h.waits().await);
    let signature = schnorr::Signature::from_slice(&[7; 64]).expect("64 bytes");
    let signature_sender = h.signature.clone();
    let data = h
        .woken_by(move || {
            signature_sender.send_replace(Some(signature));
        })
        .await;
    assert_eq!(data, Some(UnitData::Signature(signature.serialize())));

    // A shutdown scheduled after a later session does not end the wait, but
    // one at the end of this session does, and we then create units at the
    // normal pace so the session completes promptly.
    let mut h = harness();
    assert!(h.waits().await);
    h.shutdown.send_replace(Some(ScheduledShutdown {
        session: SESSION + 1,
        request: ShutdownRequest::AtSession,
    }));
    assert!(h.waits().await);
    let shutdown = h.shutdown.clone();
    let data = h
        .woken_by(move || {
            shutdown.send_replace(Some(ScheduledShutdown {
                session: SESSION,
                request: ShutdownRequest::AfterCurrentSession,
            }));
        })
        .await;
    assert_eq!(data, None);
    assert_eq!(h.returns().await, None);
    assert_eq!(h.returns().await, None);

    // So does a peer's request to drain this session.
    let mut h = harness();
    assert!(h.waits().await);
    let drain = h.drain.clone();
    let data = h
        .woken_by(move || {
            drain.send_replace(true);
        })
        .await;
    assert_eq!(data, None);
    assert_eq!(h.returns().await, None);
    assert_eq!(h.returns().await, None);

    set_idle_round_delay(None);
}
