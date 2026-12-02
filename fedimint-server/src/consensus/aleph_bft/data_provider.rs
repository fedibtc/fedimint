use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aleph_bft::{CarriedUnit, Round};
use fedimint_core::config::ALEPH_BFT_UNIT_BYTE_LIMIT;
use fedimint_core::encoding::{Decodable, Encodable};
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::secp256k1::schnorr;
use fedimint_core::session_outcome::ConsensusItem;
use fedimint_core::{PeerId, TransactionId};
use tokio::sync::watch;

use crate::LOG_CONSENSUS;
use crate::consensus::engine::ScheduledShutdown;

#[derive(
    Clone, Debug, PartialEq, Eq, Hash, parity_scale_codec::Encode, parity_scale_codec::Decode,
)]
pub enum UnitData {
    Batch(Vec<u8>),
    Signature([u8; 64]),
}

impl UnitData {
    // in order to bound the RAM consumption of a session we have to bound an
    // individual units size, hence the size of its attached unit data in memory
    pub fn is_valid(&self) -> bool {
        match self {
            UnitData::Signature(..) => true,
            UnitData::Batch(bytes) => bytes.len() <= ALEPH_BFT_UNIT_BYTE_LIMIT,
        }
    }
}

/// What keeps a quiescent [`DataProvider`] creating units at the normal pace in
/// this session: the batches with transactions that, as far as we know, await
/// ordering.
///
/// - Our own batches with a transaction, from their creation until they are
///   ordered.
/// - A peer's batch with a transaction, from when we hear it until it is
///   ordered.
///
/// Other items are modules' periodic consensus proposals, such as votes, which
/// tolerate being ordered at the idle pace. Were they work, a federation of
/// ten guardians whose votes keep changing, such as price and feerate votes,
/// would hardly ever be idle. Nor is a peer unit without data, as a guardian
/// without quiescence creates one every round.
///
/// The [`DataProvider`] counts our batches as it creates them, the
/// [`super::network::Network`] records our peers' units of this session as
/// they arrive, and the [`super::finalization_handler::FinalizationHandler`]
/// clears batches as they are ordered.
#[derive(Clone)]
pub struct PendingBatches {
    /// Peers keep rebroadcasting the last units of the session they just
    /// finished while we run the next one. Those units are no work of ours.
    session: u64,
    /// The session outcome only takes items from units below this round, so a
    /// unit at or above it carries no work. Bounding the rounds we record also
    /// bounds the memory a peer can make us spend on units that AlephBFT has
    /// not verified yet, to what the broadcast itself may hold.
    rounds: Round,
    decoders: ModuleDecoderRegistry,
    state: Arc<watch::Sender<PendingBatchesState>>,
}

#[derive(Debug, Default)]
pub struct PendingBatchesState {
    ours: usize,
    /// Our peers' unordered batches that carry work, by the creator and round
    /// of their unit, since two guardians may attach equal batches to their
    /// units, with the items that make them work.
    peers: BTreeMap<(PeerId, Round), Vec<ConsensusItem>>,
    /// Aleph BFT rebroadcasts a guardian's latest unit until it creates the
    /// next one and sends units again in responses, so we remember which units
    /// were ordered in order to not take such a copy for new work.
    ordered: BTreeSet<(PeerId, Round)>,
}

/// Whether an item needs the federation to order it at the normal pace.
///
/// Only transactions do. Every other item is a module's consensus proposal,
/// such as a block count, feerate, time or price vote or pegout signatures,
/// which modules re-propose on every poll and which tolerate being ordered at
/// the idle pace. They still ride on the next unit we create, so a federation
/// that only votes stays quiescent instead of running at full speed whenever
/// any guardian's vote changes.
fn is_work(item: &ConsensusItem) -> bool {
    matches!(item, ConsensusItem::Transaction(..))
}

impl PendingBatchesState {
    /// Whether nothing keeps us from slowing down.
    fn idle(&self) -> bool {
        self.ours == 0 && self.peers.is_empty()
    }

    /// The items of a peer's batch that are work: its transactions.
    fn work(items: Vec<ConsensusItem>) -> Vec<ConsensusItem> {
        items.into_iter().filter(is_work).collect()
    }
}

impl PendingBatches {
    pub fn new(session: u64, rounds: Round, decoders: ModuleDecoderRegistry) -> Self {
        Self {
            session,
            rounds,
            decoders,
            state: Arc::new(watch::channel(PendingBatchesState::default()).0),
        }
    }

    pub(super) fn created(&self, items: &[ConsensusItem]) {
        if !items.iter().any(is_work) {
            return;
        }

        self.state.send_if_modified(|state| {
            state.ours += 1;
            // only a peer's batch needs to end a waiting data provider's wait
            false
        });
    }

    /// The items of a batch. A batch that does not decode is ordered and then
    /// discarded by every guardian, so it carries no work.
    fn items(&self, bytes: &[u8]) -> Vec<ConsensusItem> {
        Vec::<ConsensusItem>::consensus_decode_whole(bytes, &self.decoders).unwrap_or_default()
    }

    /// Record the batch of a unit of this session received from a peer, if it
    /// carries work. The unit is not verified yet, so a peer can keep us from
    /// going quiescent, but nothing else.
    pub fn heard(&self, unit: &CarriedUnit<UnitData>) {
        let Some(UnitData::Batch(bytes)) = &unit.data else {
            return;
        };

        if unit.session != self.session || unit.round >= self.rounds {
            return;
        }

        // a peer can name any node index in a message it sends us
        let Some(creator) = super::to_peer_id(unit.creator) else {
            return;
        };

        let key = (creator, unit.round);

        {
            let state = self.state.borrow();

            if state.ordered.contains(&key) || state.peers.contains_key(&key) {
                return;
            }
        }

        let items = self.items(bytes);

        self.state.send_if_modified(|state| {
            if state.ordered.contains(&key) || state.peers.contains_key(&key) {
                return false;
            }

            let work = PendingBatchesState::work(items);

            if work.is_empty() {
                return false;
            }

            state.peers.insert(key, work);

            true
        });
    }

    pub fn ordered(&self, creator: PeerId, round: Round, ours: bool, data: &UnitData) {
        let UnitData::Batch(bytes) = data else {
            return;
        };

        let counted = ours && self.items(bytes).iter().any(is_work);

        self.state.send_if_modified(|state| {
            // Aleph BFT replays every unit of the current session from our backup on
            // a restart, thereby ordering batches we have not created in this
            // process. Hence we saturate at zero instead of underflowing.
            if counted {
                state.ours = state.ours.saturating_sub(1);
            }

            state.peers.remove(&(creator, round));
            state.ordered.insert((creator, round));

            // ordering never gives a waiting data provider work
            false
        });
    }

    fn subscribe(&self) -> watch::Receiver<PendingBatchesState> {
        self.state.subscribe()
    }

    #[cfg(test)]
    pub(super) fn idle(&self) -> bool {
        self.state.borrow().idle()
    }
}

pub struct DataProvider {
    mempool_item_receiver: async_channel::Receiver<ConsensusItem>,
    signature_receiver: watch::Receiver<Option<schnorr::Signature>>,
    submitted_transactions: BTreeSet<TransactionId>,
    leftover_item: Option<ConsensusItem>,
    timestamp_sender: async_channel::Sender<Instant>,
    is_recovery: bool,
    pending_batches: PendingBatches,
    pending_changes: watch::Receiver<PendingBatchesState>,
    /// When we last returned data or none, which the idle round delay counts
    /// from.
    last_unit: Instant,
    quiescence: watch::Receiver<Option<Duration>>,
    shutdown: watch::Receiver<Option<ScheduledShutdown>>,
    drain: watch::Receiver<bool>,
}

impl DataProvider {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mempool_item_receiver: async_channel::Receiver<ConsensusItem>,
        signature_receiver: watch::Receiver<Option<schnorr::Signature>>,
        timestamp_sender: async_channel::Sender<Instant>,
        is_recovery: bool,
        pending_batches: PendingBatches,
        shutdown: watch::Receiver<Option<ScheduledShutdown>>,
        drain: watch::Receiver<bool>,
    ) -> Self {
        Self {
            mempool_item_receiver,
            signature_receiver,
            submitted_transactions: BTreeSet::new(),
            leftover_item: None,
            timestamp_sender,
            is_recovery,
            pending_changes: pending_batches.subscribe(),
            pending_batches,
            last_unit: Instant::now(),
            quiescence: fedimint_server_core::quiescence::subscribe(),
            shutdown,
            drain,
        }
    }

    /// Whether an admin scheduled a shutdown at the end of this session. We
    /// then stop slowing down, and the engine asks our peers to drain the
    /// session as well, since a round needs units from 2f+1 guardians.
    fn shutdown_due(&mut self) -> bool {
        self.shutdown
            .borrow_and_update()
            .is_some_and(|scheduled| scheduled.session <= self.pending_batches.session)
    }

    /// Return the data of our next unit, from whose creation we count the idle
    /// round delay.
    fn unit(&mut self, data: Option<UnitData>) -> Option<UnitData> {
        self.last_unit = Instant::now();
        data
    }

    /// Whether the item is not a transaction we already attached to a unit.
    fn is_new(&mut self, item: &ConsensusItem) -> bool {
        match item {
            ConsensusItem::Transaction(transaction) => {
                self.submitted_transactions.insert(transaction.tx_hash())
            }
            _ => true,
        }
    }
}

#[async_trait::async_trait]
impl aleph_bft::DataProvider<UnitData> for DataProvider {
    async fn get_data(&mut self) -> Option<UnitData> {
        loop {
            // we only attach our signature as no more items can be ordered in this session
            let signature = *self.signature_receiver.borrow();

            if let Some(signature) = signature {
                return self.unit(Some(UnitData::Signature(signature.serialize())));
            }

            // the length of a vector is encoded in at most 9 bytes
            let mut n_bytes = 9;
            let mut items = Vec::new();

            if let Some(item) = self.leftover_item.take() {
                let n_bytes_item = item.consensus_encode_to_vec().len();

                if n_bytes_item + n_bytes <= ALEPH_BFT_UNIT_BYTE_LIMIT {
                    n_bytes += n_bytes_item;
                    items.push(item);
                } else {
                    tracing::warn!(target: LOG_CONSENSUS, ?item, "Consensus item length is over BYTE_LIMIT");
                }
            }

            // we only drain the items which are available right away in order to not
            // delay the creation of our next unit
            while let Ok(item) = self.mempool_item_receiver.try_recv() {
                if !self.is_new(&item) {
                    continue;
                }

                let n_bytes_item = item.consensus_encode_to_vec().len();

                if n_bytes + n_bytes_item <= ALEPH_BFT_UNIT_BYTE_LIMIT {
                    n_bytes += n_bytes_item;
                    items.push(item);
                } else {
                    self.leftover_item = Some(item);
                    break;
                }
            }

            if !items.is_empty() {
                if !self.is_recovery {
                    self.timestamp_sender.send(Instant::now()).await.ok();
                }

                let bytes = items.consensus_encode_to_vec();

                assert!(bytes.len() <= ALEPH_BFT_UNIT_BYTE_LIMIT);

                self.pending_batches.created(&items);

                return self.unit(Some(UnitData::Batch(bytes)));
            }

            // Without quiescence we create a unit every round, with or without data,
            // after AlephBFT's round delay. With it, as long as a batch of ours or a
            // peer's batch with work still awaits ordering we do the same, such that the
            // broadcast grows the dag and orders it. Otherwise there is no work
            // to be done and we create our unit only once the idle round delay
            // has passed since our last one, or earlier once an item is
            // submitted to us, a peer's batch with work arrives, quiescence is
            // switched, a shutdown is scheduled at the end of this session, or
            // a peer asks us to drain this session for its own shutdown. We
            // never stop creating units, so a session still completes within
            // rounds times the idle round delay.
            let Some(idle_round_delay) = *self.quiescence.borrow_and_update() else {
                return self.unit(None);
            };

            if !self.pending_changes.borrow_and_update().idle()
                || self.shutdown_due()
                || *self.drain.borrow_and_update()
            {
                return self.unit(None);
            }

            tokio::select! {
                item = self.mempool_item_receiver.recv() => {
                    match item {
                        Ok(item) => {
                            if self.is_new(&item) {
                                self.leftover_item = Some(item);
                            }
                        }
                        // the sender is dropped as the server shuts down, in which case
                        // we wait instead of spinning on the closed channel
                        Err(..) => std::future::pending::<()>().await,
                    }
                }
                changed = self.signature_receiver.changed() => {
                    if changed.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
                // The switch lives as long as the process.
                _ = self.quiescence.changed() => {}
                // We hold the sender ourselves.
                _ = self.pending_changes.changed() => {}
                changed = self.shutdown.changed() => {
                    if changed.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
                changed = self.drain.changed() => {
                    if changed.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
                () = tokio::time::sleep_until((self.last_unit + idle_round_delay).into()) => {
                    return self.unit(None);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
