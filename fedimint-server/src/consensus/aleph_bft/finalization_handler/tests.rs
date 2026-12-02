use aleph_bft::{FinalizationHandler as _, NodeIndex};
use fedimint_core::PeerId;
use fedimint_core::encoding::Encodable as _;
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::session_outcome::ConsensusItem;
use fedimint_core::transaction::{Transaction, TransactionSignature};

use super::FinalizationHandler;
use crate::consensus::aleph_bft::data_provider::{PendingBatches, UnitData};

#[test]
fn only_our_own_ordered_batch_counts_as_ours() {
    let (sender, receiver) = async_channel::unbounded();
    let batches = PendingBatches::new(0, 3600, ModuleDecoderRegistry::default());
    let mut handler = FinalizationHandler::new(sender, PeerId::from(1), batches.clone());

    let items = vec![ConsensusItem::Transaction(Transaction {
        inputs: vec![],
        outputs: vec![],
        nonce: [0; 8],
        signatures: TransactionSignature::NaiveMultisig(vec![]),
    })];
    let ours = UnitData::Batch(items.consensus_encode_to_vec());
    batches.created(&items);

    // a peer's batch, our signature and our unit without data leave our batch
    // unordered
    handler.unit_finalized(NodeIndex(0), 0, Some(ours.clone()));
    handler.unit_finalized(NodeIndex(1), 1, Some(UnitData::Signature([0; 64])));
    handler.unit_finalized(NodeIndex(1), 2, None);
    assert!(!batches.idle());

    handler.unit_finalized(NodeIndex(1), 3, Some(ours));
    assert!(batches.idle());

    // every unit is forwarded to the engine
    assert_eq!(receiver.len(), 4);
}
