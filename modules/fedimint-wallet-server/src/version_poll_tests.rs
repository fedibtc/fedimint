use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fedimint_api_client::api::{DynModuleApi, IModuleFederationApi, IRawFederationApi};
use fedimint_connectors::error::ServerError;
use fedimint_connectors::{DynGuaridianConnection, PeerStatus, ServerResult};
use fedimint_core::core::ModuleInstanceId;
use fedimint_core::module::{ApiRequestErased, ModuleConsensusVersion};
use fedimint_core::task::TaskGroup;
use fedimint_core::{PeerId, apply, async_trait_maybe_send};
use fedimint_wallet_common::MODULE_CONSENSUS_VERSION;
use fedimint_wallet_common::endpoint_constants::SUPPORTED_MODULE_CONSENSUS_VERSION_ENDPOINT;
use futures::stream::BoxStream;
use tokio::time::timeout;

use crate::{TEST_VERSION_POLL_INTERVAL, Wallet};

#[derive(Debug)]
struct PeerApi {
    peers: BTreeSet<PeerId>,
    last_peer_online: Arc<AtomicBool>,
}

impl IModuleFederationApi for PeerApi {}

#[apply(async_trait_maybe_send!)]
impl IRawFederationApi for PeerApi {
    fn all_peers(&self) -> &BTreeSet<PeerId> {
        &self.peers
    }

    fn self_peer(&self) -> Option<PeerId> {
        Some(PeerId::from(0))
    }

    async fn request_raw(
        &self,
        peer: PeerId,
        method: &str,
        _: &ApiRequestErased,
    ) -> ServerResult<serde_json::Value> {
        assert_eq!(method, SUPPORTED_MODULE_CONSENSUS_VERSION_ENDPOINT);
        let version = match u16::from(peer) {
            1 => ModuleConsensusVersion::new(2, 1),
            2 if self.last_peer_online.load(Ordering::SeqCst) => MODULE_CONSENSUS_VERSION,
            2 => return Err(ServerError::Connection(anyhow::anyhow!("peer not ready"))),
            _ => panic!("unexpected version request to {peer}"),
        };
        Ok(serde_json::json!(version))
    }

    fn with_module(&self, _: ModuleInstanceId) -> DynModuleApi {
        unreachable!()
    }

    fn connection_status_stream(&self) -> BoxStream<'static, BTreeMap<PeerId, PeerStatus>> {
        unreachable!()
    }

    async fn wait_for_initialized_connections(&self) {
        unreachable!()
    }

    async fn get_peer_connection(&self, _: PeerId) -> ServerResult<DynGuaridianConnection> {
        unreachable!()
    }
}

#[tokio::test(start_paused = true)]
async fn version_poll_recovers_after_incomplete_round() {
    let group = TaskGroup::new();
    let last_peer_online = Arc::new(AtomicBool::new(false));
    let api = PeerApi {
        peers: (0..3).map(PeerId::from).collect(),
        last_peer_online: last_peer_online.clone(),
    };
    let mut supported = Wallet::spawn_peer_supported_consensus_version_task(
        api.into(),
        &group,
        PeerId::from(0),
        TEST_VERSION_POLL_INTERVAL,
    );

    // Wait for a *completed* round before making the last peer available.
    timeout(Duration::from_secs(1), supported.changed())
        .await
        .expect("first round should report the missing peer immediately")
        .unwrap();
    assert_eq!(*supported.borrow_and_update(), None);
    last_peer_online.store(true, Ordering::SeqCst);

    assert!(
        timeout(Duration::from_secs(4), supported.changed())
            .await
            .is_err()
    );
    timeout(Duration::from_secs(2), supported.changed())
        .await
        .expect("wallet fixture should poll again after five seconds")
        .unwrap();
    assert_eq!(*supported.borrow(), Some(ModuleConsensusVersion::new(2, 1)));
    group.shutdown_join_all(None).await.unwrap();
}
