use std::collections::{BTreeMap, BTreeSet};

use fedimint_core::config::{ServerModuleConfig, ServerModuleConsensusConfig};
use fedimint_core::db::{DatabaseTransaction, DatabaseVersion};
use fedimint_core::module::{
    CoreConsensusVersion, ModuleConsensusVersion, ModuleInit, SupportedModuleApiVersions,
};
use fedimint_core::{PeerId, apply, async_trait_maybe_send};
use fedimint_server_core::config::PeerHandleOps;
use fedimint_server_core::migration::ServerModuleDbMigrationFn;
use fedimint_server_core::{
    ConfigGenModuleArgs, EnvVarDoc, ServerModuleInit, ServerModuleInitArgs,
};
use fedimint_wallet_common::WalletCommonInit;
use fedimint_wallet_common::config::WalletClientConfig;

use crate::{TEST_VERSION_POLL_INTERVAL, Wallet, WalletInit};

/// Initializes a wallet with the short peer version polling interval in any
/// test runner.
#[derive(Clone, Debug)]
pub struct WalletTestInit;

impl ModuleInit for WalletTestInit {
    type Common = WalletCommonInit;

    async fn dump_database(
        &self,
        dbtx: &mut DatabaseTransaction<'_>,
        prefix_names: Vec<String>,
    ) -> Box<dyn Iterator<Item = (String, Box<dyn erased_serde::Serialize + Send>)> + '_> {
        ModuleInit::dump_database(&WalletInit, dbtx, prefix_names).await
    }
}

#[apply(async_trait_maybe_send!)]
impl ServerModuleInit for WalletTestInit {
    type Module = Wallet;

    async fn init(&self, args: &ServerModuleInitArgs<Self>) -> anyhow::Result<Wallet> {
        Wallet::from_init_args(args, TEST_VERSION_POLL_INTERVAL).await
    }

    fn versions(&self, core: CoreConsensusVersion) -> &[ModuleConsensusVersion] {
        WalletInit.versions(core)
    }

    fn supported_api_versions(&self) -> SupportedModuleApiVersions {
        WalletInit.supported_api_versions()
    }

    fn trusted_dealer_gen(
        &self,
        peers: &[PeerId],
        args: &ConfigGenModuleArgs,
    ) -> BTreeMap<PeerId, ServerModuleConfig> {
        WalletInit.trusted_dealer_gen(peers, args)
    }

    async fn distributed_gen(
        &self,
        peers: &(dyn PeerHandleOps + Send + Sync),
        args: &ConfigGenModuleArgs,
    ) -> anyhow::Result<ServerModuleConfig> {
        WalletInit.distributed_gen(peers, args).await
    }

    fn validate_config(&self, identity: &PeerId, config: ServerModuleConfig) -> anyhow::Result<()> {
        WalletInit.validate_config(identity, config)
    }

    fn get_client_config(
        &self,
        config: &ServerModuleConsensusConfig,
    ) -> anyhow::Result<WalletClientConfig> {
        WalletInit.get_client_config(config)
    }

    fn get_database_migrations(
        &self,
    ) -> BTreeMap<DatabaseVersion, ServerModuleDbMigrationFn<Wallet>> {
        WalletInit.get_database_migrations()
    }

    fn used_db_prefixes(&self) -> Option<BTreeSet<u8>> {
        WalletInit.used_db_prefixes()
    }

    fn is_enabled_by_default(&self) -> bool {
        WalletInit.is_enabled_by_default()
    }

    fn get_documented_env_vars(&self) -> Vec<EnvVarDoc> {
        WalletInit.get_documented_env_vars()
    }
}
