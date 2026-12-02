#![deny(clippy::pedantic)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::return_self_not_must_use)]

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context as _, bail};
use api::{DynGlobalApi, FederationApiExt as _};
use fedimint_connectors::error::ServerError;
use fedimint_connectors::{ConnectorRegistry, iroh_next_endpoint_url};
use fedimint_core::PeerId;
use fedimint_core::config::{ClientConfig, FederationId};
use fedimint_core::endpoint_constants::CLIENT_CONFIG_ENDPOINT;
use fedimint_core::envs::is_running_in_test_env;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::module::ApiRequestErased;
use fedimint_core::net::guardian_metadata::{GuardianMetadata, SignedGuardianMetadata};
use fedimint_core::secp256k1::{PublicKey, SECP256K1};
use fedimint_core::util::{FmtCompactAnyhow as _, SafeUrl, backoff_util};
use fedimint_logging::LOG_CLIENT_NET;
use futures::stream::{FuturesUnordered, StreamExt as _};
use query::FilterMap;
use tracing::{debug, warn};

pub mod api;
pub mod metrics;
/// Client query system
pub mod query;

/// Retry config downloads without making test fixtures wait through production
/// backoffs. Only delays change: both policies allow fourteen retries.
fn client_config_download_backoff() -> backoff_util::FibonacciBackoff {
    if is_running_in_test_env() {
        backoff_util::custom_backoff(
            std::time::Duration::from_millis(20),
            std::time::Duration::from_millis(100),
            Some(14),
        )
    } else {
        backoff_util::aggressive_backoff()
    }
}

/// Tries to download the [`ClientConfig`], retrying up to fourteen times after
/// the initial attempt before giving up.
pub async fn download_from_invite_code(
    endpoints: &ConnectorRegistry,
    invite: &InviteCode,
) -> anyhow::Result<(ClientConfig, DynGlobalApi)> {
    debug!(
        target: LOG_CLIENT_NET,
        %invite,
        peers = ?invite.peers(),
        "Downloading client config via invite code"
    );

    let federation_id = invite.federation_id();
    let api_from_invite = DynGlobalApi::new(
        endpoints.clone(),
        invite.peers(),
        invite.api_secret().as_deref(),
    )?;
    let api_secret = invite.api_secret();

    fedimint_core::util::retry(
        "Downloading client config",
        client_config_download_backoff(),
        || {
            try_download_client_config(
                endpoints,
                &api_from_invite,
                federation_id,
                api_secret.clone(),
            )
        },
    )
    .await
    .context("Failed to download client config")
}

/// How long a config download waits for the invite peers' guardian metadata
/// before it continues with the configured guardian URLs.
const GUARDIAN_METADATA_TIMEOUT: Duration = Duration::from_secs(5);

/// Tries to download the [`ClientConfig`] only once.
///
/// When the connectors prefer Iroh 1.x endpoints, the guardians are then
/// reached at the Iroh 1.x endpoints they advertise in their signed guardian
/// metadata, read from the invite peers. Only the first contact uses the
/// invite code's URLs.
pub async fn try_download_client_config(
    endpoints: &ConnectorRegistry,
    api_from_invite: &DynGlobalApi,
    federation_id: FederationId,
    api_secret: Option<String>,
) -> anyhow::Result<(ClientConfig, DynGlobalApi)> {
    debug!(target: LOG_CLIENT_NET, "Downloading client config from peer");
    // TODO: use new download approach based on guardian PKs
    let query_strategy = FilterMap::new(move |cfg: ClientConfig| {
        if federation_id != cfg.global.calculate_federation_id() {
            return Err(ServerError::ConditionFailed(anyhow::anyhow!(
                "FederationId in invite code does not match client config"
            )));
        }

        Ok(cfg.global)
    });

    // The federation id commits to the global config, so its guardian URLs and
    // keys are authentic even though only one guardian sent them.
    let global = api_from_invite
        .request_with_strategy(
            query_strategy,
            CLIENT_CONFIG_ENDPOINT.to_owned(),
            ApiRequestErased::default(),
        )
        .await?;

    let guardian_metadata = if endpoints.iroh_next_enabled()
        && global
            .api_endpoints
            .values()
            .any(|peer_url| peer_url.url.scheme() == "iroh")
        && let Some(guardian_pub_keys) = &global.broadcast_public_keys
    {
        fedimint_core::runtime::timeout(
            GUARDIAN_METADATA_TIMEOUT,
            fetch_verified_guardian_metadata(api_from_invite, guardian_pub_keys),
        )
        .await
        .unwrap_or_else(|_| {
            debug!(target: LOG_CLIENT_NET, "Invite peers sent no guardian metadata in time");
            BTreeMap::new()
        })
    } else {
        BTreeMap::new()
    };

    // now we can build an api for all guardians and download the client config
    let api_endpoints = global
        .api_endpoints
        .iter()
        .filter_map(|(peer, peer_url)| {
            let url = guardian_api_url(
                *peer,
                &peer_url.url,
                guardian_metadata
                    .get(peer)
                    .map(SignedGuardianMetadata::guardian_metadata),
                None,
                endpoints.iroh_next_enabled(),
            )?;
            Some((*peer, url))
        })
        .collect();

    debug!(target: LOG_CLIENT_NET, "Verifying client config with all peers");

    let api_full = DynGlobalApi::new(endpoints.clone(), api_endpoints, api_secret.as_deref())?;
    let client_config = api_full
        .request_current_consensus::<ClientConfig>(
            CLIENT_CONFIG_ENDPOINT.to_owned(),
            ApiRequestErased::default(),
        )
        .await?;

    if client_config.calculate_federation_id() != federation_id {
        bail!("Obtained client config has different federation id");
    }

    Ok((client_config, api_full))
}

/// The first guardian metadata set an invite peer returns whose every entry is
/// signed by its guardian. Empty if no invite peer returns one.
async fn fetch_verified_guardian_metadata(
    api_from_invite: &DynGlobalApi,
    guardian_pub_keys: &BTreeMap<PeerId, PublicKey>,
) -> BTreeMap<PeerId, SignedGuardianMetadata> {
    let mut requests = api_from_invite
        .all_peers()
        .iter()
        .map(|peer| async move { (*peer, api_from_invite.guardian_metadata(*peer).await) })
        .collect::<FuturesUnordered<_>>();
    while let Some((peer, response)) = requests.next().await {
        let verified = response.map_err(anyhow::Error::from).and_then(|metadata| {
            verify_guardian_metadata(
                metadata,
                guardian_pub_keys,
                fedimint_core::time::duration_since_epoch(),
            )
        });
        match verified {
            Ok(metadata) => return metadata,
            Err(err) => debug!(
                target: LOG_CLIENT_NET,
                %peer,
                err = %err.fmt_compact_anyhow(),
                "Ignoring guardian metadata from invite peer"
            ),
        }
    }
    BTreeMap::new()
}

/// Accept a guardian's metadata set only if every entry is signed by the
/// guardian it is for: one bad entry means the sender cannot be trusted with
/// the others.
fn verify_guardian_metadata(
    metadata: BTreeMap<PeerId, SignedGuardianMetadata>,
    guardian_pub_keys: &BTreeMap<PeerId, PublicKey>,
    now: Duration,
) -> anyhow::Result<BTreeMap<PeerId, SignedGuardianMetadata>> {
    for (peer, signed) in &metadata {
        let guardian_pub_key = guardian_pub_keys
            .get(peer)
            .with_context(|| format!("No public key for guardian {peer}"))?;
        signed
            .verify(SECP256K1, guardian_pub_key, now)
            .map_err(|err| anyhow::anyhow!("Guardian {peer}: {err}"))?;
    }
    Ok(metadata)
}

/// The URL to reach one guardian at: the first URL of its signed guardian
/// metadata, else its API announcement, else its configured URL.
///
/// With `iroh_next`, an `iroh://` URL is replaced by the Iroh 1.x endpoint the
/// guardian advertises in its metadata; the Iroh 0.35 identity is not kept as
/// a fallback. Returns `None` for a guardian that advertises an invalid
/// endpoint.
pub fn guardian_api_url(
    peer: PeerId,
    configured: &SafeUrl,
    metadata: Option<&GuardianMetadata>,
    announced: Option<&SafeUrl>,
    iroh_next: bool,
) -> Option<SafeUrl> {
    let url = metadata
        .and_then(|metadata| metadata.api_urls.first())
        .or(announced)
        .unwrap_or(configured);

    let next_endpoint = metadata.and_then(|metadata| metadata.iroh_next_endpoint.as_ref());
    match next_endpoint {
        Some(endpoint) if iroh_next && url.scheme() == "iroh" => {
            match iroh_next_endpoint_url(endpoint) {
                Ok(next_url) => {
                    debug!(
                        target: LOG_CLIENT_NET,
                        %peer,
                        %next_url,
                        "Using iroh-next endpoint from guardian metadata",
                    );
                    Some(next_url)
                }
                Err(err) => {
                    warn!(
                        target: LOG_CLIENT_NET,
                        %peer,
                        err = %err.fmt_compact_anyhow(),
                        "Ignoring peer with invalid advertised iroh-next endpoint",
                    );
                    None
                }
            }
        }
        _ => Some(url.clone()),
    }
}

#[cfg(test)]
mod tests;
