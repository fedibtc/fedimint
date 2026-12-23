#![deny(clippy::pedantic)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::return_self_not_must_use)]

use std::collections::BTreeMap;
use std::time::Duration;

use api::{DynGlobalApi, FederationApiExt as _};
use fedimint_connectors::error::ServerError;
use fedimint_connectors::{
    ConnectorRegistry, iroh_next_endpoint_url_with_fallback, without_iroh_fallback,
};
use fedimint_core::PeerId;
use fedimint_core::config::{ClientConfig, FederationId, PeerUrl};
use fedimint_core::endpoint_constants::CLIENT_CONFIG_ENDPOINT;
use fedimint_core::envs::is_running_in_test_env;
use fedimint_core::invite_code::InviteCode;
use fedimint_core::module::ApiRequestErased;
use fedimint_core::net::guardian_metadata::{
    GuardianMetadata, SignedGuardianMetadata, VerificationError,
};
use fedimint_core::secp256k1::{PublicKey, SECP256K1};
use fedimint_core::util::{FmtCompact as _, SafeUrl, backoff_util};
use fedimint_logging::LOG_CLIENT_NET;
use futures::stream::{FuturesUnordered, StreamExt as _};
use thiserror::Error;
use tracing::{debug, warn};

use crate::api::{ClientConfigDownloadError, FederationError};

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

/// How long a config download may take in all. Retries of guardians that are
/// down end well before this. It ends the wait for one that accepts the
/// connection and then never answers.
const CLIENT_CONFIG_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);

/// Tries to download the [`ClientConfig`], retrying each step up to fourteen
/// times after the initial attempt before giving up.
pub async fn download_from_invite_code(
    endpoints: &ConnectorRegistry,
    invite: &InviteCode,
) -> Result<(ClientConfig, DynGlobalApi), ClientConfigDownloadError> {
    download_from_invite_code_within(endpoints, invite, CLIENT_CONFIG_DOWNLOAD_TIMEOUT).await
}

async fn download_from_invite_code_within(
    endpoints: &ConnectorRegistry,
    invite: &InviteCode,
    limit: Duration,
) -> Result<(ClientConfig, DynGlobalApi), ClientConfigDownloadError> {
    debug!(
        target: LOG_CLIENT_NET,
        %invite,
        peers = ?invite.peers(),
        "Downloading client config via invite code"
    );

    let federation_id = invite.federation_id();
    let api_secret = invite.api_secret();
    let api_from_invite = DynGlobalApi::new(
        endpoints.clone(),
        invite_api_urls(invite),
        api_secret.as_deref(),
    );

    let download = fedimint_core::util::retry(
        "Downloading client config",
        client_config_download_backoff(),
        || async {
            // The guardian URLs come from a single guardian and the federation id
            // does not cover all of a URL, so every try asks for them again.
            let api_endpoints =
                match download_invite_api_endpoints(&api_from_invite, federation_id).await {
                    Ok(api_endpoints) => api_endpoints,
                    // Every listed guardian has used up its own retries.
                    Err(err) => return Ok(Err(err.into())),
                };
            try_download_agreed_client_config(
                endpoints,
                api_endpoints,
                federation_id,
                api_secret.as_deref(),
            )
            .await
            .map(Ok)
        },
    );

    fedimint_core::runtime::timeout(limit, download)
        .await
        .map_err(|_| ClientConfigDownloadError::Timeout(limit))
        .and_then(Result::flatten)
}

/// The guardian URLs an invite lists, without any Iroh fallback query: an
/// invite does not get to name a second address to dial.
fn invite_api_urls(invite: &InviteCode) -> BTreeMap<PeerId, SafeUrl> {
    invite
        .peers()
        .into_iter()
        .map(|(peer, url)| (peer, without_iroh_fallback(&url)))
        .collect()
}

/// Gets the guardian URLs of the invited federation from the first guardian in
/// the invite that has them.
///
/// Any one of them is enough, since the federation id commits to the URLs. Each
/// is asked and retried on its own: one that is down often fails faster than a
/// working one answers, and must not cut that one short.
async fn download_invite_api_endpoints(
    api_from_invite: &DynGlobalApi,
    federation_id: FederationId,
) -> Result<BTreeMap<PeerId, PeerUrl>, FederationError> {
    let mut requests = api_from_invite
        .all_peers()
        .iter()
        .map(|&peer| async move {
            let response = fedimint_core::util::retry(
                format!("Downloading client config from guardian {peer}"),
                client_config_download_backoff(),
                move || async move {
                    let config = api_from_invite
                        .request_single_peer::<ClientConfig>(
                            CLIENT_CONFIG_ENDPOINT.to_owned(),
                            ApiRequestErased::default(),
                            peer,
                        )
                        .await?;
                    invite_peer_api_endpoints(config, federation_id)
                },
            )
            .await;
            (peer, response)
        })
        .collect::<FuturesUnordered<_>>();

    let mut errors = BTreeMap::new();
    while let Some((peer, response)) = requests.next().await {
        match response {
            Ok(api_endpoints) => return Ok(api_endpoints),
            Err(err) => {
                errors.insert(peer, err);
            }
        }
    }
    Err(FederationError::peer_errors(
        CLIENT_CONFIG_ENDPOINT,
        ApiRequestErased::default(),
        errors,
    ))
}

/// How long a config download waits for guardian metadata after the config is
/// agreed, before it returns an API over the configured guardian URLs.
const GUARDIAN_METADATA_TIMEOUT: Duration = Duration::from_secs(5);

/// The guardian URLs of an invite peer's config, if it is the invited
/// federation's.
///
/// Only the URLs are taken from this single, unverified answer: the federation
/// id commits to them and to nothing else in the config. It does not commit to
/// an Iroh URL's query, so any Iroh fallback query is dropped.
fn invite_peer_api_endpoints(
    cfg: ClientConfig,
    federation_id: FederationId,
) -> Result<BTreeMap<PeerId, PeerUrl>, ServerError> {
    if federation_id != cfg.global.calculate_federation_id() {
        return Err(ServerError::ConditionFailed(
            "FederationId in invite code does not match client config".to_string(),
        ));
    }
    Ok(cfg
        .global
        .api_endpoints
        .into_iter()
        .map(|(peer, peer_url)| {
            (
                peer,
                PeerUrl {
                    url: without_iroh_fallback(&peer_url.url),
                    ..peer_url
                },
            )
        })
        .collect())
}

/// Tries to download the [`ClientConfig`] agreed by the guardians at
/// `api_endpoints`, only once.
///
/// The federation id commits to these URLs. When the connectors prefer Iroh 1.x
/// endpoints, the returned API then reaches guardians at the Iroh 1.x endpoints
/// they advertise in guardian metadata signed with the keys of the agreed
/// config.
async fn try_download_agreed_client_config(
    endpoints: &ConnectorRegistry,
    api_endpoints: BTreeMap<PeerId, PeerUrl>,
    federation_id: FederationId,
    api_secret: Option<&str>,
) -> Result<(ClientConfig, DynGlobalApi), ClientConfigDownloadError> {
    // TODO: use new download approach based on guardian PKs
    let api_urls = api_endpoints
        .into_iter()
        .map(|(peer, peer_url)| (peer, peer_url.url))
        .collect();

    debug!(target: LOG_CLIENT_NET, "Verifying client config with all peers");

    let api_full = DynGlobalApi::new(endpoints.clone(), api_urls, api_secret);
    let client_config = api_full
        .request_current_consensus::<ClientConfig>(
            CLIENT_CONFIG_ENDPOINT.to_owned(),
            ApiRequestErased::default(),
        )
        .await?;

    let found = client_config.calculate_federation_id();
    if found != federation_id {
        return Err(ClientConfigDownloadError::FederationIdMismatch {
            expected: federation_id,
            found,
        });
    }

    if !endpoints.iroh_next_enabled()
        || !client_config
            .global
            .api_endpoints
            .values()
            .any(|peer_url| peer_url.url.scheme() == "iroh")
    {
        return Ok((client_config, api_full));
    }
    let Some(guardian_pub_keys) = &client_config.global.broadcast_public_keys else {
        return Ok((client_config, api_full));
    };
    let Ok(metadata) = fedimint_core::runtime::timeout(
        GUARDIAN_METADATA_TIMEOUT,
        fetch_verified_guardian_metadata(&api_full, guardian_pub_keys),
    )
    .await
    else {
        debug!(target: LOG_CLIENT_NET, "Guardians sent no metadata in time");
        return Ok((client_config, api_full));
    };
    let urls = guardian_urls_from_metadata(
        &client_config,
        &metadata,
        true,
        fedimint_core::time::duration_since_epoch(),
    );
    let api = DynGlobalApi::new(endpoints.clone(), urls, api_secret);
    Ok((client_config, api))
}

/// Each guardian's URL, given guardian metadata checked against the guardian
/// keys of the agreed `config`. Metadata not signed by its guardian's key in
/// `config` is ignored.
fn guardian_urls_from_metadata(
    config: &ClientConfig,
    metadata: &BTreeMap<PeerId, SignedGuardianMetadata>,
    iroh_next: bool,
    now: Duration,
) -> BTreeMap<PeerId, SafeUrl> {
    let keys = config.global.broadcast_public_keys.as_ref();
    config
        .global
        .api_endpoints
        .iter()
        .map(|(peer, peer_url)| {
            let verified = metadata.get(peer).filter(|signed| {
                keys.and_then(|keys| keys.get(peer))
                    .is_some_and(|key| signed.verify(SECP256K1, key, now).is_ok())
            });
            let url = guardian_api_url(
                *peer,
                &peer_url.url,
                verified.map(SignedGuardianMetadata::guardian_metadata),
                None,
                iroh_next,
            );
            (*peer, url)
        })
        .collect()
}

#[derive(Debug, Error)]
enum VerifyGuardianMetadataError {
    #[error("No public key for guardian {peer}")]
    MissingPublicKey { peer: PeerId },
    #[error("Guardian {peer}: {source}")]
    InvalidSignature {
        peer: PeerId,
        source: VerificationError,
    },
}

/// The first guardian metadata set a guardian returns whose every entry is
/// signed by its guardian. Empty if no guardian returns one.
async fn fetch_verified_guardian_metadata(
    api: &DynGlobalApi,
    guardian_pub_keys: &BTreeMap<PeerId, PublicKey>,
) -> BTreeMap<PeerId, SignedGuardianMetadata> {
    let mut requests = api
        .all_peers()
        .iter()
        .map(|peer| async move { (*peer, api.guardian_metadata(*peer).await) })
        .collect::<FuturesUnordered<_>>();
    while let Some((peer, response)) = requests.next().await {
        match response {
            Ok(metadata) => match verify_guardian_metadata(
                metadata,
                guardian_pub_keys,
                fedimint_core::time::duration_since_epoch(),
            ) {
                Ok(metadata) => return metadata,
                Err(err) => debug!(
                    target: LOG_CLIENT_NET,
                    %peer,
                    err = %err.fmt_compact(),
                    "Ignoring guardian metadata"
                ),
            },
            Err(err) => debug!(
                target: LOG_CLIENT_NET,
                %peer,
                err = %err.fmt_compact(),
                "Ignoring guardian metadata"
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
) -> Result<BTreeMap<PeerId, SignedGuardianMetadata>, VerifyGuardianMetadataError> {
    for (peer, signed) in &metadata {
        let guardian_pub_key = guardian_pub_keys
            .get(peer)
            .ok_or(VerifyGuardianMetadataError::MissingPublicKey { peer: *peer })?;
        signed
            .verify(SECP256K1, guardian_pub_key, now)
            .map_err(|source| VerifyGuardianMetadataError::InvalidSignature {
                peer: *peer,
                source,
            })?;
    }
    Ok(metadata)
}

/// The URL to reach one guardian at: the first URL of its signed guardian
/// metadata, else its API announcement, else its configured URL.
///
/// With `iroh_next`, an `iroh://` URL is replaced by the Iroh 1.x endpoint the
/// guardian advertises in its metadata. The Iroh 0.35 identity of the replaced
/// URL is kept in the returned URL as a fallback, which the connector dials if
/// the Iroh 1.x endpoint does not connect in time. A guardian that advertises
/// an invalid endpoint keeps its URL, so the federation keeps its peer count
/// and thresholds.
///
/// Only this function adds an Iroh fallback: any fallback query in its inputs
/// is dropped.
pub fn guardian_api_url(
    peer: PeerId,
    configured: &SafeUrl,
    metadata: Option<&GuardianMetadata>,
    announced: Option<&SafeUrl>,
    iroh_next: bool,
) -> SafeUrl {
    let url = without_iroh_fallback(
        metadata
            .and_then(|metadata| metadata.api_urls.first())
            .or(announced)
            .unwrap_or(configured),
    );
    let url = &url;

    let next_endpoint = metadata.and_then(|metadata| metadata.iroh_next_endpoint.as_ref());
    match next_endpoint {
        Some(endpoint) if iroh_next && url.scheme() == "iroh" => {
            match iroh_next_endpoint_url_with_fallback(endpoint, url) {
                Ok(next_url) => {
                    debug!(
                        target: LOG_CLIENT_NET,
                        %peer,
                        %next_url,
                        "Using iroh-next endpoint from guardian metadata",
                    );
                    next_url
                }
                Err(err) => {
                    warn!(
                        target: LOG_CLIENT_NET,
                        %peer,
                        err = %err.fmt_compact(),
                        "Ignoring invalid advertised iroh-next endpoint",
                    );
                    url.clone()
                }
            }
        }
        _ => url.clone(),
    }
}

#[cfg(test)]
mod tests;
