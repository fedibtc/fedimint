use std::collections::BTreeMap;
use std::time::Duration;

use fedimint_core::PeerId;
use fedimint_core::config::{ClientConfig, FederationId, GlobalClientConfig, PeerUrl};
use fedimint_core::encoding::{Decodable as _, Encodable as _};
use fedimint_core::invite_code::InviteCode;
use fedimint_core::module::CORE_CONSENSUS_VERSION;
use fedimint_core::module::registry::ModuleDecoderRegistry;
use fedimint_core::net::guardian_metadata::GuardianMetadata;
use fedimint_core::secp256k1::{self, Keypair, PublicKey, SECP256K1};
use fedimint_core::util::SafeUrl;

use super::{
    guardian_api_url, guardian_urls_from_metadata, invite_api_urls, invite_peer_api_endpoints,
    verify_guardian_metadata,
};

/// These run guardians on local sockets.
#[cfg(not(target_family = "wasm"))]
mod download;

const STABLE_ENDPOINT_ID: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const NEXT_ENDPOINT_ID: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

fn url(url: &str) -> SafeUrl {
    SafeUrl::parse(url).expect("valid URL")
}

fn stable_url() -> SafeUrl {
    url(&format!("iroh://{STABLE_ENDPOINT_ID}"))
}

/// The advertised Iroh 1.x endpoint, keeping the Iroh 0.35 identity of
/// [`stable_url`] as fallback.
fn next_url() -> SafeUrl {
    url(&format!(
        "iroh://{NEXT_ENDPOINT_ID}/v1?fallback={STABLE_ENDPOINT_ID}"
    ))
}

fn metadata(api_url: SafeUrl, next_endpoint: Option<&str>) -> GuardianMetadata {
    let mut metadata = GuardianMetadata::new(vec![api_url], "pkarr-id".to_owned(), 1);
    metadata.iroh_next_endpoint = next_endpoint.map(str::to_owned);
    metadata
}

#[test]
fn advertised_endpoint_replaces_the_iroh_identity_only_when_enabled() {
    let peer = PeerId::from(0);
    let advertised = metadata(stable_url(), Some(NEXT_ENDPOINT_ID));

    assert_eq!(
        guardian_api_url(peer, &stable_url(), Some(&advertised), None, true),
        next_url()
    );
    assert_eq!(
        guardian_api_url(peer, &stable_url(), Some(&advertised), None, false),
        stable_url()
    );
    // A guardian that advertises no Iroh 1.x endpoint stays on its Iroh 0.35
    // identity.
    assert_eq!(
        guardian_api_url(
            peer,
            &stable_url(),
            Some(&metadata(stable_url(), None)),
            None,
            true
        ),
        stable_url()
    );
    assert_eq!(
        guardian_api_url(peer, &stable_url(), None, None, true),
        stable_url()
    );
}

#[test]
fn metadata_url_wins_over_announcement_and_config() {
    let peer = PeerId::from(0);
    let configured = url("wss://configured.example/ws/");
    let announced = url("wss://announced.example/ws/");
    let from_metadata = url("wss://metadata.example/ws/");

    assert_eq!(
        guardian_api_url(peer, &configured, None, Some(&announced), true),
        announced.clone()
    );
    assert_eq!(
        guardian_api_url(
            peer,
            &configured,
            Some(&metadata(from_metadata.clone(), Some(NEXT_ENDPOINT_ID))),
            Some(&announced),
            true
        ),
        // Not an iroh URL, so the advertised Iroh 1.x endpoint is not used.
        from_metadata
    );
}

/// A guardian whose advertised endpoint is invalid keeps its URL, so the
/// federation keeps its peer count and thresholds.
#[test]
fn invalid_advertised_endpoint_keeps_the_guardian() {
    let advertised = metadata(stable_url(), Some("not-an-endpoint-id"));

    assert_eq!(
        guardian_api_url(
            PeerId::from(0),
            &stable_url(),
            Some(&advertised),
            None,
            true
        ),
        stable_url()
    );
}

/// A fallback query only comes from `guardian_api_url` itself: one in the
/// configured, announced or advertised URL is dropped.
#[test]
fn fallback_query_in_inputs_is_dropped() {
    let forged = url(&format!(
        "iroh://{NEXT_ENDPOINT_ID}/v1?fallback={STABLE_ENDPOINT_ID}"
    ));
    let bare = url(&format!("iroh://{NEXT_ENDPOINT_ID}/v1"));
    let peer = PeerId::from(0);
    assert_eq!(guardian_api_url(peer, &forged, None, None, true), bare);
    assert_eq!(
        guardian_api_url(peer, &stable_url(), None, Some(&forged), true),
        bare
    );
    assert_eq!(
        guardian_api_url(
            peer,
            &stable_url(),
            Some(&metadata(forged, None)),
            None,
            true
        ),
        bare
    );
}

#[test]
fn metadata_set_with_one_forged_entry_is_rejected() {
    let ctx = secp256k1::Secp256k1::new();
    let guardian_0 = Keypair::new(&ctx, &mut secp256k1::rand::thread_rng());
    let guardian_1 = Keypair::new(&ctx, &mut secp256k1::rand::thread_rng());
    let keys = BTreeMap::from([
        (PeerId::from(0), guardian_0.public_key()),
        (PeerId::from(1), guardian_1.public_key()),
    ]);
    let now = Duration::from_secs(1_000);
    let signed_by =
        |keypair: &Keypair| metadata(stable_url(), Some(NEXT_ENDPOINT_ID)).sign(SECP256K1, keypair);

    let genuine = BTreeMap::from([
        (PeerId::from(0), signed_by(&guardian_0)),
        (PeerId::from(1), signed_by(&guardian_1)),
    ]);
    assert_eq!(
        verify_guardian_metadata(genuine, &keys, now)
            .expect("all entries are signed by their guardians")
            .len(),
        2
    );

    // Guardian 0 signs metadata that claims to be guardian 1's, pointing the
    // client at an endpoint of its choosing.
    let forged = BTreeMap::from([
        (PeerId::from(0), signed_by(&guardian_0)),
        (PeerId::from(1), signed_by(&guardian_0)),
    ]);
    assert!(verify_guardian_metadata(forged, &keys, now).is_err());

    let unknown_guardian = BTreeMap::from([(PeerId::from(2), signed_by(&guardian_0))]);
    assert!(verify_guardian_metadata(unknown_guardian, &keys, now).is_err());
}

fn config(keys: BTreeMap<PeerId, PublicKey>) -> ClientConfig {
    ClientConfig {
        global: GlobalClientConfig {
            api_endpoints: BTreeMap::from([
                (
                    PeerId::from(0),
                    PeerUrl {
                        url: stable_url(),
                        name: "0".to_owned(),
                    },
                ),
                (
                    PeerId::from(1),
                    PeerUrl {
                        url: url(&format!("iroh://{NEXT_ENDPOINT_ID}")),
                        name: "1".to_owned(),
                    },
                ),
            ]),
            broadcast_public_keys: Some(keys),
            consensus_version: CORE_CONSENSUS_VERSION,
            meta: BTreeMap::new(),
        },
        modules: BTreeMap::new(),
    }
}

/// An invite peer answers with the federation's genuine guardian URLs but its
/// own guardian keys, and offers metadata signed with those keys that points
/// every guardian at an endpoint it controls. The federation id does not
/// commit to the keys, so neither may decide where the config is agreed or
/// where the returned API goes.
#[test]
fn keys_from_an_invite_peer_cannot_redirect_guardians() {
    let ctx = secp256k1::Secp256k1::new();
    let genuine = [
        Keypair::new(&ctx, &mut secp256k1::rand::thread_rng()),
        Keypair::new(&ctx, &mut secp256k1::rand::thread_rng()),
    ];
    let attacker = Keypair::new(&ctx, &mut secp256k1::rand::thread_rng());
    let genuine_keys = BTreeMap::from([
        (PeerId::from(0), genuine[0].public_key()),
        (PeerId::from(1), genuine[1].public_key()),
    ]);
    let swapped_keys = BTreeMap::from([
        (PeerId::from(0), attacker.public_key()),
        (PeerId::from(1), attacker.public_key()),
    ]);
    let agreed = config(genuine_keys);
    let federation_id: FederationId = agreed.global.calculate_federation_id();

    // The swapped config passes the federation id check, but only its URLs,
    // which the id commits to, are used for the consensus query.
    let forged = config(swapped_keys);
    assert_eq!(forged.global.calculate_federation_id(), federation_id);
    let consensus_urls = invite_peer_api_endpoints(forged, federation_id).expect("the id matches");
    assert_eq!(consensus_urls, agreed.global.api_endpoints);

    // Metadata signed with the swapped keys is ignored: guardian keys come
    // from the agreed config only.
    let redirect = metadata(stable_url(), Some(STABLE_ENDPOINT_ID));
    let forged_metadata = BTreeMap::from([
        (PeerId::from(0), redirect.clone().sign(SECP256K1, &attacker)),
        (PeerId::from(1), redirect.sign(SECP256K1, &attacker)),
    ]);
    let now = Duration::from_secs(1_000);
    let configured: BTreeMap<_, _> = agreed
        .global
        .api_endpoints
        .iter()
        .map(|(peer, peer_url)| (*peer, peer_url.url.clone()))
        .collect();
    assert_eq!(
        guardian_urls_from_metadata(&agreed, &forged_metadata, true, now),
        configured
    );

    // The same metadata signed by the guardian itself is used.
    let genuine_metadata = BTreeMap::from([(
        PeerId::from(0),
        metadata(stable_url(), Some(NEXT_ENDPOINT_ID)).sign(SECP256K1, &genuine[0]),
    )]);
    let urls = guardian_urls_from_metadata(&agreed, &genuine_metadata, true, now);
    assert_eq!(urls.get(&PeerId::from(0)), Some(&next_url()));
    assert_eq!(urls.get(&PeerId::from(1)), configured.get(&PeerId::from(1)));
}

/// The federation id does not commit to a URL's query, so a fallback query
/// an invite peer adds to a configured `/v1` URL in the config JSON it sends
/// passes the id check. It is dropped before any guardian is dialed.
#[test]
fn invite_peer_cannot_add_an_iroh_fallback() {
    let mut agreed = config(BTreeMap::new());
    agreed
        .global
        .api_endpoints
        .get_mut(&PeerId::from(0))
        .unwrap()
        .url = url(&format!("iroh://{NEXT_ENDPOINT_ID}/v1"));
    let federation_id = agreed.global.calculate_federation_id();

    let mut json = serde_json::to_value(&agreed).unwrap();
    json["api_endpoints"]["0"]["url"] = serde_json::Value::String(format!(
        "iroh://{NEXT_ENDPOINT_ID}/v1?fallback={STABLE_ENDPOINT_ID}"
    ));
    let forged: ClientConfig = serde_json::from_value(json).unwrap();
    assert_ne!(
        forged.global.api_endpoints[&PeerId::from(0)].url,
        agreed.global.api_endpoints[&PeerId::from(0)].url,
        "the JSON keeps the query"
    );
    assert_eq!(forged.global.calculate_federation_id(), federation_id);

    assert_eq!(
        invite_peer_api_endpoints(forged, federation_id).expect("the id matches"),
        agreed.global.api_endpoints
    );
}

/// The same for an invite that carries the query: it is dropped before the
/// first dial.
#[test]
fn invite_cannot_add_an_iroh_fallback() {
    let peer = PeerId::from(0);
    let forged = format!("iroh://{NEXT_ENDPOINT_ID}/v1?fallback={STABLE_ENDPOINT_ID}");
    // `InviteCode` leaves the query out when it encodes a URL, so the bytes are
    // put together here.
    let api = (forged.clone(), peer).consensus_encode_to_vec();
    let federation_id = FederationId::dummy().consensus_encode_to_vec();
    let bytes = (2u64, (0u64, api), (1u64, federation_id)).consensus_encode_to_vec();
    let invite = InviteCode::consensus_decode_whole(&bytes, &ModuleDecoderRegistry::default())
        .expect("valid invite code");
    assert_eq!(
        invite.url().to_unsafe().as_str(),
        forged,
        "the invite keeps the query"
    );

    assert_eq!(
        invite_api_urls(&invite),
        BTreeMap::from([(peer, url(&format!("iroh://{NEXT_ENDPOINT_ID}/v1")))])
    );
}
