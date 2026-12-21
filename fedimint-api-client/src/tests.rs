use std::collections::BTreeMap;
use std::time::Duration;

use fedimint_core::PeerId;
use fedimint_core::config::{ClientConfig, FederationId, GlobalClientConfig, PeerUrl};
use fedimint_core::module::CORE_CONSENSUS_VERSION;
use fedimint_core::net::guardian_metadata::GuardianMetadata;
use fedimint_core::secp256k1::{self, Keypair, PublicKey, SECP256K1};
use fedimint_core::util::SafeUrl;

use super::{
    guardian_api_url, guardian_urls_from_metadata, invite_peer_api_endpoints,
    verify_guardian_metadata,
};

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
        Some(next_url())
    );
    assert_eq!(
        guardian_api_url(peer, &stable_url(), Some(&advertised), None, false),
        Some(stable_url())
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
        Some(stable_url())
    );
    assert_eq!(
        guardian_api_url(peer, &stable_url(), None, None, true),
        Some(stable_url())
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
        Some(announced.clone())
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
        Some(from_metadata)
    );
}

#[test]
fn invalid_advertised_endpoint_drops_the_guardian() {
    let advertised = metadata(stable_url(), Some("not-an-endpoint-id"));

    assert_eq!(
        guardian_api_url(
            PeerId::from(0),
            &stable_url(),
            Some(&advertised),
            None,
            true
        ),
        None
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
