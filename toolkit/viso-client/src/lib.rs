//! Consumer toolkit for whoiam identities.
//!
//! Given an identity's public key, derives its contract address offline
//! (pinned wasm bytes + params), fetches the state from a Freenet node's
//! websocket API, verifies every signature client-side (never trust the
//! serving node), and returns typed resources.
//!
//! ```no_run
//! # async fn demo() -> Result<(), viso_client::FetchError> {
//! let pk = viso_client::parse_pubkey("6Yo3...").unwrap();
//! let id = viso_client::fetch("ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native", &pk).await?;
//! println!("{:?} {} bytes of avatar", id.profile, id.avatar.map_or(0, |a| a.len()));
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;

use ed25519_dalek::VerifyingKey;
use freenet_stdlib::client_api::{ClientError, ContractError, ErrorKind, RequestError};
use freenet_stdlib::prelude::*;

use viso_core::merge::validate_full;
use viso_core::resources::{FieldV1, ProfileV1, SLOT_AVATAR, SLOT_FIELDS, SLOT_POH_PREFIX, SLOT_PROFILE};
use viso_core::state::{IdentityParamsV1, IdentityStateV1, SignedSlot};
pub use viso_core::{app_keys, delegation};

/// The exact contract bytes every canonical whoiam build publishes with.
/// Addresses are hash(wasm + params); changing these bytes rotates every
/// identity's address, so they are vendored and pinned (scripts/wasm-hashes.txt).
pub const IDENTITY_CONTRACT_WASM: &[u8] =
    include_bytes!("../../../ui/contracts/identity_contract.wasm");

/// bs58 hash of [`IDENTITY_CONTRACT_WASM`]. Addresses derive from this hash,
/// not the bytes, so readers (viso-js) can skip shipping the 239 KB contract.
/// Pinned to the bytes by the `code_hash_matches_vendored_wasm` test.
pub const IDENTITY_CODE_HASH: &str = "3DWnYfkZE9BZrAjNNpSWcYKk5wJ3bhSHWfrjksfEztkg";

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("identity contract not found on the network")]
    NotFound,
    #[error("identity destroyed at {since_ms} ms")]
    Destroyed { since_ms: u64 },
    #[error("bad signature: {0}")]
    BadSignature(String),
    #[error("malformed state: {0}")]
    Malformed(String),
    #[error("transport: {0}")]
    Transport(String),
    #[error("timed out waiting for the node")]
    Timeout,
}

/// A fetched, signature-verified identity. `raw_slots` carries every
/// non-tombstoned slot (including ones this build doesn't recognize) so
/// forward-compatible consumers can reach new resource types.
#[derive(Debug, Clone)]
pub struct Identity {
    pub pubkey: VerifyingKey,
    pub profile: Option<ProfileV1>,
    pub avatar: Option<Vec<u8>>,
    /// User-defined profile fields, in the user's order. Empty if absent or
    /// malformed. Plain text chosen by the persona's owner, not verified facts.
    pub fields: Vec<FieldV1>,
    /// Proof-of-commitment level (leading-zero bits) from the `ante` slot,
    /// already verified for this key and purpose. Apply your own threshold.
    pub ante_bits: Option<u32>,
    /// Freenet ghostkey proof from the `ghostkey` slot, verified against the
    /// Freenet master key and bound to this identity. `None` if absent or
    /// invalid — a bad proof is dropped, not a fetch failure.
    pub ghostkey: Option<viso_core::ghostkey::GhostkeyBadge>,
    /// Anonymous Proof-of-Personhood attestations from `poh:*` slots, verified
    /// against pinned issuer public keys and bound to this identity. Invalid or
    /// unrecognized slots are omitted rather than failing the fetch.
    pub poh: Vec<viso_core::poh::PohBadge>,
    /// App keys this persona revoked (lowercase hex), with the signed slot to
    /// hand to a contract. Check with [`Identity::is_app_key_revoked`].
    pub revoked_app_keys: BTreeMap<String, SignedSlot>,
    pub raw_slots: BTreeMap<String, Vec<u8>>,
}

impl Identity {
    /// Value of the user-defined field called exactly `name`, if any.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|f| f.name == name).map(|f| f.value.as_str())
    }

    /// Returns the first verified PoH badge for `provider` (e.g. `"github"`), if any.
    pub fn poh_badge(&self, provider: &str) -> Option<&viso_core::poh::PohBadge> {
        self.poh.iter().find(|b| b.provider == provider)
    }

    /// Returns `true` if this persona holds a verified PoH badge for `provider`
    /// (e.g. `"github"`).
    pub fn has_poh(&self, provider: &str) -> bool {
        self.poh_badge(provider).is_some()
    }

    /// Returns `true` if this persona revoked `app_key` (hex) at or after
    /// `cert_ts`, the `ts` of the `wd1.` certificate presented with it.
    pub fn is_app_key_revoked(&self, app_key: &str, cert_ts: u64) -> bool {
        self.revoked_app_keys
            .get(&app_key.to_ascii_lowercase())
            .is_some_and(|r| cert_ts <= r.time_ms)
    }
}

pub fn identity_params(pk: &VerifyingKey) -> IdentityParamsV1 {
    IdentityParamsV1 {
        version: 1,
        pubkey: *pk,
    }
}

/// The identity's contract key, derived offline.
pub fn contract_key(pk: &VerifyingKey) -> ContractKey {
    let params = viso_core::to_cbor(&identity_params(pk)).expect("params serialize");
    ContractKey::from_params(IDENTITY_CODE_HASH, Parameters::from(params))
        .expect("IDENTITY_CODE_HASH is valid bs58")
}

/// bs58 (preferred) or lowercase hex.
pub fn parse_pubkey(s: &str) -> Result<VerifyingKey, String> {
    let bytes: Vec<u8> = if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        data_encoding::HEXLOWER_PERMISSIVE
            .decode(s.as_bytes())
            .map_err(|e| e.to_string())?
    } else {
        bs58::decode(s).into_vec().map_err(|e| e.to_string())?
    };
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "key must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|e| e.to_string())
}

pub fn format_pubkey(pk: &VerifyingKey) -> String {
    bs58::encode(pk.as_bytes()).into_string()
}

#[cfg(feature = "native")]
fn wall_now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Convert verified state into the typed Identity. `pub(crate)` on purpose:
/// the only public path to an `Identity` is `fetch`, which verifies first —
/// this function assumes its input already passed `validate_full`.
///
/// Well-known slots get their schema enforced here too: signatures prove
/// authorship, not honesty, and a hostile identity can self-sign anything.
/// A schema-violating `profile`/`avatar` fails the fetch as Malformed
/// rather than reaching consumers unchecked.
pub(crate) fn identity_from_state(
    pk: &VerifyingKey,
    state: &IdentityStateV1,
) -> Result<Identity, FetchError> {
    if let Some(m) = &state.destroyed {
        return Err(FetchError::Destroyed { since_ms: m.time_ms });
    }
    let mut raw_slots = BTreeMap::new();
    for (name, slot) in &state.slots {
        if slot.bytes.is_empty() {
            continue; // tombstone
        }
        raw_slots.insert(name.clone(), slot.bytes.clone());
    }
    let profile = raw_slots
        .get(SLOT_PROFILE)
        .map(|b| {
            let p: ProfileV1 = viso_core::from_cbor(b).map_err(FetchError::Malformed)?;
            viso_core::resources::check_profile(&p).map_err(FetchError::Malformed)?;
            Ok(p)
        })
        .transpose()?;
    let avatar = raw_slots
        .get(SLOT_AVATAR)
        .map(|b| {
            viso_core::resources::check_avatar_bytes(b).map_err(FetchError::Malformed)?;
            Ok(b.clone())
        })
        .transpose()?;
    let fields = raw_slots
        .get(SLOT_FIELDS)
        .and_then(|b| viso_core::resources::parse_fields(b).ok())
        .unwrap_or_default();
    let ante_bits = raw_slots
        .get(viso_ante::SLOT_ANTE)
        .map(|b| viso_ante::verify_slot(pk, b).map_err(FetchError::Malformed))
        .transpose()?;
    let ghostkey = raw_slots
        .get(viso_core::resources::SLOT_GHOSTKEY)
        .and_then(|b| viso_core::ghostkey::verify_badge(b, pk.as_bytes()).ok());
    let poh = raw_slots
        .iter()
        .filter(|(name, _)| name.starts_with(SLOT_POH_PREFIX))
        .filter_map(|(_, b)| viso_core::poh::verify_attestation(b, pk.as_bytes()).ok())
        .collect();
    Ok(Identity {
        pubkey: *pk,
        profile,
        avatar,
        fields,
        ante_bits,
        ghostkey,
        poh,
        revoked_app_keys: app_keys::revoked_app_keys(state),
        raw_slots,
    })
}

/// Verify raw contract state bytes (as a node's GET returns them) for `pk`
/// and convert them to an [`Identity`]. The serving node is untrusted: every
/// slot signature is checked here. Empty bytes mean a contract with nothing
/// published yet.
pub fn verify_state(pk: &VerifyingKey, bytes: &[u8], now_ms: u64) -> Result<Identity, FetchError> {
    if bytes.is_empty() {
        return identity_from_state(pk, &IdentityStateV1::default());
    }
    let state: IdentityStateV1 = viso_core::from_cbor(bytes).map_err(FetchError::Malformed)?;
    validate_full(&state, pk, now_ms).map_err(FetchError::BadSignature)?;
    identity_from_state(pk, &state)
}

/// Map a node error on GET to a [`FetchError`].
pub fn classify_node_error(e: &ClientError) -> FetchError {
    if let ErrorKind::RequestError(RequestError::ContractError(ContractError::MissingContract {
        ..
    })) = e.kind()
    {
        return FetchError::NotFound;
    }
    // Fallback for nodes that send the error as free text (e.g. `Unhandled`):
    // "missing contract" is current freenet-core wording, "not found" older.
    let msg = e.to_string();
    if msg.contains("missing contract") || msg.contains("not found") {
        FetchError::NotFound
    } else {
        FetchError::Transport(msg)
    }
}

/// Fetch and verify an identity from a node.
#[cfg(feature = "native")]
pub async fn fetch(node_url: &str, pk: &VerifyingKey) -> Result<Identity, FetchError> {
    use freenet_stdlib::client_api::{
        ClientRequest, ContractRequest, ContractResponse, HostResponse, WebApi,
    };
    use std::time::Duration;

    let (stream, _) = tokio_tungstenite::connect_async(node_url)
        .await
        .map_err(|e| FetchError::Transport(format!("connect {node_url}: {e}")))?;
    let mut api = WebApi::start(stream);

    let key = contract_key(pk);
    api.send(ClientRequest::ContractOp(ContractRequest::Get {
        key: *key.id(),
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    .map_err(|e| FetchError::Transport(e.to_string()))?;

    let state = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match api.recv().await {
                Ok(HostResponse::ContractResponse(ContractResponse::GetResponse {
                    state, ..
                })) => return Ok(state),
                Ok(_) => continue,
                Err(e) => return Err(classify_node_error(&e)),
            }
        }
    })
    .await
    .map_err(|_| FetchError::Timeout)??;

    verify_state(pk, state.as_ref(), wall_now_ms())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use viso_core::state::{sign_destroy, sign_slot};

    fn key() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    #[test]
    fn classify_node_error_cases() {
        let id = *contract_key(&key().verifying_key()).id();
        let structured: ClientError = ErrorKind::RequestError(RequestError::ContractError(
            ContractError::MissingContract { key: id },
        ))
        .into();
        assert!(matches!(classify_node_error(&structured), FetchError::NotFound));
        for text in [format!("missing contract: {id}"), "contract not found".into()] {
            let e: ClientError = text.into();
            assert!(matches!(classify_node_error(&e), FetchError::NotFound));
        }
        let other: ClientError = ErrorKind::NodeUnavailable.into();
        assert!(matches!(classify_node_error(&other), FetchError::Transport(_)));
    }

    #[test]
    fn contract_key_deterministic_and_distinct() {
        let a = key().verifying_key();
        let b = key().verifying_key();
        assert_eq!(contract_key(&a), contract_key(&a));
        assert_ne!(contract_key(&a), contract_key(&b));
    }

    #[test]
    fn code_hash_matches_vendored_wasm() {
        let pk = key().verifying_key();
        let params = viso_core::to_cbor(&identity_params(&pk)).unwrap();
        let from_bytes = ContractKey::from_params_and_code(
            Parameters::from(params),
            ContractCode::from(IDENTITY_CONTRACT_WASM),
        );
        assert_eq!(contract_key(&pk), from_bytes, "update IDENTITY_CODE_HASH");
        assert_eq!(from_bytes.encoded_code_hash(), IDENTITY_CODE_HASH);
    }

    #[test]
    fn verify_state_rejects_forged_slot() {
        let sk = key();
        let pk = sk.verifying_key();
        let mut state = IdentityStateV1::default();
        let profile = viso_core::to_cbor(&ProfileV1 { name: "a".into(), bio: "".into() }).unwrap();
        // Signed by someone else: must not pass as `pk`'s profile.
        state.slots.insert("profile".into(), sign_slot(&key(), "profile", 100, profile));
        let bytes = viso_core::to_cbor(&state).unwrap();
        assert!(matches!(verify_state(&pk, &bytes, 1_000), Err(FetchError::BadSignature(_))));
        assert!(verify_state(&pk, &[], 1_000).unwrap().profile.is_none());
    }

    #[test]
    fn pubkey_parse_both_encodings() {
        let pk = key().verifying_key();
        let b58 = format_pubkey(&pk);
        let hex = data_encoding::HEXLOWER.encode(pk.as_bytes());
        assert_eq!(parse_pubkey(&b58).unwrap(), pk);
        assert_eq!(parse_pubkey(&hex).unwrap(), pk);
        assert!(parse_pubkey("nope!").is_err());
    }

    #[test]
    fn state_conversion_hides_tombstones_surfaces_destroyed() {
        let sk = key();
        let pk = sk.verifying_key();
        let mut state = IdentityStateV1::default();
        let profile = viso_core::to_cbor(&ProfileV1 {
            name: "graff".into(),
            bio: "hi".into(),
        })
        .unwrap();
        state
            .slots
            .insert("profile".into(), sign_slot(&sk, "profile", 100, profile));
        state
            .slots
            .insert("avatar".into(), sign_slot(&sk, "avatar", 200, vec![]));

        let id = identity_from_state(&pk, &state).unwrap();
        assert_eq!(id.profile.unwrap().name, "graff");
        assert!(id.avatar.is_none(), "tombstoned avatar must be hidden");
        assert!(!id.raw_slots.contains_key("avatar"));

        let mut dead = IdentityStateV1::default();
        dead.destroyed = Some(sign_destroy(&sk, 300));
        assert!(matches!(
            identity_from_state(&pk, &dead),
            Err(FetchError::Destroyed { since_ms: 300 })
        ));
    }

    /// Signatures prove authorship, not honesty: schema-violating well-known
    /// slots from a hostile identity must not reach consumers.
    #[test]
    fn hostile_well_known_slots_rejected() {
        let sk = key();
        let pk = sk.verifying_key();

        let mut state = IdentityStateV1::default();
        let big_bio = viso_core::to_cbor(&ProfileV1 {
            name: "x".into(),
            bio: "b".repeat(100_000),
        })
        .unwrap();
        state
            .slots
            .insert("profile".into(), sign_slot(&sk, "profile", 100, big_bio));
        assert!(matches!(
            identity_from_state(&pk, &state),
            Err(FetchError::Malformed(_))
        ));

        let mut state = IdentityStateV1::default();
        state
            .slots
            .insert("avatar".into(), sign_slot(&sk, "avatar", 100, b"GIF89a not a png".to_vec()));
        assert!(matches!(
            identity_from_state(&pk, &state),
            Err(FetchError::Malformed(_))
        ));
    }

    #[test]
    fn ante_slot_verified_and_hostile_one_rejected() {
        let sk = key();
        let pk = sk.verifying_key();
        let nonce = viso_ante::grind_step(&pk, 0, u64::MAX, 8).unwrap();

        let mut state = IdentityStateV1::default();
        let slot = viso_ante::make_slot(&sk, nonce, 1);
        state.slots.insert("ante".into(), sign_slot(&sk, "ante", 100, slot));
        assert!(identity_from_state(&pk, &state).unwrap().ante_bits.unwrap() >= 8);

        // Self-signed slot carrying SOMEONE ELSE's proof: authorship is
        // genuine, the claim is not.
        let other = key();
        let n2 = viso_ante::grind_step(&other.verifying_key(), 0, u64::MAX, 8).unwrap();
        let stolen = viso_ante::make_slot(&other, n2, 1);
        let mut state = IdentityStateV1::default();
        state.slots.insert("ante".into(), sign_slot(&sk, "ante", 100, stolen));
        assert!(matches!(
            identity_from_state(&pk, &state),
            Err(FetchError::Malformed(_))
        ));
    }

    #[test]
    fn fields_slot_read_and_malformed_one_omitted() {
        let sk = key();
        let pk = sk.verifying_key();
        let with_slot = |bytes: Vec<u8>| {
            let mut state = IdentityStateV1::default();
            state.slots.insert(SLOT_FIELDS.into(), sign_slot(&sk, SLOT_FIELDS, 100, bytes));
            identity_from_state(&pk, &state).unwrap()
        };
        let fields = vec![FieldV1 { name: "website".into(), value: "https://example.org".into() }];
        let id = with_slot(viso_core::to_cbor(&fields).unwrap());
        assert_eq!(id.field("website"), Some("https://example.org"));
        assert_eq!(id.field("email"), None);

        assert!(with_slot(b"garbage".to_vec()).fields.is_empty());
        assert!(with_slot(vec![]).fields.is_empty(), "tombstone");
    }

    #[test]
    fn revocation_voids_earlier_certificates_only() {
        let sk = key();
        let app_key = "ab".repeat(32);
        let name = app_keys::revoked_slot(&app_key);
        let mut state = IdentityStateV1::default();
        state.slots.insert(name.clone(), sign_slot(&sk, &name, 100, app_keys::REVOKED_CONTENT.to_vec()));
        let id = identity_from_state(&sk.verifying_key(), &state).unwrap();
        assert!(id.is_app_key_revoked(&app_key, 99));
        assert!(id.is_app_key_revoked(&app_key.to_uppercase(), 100));
        assert!(!id.is_app_key_revoked(&app_key, 101), "signed in again");
        assert!(!id.is_app_key_revoked(&"cd".repeat(32), 1));
    }

    #[test]
    fn invalid_poh_slot_is_omitted_not_fatal() {
        let sk = key();
        let pk = sk.verifying_key();
        let mut state = IdentityStateV1::default();
        state.slots.insert(
            viso_core::resources::SLOT_POH_GITHUB.into(),
            sign_slot(&sk, viso_core::resources::SLOT_POH_GITHUB, 100, b"garbage".to_vec()),
        );
        let id = identity_from_state(&pk, &state).unwrap();
        assert!(id.poh.is_empty());
        assert!(!id.has_poh("github"));
        assert!(id.poh_badge("github").is_none());
        assert!(id.raw_slots.contains_key(viso_core::resources::SLOT_POH_GITHUB));
    }

    #[test]
    fn poh_helpers_match_verified_badge() {
        let sk = key();
        let pk = sk.verifying_key();
        let mut id = identity_from_state(&pk, &IdentityStateV1::default()).unwrap();
        assert!(!id.has_poh("github"));
        id.poh.push(viso_core::poh::PohBadge {
            provider: "github".into(),
            tier: "age1y".into(),
            epoch: "2026".into(),
            key_id: "github:age1y:2026".into(),
        });
        assert!(id.has_poh("github"));
        assert_eq!(id.poh_badge("github").unwrap().tier, "age1y");
        assert!(!id.has_poh("discord"));
    }
}
