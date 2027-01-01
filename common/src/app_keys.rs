//! Revoking an app key that a persona authorized with a
//! `wd1.<app key>.<nonce>` connect proof (the app's "certificate").
//!
//! The persona publishes an ordinary signed slot, `revoked:<app key hex>`.
//! It voids every certificate naming that key signed at or before the slot's
//! time, so a later sign-in authorizes the key again. One slot per key, so
//! revocations made on two devices merge instead of overwriting each other.
//!
//! The slot verifies offline, so an app's contract can take it as input and
//! enforce it without a clock. Nothing enforces it for an app that doesn't look.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, VerifyingKey};

use crate::state::{check_slot, IdentityStateV1, SignedSlot};

pub const SLOT_REVOKED_PREFIX: &str = "revoked:";
/// The only valid content: a revocation is then fully described by key, time
/// and signature. Not empty, because empty means a deleted slot.
pub const REVOKED_CONTENT: &[u8] = b"1";

/// `key` as lowercase hex if it is 32 hex-encoded bytes.
pub fn normalize_app_key(key: &str) -> Option<String> {
    (key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())).then(|| key.to_ascii_lowercase())
}

/// The app key a `wd1.<app key>.<nonce>` challenge authorizes, lowercase hex.
pub fn app_key_of(challenge: &str) -> Option<String> {
    if !crate::connect::is_wd1_delegation(challenge) {
        return None;
    }
    normalize_app_key(challenge.split('.').nth(1)?)
}

/// Slot name revoking `app_key` (lowercase hex, see [`normalize_app_key`]).
pub fn revoked_slot(app_key: &str) -> String {
    format!("{SLOT_REVOKED_PREFIX}{app_key}")
}

/// Revocations in an already verified state, by app key (lowercase hex).
pub fn revoked_app_keys(state: &IdentityStateV1) -> BTreeMap<String, SignedSlot> {
    state
        .slots
        .iter()
        .filter(|(_, slot)| slot.bytes == REVOKED_CONTENT)
        .filter_map(|(name, slot)| {
            let key = name.strip_prefix(SLOT_REVOKED_PREFIX)?;
            (normalize_app_key(key)? == key).then(|| (key.to_string(), slot.clone()))
        })
        .collect()
}

/// Verify a revocation handed over on its own, e.g. to an app's contract.
pub fn check_revocation(
    pk: &VerifyingKey,
    app_key: &str,
    time_ms: u64,
    sig: &Signature,
) -> Result<(), String> {
    let slot = SignedSlot { time_ms, bytes: REVOKED_CONTENT.to_vec(), sig: *sig };
    check_slot(&slot, &revoked_slot(app_key), pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merge::merge_state;
    use crate::state::sign_slot;
    use ed25519_dalek::SigningKey;

    #[test]
    fn app_key_of_challenge() {
        let key = "aB".repeat(32);
        let lower = key.to_lowercase();
        assert_eq!(app_key_of(&format!("wd1.{key}.nonce")), Some(lower.clone()));
        assert_eq!(app_key_of(&format!("WD1.{key}.a.b")), Some(lower));
        for bad in ["nonce", "wd1.", "wd1.abcd.nonce", &format!("x.{key}.n"), &format!("wd1.{}.n", "zz".repeat(32))] {
            assert_eq!(app_key_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn revocations_from_two_devices_merge_and_verify_alone() {
        let sk = SigningKey::from_bytes(&[1u8; 32]);
        let pk = sk.verifying_key();
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let revoke = |key: &str, t, content: &[u8]| {
            let mut s = IdentityStateV1::default();
            s.slots.insert(revoked_slot(key), sign_slot(&sk, &revoked_slot(key), t, content.to_vec()));
            s
        };
        let mut state = revoke(&a, 100, REVOKED_CONTENT);
        merge_state(&mut state, &revoke(&b, 200, REVOKED_CONTENT), &pk, 1000).unwrap();
        // Not revocations: other content, a name that is not a key.
        merge_state(&mut state, &revoke(&"cc".repeat(32), 200, b""), &pk, 1000).unwrap();
        merge_state(&mut state, &revoke("nope", 200, REVOKED_CONTENT), &pk, 1000).unwrap();

        let revoked = revoked_app_keys(&state);
        assert_eq!(revoked.keys().collect::<Vec<_>>(), [&a, &b]);

        let r = &revoked[&a];
        assert!(check_revocation(&pk, &a, r.time_ms, &r.sig).is_ok());
        assert!(check_revocation(&pk, &b, r.time_ms, &r.sig).is_err(), "other key");
        assert!(check_revocation(&pk, &a, r.time_ms + 1, &r.sig).is_err(), "other time");
        let other = SigningKey::from_bytes(&[2u8; 32]).verifying_key();
        assert!(check_revocation(&other, &a, r.time_ms, &r.sig).is_err(), "other persona");
    }
}
