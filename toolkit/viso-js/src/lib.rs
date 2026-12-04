//! "Sign in with Viso" for browser dApps.
//!
//! Three steps, mirroring docs/dapp-integration.md:
//! 1. [`connect_url`] + `leave_to`: send the user to Viso with a one-time challenge.
//! 2. [`verify_callback`]: check the proof Viso sends back (challenge, freshness, signature).
//! 3. `fetch_identity`: load the persona's profile/avatar/level from its contract,
//!    every slot signature verified client-side (the node is untrusted).
//!
//! The Rust API is used by `viso-demo`; the `bindings` feature exports the same
//! calls to JS through wasm-bindgen. Verification is viso-core's and
//! viso-client's, so there is no second implementation to drift.

use ed25519_dalek::{Signature, VerifyingKey};
pub use viso_client::{contract_key, verify_state, FetchError, Identity};

#[cfg(target_arch = "wasm32")]
mod browser;
#[cfg(target_arch = "wasm32")]
pub use browser::{fetch_identity, leave_to, now_ms, own_base, sleep_ms, websocket_url};
#[cfg(all(target_arch = "wasm32", feature = "bindings"))]
mod js;

/// How far a proof's timestamp may be from now, either way (clock skew).
pub const PROOF_MAX_AGE_MS: u64 = 10 * 60 * 1000;

/// A fresh single-use challenge: 16 random bytes, hex.
pub fn new_challenge() -> String {
    use rand::RngCore;
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    data_encoding::HEXLOWER.encode(&nonce)
}

/// The Viso URL asking the user to sign `challenge` for `return_base`
/// (this app's origin + pathname). `base`: optional canonical origin+path to
/// sign instead (see `base` in docs/dapp-integration.md).
pub fn connect_url(
    viso_url: &str,
    return_base: &str,
    challenge: &str,
    base: Option<&str>,
) -> Result<String, String> {
    let viso_url = viso_url.trim();
    if viso_url.is_empty() {
        return Err("enter your Viso URL first".into());
    }
    let lower = viso_url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err("Viso URL must start with http:// or https://".into());
    }
    // Viso's own rule for challenges; anything else it refuses.
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"._~-".contains(&b);
    if challenge.is_empty() || challenge.len() > 256 || !challenge.bytes().all(ok) {
        return Err("challenge must be 1-256 chars of [A-Za-z0-9._~-]".into());
    }
    let sep = if viso_url.contains('?') { '&' } else { '?' };
    let mut url = format!(
        "{viso_url}{sep}connect=v1&challenge={challenge}&return={}",
        url_encode(return_base)
    );
    if let Some(b) = base {
        url += &format!("&base={}", url_encode(b));
    }
    Ok(url)
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// What a Viso callback said.
#[derive(Debug, Clone, PartialEq)]
pub enum Callback {
    Denied,
    Verified(VerifyingKey),
}

/// Check the callback's query params (`get` reads one). `Ok(None)`: the URL
/// is not a Viso callback. `bases`: origin+paths the proof may be bound to
/// (the `base` you sent, then your own). `expected_challenge`: the one you
/// generated; pass `None` only if you check it yourself, or proofs replay.
pub fn verify_callback(
    get: impl Fn(&str) -> Option<String>,
    bases: &[&str],
    expected_challenge: Option<&str>,
    now_ms: u64,
) -> Result<Option<Callback>, String> {
    match get("viso").or_else(|| get("whoiam")).as_deref() {
        Some("denied") => return Ok(Some(Callback::Denied)),
        Some("ok") => {}
        _ => return Ok(None),
    }
    let param = |k: &str| get(k).ok_or_else(|| format!("missing {k} param"));
    let challenge = param("challenge")?;
    if expected_challenge.is_some_and(|c| c != challenge) {
        return Err("challenge mismatch — replayed or foreign callback".into());
    }
    let ts: u64 = param("ts")?.parse().map_err(|_| "bad ts".to_string())?;
    if now_ms.abs_diff(ts) > PROOF_MAX_AGE_MS {
        return Err("stale proof — go back to the site and connect again".into());
    }
    let hex = data_encoding::HEXLOWER_PERMISSIVE;
    let pk: [u8; 32] = hex
        .decode(param("pk")?.as_bytes())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or("malformed pk")?;
    let pk = VerifyingKey::from_bytes(&pk).map_err(|_| "invalid public key")?;
    let sig: [u8; 64] = hex
        .decode(param("sig")?.as_bytes())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or("malformed sig")?;
    let sig = Signature::from_bytes(&sig);
    if !bases
        .iter()
        .any(|b| viso_core::connect::check_connect(&pk, b, &challenge, ts, &sig).is_ok())
    {
        return Err(
            "signature does not verify — impersonation attempt or corrupted callback".into(),
        );
    }
    Ok(Some(Callback::Verified(pk)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const BASE: &str = "http://127.0.0.1:7509/v1/contract/web/APP/";
    const NOW: u64 = 1_700_000_000_000;

    fn callback(challenge: &str, ts: u64, base: &str) -> HashMap<String, String> {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let sig = viso_core::connect::sign_connect(&sk, base, challenge, ts);
        let hex = data_encoding::HEXLOWER;
        [
            ("viso", "ok".to_string()),
            ("pk", hex.encode(sk.verifying_key().as_bytes())),
            ("sig", hex.encode(&sig.to_bytes())),
            ("challenge", challenge.into()),
            ("ts", ts.to_string()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    fn check(p: &HashMap<String, String>, bases: &[&str], exp: Option<&str>) -> Result<Option<Callback>, String> {
        verify_callback(|k| p.get(k).cloned(), bases, exp, NOW)
    }

    #[test]
    fn valid_proof_verifies() {
        let p = callback("abc", NOW, BASE);
        assert!(matches!(check(&p, &[BASE], Some("abc")), Ok(Some(Callback::Verified(_)))));
    }

    #[test]
    fn tampering_rejected() {
        let p = callback("abc", NOW, BASE);
        assert!(check(&p, &[BASE], Some("abd")).is_err(), "wrong challenge");
        assert!(check(&p, &["http://evil/v1/contract/web/APP/"], Some("abc")).is_err(), "wrong base");
        let stale = callback("abc", NOW - PROOF_MAX_AGE_MS - 1, BASE);
        assert!(check(&stale, &[BASE], Some("abc")).is_err(), "stale");
        let mut forged = p.clone();
        forged.insert("ts".into(), (NOW + 1).to_string());
        assert!(check(&forged, &[BASE], Some("abc")).is_err(), "edited ts");
    }

    #[test]
    fn requested_base_then_own_base() {
        let canonical = "http://127.0.0.1:7509/v1/contract/web/APP/";
        let own = "http://192.168.1.5:7509/v1/contract/web/APP/";
        // Viso honoured `base`: proof is over the canonical one.
        let p = callback("abc", NOW, canonical);
        assert!(check(&p, &[canonical, own], Some("abc")).unwrap().is_some());
        // Older Viso ignored it: proof is over our own.
        let p = callback("abc", NOW, own);
        assert!(check(&p, &[canonical, own], Some("abc")).unwrap().is_some());
    }

    #[test]
    fn denied_and_not_a_callback() {
        let mut p = HashMap::new();
        assert_eq!(check(&p, &[BASE], None), Ok(None));
        p.insert("viso".to_string(), "denied".to_string());
        assert_eq!(check(&p, &[BASE], None), Ok(Some(Callback::Denied)));
    }

    #[test]
    fn connect_url_shape() {
        let c = new_challenge();
        assert_eq!(c.len(), 32);
        let u = connect_url("http://n/v1/contract/web/VISO/", BASE, &c, Some(BASE)).unwrap();
        assert_eq!(
            u,
            format!(
                "http://n/v1/contract/web/VISO/?connect=v1&challenge={c}\
                 &return=http%3A%2F%2F127.0.0.1%3A7509%2Fv1%2Fcontract%2Fweb%2FAPP%2F\
                 &base=http%3A%2F%2F127.0.0.1%3A7509%2Fv1%2Fcontract%2Fweb%2FAPP%2F"
            )
        );
        assert!(connect_url("http://n/?x=1", BASE, "a", None).unwrap().starts_with("http://n/?x=1&connect=v1"));
        assert!(connect_url("http://n/", BASE, "a b", None).is_err());
        assert!(connect_url(" ", BASE, "a", None).is_err());
        assert!(connect_url("javascript:alert(1)", BASE, "a", None).is_err());
        assert!(connect_url("JAVASCRIPT:alert(1)", BASE, "a", None).is_err());
        assert!(connect_url("data:text/html,<script>", BASE, "a", None).is_err());
        assert!(connect_url("https://n/", BASE, "a", None).is_ok());
    }
}
