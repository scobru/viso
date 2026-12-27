//! Connect proof: a persona signs "I consent to identify to this app"
//! for the bounce-through flow. Domain-separated from slot/destroy signing
//! so a connect proof can never be replayed as a state write.
//!
//! The proof binds to the callback's origin+path (`return_base`), not just
//! its origin: apps hosted on the same Freenet node share the node's HTTP
//! origin, and the path (contract key) is what tells them apart.
//!
//! The proof carries no profile data — a verifier that wants name/bio/avatar
//! fetches the identity contract for the proven key (docs/resources.md).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

const CONNECT_DOMAIN: &[u8] = b"whoiam-connect-v1";

/// domain ‖ pk(32) ‖ u32le len ‖ return_base ‖ u32le len ‖ challenge ‖ u64le time_ms
fn connect_message(pk: &VerifyingKey, return_base: &str, challenge: &str, time_ms: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(
        CONNECT_DOMAIN.len() + 32 + 8 + return_base.len() + challenge.len() + 8,
    );
    m.extend_from_slice(CONNECT_DOMAIN);
    m.extend_from_slice(pk.as_bytes());
    for f in [return_base, challenge] {
        m.extend_from_slice(&(f.len() as u32).to_le_bytes());
        m.extend_from_slice(f.as_bytes());
    }
    m.extend_from_slice(&time_ms.to_le_bytes());
    m
}

/// `scheme://host/path` -> `/path`; None unless http(s) with no query or fragment.
fn path_of(base: &str) -> Option<&str> {
    let rest = base.strip_prefix("http://").or_else(|| base.strip_prefix("https://"))?;
    if rest.contains(['?', '#']) {
        return None;
    }
    Some(&rest[rest.find('/')?..])
}

/// Returns `true` when `path` is a Freenet node web-container path (`/v1/contract/web/<id>/...` or `/v2/...`).
pub fn is_contract_web_path(path: &str) -> bool {
    ["/v1/contract/web/", "/v2/contract/web/"]
        .iter()
        .filter_map(|p| path.strip_prefix(p))
        .any(|rest| rest.split('/').next().is_some_and(|id| !id.is_empty()))
}

/// Returns `true` when `challenge` starts with `wd1.` (ASCII case-insensitive, UTF-8-safe).
pub fn is_wd1_delegation(challenge: &str) -> bool {
    challenge.as_bytes().get(..4).is_some_and(|p| p.eq_ignore_ascii_case(b"wd1."))
}

fn parse_origin(origin: &str) -> Option<(&str, &str, u16)> {
    let (scheme, rest, default_port) = if let Some(r) = origin.strip_prefix("http://") {
        ("http", r, 80u16)
    } else if let Some(r) = origin.strip_prefix("https://") {
        ("https", r, 443u16)
    } else {
        return None;
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    let (host, port) = if let Some(after_open) = rest.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = &after_open[..close];
        if host.is_empty() {
            return None;
        }
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else {
            let p = tail.strip_prefix(':')?;
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            p.parse::<u16>().ok()?
        };
        (host, port)
    } else if let Some((host, p)) = rest.split_once(':') {
        if host.is_empty() || p.is_empty() || p.contains(':') || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        (host, p.parse::<u16>().ok()?)
    } else {
        (rest, default_port)
    };
    Some((scheme, host, port))
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

/// Returns `true` when `own_origin` and `return_origin` refer to the same Freenet node HTTP origin.
/// Matches exact scheme, host (case-insensitive), and normalized port, and treats `localhost`,
/// `127.0.0.1`, and `[::1]` on the same scheme and port as equivalent loopback node addresses.
pub fn same_node_origin(own_origin: &str, return_origin: &str) -> bool {
    let (Some((s1, h1, p1)), Some((s2, h2, p2))) = (parse_origin(own_origin), parse_origin(return_origin)) else {
        return false;
    };
    if s1 != s2 || p1 != p2 {
        return false;
    }
    h1.eq_ignore_ascii_case(h2) || (is_loopback_host(h1) && is_loopback_host(h2))
}

/// Validate whether a `?connect=v1` callback target + challenge is permitted.
/// Foreign origins (`!same_node`) may use standard Sign-in-with-Viso on ordinary web paths,
/// but are NEVER permitted to request proofs for Freenet `/v{1,2}/contract/web/*` paths
/// or `wd1.*` app-key delegations (which on-chain contracts authorize by path).
pub fn validate_connect_target(
    actual_return_base: &str,
    challenge: &str,
    same_node: bool,
) -> Result<(), &'static str> {
    let path = path_of(actual_return_base).ok_or("return URL must be http(s) without query or fragment")?;
    if !same_node {
        if is_contract_web_path(path) {
            return Err("external sites cannot request connect proofs for Freenet contract web paths");
        }
        if is_wd1_delegation(challenge) {
            return Err("external sites cannot request wd1 app-key delegations");
        }
    }
    Ok(())
}

/// What the proof is bound to when `same_node` tells us whether the callback URL shares our Freenet node origin.
/// Same-node contract apps may swap the node host for a canonical `requested` base (so the published certificate
/// keeps the user's LAN/custom node IP out of public logs) when the paths match. Foreign origins are NEVER
/// permitted to swap hosts or claim a canonical Freenet base.
pub fn signing_base_for(return_base: &str, requested: Option<&str>, same_node: bool) -> String {
    if !same_node {
        return return_base.to_string();
    }
    match (path_of(return_base), requested.and_then(|r| path_of(r).map(|p| (r, p)))) {
        (Some(ret_path), Some((req, req_path)))
            if is_contract_web_path(ret_path) && req_path == ret_path =>
        {
            req.to_string()
        }
        _ => return_base.to_string(),
    }
}

/// What the proof is bound to. An app may ask for a canonical `requested` base (its published certificate then
/// shows no node host) when its path is the callback's: the path is what tells apps on one node apart.
/// Anything else falls back to the callback's own origin+path.
pub fn signing_base(return_base: &str, requested: Option<&str>) -> String {
    signing_base_for(return_base, requested, true)
}

pub fn sign_connect(sk: &SigningKey, return_base: &str, challenge: &str, time_ms: u64) -> Signature {
    sk.sign(&connect_message(&sk.verifying_key(), return_base, challenge, time_ms))
}

/// What an app secret ([`crate::derive::app_secret`]) is bound to.
/// - For same-node Freenet apps (`same_node == true`): `contract/web/<id>` across hosts and `/v1`/`/v2`, or the path.
/// - For foreign origins (`same_node == false`): the full `origin + path` (`return_base`), so an external site
///   hosting `/v1/contract/web/<ID>/` can never collide with a node dApp's `contract/web/<ID>` scope or another origin.
pub fn app_scope_for(return_base: &str, same_node: bool) -> Option<String> {
    let _ = path_of(return_base)?;
    if same_node {
        app_scope(return_base)
    } else {
        Some(return_base.to_string())
    }
}

/// What an app secret ([`crate::derive::app_secret`]) is bound to: `contract/web/<id>` for an app served by a
/// Freenet node (any host, /v1 or /v2, any page of it), else the callback's path. Taken from the callback URL
/// itself, which is where the secret is delivered: an app cannot ask for another app's secret.
pub fn app_scope(return_base: &str) -> Option<String> {
    let path = path_of(return_base)?;
    for p in ["/v1/contract/web/", "/v2/contract/web/"] {
        if let Some(rest) = path.strip_prefix(p) {
            let id = rest.split('/').next().filter(|id| !id.is_empty())?;
            return Some(format!("contract/web/{id}"));
        }
    }
    Some(path.to_string())
}

pub fn check_connect(
    pk: &VerifyingKey,
    return_base: &str,
    challenge: &str,
    time_ms: u64,
    sig: &Signature,
) -> Result<(), String> {
    pk.verify(&connect_message(pk, return_base, challenge, time_ms), sig)
        .map_err(|_| "bad connect signature".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "https://example.com/app";

    fn key() -> SigningKey {
        use rand::rngs::OsRng;
        SigningKey::generate(&mut OsRng)
    }

    #[test]
    fn round_trip() {
        let sk = key();
        let sig = sign_connect(&sk, BASE, "abc123", 1000);
        assert!(check_connect(&sk.verifying_key(), BASE, "abc123", 1000, &sig).is_ok());
    }

    #[test]
    fn any_field_change_rejected() {
        let sk = key();
        let pk = sk.verifying_key();
        let sig = sign_connect(&sk, BASE, "abc123", 1000);
        assert!(check_connect(&pk, "https://example.com/evil", "abc123", 1000, &sig).is_err());
        assert!(check_connect(&pk, BASE, "abc124", 1000, &sig).is_err());
        assert!(check_connect(&pk, BASE, "abc123", 1001, &sig).is_err());
        assert!(check_connect(&key().verifying_key(), BASE, "abc123", 1000, &sig).is_err());
    }

    /// Length prefixes: shifting bytes between adjacent fields must not
    /// produce the same message.
    #[test]
    fn field_boundary_ambiguity_rejected() {
        let sk = key();
        let pk = sk.verifying_key();
        let sig = sign_connect(&sk, BASE, "abc", 1000);
        assert!(check_connect(&pk, &format!("{BASE}a"), "bc", 1000, &sig).is_err());
    }

    #[test]
    fn signing_base_only_swaps_the_host() {
        let ret = "http://192.168.1.7:7509/v1/contract/web/App1/";
        let canon = "http://127.0.0.1:7509/v1/contract/web/App1/";
        assert_eq!(signing_base(ret, Some(canon)), canon);
        assert_eq!(signing_base(ret, None), ret);
        // another app's path, a query, or a non-http scheme are ignored
        assert_eq!(signing_base(ret, Some("http://127.0.0.1:7509/v1/contract/web/Other/")), ret);
        assert_eq!(signing_base(ret, Some("http://127.0.0.1:7509/v1/contract/web/App1/?x=1")), ret);
        assert_eq!(signing_base(ret, Some("javascript:/v1/contract/web/App1/")), ret);
    }

    #[test]
    fn app_scope_is_the_contract_id() {
        let s = Some("contract/web/App1".to_string());
        assert_eq!(app_scope("http://127.0.0.1:7509/v1/contract/web/App1/"), s);
        assert_eq!(app_scope("http://192.168.1.7:7509/v2/contract/web/App1/index.html"), s);
        assert_eq!(app_scope("http://127.0.0.1:7509/v1/contract/web/App1"), s);
        assert_ne!(app_scope("http://127.0.0.1:7509/v1/contract/web/App2/"), s);
        assert_eq!(app_scope("http://127.0.0.1:7509/v1/contract/web//"), None);
        assert_eq!(app_scope("https://example.com/app"), Some("/app".to_string()));
        assert_eq!(app_scope("javascript:/v1/contract/web/App1/"), None);
    }

    /// Wire-frozen: a format change here invalidates proofs against every
    /// deployed verifier. Deliberate migrations only.
    #[test]
    fn golden_connect_signature() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let sig = sign_connect(&sk, "https://example.com/app", "abc123", 12345);
        assert_eq!(
            data_encoding::HEXLOWER.encode(&sig.to_bytes()),
            "122b675bdbc8772f52631524ac2b500dec76721bff7c0b299025df04e18e8e8ddf2b8d0a232a5785e68d5738be4f5111ae7b58106f5458b966b9b365fff5ac09",
        );
    }

    #[test]
    fn foreign_origin_cannot_swap_host_or_collide_contract_scope() {
        let evil = "https://evil.example/v1/contract/web/App1/";
        let canon = "http://127.0.0.1:7509/v1/contract/web/App1/";
        let lan = "http://192.168.1.7:7509/v1/contract/web/App1/";

        // Same-node contract app keeps canonical swap + contract/web/<id> scope.
        assert_eq!(signing_base_for(lan, Some(canon), true), canon);
        assert_eq!(app_scope_for(lan, true), Some("contract/web/App1".into()));

        // Foreign origin spoofing /v1/contract/web/App1/ gets neither canonical base nor contract/web scope.
        assert_eq!(signing_base_for(evil, Some(canon), false), evil);
        let evil_scope = app_scope_for(evil, false);
        assert_eq!(evil_scope, Some(evil.into()));
        assert_ne!(evil_scope, app_scope_for(lan, true));

        // Different foreign origins with identical path stay isolated.
        assert_ne!(
            app_scope_for("https://a.example/app", false),
            app_scope_for("https://b.example/app", false),
        );
    }

    #[test]
    fn validate_connect_target_blocks_foreign_delegations_and_contract_paths() {
        // Same-node contract apps may request both wd1.* delegations and plain connect proofs.
        assert!(validate_connect_target("http://127.0.0.1:7509/v1/contract/web/App1/", "wd1.abcd.n1", true).is_ok());
        assert!(validate_connect_target("http://127.0.0.1:7509/v2/contract/web/App1/", "plainnonce", true).is_ok());

        // Foreign origins may never target /v{1,2}/contract/web/* or request wd1.* delegations.
        assert!(validate_connect_target("https://attacker.example/v1/contract/web/FH1/", "wd1.abcd.n1", false).is_err());
        assert!(validate_connect_target("https://attacker.example/v1/contract/web/FH1/", "plainnonce", false).is_err());
        assert!(validate_connect_target("https://attacker.example/v2/contract/web/FH1/", "plainnonce", false).is_err());
        assert!(validate_connect_target("https://attacker.example/login", "wd1.abcd.n1", false).is_err());
        assert!(validate_connect_target("https://attacker.example/login", "WD1.abcd.n1", false).is_err());

        // Foreign ordinary web paths with non-delegation challenges remain allowed (including multi-byte UTF-8).
        assert!(validate_connect_target("https://example.com/auth/callback", "nonce123", false).is_ok());
        assert!(validate_connect_target("https://example.com/auth/callback", "a🚀", false).is_ok());
        assert!(!is_wd1_delegation("a🚀"));
        assert!(is_wd1_delegation("wd1.abc"));
        assert!(is_wd1_delegation("WD1.abc"));
    }

    #[test]
    fn same_node_origin_handles_exact_loopback_and_rejects_mismatches() {
        // Exact match and default port normalization.
        assert!(same_node_origin("https://viso.example", "https://viso.example"));
        assert!(same_node_origin("https://viso.example", "https://viso.example:443"));
        assert!(same_node_origin("https://VISO.EXAMPLE:443", "https://viso.example"));
        assert!(same_node_origin("http://viso.example:80", "http://viso.example"));

        // Equivalent loopback hosts on the same scheme and port.
        assert!(same_node_origin("http://127.0.0.1:7509", "http://localhost:7509"));
        assert!(same_node_origin("http://localhost:7509", "http://127.0.0.1:7509"));
        assert!(same_node_origin("http://127.0.0.1:7509", "http://[::1]:7509"));
        assert!(same_node_origin("http://localhost:7509", "http://[::1]:7509"));

        // Mismatched port or scheme.
        assert!(!same_node_origin("http://127.0.0.1:7509", "http://localhost:5173"));
        assert!(!same_node_origin("http://127.0.0.1:7509", "https://127.0.0.1:7509"));
        assert!(!same_node_origin("http://localhost:7509", "https://localhost:7509"));

        // Subdomains, external hosts, malformed origins, and opaque "null".
        assert!(!same_node_origin("http://127.0.0.1:7509", "http://evil.localhost:7509"));
        assert!(!same_node_origin("http://127.0.0.1:7509", "http://attacker.example:7509"));
        assert!(!same_node_origin("https://viso.example", "https://attacker.example"));
        assert!(!same_node_origin("null", "null"));
        assert!(!same_node_origin("http://127.0.0.1:7509/", "http://127.0.0.1:7509"));
        assert!(!same_node_origin("http://user@127.0.0.1:7509", "http://127.0.0.1:7509"));
        assert!(!same_node_origin("http://::1:7509", "http://127.0.0.1:7509"));
    }
}
