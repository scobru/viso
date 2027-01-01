//! JS bindings. Errors are thrown as `Error` with a readable message.

use wasm_bindgen::prelude::*;
use wasm_bindgen::JsValue;

use crate::Callback;

/// A fresh single-use challenge. Keep it until the callback: inside the
/// Freenet sandbox the page has no storage, so that is your app's job
/// (server-side, or in its delegate).
#[wasm_bindgen(js_name = newChallenge)]
pub fn new_challenge() -> String {
    crate::new_challenge()
}

/// Viso URL asking the user to sign `challenge` for this page.
/// `base`: optional canonical origin+path to sign instead.
#[wasm_bindgen(js_name = connectUrl)]
pub fn connect_url(viso_url: &str, challenge: &str, base: Option<String>) -> Result<String, JsError> {
    let own = crate::own_base().ok_or_else(|| JsError::new("no window location"))?;
    crate::connect_url(viso_url, &own, challenge, base.as_deref()).map_err(|e| JsError::new(&e))
}

/// Go to `url` (the Viso connect URL), through the Freenet shell when sandboxed.
#[wasm_bindgen(js_name = leaveTo)]
pub fn leave_to(url: &str) -> Result<(), JsError> {
    crate::leave_to(url).map_err(|e| JsError::new(&e))
}

/// Check the current URL for a Viso callback. Returns the proven public key
/// (hex), or `undefined` if this is not a callback. Throws `"denied"` if the
/// user declined, or why the proof is invalid. `base`: the one you sent, if any.
#[wasm_bindgen(js_name = verifyCallback)]
pub fn verify_callback(expected_challenge: &str, base: Option<String>) -> Result<Option<String>, JsError> {
    let href = web_sys::window()
        .and_then(|w| w.location().href().ok())
        .ok_or_else(|| JsError::new("no window location"))?;
    let params = web_sys::Url::new(&href).map_err(|_| JsError::new("bad location"))?.search_params();
    let own = crate::own_base().ok_or_else(|| JsError::new("no window location"))?;
    let bases: Vec<&str> = base.as_deref().into_iter().chain([own.as_str()]).collect();
    match crate::verify_callback(|k| params.get(k), &bases, Some(expected_challenge), crate::now_ms()) {
        Ok(None) => Ok(None),
        Ok(Some(Callback::Denied)) => Err(JsError::new("denied")),
        Ok(Some(Callback::Verified(pk))) => Ok(Some(data_encoding::HEXLOWER.encode(pk.as_bytes()))),
        Err(e) => Err(JsError::new(&e)),
    }
}

/// Load and verify a persona's public identity:
/// `{ pubkey, profile: {name, bio} | null, avatar: Uint8Array | null,
///    fields: [{name, value}],
///    anteBits: number | null, poh: [{provider, tier, epoch, keyId}],
///    ghostkey: {fingerprint, info} | null,
///    revokedAppKeys: {[appKeyHex]: {ts, sig}} }`. A `wd1.` certificate for a
/// listed key is void when its `ts` is not newer than the revocation's.
/// Throws if the persona is unknown, destroyed, or its state does not verify.
/// `wsUrl`: node client API, default: the node that served this page.
#[wasm_bindgen(js_name = fetchIdentity)]
pub async fn fetch_identity(pubkey: &str, ws_url: Option<String>) -> Result<JsValue, JsError> {
    let pk = viso_client::parse_pubkey(pubkey).map_err(|e| JsError::new(&e))?;
    let id = crate::fetch_identity(&pk, ws_url.as_deref())
        .await
        .map_err(|e| JsError::new(&e.to_string()))?;

    let out = obj(&[
        ("pubkey", data_encoding::HEXLOWER.encode(pk.as_bytes()).into()),
        ("profile", id.profile.map_or(JsValue::NULL, |p| obj(&[("name", p.name.into()), ("bio", p.bio.into())]))),
        ("avatar", id.avatar.map_or(JsValue::NULL, |a| js_sys::Uint8Array::from(a.as_slice()).into())),
        ("anteBits", id.ante_bits.map_or(JsValue::NULL, JsValue::from)),
        ("ghostkey", id.ghostkey.map_or(JsValue::NULL, |g| obj(&[("fingerprint", g.fingerprint.into()), ("info", g.info.into())]))),
    ]);
    let poh: js_sys::Array = id
        .poh
        .into_iter()
        .map(|b| {
            obj(&[
                ("provider", b.provider.into()),
                ("tier", b.tier.into()),
                ("epoch", b.epoch.into()),
                ("keyId", b.key_id.into()),
            ])
        })
        .collect();
    js_sys::Reflect::set(&out, &"poh".into(), &poh).expect("set on plain object");
    let fields: js_sys::Array = id
        .fields
        .into_iter()
        .map(|f| obj(&[("name", f.name.into()), ("value", f.value.into())]))
        .collect();
    js_sys::Reflect::set(&out, &"fields".into(), &fields).expect("set on plain object");
    let revoked = js_sys::Object::new();
    for (key, slot) in id.revoked_app_keys {
        let r = obj(&[
            ("ts", (slot.time_ms as f64).into()),
            ("sig", data_encoding::HEXLOWER.encode(&slot.sig.to_bytes()).into()),
        ]);
        js_sys::Reflect::set(&revoked, &key.into(), &r).expect("set on plain object");
    }
    js_sys::Reflect::set(&out, &"revokedAppKeys".into(), &revoked).expect("set on plain object");
    Ok(out)
}

fn obj(fields: &[(&str, JsValue)]) -> JsValue {
    let o = js_sys::Object::new();
    for (k, v) in fields {
        js_sys::Reflect::set(&o, &(*k).into(), v).expect("set on plain object");
    }
    o.into()
}
