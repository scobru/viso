//! UI components. One file — the phase-1 surface is small.

use dioxus::prelude::*;
#[allow(unused_imports)]
use viso_core::resources::{
    parse_fields, FieldV1, ProfileV1, MAX_AVATAR_BYTES, MAX_BIO_CHARS, MAX_FIELDS,
    MAX_FIELD_NAME_CHARS, MAX_FIELD_VALUE_CHARS, MAX_NAME_CHARS, SLOT_AVATAR, SLOT_FIELDS,
    SLOT_PROFILE,
};

use crate::actions;
#[allow(unused_imports)]
use crate::api;
use crate::state::*;

const KEY_STORE_TIMEOUT_MS: u32 = 12_000;

pub fn short_key(pk: &[u8; 32]) -> String {
    let full = bs58::encode(pk).into_string();
    format!("{}…", full.chars().take(10).collect::<String>())
}

fn full_key(pk: &[u8; 32]) -> String {
    bs58::encode(pk).into_string()
}

fn identicon_style(pk: &[u8; 32]) -> String {
    let h1 = (((pk[0] as u16) << 8 | pk[1] as u16) % 360) as u16;
    let h2 = (h1 + 40 + (pk[2] % 140) as u16) % 360;
    format!("background: linear-gradient(135deg, hsl({h1},70%,55%), hsl({h2},70%,35%))")
}

fn sniff_mime(bytes: &[u8]) -> &'static str {
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else {
        "image/png"
    }
}

/// Read this identity's published state in place, if it has arrived. Borrowed,
/// not cloned: the state carries the avatar and views ask on every render.
fn with_published<T>(
    index: u32,
    f: impl FnOnce(&viso_core::state::IdentityStateV1) -> Option<T>,
) -> Option<T> {
    let pk = actions::identity_pubkey(index)?;
    f(IDENTITY_STATES.read().get(&pk.to_bytes())?.as_ref()?)
}

fn published_profile(index: u32) -> Option<ProfileV1> {
    with_published(index, |state| {
        let slot = state.slots.get(SLOT_PROFILE)?;
        if slot.bytes.is_empty() {
            return None;
        }
        viso_core::from_cbor(&slot.bytes).ok()
    })
}

fn published_fields(index: u32) -> Vec<FieldV1> {
    with_published(index, |state| parse_fields(&state.slots.get(SLOT_FIELDS)?.bytes).ok())
        .unwrap_or_default()
}

fn published_avatar(index: u32) -> Option<Vec<u8>> {
    with_published(index, |state| {
        let slot = state.slots.get(SLOT_AVATAR)?;
        if slot.bytes.is_empty() {
            return None;
        }
        // Signed ≠ well-formed: schema-check before the bytes reach an <img>.
        viso_core::resources::check_avatar_bytes(&slot.bytes).ok()?;
        Some(slot.bytes.clone())
    })
}

fn avatar_data_url(bytes: &[u8]) -> String {
    use base64::Engine;
    format!(
        "data:{};base64,{}",
        sniff_mime(bytes),
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

/// Parse a `?connect=v1&challenge=…&return=…` bounce-through request from
/// the iframe URL (the shell forwards external query params through).
/// Trust boundary: a malformed request is logged and ignored — the app just
/// boots normally.
#[cfg(target_arch = "wasm32")]
pub fn connect_request_from_location() -> Option<ConnectRequest> {
    let win = web_sys::window()?;
    let loc = win.location();

    let search = loc.search().unwrap_or_default();
    let href = loc.href().unwrap_or_default();
    let hash = loc.hash().unwrap_or_default();

    api::log(&format!("[viso] checking connect params: search='{search}', href='{href}', hash='{hash}'"));

    let parse_from_candidate = |candidate: &str| -> Option<ConnectRequest> {
        if candidate.is_empty() {
            return None;
        }

        // Decode HTML entities if present (e.g. from iframe data-src attribute)
        let unescaped = candidate.replace("&amp;", "&");

        // Find query part: after '?' if present, otherwise whole string
        let query_str = if let Some(idx) = unescaped.find('?') {
            &unescaped[idx..]
        } else {
            &unescaped
        };

        let params = web_sys::UrlSearchParams::new_with_str(query_str).ok()?;

        // Support both regular keys and keys prefixed with amp;
        let get_val = |key: &str| -> Option<String> {
            params.get(key).or_else(|| params.get(&format!("amp;{key}")))
        };

        let connect_ver = get_val("connect")?;
        if connect_ver != "v1" {
            api::log(&format!("[viso] connect request ignored: version '{connect_ver}' != 'v1'"));
            return None;
        }

        let key_ver = get_val("key");
        let request_key = matches!(key_ver.as_deref(), Some("v1" | "v2"));
        let require_pq = key_ver.as_deref() == Some("v2");

        // The app secret travels in a URL (browser history), so it is only
        // ever sent encrypted to the app's ephemeral X25519 (+ optional ML-KEM-768) key.
        let client_epk = get_val("epk")
            .and_then(|h| data_encoding::HEXLOWER_PERMISSIVE.decode(h.as_bytes()).ok())
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok());
        if request_key && client_epk.is_none() {
            api::log("[viso] connect request ignored: key=v1/v2 requires epk (64 hex chars, X25519 public key)");
            return None;
        }
        let client_kek = match get_val("kek") {
            Some(raw) if request_key => {
                use base64::Engine;
                let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(raw.as_bytes())
                    .ok()
                    .filter(|b| actions::is_valid_mlkem768_ek(b));
                if decoded.is_none() {
                    api::log("[viso] connect request ignored: invalid kek (expected base64url ML-KEM-768 encapsulation key, 1184 bytes)");
                    return None;
                }
                decoded
            }
            _ => None,
        };
        if require_pq && client_kek.is_none() {
            api::log("[viso] connect request ignored: key=v2 requires kek (ML-KEM-768 encapsulation key)");
            return None;
        }

        let challenge = match get_val("challenge") {
            Some(c) => c,
            None if request_key => "auto".to_string(),
            None => {
                api::log("[viso] connect request ignored: missing challenge");
                return None;
            }
        };

        let return_url = match get_val("return") {
            Some(r) => r,
            None => {
                api::log("[viso] connect request ignored: missing return URL");
                return None;
            }
        };

        // key=v1: the epk must be the challenge nonce, so the persona's signature over
        // `wd1.<app key>.<nonce>` covers it (the app checks that on return).
        if let Some(epk) = client_epk.filter(|_| request_key) {
            if !crate::state::challenge_nonce_of(&challenge).eq_ignore_ascii_case(&data_encoding::HEXLOWER.encode(&epk)) {
                api::log("[viso] connect request ignored: with key=v1 the challenge nonce must be the epk (hex)");
                return None;
            }
        }

        if !actions::valid_challenge(&challenge) {
            api::log(&format!("[viso] connect request ignored: invalid challenge '{challenge}'"));
            return None;
        }

        let Ok(url) = web_sys::Url::new(&return_url) else {
            api::log(&format!("[viso] connect request ignored: unparseable return URL '{return_url}'"));
            return None;
        };

        if !matches!(url.protocol().as_str(), "http:" | "https:") {
            api::log(&format!("[viso] connect request ignored: return URL must be http(s), got '{}'", url.protocol()));
            return None;
        }

        let actual_return_base = format!("{}{}", url.origin(), url.pathname());
        let return_path = url.pathname();
        // location.origin is "null" inside Freenet's opaque sandbox iframe; derive Viso's real origin from href.
        let own_origin = web_sys::Url::new(&href).ok().map(|u| u.origin());
        let same_node = own_origin
            .as_deref()
            .is_some_and(|own| viso_core::connect::same_node_origin(own, &url.origin()));
        if let Err(reason) = viso_core::connect::validate_connect_target(&actual_return_base, &challenge, same_node) {
            api::log(&format!("[viso] connect request rejected: {reason}"));
            return None;
        }
        let return_base =
            viso_core::connect::signing_base_for(&actual_return_base, get_val("base").as_deref(), same_node);

        api::log(&format!("[viso] connect request validated: origin='{}', path='{return_path}', same_node={same_node}, return_base='{return_base}', return_url='{return_url}', challenge='{challenge}', request_key={request_key}", url.origin()));

        Some(ConnectRequest {
            origin: url.origin(),
            actual_return_base,
            return_path,
            same_node,
            return_base,
            return_url,
            challenge,
            request_key,
            client_epk,
            client_kek,
        })
    };

    if let Some(req) = parse_from_candidate(&search) {
        return Some(req);
    }
    if let Some(req) = parse_from_candidate(&href) {
        return Some(req);
    }
    if let Some(req) = parse_from_candidate(&hash) {
        return Some(req);
    }

    api::log("[viso] no valid connect request found in location");
    None
}

#[cfg(not(target_arch = "wasm32"))]
pub fn connect_request_from_location() -> Option<ConnectRequest> {
    None
}

/// Mirrors the shell bridge's CONTRACT_PREFIX_RE: `/^\/v[12]\/contract\/web\/[^/]+\//`
/// — the only shape its `navigate` handler will top-navigate to.
fn is_contract_web_path(path: &str) -> bool {
    ["/v1/contract/web/", "/v2/contract/web/"]
        .iter()
        .filter_map(|p| path.strip_prefix(p))
        .any(|rest| rest.find('/').is_some_and(|i| i > 0))
}

/// Leave the app for `url`, staying in this tab when possible. The sandbox
/// has no allow-top-navigation, but the shell's `navigate` postMessage
/// bridge top-navigates on our behalf — it only accepts same-node
/// contract-app URLs, so anything else still goes out via a popup (which
/// escapes the sandbox). Returns true if navigation happens in this tab.
#[cfg(target_arch = "wasm32")]
fn leave_to(url: &str) -> Result<bool, String> {
    let win = web_sys::window().ok_or("no window")?;
    // location.origin is "null" in the opaque-origin sandbox; take our real
    // origin from href instead.
    let href = win.location().href().map_err(|_| "no href")?;
    let own = web_sys::Url::new(&href).map_err(|_| "bad href")?;
    let target = web_sys::Url::new_with_base(url, &href).map_err(|_| "bad URL")?;
    if target.origin() != own.origin() || !is_contract_web_path(&target.pathname()) {
        return open_tab(url).map(|()| false);
    }
    if own.search_params().get("__sandbox").is_none() {
        // Not wrapped by the shell (dev serve): navigate directly.
        return win
            .location()
            .assign(url)
            .map(|()| true)
            .map_err(|_| "navigation failed".into());
    }
    // ponytail: assumes the node's shell has the navigate bridge (current
    // freenet-core); an older shell silently drops the message. Add a
    // timeout fallback to open_tab if old nodes matter.
    let parent = win
        .parent()
        .ok()
        .flatten()
        .ok_or("sandboxed but no parent frame")?;
    let msg = js_sys::Object::new();
    for (k, v) in [
        ("__freenet_shell__", wasm_bindgen::JsValue::TRUE),
        ("type", "navigate".into()),
        ("href", url.into()),
    ] {
        js_sys::Reflect::set(&msg, &k.into(), &v).map_err(|_| "message build failed")?;
    }
    parent
        .post_message(&msg, &own.origin()) // the URL carries the sealed connect result: only the node's shell may read it
        .map_err(|_| "shell bridge unreachable")?;
    Ok(true)
}

#[cfg(not(target_arch = "wasm32"))]
fn leave_to(_url: &str) -> Result<bool, String> {
    Err("unavailable".into())
}

#[cfg(test)]
mod leave_tests {
    #[test]
    fn contract_web_path_shape() {
        for ok in ["/v1/contract/web/KEY/", "/v2/contract/web/KEY/index.html"] {
            assert!(super::is_contract_web_path(ok), "{ok}");
        }
        for bad in ["/v1/contract/web/KEY", "/v1/contract/web//x", "/v1/node/KEY/", "/v3/contract/web/KEY/"] {
            assert!(!super::is_contract_web_path(bad), "{bad}");
        }
    }
}

/// New-tab fallback for callbacks the shell won't navigate to (foreign
/// origins) — a popup escapes the sandbox.
#[cfg(target_arch = "wasm32")]
fn open_tab(url: &str) -> Result<(), String> {
    // `noopener` makes window.open return null even on success, so a None
    // here is NOT a popup-blocker signal — only a thrown error is.
    match web_sys::window()
        .ok_or("no window")?
        .open_with_url_and_target_and_features(url, "_blank", "noopener,noreferrer")
    {
        Ok(_) => Ok(()),
        Err(_) => Err("couldn't open the return tab — is a popup blocker interfering?".into()),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn open_tab(_url: &str) -> Result<(), String> {
    Err("unavailable".into())
}

#[cfg(target_arch = "wasm32")]
async fn copy_to_clipboard(text: String) -> Result<(), String> {
    let nav = web_sys::window().ok_or("no window")?.navigator();
    wasm_bindgen_futures::JsFuture::from(nav.clipboard().write_text(&text))
        .await
        .map(|_| ())
        .map_err(|_| "clipboard write failed".to_string())
}

#[cfg(not(target_arch = "wasm32"))]
async fn copy_to_clipboard(_text: String) -> Result<(), String> {
    Err("clipboard unavailable".to_string())
}

#[component]
fn CopyButton(text: String, label: String) -> Element {
    let mut state = use_signal(|| None::<bool>);
    rsx! {
        button { class: "ghost",
            onclick: move |_| {
                let value = text.clone();
                spawn(async move {
                    let ok = copy_to_clipboard(value).await.is_ok();
                    state.set(Some(ok));
                    crate::sleep_ms(1500).await;
                    state.set(None);
                });
            },
            match *state.read() {
                Some(true) => "copied ✓".to_string(),
                Some(false) => "copy failed".to_string(),
                None => label.clone(),
            }
        }
    }
}

/// Center-crop square, downscale, re-encode PNG, shrinking until it fits
/// the avatar slot cap (photos at 512px PNG can exceed it).
#[cfg(target_arch = "wasm32")]
async fn shrink_to_avatar(bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    use base64::Engine;
    use wasm_bindgen::JsCast;
    let b64 = &base64::engine::general_purpose::STANDARD;
    let document = web_sys::window()
        .and_then(|w| w.document())
        .ok_or("no document")?;
    let img: web_sys::HtmlImageElement = document
        .create_element("img")
        .map_err(|_| "create img")?
        .dyn_into()
        .map_err(|_| "img cast")?;
    // Browsers sniff the container from the bytes, so one generic-mime
    // decode attempt suffices: if it fails, it isn't an image.
    img.set_src(&format!("data:image/png;base64,{}", b64.encode(&bytes)));
    if wasm_bindgen_futures::JsFuture::from(img.decode()).await.is_err() {
        return Err("that file doesn't decode as an image".into());
    }
    let (w, h) = (img.natural_width(), img.natural_height());
    if w == 0 || h == 0 {
        return Err("empty image".into());
    }
    let side = w.min(h);
    // Descend from the schema's max dimension until the PNG fits the byte
    // cap (photos at 512² routinely exceed it); never below the schema min.
    use viso_core::resources::{MAX_AVATAR_DIM, MIN_AVATAR_DIM};
    for out in [MAX_AVATAR_DIM, 384, 256, 192, 128, 96, MIN_AVATAR_DIM] {
        let out = out.min(side.max(MIN_AVATAR_DIM));
        let canvas: web_sys::HtmlCanvasElement = document
            .create_element("canvas")
            .map_err(|_| "create canvas")?
            .dyn_into()
            .map_err(|_| "canvas cast")?;
        canvas.set_width(out);
        canvas.set_height(out);
        let ctx: web_sys::CanvasRenderingContext2d = canvas
            .get_context("2d")
            .ok()
            .flatten()
            .ok_or("no 2d context")?
            .dyn_into()
            .map_err(|_| "context cast")?;
        ctx.draw_image_with_html_image_element_and_sw_and_sh_and_dx_and_dy_and_dw_and_dh(
            &img,
            ((w - side) / 2) as f64,
            ((h - side) / 2) as f64,
            side as f64,
            side as f64,
            0.0,
            0.0,
            out as f64,
            out as f64,
        )
        .map_err(|_| "draw failed")?;
        let url = canvas.to_data_url_with_type("image/png").map_err(|_| "encode failed")?;
        let data = b64
            .decode(url.strip_prefix("data:image/png;base64,").ok_or("unexpected canvas output")?)
            .map_err(|e| format!("decode canvas output: {e}"))?;
        if data.len() <= MAX_AVATAR_BYTES {
            return Ok(data);
        }
    }
    Err("image too large even at 64×64 — try a simpler image".into())
}

#[cfg(not(target_arch = "wasm32"))]
async fn shrink_to_avatar(_bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    Err("image processing unavailable".into())
}

// ---- screens ----

pub fn App() -> Element {
    use_effect(|| {
        spawn(async {
            #[cfg(target_arch = "wasm32")]
            {
                if let Err(e) = api::connect().await {
                    *SYNC_STATUS.write() = SyncStatus::Error(e);
                    return;
                }
                while *SYNC_STATUS.read() == SyncStatus::Connecting {
                    crate::sleep_ms(100).await;
                }
                match api::register_delegate() {
                    r => match r.await {
                        Ok(()) => api::log("sent RegisterDelegate"),
                        Err(e) => api::log(&format!("delegate registration failed: {e}")),
                    },
                }
                use viso_core::delegate_api::{WhoiamDelegateRequest, KEY_META, KEY_SEED};
                for key in [KEY_SEED, KEY_META] {
                    if let Err(e) = api::kv_request(WhoiamDelegateRequest::Get { key: key.into() }).await {
                        api::log(&format!("{key} get failed: {e}"));
                    }
                }
                // Watchdog: a swallowed delegate error means the seed OR
                // meta answer never arrives — flip to an explanatory
                // screen, not an eternal spinner. (Both Gets go out
                // together; either can be the one the node swallows.)
                spawn(async {
                    crate::sleep_ms(KEY_STORE_TIMEOUT_MS).await;
                    if SEED_LOADED.peek().is_none() || !*META_LOADED.peek() {
                        api::log("seed/meta answer never arrived — key store unreachable");
                        *KEY_STORE_UNREACHABLE.write() = true;
                    }
                });
            }
        });
    });

    // Once the seed and meta are both in, pull every persona's contract.
    use_effect(move || {
        let ready = seed().is_some() && *META_LOADED.read();
        if ready {
            spawn(async {
                actions::fetch_all_identities().await;
            });
        }
    });

    // Unreachable wins whenever the boot answers are incomplete — a loaded
    // seed with swallowed meta must not spin forever on "Loading…".
    let boot_complete = seed().is_some() && *META_LOADED.read();
    let body = if *KEY_STORE_UNREACHABLE.read() && !boot_complete {
        rsx! { Unreachable {} }
    } else {
        match SEED_LOADED.read().clone() {
            None => rsx! { Loading { message: "Reaching your key store…" } },
            Some(None) => rsx! { Onboarding {} },
            Some(Some(_)) if !*META_LOADED.read() => {
                rsx! { Loading { message: "Loading your personas…" } }
            }
            Some(Some(_)) if CONNECT.read().is_some() => rsx! { ConnectView {} },
            Some(Some(_)) => match *VIEW.read() {
                View::Home => rsx! { Home {} },
                View::Identity(index) => rsx! { Detail { index } },
                View::Backup => rsx! { BackupView {} },
                View::Import => rsx! { ImportView {} },
            },
        }
    };

    rsx! {
        // Inlined: the site is served under /v1/contract/web/<id>/ with no
        // server-side routing, so linked asset paths 404 (freebird pattern).
        style { dangerous_inner_html: include_str!("../assets/main.css") }
        header { class: "top",
            button { class: "wordmark", onclick: move |_| *VIEW.write() = View::Home,
                span { class: "wordmark-icon", dangerous_inner_html: include_str!("../assets/viso-icon.svg") }
                span { class: "wordmark-text",
                    span { class: "vi", "vi" }
                    span { class: "so", "so" }
                }
            }
            StatusDot {}
        }
        main { {body} }
        footer { class: "foot",
            "your persona, everywhere · "
            button { onclick: move |_| *VIEW.write() = View::Backup, "backup" }
            " · "
            button { onclick: move |_| *VIEW.write() = View::Import, "import" }
            " · "
            a { href: "https://github.com/scobru/viso/blob/main/docs/dapp-integration.md", target: "_blank", rel: "noopener noreferrer", "docs" }
            " · "
            a { href: "https://github.com/scobru/viso", target: "_blank", rel: "noopener noreferrer", "source" }
        }
    }
}

#[component]
fn StatusDot() -> Element {
    let (class, title) = match &*SYNC_STATUS.read() {
        SyncStatus::Connecting => ("dot connecting", "connecting to your node".to_string()),
        SyncStatus::Connected => ("dot ok", "connected to your node".to_string()),
        SyncStatus::Error(e) => ("dot err", e.clone()),
    };
    rsx! { span { class: class, title: title } }
}

#[component]
fn Loading(message: String) -> Element {
    rsx! {
        section { class: "center",
            div { class: "spinner" }
            p { class: "muted", "{message}" }
        }
    }
}

#[component]
fn Unreachable() -> Element {
    rsx! {
        section { class: "center",
            div { class: "card narrow",
                h2 { "Key store unreachable" }
                p { "Your node didn't answer the request for your master seed. This usually means the delegate hit an error the node swallowed." }
                p { class: "muted", "Reloading the page usually fixes it. Your keys are safe — nothing is lost." }
                button { class: "primary",
                    onclick: move |_| {
                        #[cfg(target_arch = "wasm32")]
                        if let Some(w) = web_sys::window() { let _ = w.location().reload(); }
                    },
                    "Reload"
                }
            }
        }
    }
}

#[component]
fn Onboarding() -> Element {
    let mut restoring = use_signal(|| false);
    let mut backup_input = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(String::new);

    rsx! {
        section { class: "hero",
            h1 {
                "One persona. "
                span { class: "grad", "Every app." }
            }
            p { class: "sub",
                "Viso keeps your avatar, name, and bio in one place on Freenet. Apps that know you pull them from here — update once, it updates everywhere. No account, no server, no tracking. Just a key that's yours."
            }
            if !*restoring.read() {
                div { class: "hero-actions",
                    button { class: "primary big", disabled: *busy.read(),
                        onclick: move |_| {
                            busy.set(true);
                            error.set(String::new());
                            spawn(async move {
                                if let Err(e) = actions::create_seed().await {
                                    error.set(e);
                                }
                                busy.set(false);
                            });
                        },
                        if *busy.read() { "Creating your key…" } else { "Get started" }
                    }
                    button { class: "ghost", onclick: move |_| restoring.set(true),
                        "I have a backup"
                    }
                }
            } else {
                div { class: "card narrow left",
                    h3 { "Restore from backup" }
                    p { class: "muted", "Paste your 24-word recovery phrase or the 64-character hex seed." }
                    textarea {
                        rows: 3,
                        placeholder: "witch collapse practice feed shame open despair…",
                        value: "{backup_input}",
                        oninput: move |e| backup_input.set(e.value()),
                    }
                    div { class: "row",
                        button { class: "primary", disabled: *busy.read(),
                            onclick: move |_| {
                                busy.set(true);
                                error.set(String::new());
                                spawn(async move {
                                    if let Err(e) = actions::restore_seed(backup_input.read().clone()).await {
                                        error.set(e);
                                    }
                                    busy.set(false);
                                });
                            },
                            if *busy.read() { "Searching the network…" } else { "Restore" }
                        }
                        button { class: "ghost", onclick: move |_| restoring.set(false), "Back" }
                    }
                    if *busy.read() { p { class: "muted", "Probing your persona addresses — this takes about ten seconds." } }
                }
            }
            if !error.read().is_empty() { p { class: "error", "{error}" } }
        }
    }
}

#[component]
fn Home() -> Element {
    let mut new_label = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(String::new);
    let mut show_hidden = use_signal(|| false);
    let entries = META.read().identities.clone();
    let hidden_count = entries.iter().filter(|e| e.hidden).count();
    let visible: Vec<_> = entries
        .iter()
        .filter(|e| *show_hidden.read() || !e.hidden)
        .cloned()
        .collect();

    rsx! {
        section { class: "wrap",
            if entries.is_empty() {
                div { class: "card narrow center-text",
                    h2 { "Your key is ready" }
                    p { class: "muted", "Create your first persona — a public page other Freenet apps can read your avatar and profile from. You can make more than one; they're not linkable to each other." }
                }
            }
            if hidden_count > 0 {
                button {
                    class: "ghost small",
                    onclick: move |_| {
                        let next = !*show_hidden.read();
                        show_hidden.set(next);
                    },
                    if *show_hidden.read() { "Hide the {hidden_count} hidden persona(s) again" } else { "Show {hidden_count} hidden persona(s)" }
                }
            }
            div { class: "grid",
                for entry in visible {
                    IdentityCard { index: entry.index, label: entry.label.clone(), hidden: entry.hidden }
                }
                div { class: "card new-card",
                    h3 { "New persona" }
                    input {
                        placeholder: "label (only you see this)",
                        value: "{new_label}",
                        oninput: move |e| new_label.set(e.value()),
                    }
                    button { class: "primary", disabled: *busy.read(),
                        onclick: move |_| {
                            busy.set(true);
                            error.set(String::new());
                            spawn(async move {
                                let label = new_label.read().clone();
                                match actions::create_identity(label).await {
                                    Ok(index) => {
                                        new_label.set(String::new());
                                        *VIEW.write() = View::Identity(index);
                                    }
                                    Err(e) => error.set(e),
                                }
                                busy.set(false);
                            });
                        },
                        if *busy.read() { "Creating…" } else { "Create" }
                    }
                    if !error.read().is_empty() { p { class: "error", "{error}" } }
                }
            }
        }
    }
}

/// Bounce-through persona picker: an external site asked who the user is.
/// Approve signs a connect proof with the chosen persona's key and returns
/// to the callback (same tab for same-node apps, new tab otherwise);
/// refuse returns with `whoiam=denied`.
#[component]
fn ConnectView() -> Element {
    let Some(req) = CONNECT.read().clone() else {
        return rsx! {};
    };
    let entries = META.read().identities.clone();
    let mut sent = use_signal(|| None::<(String, bool)>);
    let mut error = use_signal(String::new);
    let origin = req.origin.clone();
    let return_path = req.return_path.clone();
    let same_node = req.same_node;
    let derived_scope = viso_core::connect::app_scope_for(&req.actual_return_base, same_node)
        .unwrap_or_else(|| req.actual_return_base.clone());
    let deny_req = req.clone();

    if let Some((msg, in_tab)) = sent.read().clone() {
        let hint = if in_tab { "Taking you back to the site…" } else { "You can close this tab now." };
        return rsx! {
            section { class: "wrap narrow-wrap",
                div { class: "card center-text",
                    h2 { "{msg}" }
                    p { class: "muted", "{hint}" }
                    button { class: "ghost", onclick: move |_| *CONNECT.write() = None, "back to Viso" }
                }
            }
        };
    }

    rsx! {
        section { class: "wrap narrow-wrap",
            div { class: "card",
                h2 { "Share a persona?" }
                p {
                    strong { "{origin}" }
                    " "
                    code { "{return_path}" }
                    " wants to know who you are."
                }
                if !same_node {
                    p { class: "muted",
                        "External site notice: this callback goes outside your Freenet node."
                    }
                }
                p { class: "muted",
                    if req.request_key {
                        "Sharing connects your persona and derives a sovereign encryption key scoped to "
                        code { "{derived_scope}" }
                        " from your Viso seed. Your workspace will sync across all your devices using this persona."
                    } else if viso_core::connect::is_wd1_delegation(&req.challenge) {
                        "Sharing delegates an on-chain app key for "
                        code { "{return_path}" }
                        " so this Freenet app can sign actions as this persona without asking again."
                    } else {
                        "Sharing sends a signed proof that you own the persona. The site learns its public key (and can read its public profile) — nothing else."
                    }
                }
            }
            if entries.is_empty() {
                div { class: "card center-text",
                    p { class: "muted", "You don't have any personas yet. Set one up first, then start over from the site." }
                    button { class: "ghost", onclick: move |_| *CONNECT.write() = None, "open Viso" }
                }
            }
            div { class: "grid",
                for entry in entries {
                    ConnectCard {
                        index: entry.index,
                        label: entry.label.clone(),
                        req: req.clone(),
                        on_done: move |result: Result<(String, bool), String>| match result {
                            Ok(msg) => sent.set(Some(msg)),
                            Err(e) => error.set(e),
                        },
                    }
                }
            }
            div { class: "row",
                button { class: "ghost",
                    onclick: move |_| {
                        match leave_to(&actions::connect_denied_url(&deny_req)) {
                            Ok(in_tab) => sent.set(Some(("Declined".into(), in_tab))),
                            Err(e) => error.set(e),
                        }
                    },
                    "Don't share"
                }
            }
            if !error.read().is_empty() { p { class: "error", "{error}" } }
        }
    }
}

#[component]
fn ConnectCard(
    index: u32,
    label: String,
    req: ConnectRequest,
    on_done: EventHandler<Result<(String, bool), String>>,
) -> Element {
    let Some(pk) = actions::identity_pubkey(index) else {
        return rsx! {};
    };
    let pkb = pk.to_bytes();
    let profile = published_profile(index);
    let avatar = published_avatar(index);
    let display = profile
        .as_ref()
        .map(|p| p.name.clone())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| label.clone());

    rsx! {
        button { class: "card id-card",
            onclick: move |_| {
                // Sign at click time so the timestamp is fresh; the click on
                // this card IS the consent.
                let time_ms = crate::keys::now_ms();
                let (url, signed) = match actions::connect_ok_url(index, &req, time_ms) {
                    Ok(v) => v,
                    Err(e) => return on_done.call(Err(e)),
                };
                // A same-node app replaces this page, so record the app key
                // first. A foreign one opens a popup, which needs the click.
                let opened = (!req.same_node).then(|| leave_to(&url));
                let (req, display) = (req.clone(), display.clone());
                spawn(async move {
                    let recorded = actions::record_app_grant(index, &req, &signed, time_ms).await;
                    let left = match opened {
                        Some(opened) => opened.and_then(|in_tab| recorded.map(|()| in_tab)),
                        None => recorded.and_then(|()| leave_to(&url)),
                    };
                    on_done.call(left.map(|in_tab| (format!("Shared as “{display}”"), in_tab)));
                });
            },
            div { class: "id-head",
                match avatar {
                    Some(bytes) => rsx! { img { class: "avatar", src: avatar_data_url(&bytes), alt: "" } },
                    None => rsx! { span { class: "avatar", style: identicon_style(&pkb) } },
                }
                div {
                    h3 { "{label}" }
                    code { class: "muted", "{short_key(&pkb)}" }
                }
            }
        }
    }
}

#[component]
fn BackupView() -> Element {
    rsx! {
        section { class: "wrap narrow-wrap",
            button { class: "ghost back", onclick: move |_| *VIEW.write() = View::Home, "← all personas" }
            BackupCard {}
        }
    }
}

#[component]
fn GithubIcon(#[props(default = 18)] size: u32) -> Element {
    rsx! {
        svg {
            view_box: "0 0 24 24",
            width: "{size}",
            height: "{size}",
            fill: "currentColor",
            path {
                d: "M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"
            }
        }
    }
}

#[component]
fn GoogleIcon(#[props(default = 18)] size: u32) -> Element {
    rsx! {
        svg {
            view_box: "0 0 24 24",
            width: "{size}",
            height: "{size}",
            fill: "currentColor",
            "aria-hidden": "true",
            path { d: "M21.35 11.1h-9.17v2.98h5.24c-.23 1.24-.92 2.29-1.97 2.99v2.48h3.18c1.86-1.71 2.93-4.23 2.93-7.21 0-.7-.06-1.38-.21-1.99z" }
            path { d: "M12.18 22c2.66 0 4.89-.88 6.52-2.38l-3.18-2.48c-.88.59-2 .94-3.34.94-2.57 0-4.74-1.73-5.52-4.06H3.38v2.56C5 19.79 8.33 22 12.18 22z" }
            path { d: "M6.66 14.02A5.95 5.95 0 0 1 6.35 12c0-.7.12-1.38.31-2.02V7.42H3.38A9.97 9.97 0 0 0 2.18 12c0 1.61.39 3.13 1.2 4.58l3.28-2.56z" }
            path { d: "M12.18 5.92c1.45 0 2.75.5 3.77 1.48l2.83-2.83C17.06 2.96 14.84 2 12.18 2 8.33 2 5 4.21 3.38 7.42l3.28 2.56c.78-2.33 2.95-4.06 5.52-4.06z" }
        }
    }
}

#[component]
fn PohProviderIcon(provider: &'static str, #[props(default = 18)] size: u32) -> Element {
    if provider == "google" {
        rsx! { GoogleIcon { size } }
    } else {
        rsx! { GithubIcon { size } }
    }
}

#[component]
fn BoltIcon(#[props(default = 12)] size: u32) -> Element {
    rsx! {
        svg {
            width: "{size}",
            height: "{size}",
            view_box: "0 0 24 24",
            fill: "currentColor",
            "aria-hidden": "true",
            path { d: "M13 2L4 14h6l-1 8 9-12h-6l1-8z" }
        }
    }
}

#[component]
fn AnteTierChip(bits: u32) -> Element {
    let Some(tier) = viso_ante::tier_for_bits(bits) else {
        return rsx! {};
    };
    let cls = format!("ante-chip ante-{}", tier.id);
    let title = format!("Verified ante PoW commitment ({bits} bits)");
    rsx! {
        span { class: "{cls}", title: "{title}",
            BoltIcon { size: 11 }
            "{tier.label} · {bits}b"
        }
    }
}

#[component]
fn IdentityCard(index: u32, label: String, #[props(default = false)] hidden: bool) -> Element {
    let Some(pk) = actions::identity_pubkey(index) else {
        return rsx! {};
    };
    let pkb = pk.to_bytes();
    let profile = published_profile(index);
    let avatar = published_avatar(index);
    let display = profile
        .as_ref()
        .map(|p| p.name.clone())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| label.clone());
    let bio = profile.map(|p| p.bio).unwrap_or_default();
    let is_destroyed = actions::is_persona_destroyed(index);
    let github_verified = !is_destroyed && actions::persona_poh(index, "github", None).is_some();
    let google_verified = !is_destroyed && actions::persona_poh(index, "google", None).is_some();
    let ante_bits = if is_destroyed { None } else { actions::persona_level(index) };
    let card_cls = if hidden { "card id-card dimmed" } else { "card id-card" };

    rsx! {
        button { class: "{card_cls}", onclick: move |_| *VIEW.write() = View::Identity(index),
            div { class: "id-head",
                match avatar {
                    Some(bytes) => rsx! { img { class: "avatar", src: avatar_data_url(&bytes), alt: "" } },
                    None => rsx! { span { class: "avatar", style: identicon_style(&pkb) } },
                }
                div {
                    div { class: "id-title-row",
                        h3 { "{display}" }
                        if hidden {
                            span { class: "destroyed-chip", title: "Hidden from the grid on this device", "Hidden" }
                        }
                        if is_destroyed {
                            span { class: "destroyed-chip", title: "Permanently destroyed on Freenet", "Destroyed" }
                        } else {
                            if github_verified {
                                span { class: "poh-chip", title: "Anonymous GitHub PoH verified",
                                    GithubIcon { size: 12 }
                                    "Verified"
                                }
                            }
                            if google_verified {
                                span { class: "poh-chip", title: "Anonymous Google PoH verified",
                                    GoogleIcon { size: 12 }
                                    "Google"
                                }
                            }
                            if let Some(b) = ante_bits {
                                AnteTierChip { bits: b }
                            }
                        }
                    }
                    code { class: "muted", "{short_key(&pkb)}" }
                }
            }
            if !bio.is_empty() { p { class: "bio", "{bio}" } }
        }
    }
}

#[component]
fn BackupCard() -> Element {
    // The host page's CSP (frame-src 'self') blocks blob:/data: downloads
    // from this sandboxed iframe, so a file download is impossible here —
    // reveal the backup text and let the user copy/save it themselves.
    let mut error = use_signal(String::new);
    let mut revealed = use_signal(|| None::<String>);
    rsx! {
        div { class: "card backup",
            div {
                h3 { "Back up your master seed" }
                p { class: "muted",
                    "One backup covers every persona — even ones you create later. Anyone holding it controls them all, so store it somewhere safe."
                }
            }
            match revealed.read().clone() {
                None => rsx! {
                    div { class: "row",
                        button { class: "primary",
                            onclick: move |_| {
                                match actions::backup_text() {
                                    Ok(t) => revealed.set(Some(t)),
                                    Err(e) => error.set(e),
                                }
                            },
                            "Show backup"
                        }
                    }
                },
                Some(text) => rsx! {
                    textarea { class: "backup-text", readonly: true, rows: 10, value: "{text}" }
                    div { class: "row",
                        CopyButton { text: text.clone(), label: "copy".to_string() }
                        button { class: "ghost", onclick: move |_| revealed.set(None), "hide" }
                    }
                },
            }
            if !error.read().is_empty() { p { class: "error", "{error}" } }
        }
    }
}

#[component]
fn ImportView() -> Element {
    let mut confirm_fresh = use_signal(|| false);
    let mut fresh_busy = use_signal(|| false);
    let mut fresh_err = use_signal(String::new);

    rsx! {
        section { class: "wrap narrow-wrap",
            button { class: "ghost back", onclick: move |_| *VIEW.write() = View::Home, "← all personas" }
            ImportCard {}
            div { class: "card",
                h3 { "Start fresh with a new seed" }
                p { class: "muted",
                    "Generate a brand-new master seed on this node and clear the current persona list. Export your backup first if you ever want these personas back."
                }
                div { class: "row",
                    if *confirm_fresh.read() {
                        button {
                            class: "primary",
                            disabled: *fresh_busy.read(),
                            onclick: move |_| {
                                fresh_busy.set(true);
                                fresh_err.set(String::new());
                                spawn(async move {
                                    match actions::create_seed().await {
                                        Ok(()) => {
                                            *IDENTITY_STATES.write() = Default::default();
                                            *POH_PENDING.write() = Default::default();
                                            *POH_STAGED.write() = Default::default();
                                            *VIEW.write() = View::Home;
                                        }
                                        Err(e) => fresh_err.set(e),
                                    }
                                    confirm_fresh.set(false);
                                    fresh_busy.set(false);
                                });
                            },
                            if *fresh_busy.read() { "Generating…" } else { "Confirm new seed" }
                        }
                        button {
                            class: "ghost",
                            disabled: *fresh_busy.read(),
                            onclick: move |_| confirm_fresh.set(false),
                            "Cancel"
                        }
                    } else {
                        button {
                            class: "ghost",
                            disabled: *fresh_busy.read(),
                            onclick: move |_| confirm_fresh.set(true),
                            "Create new master seed"
                        }
                    }
                }
                if !fresh_err.read().is_empty() { p { class: "error", "{fresh_err}" } }
            }
        }
    }
}

#[component]
fn ImportCard() -> Element {
    let mut backup_input = use_signal(String::new);
    let mut attach_zero = use_signal(|| true);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(String::new);
    let mut success = use_signal(String::new);

    let mut readd_idx_input = use_signal(|| "0".to_string());
    let mut readd_busy = use_signal(|| false);
    let mut readd_error = use_signal(String::new);
    let mut readd_success = use_signal(String::new);

    rsx! {
        div { class: "card",
            div {
                h3 { "Import identity from backup" }
                p { class: "muted",
                    "Paste your 24-word recovery phrase or 64-character hex seed to restore your master seed and discover your personas on Freenet."
                }
            }
            if seed().is_some() {
                p { class: "muted", style: "color: var(--accent-b);",
                    "Note: importing a new seed will replace the current key store on this node. Make sure your current personas are backed up."
                }
            }
            textarea {
                rows: 3,
                placeholder: "witch collapse practice feed shame open despair… or 64-character hex seed",
                value: "{backup_input}",
                oninput: move |e| backup_input.set(e.value()),
            }
            label { style: "display: flex; align-items: center; gap: 8px; cursor: pointer; color: var(--text);",
                input {
                    r#type: "checkbox",
                    style: "width: auto; margin: 0; cursor: pointer;",
                    checked: *attach_zero.read(),
                    onchange: move |e| attach_zero.set(e.value().parse().unwrap_or(true)),
                }
                span { "Ensure persona 0 is attached if not found on the network" }
            }
            div { class: "row",
                button {
                    class: "primary",
                    disabled: *busy.read() || backup_input.read().trim().is_empty(),
                    onclick: move |_| {
                        busy.set(true);
                        error.set(String::new());
                        success.set(String::new());
                        let input = backup_input.read().clone();
                        let ensure_zero = *attach_zero.read();
                        spawn(async move {
                            match actions::restore_seed_opts(input, ensure_zero).await {
                                Ok(()) => {
                                    success.set("Identity imported successfully!".into());
                                    crate::sleep_ms(800).await;
                                    *VIEW.write() = View::Home;
                                }
                                Err(e) => error.set(e),
                            }
                            busy.set(false);
                        });
                    },
                    if *busy.read() { "Searching the network…" } else { "Import" }
                }
            }
            if *busy.read() {
                p { class: "muted", "Probing your persona addresses — this takes about ten seconds." }
            }
            if !error.read().is_empty() { p { class: "error", "{error}" } }
            if !success.read().is_empty() { p { class: "ok", "{success}" } }

            hr { style: "border: none; border-top: 1px solid var(--card-border); margin: 12px 0;" }

            div {
                h4 { style: "margin: 0; font-family: var(--serif); font-size: 17px; font-weight: 600;", "Or attach persona by index" }
                p { class: "muted",
                    "If you already have your master seed and a persona (such as persona 0) was missed by the network probe, you can re-attach it directly."
                }
            }
            div { class: "row", style: "align-items: center; gap: 10px;",
                input {
                    r#type: "number",
                    style: "max-width: 120px;",
                    min: "0",
                    value: "{readd_idx_input}",
                    oninput: move |e| readd_idx_input.set(e.value()),
                }
                button {
                    class: "ghost",
                    disabled: *readd_busy.read() || seed().is_none(),
                    onclick: move |_| {
                        readd_busy.set(true);
                        readd_error.set(String::new());
                        readd_success.set(String::new());
                        let val = readd_idx_input.read().clone();
                        spawn(async move {
                            match val.parse::<u32>() {
                                Ok(idx) => match actions::readd_index(idx).await {
                                    Ok(()) => {
                                        readd_success.set(format!("Persona {idx} attached successfully!"));
                                    }
                                    Err(e) => readd_error.set(e),
                                },
                                Err(_) => readd_error.set("Please enter a valid index number".into()),
                            }
                            readd_busy.set(false);
                        });
                    },
                    if *readd_busy.read() { "Attaching…" } else { "Attach persona" }
                }
            }
            if !readd_error.read().is_empty() { p { class: "error", "{readd_error}" } }
            if !readd_success.read().is_empty() { p { class: "ok", "{readd_success}" } }
        }
    }
}

#[component]
fn PersonaRenameRow(index: u32, entry_label: String, destroyed: bool) -> Element {
    let mut renaming = use_signal(|| false);
    let mut new_label = use_signal(String::new);
    let mut rename_err = use_signal(String::new);

    rsx! {
        if *renaming.read() {
            div { class: "row",
                input {
                    value: "{new_label}",
                    placeholder: "persona name (only on this device)",
                    oninput: move |e| new_label.set(e.value()),
                }
                button {
                    class: "primary",
                    disabled: new_label.read().trim().is_empty(),
                    onclick: move |_| {
                        rename_err.set(String::new());
                        spawn(async move {
                            match actions::rename_identity(index, new_label.read().clone()).await {
                                Ok(()) => renaming.set(false),
                                Err(e) => rename_err.set(e),
                            }
                        });
                    },
                    "save"
                }
                button { class: "ghost", onclick: move |_| renaming.set(false), "cancel" }
            }
            if destroyed {
                p { class: "muted small",
                    "Note: destroyed personas are not saved on Freenet; this name is stored locally on your device only."
                }
            }
        } else {
            div { class: "id-title-row",
                h2 { "{entry_label}" }
                if destroyed {
                    span { class: "destroyed-chip", "Destroyed on Freenet" }
                }
                button {
                    class: "ghost",
                    onclick: {
                        let current = entry_label.clone();
                        move |_| {
                            new_label.set(current.clone());
                            renaming.set(true);
                        }
                    },
                    "rename"
                }
            }
        }
        if !rename_err.read().is_empty() { p { class: "error", "{rename_err}" } }
    }
}

#[component]
fn Detail(index: u32) -> Element {
    let Some(pk) = actions::identity_pubkey(index) else {
        return rsx! { Loading { message: "Deriving key…" } };
    };
    let pkb = pk.to_bytes();
    let entry_label = META
        .read()
        .identities
        .iter()
        .find(|e| e.index == index)
        .map(|e| e.label.clone())
        .unwrap_or_default();

    // Has the state ARRIVED (vs requested/pending)? "No profile yet" and
    // "state not here yet" must not be conflated: seeding the edit form from
    // a pending state would let Publish LWW-overwrite the real profile.
    let arrived = with_published(index, |_| Some(())).is_some();
    let profile = published_profile(index);
    let avatar = published_avatar(index);

    let mut name = use_signal(String::new);
    let mut bio = use_signal(String::new);
    let mut form_seeded = use_signal(|| false);
    // Seed the form only once the state has ARRIVED: seeding blank while
    // the fetch is pending would let Publish LWW-erase the live profile.
    if arrived && !*form_seeded.read() {
        if let Some(p) = &profile {
            name.set(p.name.clone());
            bio.set(p.bio.clone());
        }
        form_seeded.set(true);
    }

    let mut editing = use_signal(|| false);
    let mut save_busy = use_signal(|| false);
    let mut save_msg = use_signal(String::new);
    let mut save_err = use_signal(String::new);
    let mut pic_busy = use_signal(|| false);
    let mut pic_err = use_signal(String::new);
    let mut confirm = use_signal(String::new);
    let mut destroy_busy = use_signal(|| false);
    let mut destroy_err = use_signal(String::new);
    let mut hide_busy = use_signal(|| false);
    let mut hide_err = use_signal(String::new);
    // After every hook (Dioxus hook order must not vary between renders):
    // wait for the contract state before showing editable surfaces.
    if !arrived {
        return rsx! {
            section { class: "wrap narrow-wrap",
                button { class: "ghost back", onclick: move |_| *VIEW.write() = View::Home, "← all personas" }
                Loading { message: "Fetching this persona from the network…" }
            }
        };
    }

    let addr = full_key(&pkb);
    let contract_id = crate::keys::identity_key(&pk).id().to_string();

    if actions::is_persona_destroyed(index) {
        let replace_label = entry_label.clone();
        return rsx! {
            section { class: "wrap narrow-wrap",
                button { class: "ghost back", onclick: move |_| *VIEW.write() = View::Home, "← all personas" }
                div { class: "card",
                    PersonaRenameRow { index, entry_label: entry_label.clone(), destroyed: true }
                    p { class: "muted",
                        "This persona's Viso contract on Freenet carries a permanent destruction marker, so its public profile slots and GitHub PoH badge can no longer be published or updated on Viso. Renaming it above changes only the local label on this device — destroyed personas are not saved on Freenet."
                    }
                    p { class: "muted small",
                        "Your Ed25519 signing key itself is NOT lost. Keep this persona on your device to continue signing in to external apps (such as Radica) via \"Sign in with Viso\", or export your private key below. Do NOT click \"Remove from this device\" or \"Restore as new persona\" if you want to keep using this key."
                    }
                    {
                        let is_hidden = actions::is_persona_hidden(index);
                        rsx! {
                            button {
                                class: "ghost small",
                                disabled: *hide_busy.read(),
                                title: "Only affects this device — the persona stays destroyed on Freenet either way.",
                                onclick: move |_| {
                                    hide_busy.set(true);
                                    hide_err.set(String::new());
                                    spawn(async move {
                                        if let Err(e) = actions::set_persona_hidden(index, !is_hidden).await {
                                            hide_err.set(e);
                                        }
                                        hide_busy.set(false);
                                    });
                                },
                                if is_hidden { "Unhide from the persona list" } else { "Hide from the persona list" }
                            }
                        }
                    }
                    if !hide_err.read().is_empty() { p { class: "error", "{hide_err}" } }
                    div { class: "row",
                        button {
                            class: "primary",
                            disabled: *destroy_busy.read(),
                            onclick: move |_| {
                                destroy_busy.set(true);
                                destroy_err.set(String::new());
                                let lbl = replace_label.clone();
                                spawn(async move {
                                    match actions::replace_destroyed_persona(index, lbl).await {
                                        Ok(new_idx) => *VIEW.write() = View::Identity(new_idx),
                                        Err(e) => destroy_err.set(e),
                                    }
                                    destroy_busy.set(false);
                                });
                            },
                            if *destroy_busy.read() { "Creating…" } else { "Restore as new persona" }
                        }
                        button {
                            class: "ghost",
                            disabled: *destroy_busy.read(),
                            onclick: move |_| {
                                destroy_busy.set(true);
                                destroy_err.set(String::new());
                                spawn(async move {
                                    match actions::forget_destroyed_persona(index).await {
                                        Ok(()) => *VIEW.write() = View::Home,
                                        Err(e) => destroy_err.set(e),
                                    }
                                    destroy_busy.set(false);
                                });
                            },
                            "Remove from this device"
                        }
                    }
                    if !destroy_err.read().is_empty() { p { class: "error", "{destroy_err}" } }
                }

                PersonaKeyCards { index, addr, contract_id }
                PersonaDelegationCard { index }
            }
        };
    }

    // Encode once per render (it was cloned + re-encoded per use below).
    let avatar_src = avatar.as_deref().map(avatar_data_url);

    let pub_name = profile.as_ref().map(|p| p.name.clone()).unwrap_or_default();
    let pub_bio = profile.as_ref().map(|p| p.bio.clone()).unwrap_or_default();
    // save_profile trims before publishing, so compare trimmed.
    let dirty = name.read().trim() != pub_name || bio.read().trim() != pub_bio;
    let show_name = if pub_name.is_empty() { "—".to_string() } else { pub_name.clone() };
    let show_bio = if pub_bio.is_empty() { "—".to_string() } else { pub_bio.clone() };

    rsx! {
        section { class: "wrap narrow-wrap",
            button { class: "ghost back", onclick: move |_| *VIEW.write() = View::Home, "← all personas" }

            div { class: "card",
                div { class: "id-head lg",
                    match avatar_src {
                        Some(src) => rsx! { img { class: "avatar lg", src: src, alt: "" } },
                        None => rsx! { span { class: "avatar lg", style: identicon_style(&pkb) } },
                    }
                    div { class: "id-title",
                        PersonaRenameRow { index, entry_label: entry_label.clone(), destroyed: false }
                        div { class: "id-title-row",
                            code { class: "muted small", "{short_key(&pkb)}" }
                            if let Some(b) = actions::persona_level(index) {
                                AnteTierChip { bits: b }
                            }
                        }
                        {
                            let is_hidden = actions::is_persona_hidden(index);
                            rsx! {
                                button {
                                    class: "ghost small",
                                    disabled: *hide_busy.read(),
                                    title: "Only affects this device — the persona stays on Freenet either way.",
                                    onclick: move |_| {
                                        hide_busy.set(true);
                                        hide_err.set(String::new());
                                        spawn(async move {
                                            if let Err(e) = actions::set_persona_hidden(index, !is_hidden).await {
                                                hide_err.set(e);
                                            }
                                            hide_busy.set(false);
                                        });
                                    },
                                    if is_hidden { "Unhide from the persona list" } else { "Hide from the persona list" }
                                }
                            }
                        }
                        if !hide_err.read().is_empty() { p { class: "error", "{hide_err}" } }
                    }
                }
                p { class: "muted", "Profile picture — auto-cropped square, published as PNG:" }
                div { class: "row",
                    // Hidden input; the label below is the visible control.
                    input {
                        id: "avatar-file",
                        r#type: "file",
                        style: "display:none",
                        accept: "image/png,image/jpeg,image/webp,image/gif",
                        disabled: *pic_busy.read(),
                        onchange: move |e| {
                            let Some(file) = e.files().into_iter().next() else { return };
                            pic_err.set(String::new());
                            pic_busy.set(true);
                            spawn(async move {
                                let result = async {
                                    let bytes = file.read_bytes().await.map_err(|e| format!("read failed: {e}"))?;
                                    let png = shrink_to_avatar(bytes.to_vec()).await?;
                                    actions::publish_avatar(index, png).await
                                }
                                .await;
                                if let Err(e) = result { pic_err.set(e); }
                                pic_busy.set(false);
                            });
                        },
                    }
                    label { class: "ghost", r#for: "avatar-file",
                        if avatar.is_some() { "change" } else { "choose file" }
                    }
                    if avatar.is_some() {
                        button { class: "ghost", disabled: *pic_busy.read(),
                            onclick: move |_| {
                                pic_busy.set(true);
                                spawn(async move {
                                    if let Err(e) = actions::remove_avatar(index).await { pic_err.set(e); }
                                    pic_busy.set(false);
                                });
                            },
                            "remove"
                        }
                    }
                }
                if *pic_busy.read() { p { class: "muted", "Publishing picture…" } }
                if !pic_err.read().is_empty() { p { class: "error", "{pic_err}" } }
            }

            div { class: "card",
                h3 { "Public profile" }
                if *editing.read() {
                    label { "Name" }
                    input {
                        value: "{name}",
                        maxlength: "{MAX_NAME_CHARS}",
                        placeholder: "shown in apps",
                        oninput: move |e| name.set(e.value()),
                    }
                    label { "Bio" }
                    textarea {
                        rows: 3,
                        value: "{bio}",
                        maxlength: "{MAX_BIO_CHARS}",
                        placeholder: "a line about you ({MAX_BIO_CHARS} chars max)",
                        oninput: move |e| bio.set(e.value()),
                    }
                    div { class: "row",
                        if dirty {
                            button { class: "primary", disabled: *save_busy.read(),
                                onclick: move |_| {
                                    save_busy.set(true);
                                    save_err.set(String::new());
                                    save_msg.set(String::new());
                                    spawn(async move {
                                        match actions::save_profile(index, name.read().clone(), bio.read().clone()).await {
                                            Ok(()) => {
                                                editing.set(false);
                                                save_msg.set("published ✓".into());
                                                spawn(async move { crate::sleep_ms(2500).await; save_msg.set(String::new()); });
                                            }
                                            Err(e) => save_err.set(e),
                                        }
                                        save_busy.set(false);
                                    });
                                },
                                if *save_busy.read() { "Publishing…" } else { "Publish" }
                            }
                        }
                        button { class: "ghost", disabled: *save_busy.read(),
                            onclick: move |_| {
                                name.set(pub_name.clone());
                                bio.set(pub_bio.clone());
                                editing.set(false);
                            },
                            "cancel"
                        }
                    }
                } else {
                    label { "Name" }
                    p { "{show_name}" }
                    label { "Bio" }
                    p { "{show_bio}" }
                    div { class: "row",
                        button { class: "ghost", onclick: move |_| editing.set(true), "change" }
                        if !save_msg.read().is_empty() { span { class: "ok", "{save_msg}" } }
                    }
                }
                if !save_err.read().is_empty() { p { class: "error", "{save_err}" } }
            }

            PersonaFields { index }
            PersonaLevel { index }
            PersonaGhostkey { index }
            PersonaPohCard { index, provider: "github" }
            PersonaPohCard { index, provider: "google" }

            PersonaKeyCards { index, addr, contract_id }
            PersonaDelegationCard { index }
            PersonaAppKeysCard { index }

            details { class: "card danger",
                summary { h3 { "Danger zone" } }
                p { class: "muted",
                    "Destroying publishes a signed, permanent “this persona is gone” marker, then forgets the key material. Apps that check will stop showing you. This cannot be undone."
                }
                label { "Type the label (“{entry_label}”) to confirm" }
                input {
                    value: "{confirm}",
                    placeholder: "{entry_label}",
                    oninput: move |e| confirm.set(e.value()),
                }
                button { class: "destructive",
                    disabled: *destroy_busy.read() || confirm.read().trim() != entry_label,
                    onclick: move |_| {
                        destroy_busy.set(true);
                        destroy_err.set(String::new());
                        spawn(async move {
                            if let Err(e) = actions::destroy_identity(index).await {
                                destroy_err.set(e);
                            }
                            destroy_busy.set(false);
                        });
                    },
                    if *destroy_busy.read() { "Destroying…" } else { "Destroy this persona forever" }
                }
                if !destroy_err.read().is_empty() { p { class: "error", "{destroy_err}" } }
            }
        }
    }
}

/// Custom profile fields. Rendered only once the persona's state has arrived
/// (see `Detail`), so the draft never starts from a pending, empty list.
#[component]
fn PersonaFields(index: u32) -> Element {
    let published = published_fields(index);
    let mut draft = use_signal(|| None::<Vec<FieldV1>>);
    let mut busy = use_signal(|| false);
    let mut msg = use_signal(String::new);
    let mut err = use_signal(String::new);

    let editing = draft.read().clone();
    rsx! {
        div { class: "card",
            h3 { "Custom fields" }
            p { class: "muted", "Anything else you want apps to show: a website, pronouns, a contact. Public, like the rest of your profile." }
            if let Some(rows) = editing {
                for (i, f) in rows.iter().enumerate() {
                    div { class: "field-row", key: "{i}",
                        input {
                            value: "{f.name}",
                            maxlength: "{MAX_FIELD_NAME_CHARS}",
                            placeholder: "name",
                            aria_label: "Field {i + 1} name",
                            disabled: *busy.read(),
                            oninput: move |e| if let Some(d) = draft.write().as_mut() { d[i].name = e.value() },
                        }
                        input {
                            value: "{f.value}",
                            maxlength: "{MAX_FIELD_VALUE_CHARS}",
                            placeholder: "value",
                            aria_label: "Field {i + 1} value",
                            disabled: *busy.read(),
                            oninput: move |e| if let Some(d) = draft.write().as_mut() { d[i].value = e.value() },
                        }
                        button { class: "ghost", disabled: *busy.read(),
                            aria_label: "Remove field {i + 1}",
                            onclick: move |_| if let Some(d) = draft.write().as_mut() { d.remove(i); },
                            "remove"
                        }
                    }
                }
                div { class: "row",
                    if rows.len() < MAX_FIELDS {
                        button { class: "ghost", disabled: *busy.read(),
                            onclick: move |_| if let Some(d) = draft.write().as_mut() { d.push(FieldV1::default()) },
                            "add field"
                        }
                    }
                    if trimmed_fields(&rows) != published {
                        button { class: "primary", disabled: *busy.read(),
                            onclick: move |_| {
                                busy.set(true);
                                err.set(String::new());
                                msg.set(String::new());
                                let fields = trimmed_fields(&rows);
                                spawn(async move {
                                    match actions::save_fields(index, fields).await {
                                        Ok(()) => {
                                            draft.set(None);
                                            msg.set("published ✓".into());
                                            spawn(async move { crate::sleep_ms(2500).await; msg.set(String::new()); });
                                        }
                                        Err(e) => err.set(e),
                                    }
                                    busy.set(false);
                                });
                            },
                            if *busy.read() { "Publishing…" } else { "Publish" }
                        }
                    }
                    button { class: "ghost", disabled: *busy.read(),
                        onclick: move |_| {
                            draft.set(None);
                            err.set(String::new());
                        },
                        "cancel"
                    }
                }
            } else {
                for f in published.iter() {
                    label { "{f.name}" }
                    p { class: "field-value", if f.value.is_empty() { "—" } else { "{f.value}" } }
                }
                div { class: "row",
                    button { class: "ghost",
                        onclick: {
                            let start = if published.is_empty() { vec![FieldV1::default()] } else { published.clone() };
                            move |_| draft.set(Some(start.clone()))
                        },
                        if published.is_empty() { "add a field" } else { "edit fields" }
                    }
                    if !msg.read().is_empty() { span { class: "ok", "{msg}" } }
                }
            }
            if !err.read().is_empty() { p { class: "error", "{err}" } }
        }
    }
}

/// What a draft publishes: trimmed, without the rows left entirely blank.
fn trimmed_fields(rows: &[FieldV1]) -> Vec<FieldV1> {
    rows.iter()
        .map(|f| FieldV1 { name: f.name.trim().into(), value: f.value.trim().into() })
        .filter(|f| !(f.name.is_empty() && f.value.is_empty()))
        .collect()
}

/// Public key, contract ID, and optional private key reveal/export cards for a persona.
#[component]
fn PersonaKeyCards(index: u32, addr: String, contract_id: String) -> Element {
    let mut sk_revealed = use_signal(|| None::<(String, String)>);
    let mut sk_err = use_signal(String::new);

    rsx! {
        div { class: "card",
            h3 { "Share with apps" }
            p { class: "muted", "Apps fetch this persona with your public key (they derive the contract from it):" }
            label { "Public key" }
            div { class: "keyrow",
                code { "{addr}" }
                CopyButton { text: addr.clone(), label: "copy".to_string() }
            }
            label { "Contract" }
            div { class: "keyrow",
                code { "{contract_id}" }
                CopyButton { text: contract_id.clone(), label: "copy".to_string() }
            }
        }

        details { class: "card",
            summary { h3 { "Export private key" } }
            p { class: "muted",
                "The raw Ed25519 secret key for this persona. Use this if you need to import this persona manually into an external app or tool without using Viso."
            }
            p { class: "muted small",
                "Anyone holding this key can sign on behalf of this persona. Keep it safe and never share it publicly."
            }
            match sk_revealed.read().clone() {
                None => rsx! {
                    div { class: "row",
                        button { class: "ghost",
                            onclick: move |_| {
                                sk_err.set(String::new());
                                match actions::persona_secret_bytes(index) {
                                    Ok(bytes) => {
                                        let hex_key = data_encoding::HEXLOWER.encode(&bytes);
                                        let bs58_key = bs58::encode(&bytes).into_string();
                                        sk_revealed.set(Some((hex_key, bs58_key)));
                                    }
                                    Err(e) => sk_err.set(e),
                                }
                            },
                            "Reveal private key"
                        }
                    }
                },
                Some((hex_key, bs58_key)) => rsx! {
                    label { "Private key (hex - 64 characters)" }
                    div { class: "keyrow",
                        code { "{hex_key}" }
                        CopyButton { text: hex_key.clone(), label: "copy hex".to_string() }
                    }
                    label { "Private key (base58)" }
                    div { class: "keyrow",
                        code { "{bs58_key}" }
                        CopyButton { text: bs58_key.clone(), label: "copy base58".to_string() }
                    }
                    div { class: "row",
                        button { class: "ghost", onclick: move |_| sk_revealed.set(None), "hide" }
                    }
                },
            }
            if !sk_err.read().is_empty() { p { class: "error", "{sk_err}" } }
        }
    }
}

/// App keys authorized through the connect flow, each revocable.
#[component]
fn PersonaAppKeysCard(index: u32) -> Element {
    let mut pasted = use_signal(String::new);
    let mut confirming = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);
    let mut err = use_signal(String::new);

    let revoked = with_published(index, |s| Some(viso_core::app_keys::revoked_app_keys(s))).unwrap_or_default();
    // (key, app, revoked): this device's sign-ins, newest first, then keys
    // revoked elsewhere or by pasting.
    let mut rows: Vec<(String, String, bool)> = META
        .read()
        .app_grants
        .iter()
        .rev()
        .filter(|g| g.index == index)
        .map(|g| (g.key.clone(), g.app.clone(), revoked.get(&g.key).is_some_and(|r| g.time_ms <= r.time_ms)))
        .collect();
    for key in revoked.keys() {
        if !rows.iter().any(|(k, _, _)| k == key) {
            rows.push((key.clone(), "not signed in from this device".into(), true));
        }
    }

    let mut revoke = move |key: String| {
        busy.set(true);
        err.set(String::new());
        spawn(async move {
            match actions::revoke_app_key(index, &key).await {
                Ok(()) => {
                    confirming.set(None);
                    pasted.set(String::new());
                }
                Err(e) => err.set(e),
            }
            busy.set(false);
        });
    };

    rsx! {
        details { class: "card",
            summary { h3 { "Authorized apps" } }
            p { class: "muted",
                "Some apps get a key that signs as this persona after you sign in. Revoking publishes a signed, public notice that the key is no longer yours. Signing in to the app again authorizes it again."
            }
            p { class: "muted small",
                "Only apps that check revocations obey it. Those apps may also drop what you already posted with that key."
            }
            if rows.is_empty() {
                p { class: "muted small", "No app keys recorded on this device yet." }
            }
            for (key, app, is_revoked) in rows {
                div { key: "{key}",
                    label { "{app}" }
                    div { class: "keyrow",
                        code { "{key}" }
                        if is_revoked {
                            span { class: "muted", "revoked" }
                        } else if confirming.read().as_ref() == Some(&key) {
                            button { class: "destructive", disabled: *busy.read(),
                                onclick: {
                                    let key = key.clone();
                                    move |_| revoke(key.clone())
                                },
                                if *busy.read() { "Revoking…" } else { "Confirm revoke" }
                            }
                            button { class: "ghost", disabled: *busy.read(), onclick: move |_| confirming.set(None), "cancel" }
                        } else {
                            button { class: "ghost", disabled: *busy.read(),
                                onclick: {
                                    let key = key.clone();
                                    move |_| confirming.set(Some(key.clone()))
                                },
                                "revoke"
                            }
                        }
                    }
                }
            }
            label { r#for: "revoke-key-{index}", "Revoke a key authorized on another device (hex)" }
            input {
                id: "revoke-key-{index}",
                value: "{pasted}",
                placeholder: "64 hex characters",
                oninput: move |e| pasted.set(e.value()),
            }
            div { class: "row",
                button { class: "destructive",
                    disabled: *busy.read() || pasted.read().trim().is_empty(),
                    onclick: move |_| revoke(pasted.read().clone()),
                    if *busy.read() { "Revoking…" } else { "Revoke this key" }
                }
            }
            if !err.read().is_empty() { p { class: "error", "{err}" } }
        }
    }
}

/// Dual-signed persona handoff certificate generator (`from` -> an active `to` persona).
#[component]
fn PersonaDelegationCard(index: u32) -> Element {
    let mut selected_target = use_signal(|| None::<u32>);
    let mut scope = use_signal(|| "*".to_string());
    let mut proof_json = use_signal(String::new);
    let mut err = use_signal(String::new);

    let targets: Vec<(u32, String, String)> = META
        .read()
        .identities
        .iter()
        .filter(|e| e.index != index && !actions::is_persona_destroyed(e.index))
        .filter_map(|e| {
            let pk = actions::identity_pubkey(e.index)?;
            Some((e.index, e.label.clone(), short_key(&pk.to_bytes())))
        })
        .collect();

    let active_target = selected_target
        .read()
        .filter(|t| targets.iter().any(|(idx, _, _)| idx == t))
        .or_else(|| targets.first().map(|(idx, _, _)| *idx));

    rsx! {
        details { class: "card", open: actions::is_persona_destroyed(index),
            summary { h3 { "Delegate to another persona" } }
            p { class: "muted",
                "Generate a dual-signed handoff certificate authorizing another active (non-destroyed) persona on this device to represent this key in supporting apps (such as Radica) — useful for recovering PoH/profile via a live persona or rotating keys."
            }
            if targets.is_empty() {
                p { class: "muted small",
                    "No other active (non-destroyed) personas exist on this device yet. Create or import another persona first, then come back here to sign a delegation certificate."
                }
            } else {
                label { "Target active persona" }
                select {
                    value: "{active_target.unwrap_or(0)}",
                    onchange: move |e| {
                        if let Ok(parsed) = e.value().parse::<u32>() {
                            selected_target.set(Some(parsed));
                            proof_json.set(String::new());
                            err.set(String::new());
                        }
                    },
                    for (idx, lbl, short) in targets.iter() {
                        option {
                            key: "{idx}",
                            value: "{idx}",
                            selected: Some(*idx) == active_target,
                            "{lbl} ({short})"
                        }
                    }
                }
                label { "Scope (optional)" }
                input {
                    value: "{scope}",
                    placeholder: "* for all apps, or e.g. radica",
                    oninput: move |e| {
                        scope.set(e.value());
                        err.set(String::new());
                    },
                }
                div { class: "row",
                    button {
                        class: "primary",
                        onclick: move |_| {
                            err.set(String::new());
                            proof_json.set(String::new());
                            let Some(target_idx) = active_target else {
                                err.set("Select a target active persona".to_string());
                                return;
                            };
                            match actions::sign_delegation_proof(
                                index,
                                target_idx,
                                &scope.read(),
                                crate::keys::now_ms(),
                            )
                            .and_then(|p| p.to_json())
                            {
                                Ok(json) => proof_json.set(json),
                                Err(e) => err.set(e),
                            }
                        },
                        "Sign delegation certificate"
                    }
                    if !proof_json.read().is_empty() {
                        button {
                            class: "ghost",
                            onclick: move |_| proof_json.set(String::new()),
                            "clear"
                        }
                    }
                }
                if !proof_json.read().is_empty() {
                    label { "Signed delegation certificate (JSON)" }
                    div { class: "keyrow",
                        code { "{proof_json}" }
                        CopyButton { text: proof_json.read().clone(), label: "copy JSON".to_string() }
                    }
                    p { class: "muted small",
                        "Signed by both keys locally. Paste this certificate into a supporting app to bind this key to your active persona."
                    }
                }
            }
            if !err.read().is_empty() { p { class: "error", "{err}" } }
        }
    }
}

/// Proof-of-commitment level (ante): grind CPU for this persona so apps
/// can tell it apart from a zero-cost throwaway. Not proof of uniqueness.
#[component]
fn PersonaLevel(index: u32) -> Element {
    let mut target = use_signal(|| 20u32);
    let mut busy = use_signal(|| false);
    let mut tried = use_signal(|| 0u64);
    let mut cancel = use_signal(|| false);
    let mut publishing = use_signal(|| false);
    let mut msg = use_signal(String::new);
    let mut err = use_signal(String::new);

    // Memoized: verifying the proof is a signature check, and this card
    // re-renders 5x/s while grinding (progress ticks).
    let level = use_memo(use_reactive!(|index| actions::persona_level(index)))();
    let t = *target.read();
    let expected = 1u64 << t;
    let pct = (*tried.read() as f64 / expected as f64 * 100.0).min(99.0) as u32;

    rsx! {
        div { class: "card",
            h3 { "Persona level" }
            p { class: "muted",
                "Spend a moment of CPU on this persona so apps can tell it from a free throwaway. It shows the persona cost something — not that it is unique or human."
            }
            label { "Current" }
            div { class: "id-title-row",
                match level {
                    Some(b) => rsx! {
                        strong { "{b} bits" }
                        AnteTierChip { bits: b }
                    },
                    None => rsx! { span { class: "muted", "none yet" } },
                }
            }
            label { "Target" }
            div { class: "row",
                for b in [16u32, 20, 24] {
                    button {
                        class: if t == b { "primary" } else { "ghost" },
                        disabled: *busy.read() || level.is_some_and(|l| l >= b),
                        onclick: move |_| target.set(b),
                        "{b} bits"
                    }
                }
            }
            p { class: "muted small", "≈ {expected} hashes on average; each +1 bit doubles the cost. Keep this tab in front: browsers slow down background tabs." }
            div { class: "row",
                if *publishing.read() {
                    span { "found ✓ — publishing…" }
                } else if *busy.read() {
                    span { "grinding… {pct}%" }
                    button { class: "ghost", onclick: move |_| cancel.set(true), "cancel" }
                } else {
                    button { class: "primary",
                        disabled: level.is_some_and(|l| l >= t),
                        onclick: move |_| {
                            busy.set(true);
                            cancel.set(false);
                            tried.set(0);
                            err.set(String::new());
                            msg.set(String::new());
                            spawn(async move {
                                let r = actions::raise_level(
                                    index,
                                    t,
                                    move |n| tried.set(n),
                                    move || *cancel.peek(),
                                    move || publishing.set(true),
                                ).await;
                                publishing.set(false);
                                match r {
                                    Ok(b) => msg.set(format!("published {b} bits ✓")),
                                    Err(e) => err.set(e),
                                }
                                busy.set(false);
                            });
                        },
                        "Raise level"
                    }
                    if !msg.read().is_empty() { span { class: "ok", "{msg}" } }
                }
            }
            if !err.read().is_empty() { p { class: "error", "{err}" } }
        }
    }
}


/// Optional Freenet ghostkey badge. Reveals donation tier/date to anyone who
/// fetches this persona, so it is opt-in and removable.
#[component]
fn PersonaGhostkey(index: u32) -> Element {
    let mut input = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut err = use_signal(String::new);
    let badge = use_memo(use_reactive!(|index| actions::persona_ghostkey(index)))();
    let payload = actions::identity_pubkey(index)
        .map(|pk| data_encoding::HEXLOWER.encode(&viso_core::ghostkey::binding_payload(&pk.to_bytes())))
        .unwrap_or_default();

    rsx! {
        div { class: "card",
            h3 { "Freenet ghostkey" }
            p { class: "muted",
                "Prove this persona belongs to a Freenet donor without saying who. Publishing reveals your donation tier and date to anyone who fetches this persona."
            }
            match badge.clone() {
                Some(b) => rsx! {
                    p { strong { "{b.fingerprint}" } " · " span { class: "muted", "{b.info}" } }
                    button { class: "ghost", disabled: *busy.read(),
                        onclick: move |_| {
                            busy.set(true);
                            err.set(String::new());
                            spawn(async move {
                                if let Err(e) = actions::remove_ghostkey(index).await { err.set(e); }
                                busy.set(false);
                            });
                        },
                        "Remove badge"
                    }
                },
                None => rsx! {
                    button { class: "primary", disabled: *busy.read(),
                        onclick: move |_| {
                            busy.set(true);
                            err.set(String::new());
                            spawn(async move {
                                if let Err(e) = actions::request_ghostkey_badge(index).await { err.set(e); }
                                busy.set(false);
                            });
                        },
                        "Sign with my ghostkey"
                    }
                    p { class: "muted small",
                        "Or by hand: 1. Have your ghostkey sign this hex payload (ghostkeys delegate SignMessage). 2. Paste the base64 of the signed bundle."
                    }
                    code { class: "small", "{payload}" }
                    textarea { value: "{input}", oninput: move |e| input.set(e.value()), placeholder: "signed bundle (base64)" }
                    button { class: "primary", disabled: *busy.read() || input.read().trim().is_empty(),
                        onclick: move |_| {
                            busy.set(true);
                            err.set(String::new());
                            let v = input.read().clone();
                            spawn(async move {
                                match actions::attach_ghostkey(index, v).await {
                                    Ok(()) => input.set(String::new()),
                                    Err(e) => err.set(e),
                                }
                                busy.set(false);
                            });
                        },
                        "Attach badge"
                    }
                },
            }
            if !err.read().is_empty() { p { class: "error", "{err}" } }
        }
    }
}

/// Optional anonymous Proof-of-Personhood badge (`poh:github` or `poh:google`).
#[component]
fn PersonaPohCard(index: u32, provider: &'static str) -> Element {
    use base64::Engine;
    let is_google = provider == "google";
    let provider_name = if is_google { "Google" } else { "GitHub" };
    let default_kid = if is_google { "google:verified:2026" } else { "github:age1y:2026" };
    let blurb = if is_google {
        "Prove this persona is backed by a verified Google account via Blind RSA without revealing your Google identity or linking your Viso key."
    } else {
        "Prove this persona is backed by a real GitHub account (>= 1 year old) via Blind RSA without revealing your GitHub handle or linking your Viso key."
    };

    let mut gatekeeper_url = use_signal(|| {
        option_env!("VISO_GATEKEEPER_URL")
            .unwrap_or("https://viso-poh.scobrudot.dev")
            .to_string()
    });
    let mut custom_key_id = use_signal(move || default_kid.to_string());
    let mut custom_spki_b64 = use_signal(String::new);
    let mut selected_pinned = use_signal(move || {
        viso_core::poh::POH_ISSUERS
            .iter()
            .find(|i| i.provider == provider)
            .map(|i| i.key_id.to_string())
            .unwrap_or_default()
    });
    let mut auth_url = use_signal(String::new);
    let mut token_input = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut err = use_signal(String::new);
    let mut confirm_reset = use_signal(|| false);
    let mut confirm_discard_staged = use_signal(|| false);

    use_effect(use_reactive!(|index| {
        spawn(async move {
            actions::load_poh_pending(index).await;
        });
    }));

    let custom_spki_bytes = base64::engine::general_purpose::STANDARD
        .decode(custom_spki_b64.read().trim())
        .ok();
    let custom_ref = custom_spki_bytes
        .as_deref()
        .map(|b| (custom_key_id.read().clone(), b));

    let badge = {
        let custom_pair = custom_ref.as_ref().map(|(k, b)| (k.as_str(), *b));
        actions::persona_poh(index, provider, custom_pair)
    };
    let prov_key = (index, provider.to_string());
    let has_pending = POH_PENDING.read().contains_key(&prov_key);
    let has_staged = POH_STAGED.read().contains_key(&prov_key);
    let has_backup = POH_BACKUP.read().contains_key(&prov_key);
    let pinned_for_provider: Vec<_> = viso_core::poh::POH_ISSUERS
        .iter()
        .filter(|i| i.provider == provider)
        .copied()
        .collect();

    let is_verified = badge.is_some();
    let icon_cls = if is_google { "poh-icon poh-icon-google" } else { "poh-icon" };
    let btn_cls = if is_google { "google-btn" } else { "github-btn" };

    rsx! {
        div { class: "card",
            div { class: "poh-head",
                div { class: "poh-head-left",
                    span { class: "{icon_cls}", PohProviderIcon { provider, size: 22 } }
                    div { class: "poh-title",
                        h3 { "Anonymous {provider_name} PoH" }
                        span { class: "muted small", "Blind RSA · zero-linkability" }
                    }
                }
                if is_verified {
                    span { class: "poh-pill poh-pill-ok", "✓ Verified" }
                } else {
                    span { class: "poh-pill", "Not linked" }
                }
            }
            p { class: "muted", "{blurb}" }
            match badge {
                Some((b, is_pinned)) => rsx! {
                    div { class: "poh-verified",
                        span { class: "poh-verified-icon", PohProviderIcon { provider, size: 20 } }
                        div { class: "poh-verified-body",
                            strong { "{provider_name} Account Verified" }
                            div { class: "poh-meta",
                                span { class: "poh-tag", "provider: " code { "{b.provider}" } }
                                span { class: "poh-tag", "tier: " code { "{b.tier}" } }
                                span { class: "poh-tag", "epoch: " code { "{b.epoch}" } }
                                if !is_pinned {
                                    span { class: "muted small", "(custom issuer)" }
                                }
                            }
                        }
                    }
                    button { class: "ghost", disabled: *busy.read(),
                        onclick: move |_| {
                            busy.set(true);
                            err.set(String::new());
                            spawn(async move {
                                if let Err(e) = actions::remove_poh(index, provider).await { err.set(e); }
                                busy.set(false);
                            });
                        },
                        "Remove badge"
                    }
                },
                None if has_staged => rsx! {
                    div { class: "poh-step",
                        div { class: "poh-step-head",
                            span { class: "poh-step-num", "✓" }
                            span { "Verified badge ready to publish" }
                            span { class: "ok small", "saved locally" }
                        }
                        p { class: "muted small",
                            "Your {provider_name} attestation is already unblinded, verified, and saved in your key store. Retry publishing it to Freenet — no new {provider_name} login needed."
                        }
                        div { class: "row",
                            button {
                                class: "primary",
                                disabled: *busy.read(),
                                onclick: move |_| {
                                    busy.set(true);
                                    err.set(String::new());
                                    spawn(async move {
                                        match actions::retry_publish_poh(index, provider).await {
                                            Ok(()) => {
                                                token_input.set(String::new());
                                                auth_url.set(String::new());
                                                confirm_discard_staged.set(false);
                                            }
                                            Err(e) => err.set(e),
                                        }
                                        busy.set(false);
                                    });
                                },
                                "Publish badge to Freenet"
                            }
                            if *confirm_discard_staged.read() {
                                button {
                                    class: "ghost small",
                                    disabled: *busy.read(),
                                    onclick: move |_| {
                                        busy.set(true);
                                        err.set(String::new());
                                        spawn(async move {
                                            if let Err(e) = actions::discard_poh_staged(index, provider).await {
                                                err.set(e);
                                            }
                                            confirm_discard_staged.set(false);
                                            busy.set(false);
                                        });
                                    },
                                    "Confirm discard"
                                }
                                button {
                                    class: "ghost small",
                                    disabled: *busy.read(),
                                    onclick: move |_| confirm_discard_staged.set(false),
                                    "Cancel"
                                }
                            } else {
                                button {
                                    class: "ghost small",
                                    disabled: *busy.read(),
                                    onclick: move |_| confirm_discard_staged.set(true),
                                    "Discard"
                                }
                            }
                        }
                    }
                },
                None => rsx! {
                    if has_backup {
                        div { class: "poh-step",
                            div { class: "poh-step-head",
                                span { class: "poh-step-num", "↺" }
                                span { "Saved {provider_name} badge found on this device" }
                                span { class: "ok small", "ready to restore" }
                            }
                            p { class: "muted small",
                                "You previously verified a {provider_name} badge for this persona. Re-publish it directly to Freenet without logging in to {provider_name} again."
                            }
                            div { class: "row",
                                button {
                                    class: "primary",
                                    disabled: *busy.read(),
                                    onclick: move |_| {
                                        busy.set(true);
                                        err.set(String::new());
                                        spawn(async move {
                                            if let Err(e) = actions::restore_poh_backup(index, provider).await {
                                                err.set(e);
                                            }
                                            busy.set(false);
                                        });
                                    },
                                    "Re-publish saved badge"
                                }
                            }
                        }
                    }
                    if !pinned_for_provider.is_empty() {
                        label { "Tier / Epoch" }
                        div { class: "row",
                            for iss in pinned_for_provider.iter() {
                                {
                                    let kid = iss.key_id.to_string();
                                    let active = *selected_pinned.read() == kid;
                                    rsx! {
                                        button {
                                            class: if active { "primary" } else { "ghost" },
                                            disabled: *busy.read(),
                                            onclick: move |_| selected_pinned.set(kid.clone()),
                                            "{iss.tier} ({iss.epoch})"
                                        }
                                    }
                                }
                            }
                        }
                    }

                    details { class: "poh-settings",
                        summary { class: "muted small", "Gatekeeper & issuer key settings" }
                        label { "Gatekeeper URL" }
                        input {
                            value: "{gatekeeper_url}",
                            oninput: move |e| gatekeeper_url.set(e.value()),
                            placeholder: "https://poh.example.org"
                        }
                        if pinned_for_provider.is_empty() {
                            p { class: "muted small",
                                "No production {provider_name} issuers pinned in this build yet. Paste your Gatekeeper's key_id and SPKI (base64 from /keys) to use or test:"
                            }
                            label { "Issuer key_id" }
                            input {
                                value: "{custom_key_id}",
                                oninput: move |e| custom_key_id.set(e.value()),
                                placeholder: "{default_kid}"
                            }
                            label { "Issuer SPKI (base64)" }
                            textarea {
                                value: "{custom_spki_b64}",
                                oninput: move |e| custom_spki_b64.set(e.value()),
                                placeholder: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A..."
                            }
                        }
                    }

                    div { class: "poh-step",
                        div { class: "poh-step-head",
                            span { class: "poh-step-num", "1" }
                            span { "Authorize with {provider_name}" }
                            if has_pending {
                                span { class: "ok small", "✓ blinding secret saved" }
                            }
                        }
                        if has_pending {
                            p { class: "muted small",
                                "A blinding secret is already saved for this persona. Paste your VISO-POH-V1 token in Step 2 — resetting overwrites this secret and invalidates any token from the previous {provider_name} tab."
                            }
                            div { class: "row",
                                if *confirm_reset.read() {
                                    button {
                                        class: "ghost small",
                                        disabled: *busy.read(),
                                        onclick: move |_| {
                                            busy.set(true);
                                            err.set(String::new());
                                            spawn(async move {
                                                if let Err(e) = actions::clear_poh_pending(index, provider).await {
                                                    err.set(e);
                                                } else {
                                                    auth_url.set(String::new());
                                                }
                                                confirm_reset.set(false);
                                                busy.set(false);
                                            });
                                        },
                                        "Confirm reset secret"
                                    }
                                    button {
                                        class: "ghost small",
                                        disabled: *busy.read(),
                                        onclick: move |_| confirm_reset.set(false),
                                        "Cancel"
                                    }
                                } else {
                                    button {
                                        class: "ghost small",
                                        disabled: *busy.read(),
                                        onclick: move |_| confirm_reset.set(true),
                                        "Start over (new request)"
                                    }
                                }
                            }
                        } else {
                            div { class: "row",
                                button { class: "{btn_cls}", disabled: *busy.read(),
                                    onclick: move |_| {
                                        busy.set(true);
                                        err.set(String::new());
                                        let gk = gatekeeper_url.read().clone();
                                        let sel = selected_pinned.read().clone();
                                        let ck = custom_key_id.read().clone();
                                        let cb = custom_spki_b64.read().clone();
                                        spawn(async move {
                                            let resolved = if let Some(pinned) = viso_core::poh::find_issuer(viso_core::poh::POH_ISSUERS, &sel) {
                                                Ok((pinned.key_id.to_string(), pinned.spki_der.to_vec()))
                                            } else if cb.trim().is_empty() {
                                                Err("configure or paste a valid issuer SPKI (base64) in settings".to_string())
                                            } else {
                                                base64::engine::general_purpose::STANDARD
                                                    .decode(cb.trim())
                                                    .map(|der| (ck, der))
                                                    .map_err(|_| "configure or paste a valid issuer SPKI (base64) in settings".to_string())
                                            };
                                            match resolved {
                                                Ok((kid, spki)) => {
                                                    match actions::start_poh(index, provider, &gk, &kid, &spki).await {
                                                        Ok(url) => {
                                                            auth_url.set(url.clone());
                                                            confirm_reset.set(false);
                                                            #[cfg(target_arch = "wasm32")]
                                                            if let Some(win) = web_sys::window() {
                                                                let _ = win.open_with_url_and_target_and_features(&url, "_blank", "noopener,noreferrer");
                                                            }
                                                        }
                                                        Err(e) => err.set(e),
                                                    }
                                                }
                                                Err(e) => err.set(e),
                                            }
                                            busy.set(false);
                                        });
                                    },
                                    PohProviderIcon { provider, size: 18 }
                                    "Connect with {provider_name}"
                                }
                            }
                        }
                        if !auth_url.read().is_empty() {
                            p { class: "muted small",
                                "If the popup did not open, open this link in a new tab: "
                                a { href: "{auth_url}", target: "_blank", rel: "noopener noreferrer", "Authorize with {provider_name}" }
                            }
                        }
                    }

                    div { class: "poh-step",
                        div { class: "poh-step-head",
                            span { class: "poh-step-num", "2" }
                            span { "Paste token & attach badge" }
                        }
                        textarea {
                            value: "{token_input}",
                            oninput: move |e| token_input.set(e.value()),
                            placeholder: "Paste VISO-POH-V1:... token here"
                        }
                        button {
                            class: "primary",
                            disabled: *busy.read() || token_input.read().trim().is_empty(),
                            onclick: move |_| {
                                busy.set(true);
                                err.set(String::new());
                                let tok = token_input.read().clone();
                                let ck = custom_key_id.read().clone();
                                let cb = custom_spki_b64.read().clone();
                                spawn(async move {
                                    let custom_der = base64::engine::general_purpose::STANDARD
                                        .decode(cb.trim())
                                        .ok();
                                    let custom_pair = custom_der.as_deref().map(|b| (ck.as_str(), b));
                                    match actions::attach_poh(index, provider, tok, custom_pair).await {
                                        Ok(()) => {
                                            token_input.set(String::new());
                                            auth_url.set(String::new());
                                        }
                                        Err(e) => err.set(e),
                                    }
                                    busy.set(false);
                                });
                            },
                            "Attach anonymous badge"
                        }
                    }
                },
            }
            if !err.read().is_empty() { p { class: "error", "{err}" } }
        }
    }
}
