//! Browser-only pieces: location, navigation out of the Freenet sandbox, and
//! the node WebSocket fetch.

use std::pin::pin;

use ed25519_dalek::VerifyingKey;
use freenet_stdlib::client_api::{
    ClientRequest, ContractRequest, ContractResponse, HostResponse, WebApi,
};
use futures::channel::{mpsc, oneshot};
use futures::future::{select, Either};
use futures::StreamExt;
use viso_client::{classify_node_error, FetchError, Identity};

const FETCH_TIMEOUT_MS: u32 = 30_000;

pub fn now_ms() -> u64 {
    js_sys::Date::now() as u64
}

/// This page's origin + pathname: what connect proofs to it are bound to.
/// `location.origin` is "null" inside the shell's opaque-origin sandbox
/// iframe, so it is derived from the full URL.
pub fn own_base() -> Option<String> {
    let url = web_sys::Url::new(&web_sys::window()?.location().href().ok()?).ok()?;
    Some(format!("{}{}", url.origin(), url.pathname()))
}

/// The node's client API on whatever host served this page.
pub fn websocket_url() -> String {
    let location = web_sys::window().expect("window").location();
    let proto = if location.protocol().unwrap_or_default() == "https:" { "wss" } else { "ws" };
    let host = location.host().unwrap_or_else(|_| "127.0.0.1:7509".into());
    format!("{proto}://{host}/v1/contract/command?encodingProtocol=native")
}

pub async fn sleep_ms(ms: u32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        web_sys::window()
            .expect("window")
            .set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms as i32)
            .expect("set_timeout");
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

/// Leave the app for `url`, staying in this tab when possible. The sandbox
/// has no allow-top-navigation, but the shell's `navigate` postMessage
/// bridge top-navigates on our behalf; it only accepts same-node
/// contract-app URLs, so anything else goes out via a popup (which escapes
/// the sandbox).
pub fn leave_to(url: &str) -> Result<(), String> {
    let win = web_sys::window().ok_or("no window")?;
    // location.origin is "null" in the opaque-origin sandbox; take our real
    // origin from href instead.
    let href = win.location().href().map_err(|_| "no href")?;
    let own = web_sys::Url::new(&href).map_err(|_| "bad href")?;
    let target = web_sys::Url::new_with_base(url, &href).map_err(|_| "bad URL")?;
    if !matches!(target.protocol().as_str(), "http:" | "https:") {
        return Err("refusing non-http(s) URL".into());
    }
    if target.origin() != own.origin()
        || !viso_core::connect::is_contract_web_path(&target.pathname())
    {
        return match win.open_with_url_and_target_and_features(url, "_blank", "noopener,noreferrer") {
            Ok(_) => Ok(()),
            Err(_) => Err("couldn't open Viso — popup blocker?".into()),
        };
    }
    if own.search_params().get("__sandbox").is_none() {
        // Not wrapped by the shell (dev serve): navigate directly.
        return win.location().assign(url).map_err(|_| "navigation failed".into());
    }
    // shortcut: assumes the node's shell has the navigate bridge (current
    // freenet-core); an older shell silently drops the message.
    let parent = win.parent().ok().flatten().ok_or("sandboxed but no parent frame")?;
    let msg = js_sys::Object::new();
    for (k, v) in [
        ("__freenet_shell__", wasm_bindgen::JsValue::TRUE),
        ("type", "navigate".into()),
        ("href", url.into()),
    ] {
        js_sys::Reflect::set(&msg, &k.into(), &v).map_err(|_| "message build failed")?;
    }
    parent.post_message(&msg, &own.origin()).map_err(|_| "shell bridge unreachable")?;
    Ok(())
}

/// GET the persona's identity contract and verify it. `ws_url`: node client
/// API, default [`websocket_url`]. Inside the Freenet sandbox the shell's
/// WebSocket shim carries the connection.
pub async fn fetch_identity(pk: &VerifyingKey, ws_url: Option<&str>) -> Result<Identity, FetchError> {
    let url = ws_url.map_or_else(websocket_url, str::to_owned);
    let ws = web_sys::WebSocket::new(&url)
        .map_err(|e| FetchError::Transport(format!("open {url}: {e:?}")))?;
    let (tx, mut rx) = mpsc::unbounded::<Result<HostResponse, FetchError>>();
    let tx_err = tx.clone();
    let (open_tx, open_rx) = oneshot::channel::<()>();
    let mut open_tx = Some(open_tx);
    let mut api = WebApi::start(
        ws,
        move |r| {
            let _ = tx.unbounded_send(r.map_err(|e| classify_node_error(&e)));
        },
        move |e| {
            let _ = tx_err.unbounded_send(Err(FetchError::Transport(format!("connection error: {e}"))));
        },
        move || {
            if let Some(t) = open_tx.take() {
                let _ = t.send(());
            }
        },
    );

    let key = viso_client::contract_key(pk);
    let work = async {
        // An error before open (refused, bad URL) arrives on rx instead.
        if let Either::Right((msg, _)) = select(open_rx, rx.next()).await {
            return Err(match msg {
                Some(Err(e)) => e,
                _ => FetchError::Transport("connection closed before open".into()),
            });
        }
        api.send(ClientRequest::ContractOp(ContractRequest::Get {
            key: *key.id(),
            return_contract_code: false,
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|e| FetchError::Transport(e.to_string()))?;
        while let Some(msg) = rx.next().await {
            match msg {
                Ok(HostResponse::ContractResponse(ContractResponse::GetResponse {
                    key: got,
                    state,
                    ..
                })) if got.id() == key.id() => {
                    return viso_client::verify_state(pk, state.as_ref(), now_ms());
                }
                Ok(_) => {}
                Err(e) => return Err(e),
            }
        }
        Err(FetchError::Transport("connection closed".into()))
    };
    let out = match select(pin!(work), pin!(sleep_ms(FETCH_TIMEOUT_MS))).await {
        Either::Left((r, _)) => r,
        Either::Right(_) => Err(FetchError::Timeout),
    };
    api.disconnect("done");
    out
}
