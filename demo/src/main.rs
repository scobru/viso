//! Demo Freenet app for the Viso connect flow: the "external site" side.
//!
//! Landing: generate a one-time challenge and bounce to Viso. Callback:
//! verify the connect proof (signature over our own origin+path, the
//! challenge, and a fresh timestamp), then fetch the identity contract from
//! the node and show the persona's profile — name, bio, avatar — verifying
//! every slot signature on the way in. All of it is `viso-js`, the toolkit
//! other dApps use.
#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use dioxus::prelude::*;
use viso_js::Identity;

/// What this page is doing, decided once at boot from the URL params.
#[derive(Clone, PartialEq, Debug)]
enum Mode {
    Landing,
    Denied,
    /// Proof verified; profile fetch in progress or done.
    Verified { pk: [u8; 32] },
    Failed(String),
}

static MODE: GlobalSignal<Option<Mode>> = Signal::global(|| None);
/// The proven persona's verified identity. None = fetch pending.
static PROFILE: GlobalSignal<Option<Identity>> = Signal::global(|| None);
static FETCH_ERROR: GlobalSignal<Option<String>> = Signal::global(|| None);

// ---- boot: parse + verify the callback ----

#[cfg(target_arch = "wasm32")]
fn own_params() -> Option<web_sys::UrlSearchParams> {
    let href = web_sys::window()?.location().href().ok()?;
    Some(web_sys::Url::new(&href).ok()?.search_params())
}

#[cfg(target_arch = "wasm32")]
fn decide_mode() -> Mode {
    let (Some(base), Some(params)) = (viso_js::own_base(), own_params()) else {
        return Mode::Landing;
    };
    // No expected challenge: this demo has nowhere to keep one across the
    // bounce (see the note in VerifiedView). A real app must pass it.
    match viso_js::verify_callback(|k| params.get(k), &[&base], None, viso_js::now_ms()) {
        Ok(None) => Mode::Landing,
        Ok(Some(viso_js::Callback::Denied)) => Mode::Denied,
        Ok(Some(viso_js::Callback::Verified(pk))) => Mode::Verified { pk: pk.to_bytes() },
        Err(why) => Mode::Failed(why),
    }
}

#[cfg(target_arch = "wasm32")]
async fn fetch_profile(pk_bytes: [u8; 32]) {
    let result = match ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes) {
        Ok(pk) => viso_js::fetch_identity(&pk, None).await.map_err(|e| e.to_string()),
        Err(_) => Err("bad key".into()),
    };
    match result {
        Ok(id) => *PROFILE.write() = Some(id),
        Err(e) => *FETCH_ERROR.write() = Some(e),
    }
}

// ---- landing-side actions ----

#[cfg(target_arch = "wasm32")]
fn start_connect(whoiam_url: &str) -> Result<(), String> {
    let base = viso_js::own_base().ok_or("no window")?;
    let url = viso_js::connect_url(whoiam_url, &base, &viso_js::new_challenge(), None)?;
    viso_js::leave_to(&url)
}

// ---- views ----

fn short_key(pk: &[u8; 32]) -> String {
    let full = bs58::encode(pk).into_string();
    format!("{}…", full.chars().take(10).collect::<String>())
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

fn avatar_data_url(bytes: &[u8]) -> String {
    use base64::Engine;
    format!(
        "data:{};base64,{}",
        sniff_mime(bytes),
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

fn App() -> Element {
    use_effect(|| {
        #[cfg(target_arch = "wasm32")]
        {
            let mode = decide_mode();
            if let Mode::Verified { pk } = mode.clone() {
                spawn(async move {
                    fetch_profile(pk).await;
                });
            }
            *MODE.write() = Some(mode);
        }
    });

    let mode = MODE.read().clone();
    // Terminal views (verified/denied/failed) offer a way back to the start
    // without leaving the tab; state-only, the callback params stay in the
    // URL and are simply ignored until a reload.
    let show_home = !matches!(mode, None | Some(Mode::Landing));
    let body = match mode {
        None => rsx! { p { class: "muted", "…" } },
        Some(Mode::Landing) => rsx! { Landing {} },
        Some(Mode::Denied) => rsx! {
            div { class: "card center-text",
                h2 { "Declined" }
                p { "You chose not to share a persona. That's all this site ever learns." }
            }
        },
        Some(Mode::Failed(why)) => rsx! {
            div { class: "card center-text",
                h2 { class: "error", "✘ Not verified" }
                p { "{why}" }
            }
        },
        Some(Mode::Verified { pk }) => rsx! { VerifiedView { pk } },
    };

    rsx! {
        style { dangerous_inner_html: include_str!("../../ui/assets/main.css") }
        header { class: "top",
            span { class: "wordmark", "Viso connect " span { class: "iam", "demo" } }
        }
        main {
            section { class: "wrap narrow-wrap",
                if show_home {
                    button { class: "ghost back",
                        onclick: move |_| {
                            *PROFILE.write() = None;
                            *FETCH_ERROR.write() = None;
                            *MODE.write() = Some(Mode::Landing);
                        },
                        "← home"
                    }
                }
                {body}
            }
        }
        footer { class: "foot", "a pretend app that trusts Viso personas" }
    }
}

/// Prefill for the whoiam URL: an explicit ?whoiam_url=… link param wins, then
/// a contract id baked in at build time (WHOIAM_SITE_CONTRACT — publish-demo.sh
/// derives it from the publisher's own key store), joined to our own origin
/// so it follows whatever host/port the node is reached through.
#[cfg(target_arch = "wasm32")]
fn default_whoiam_url() -> String {
    // NOT "whoiam" — that's the callback status param (ok/denied), and this
    // runs on callback URLs too after a reset to the landing view.
    if let Some(params) = own_params() {
        if let Some(u) = params.get("whoiam_url") {
            let trimmed = u.trim();
            if let Ok(parsed) = web_sys::Url::new(trimmed) {
                if matches!(parsed.protocol().as_str(), "http:" | "https:") {
                    return trimmed.to_string();
                }
            }
        }
    }
    if let (Some(id), Some(href)) = (
        option_env!("WHOIAM_SITE_CONTRACT"),
        web_sys::window().and_then(|w| w.location().href().ok()),
    ) {
        if let Ok(url) = web_sys::Url::new(&href) {
            return format!("{}/v1/contract/web/{id}/", url.origin());
        }
    }
    String::new()
}

#[component]
fn Landing() -> Element {
    let mut whoiam_url = use_signal(|| {
        #[cfg(target_arch = "wasm32")]
        {
            return default_whoiam_url();
        }
        #[allow(unreachable_code)]
        String::new()
    });
    let mut error = use_signal(String::new);
    // A build with the whoiam contract baked in (publish-demo.sh) needs no
    // input — the demo just knows. The field only appears as a fallback.
    let known = !whoiam_url.read().is_empty();

    rsx! {
        div { class: "card",
            h2 { "Link a Viso persona" }
            p { class: "muted",
                "This pretend app has no accounts of its own. Prove you own a Viso persona and it will greet you by name — profile fetched straight from the persona's contract, every signature checked."
            }
            if !known {
                label { r#for: "whoiam-url", "Your Viso URL" }
                input {
                    id: "whoiam-url",
                    placeholder: "http://127.0.0.1:7509/v1/contract/web/…/",
                    value: "{whoiam_url}",
                    oninput: move |e| whoiam_url.set(e.value()),
                }
            }
            div { class: "row",
                button { class: "primary",
                    onclick: move |_| {
                        error.set(String::new());
                        #[cfg(target_arch = "wasm32")]
                        if let Err(e) = start_connect(&whoiam_url.read()) {
                            error.set(e);
                        }
                    },
                    "Connect a persona"
                }
            }
            p { class: "muted",
                "You'll be taken to Viso; approving there brings you back here with the proof."
            }
            if !error.read().is_empty() { p { class: "error", "{error}" } }
        }
    }
}

#[component]
fn VerifiedView(pk: [u8; 32]) -> Element {
    let identity = PROFILE.read().clone();
    let fetch_error = FETCH_ERROR.read().clone();
    let full_key = bs58::encode(&pk).into_string();

    let profile = identity.as_ref().and_then(|i| i.profile.clone());
    let avatar = identity.as_ref().and_then(|i| i.avatar.clone());
    // Proof-of-commitment level: verified for THIS key and purpose; a real
    // app compares it to its own min_bits policy before accepting writes.
    let ante_bits = identity.as_ref().and_then(|i| i.ante_bits);
    let name = profile.as_ref().map(|p| p.name.clone()).unwrap_or_default();
    let bio = profile.as_ref().map(|p| p.bio.clone()).unwrap_or_default();
    let display = if name.is_empty() { short_key(&pk) } else { name.clone() };

    rsx! {
        div { class: "card",
            h2 { class: "ok", "✔ Persona verified" }
            p { class: "muted",
                "The signature proves the owner of this key consented to identify to this app, just now. Profile below is loaded from the persona's contract on Freenet."
            }
        }
        if identity.is_some() {
            div { class: "card",
                div { class: "id-head lg",
                    match avatar {
                        Some(bytes) => rsx! { img { class: "avatar lg", src: avatar_data_url(&bytes), alt: "" } },
                        None => rsx! { span { class: "avatar lg", style: identicon_style(&pk) } },
                    }
                    div { class: "id-title",
                        h2 { "Welcome, {display}" }
                        code { class: "muted small", "{short_key(&pk)}" }
                    }
                }
                if !bio.is_empty() { p { class: "bio", "{bio}" } }
                if profile.is_none() { p { class: "muted", "No profile published yet — just a proven key." } }
                match ante_bits {
                    Some(b) => rsx! { p { class: "muted", "Persona level: ", strong { "{b} bits" }, " of proof of commitment." } },
                    None => rsx! { p { class: "muted", "Persona level: none — a zero-cost key as far as this app can tell." } },
                }
            }
        } else if let Some(e) = fetch_error {
            div { class: "card", p { class: "error", "{e}" } }
        } else {
            div { class: "card center-text",
                div { class: "spinner" }
                p { class: "muted", "Loading the persona's profile from Freenet…" }
            }
        }
        div { class: "card",
            label { "Proven public key" }
            div { class: "keyrow", code { "{full_key}" } }
            p { class: "muted",
                "A real app would now attach this key to its own account record. Remembering the one-time challenge across the bounce is the app's job — server-side, or in its delegate."
            }
        }
    }
}

fn main() {
    dioxus::launch(App);
}
