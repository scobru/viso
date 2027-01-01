# viso-js

"Sign in with Viso" for browser dApps on Freenet. One WASM module, the same
verification code as Viso itself (`viso-core`, `viso-client`): no second
implementation to drift.

## Build

```sh
make viso-js        # → toolkit/viso-js/pkg/{viso_js.js, viso_js_bg.wasm, viso_js.d.ts}
```

Needs `wasm-bindgen-cli` at the same version as `wasm-bindgen` in `Cargo.lock`
(`cargo install wasm-bindgen-cli --version <x.y.z>`). The module is about
650 KB, 217 KB gzipped.

## Use

```js
import init, * as viso from "./pkg/viso_js.js";
await init();

// 1. Send the user to Viso with a fresh challenge.
const challenge = viso.newChallenge();
await saveChallenge(challenge);           // ← your job, see below
viso.leaveTo(viso.connectUrl(VISO_SITE_URL, challenge));

// 2. Back on your page: verify the proof.
//    Returns the proven key (hex), or undefined if this is not a callback.
//    Throws "denied" if the user declined, or why the proof is invalid.
const pk = viso.verifyCallback(await loadChallenge());

// 3. Load the persona: every slot signature is checked, the node is untrusted.
const id = await viso.fetchIdentity(pk);
// { pubkey, profile: {name, bio} | null, avatar: Uint8Array | null,
//   fields: [{name, value}],   // user-defined, plain text
//   anteBits: number | null, poh: [{provider, tier, epoch, keyId}],
//   ghostkey: {fingerprint, info} | null,
//   revokedAppKeys: {[appKeyHex]: {ts, sig}} }
if ((id.anteBits ?? 0) < 16) { /* your anti-spam policy */ }
```

`VISO_SITE_URL` is the Viso site on the user's node, e.g.
`http://127.0.0.1:7509/v1/contract/web/<VISO_SITE_CONTRACT_KEY>/`.

- `connectUrl(visoUrl, challenge, base?)`: `base` asks Viso to sign a canonical
  origin+path instead of the node host the user reached you on (see `base` in
  [docs/dapp-integration.md](../../docs/dapp-integration.md)). Pass the same
  `base` to `verifyCallback(challenge, base)`.
- `fetchIdentity(pubkey, wsUrl?)`: `pubkey` in hex or bs58. `wsUrl` defaults to
  the node that served the page. Inside the Freenet sandbox the shell carries
  the WebSocket. Throws if the persona is unknown, destroyed, or does not
  verify; times out after 30 s.

## Keeping the challenge

The challenge must survive the round trip to Viso, and it may be used only
once: that is what stops a captured callback URL from being replayed. Pages
in the Freenet sandbox have no `localStorage`, so keep it server-side or in
your app's delegate, and delete it once the callback is checked.

Not covered yet: `key=v1` per-app secrets, `DelegationProofV1`. See
[docs/dapp-integration.md](../../docs/dapp-integration.md) for those.

From Rust (e.g. a Dioxus app), depend on the crate with
`default-features = false`; [demo/](../../demo/) does exactly that.
