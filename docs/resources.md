# Viso public resources

The contract every consumer reads. A persona is an ed25519 public key;
its contract address derives offline from that key (see "Addressing"). The
state is a map of named **slots**, each independently signed by the
identity key. Slots this document doesn't list are valid if correctly
signed — ignore ones you don't understand.

Verify before trusting: the serving node is untrusted. `viso-client`
(Rust) does full signature verification on fetch; if you decode state by
hand you must verify each slot's signature yourself (domain-separated
ed25519, see `common/src/state.rs`).

## Addressing

```
params  = CBOR { version: 1, pubkey: <32-byte ed25519 key> }
address = ContractKey::from_params_and_code(params, identity_contract.wasm)
```

The canonical `identity_contract.wasm` bytes are vendored in
`ui/contracts/` and pinned in `scripts/wasm-hashes.txt`. Consumers should
use `viso_client::contract_key(&pubkey)` and never compile the wasm
themselves — a byte-different wasm derives the wrong address.

## Slot: `profile`

CBOR `{ name: String, bio: String }`.

| rule | value |
|---|---|
| `name` | ≤ 64 characters, UTF-8, plain text (no markup) |
| `bio` | ≤ 280 characters, UTF-8, plain text (no markup) |

Render as text; never interpret as HTML/markdown. `name` may be empty —
fall back to an abbreviated pubkey.

## Slot: `avatar`

Raw image bytes (the slot content IS the file).

| rule | value |
|---|---|
| container | PNG or WebP |
| shape | square |
| dimensions | ≥ 64×64, ≤ 512×512 |
| size | ≤ 128 KiB |

Consumers should assume square rendering (rounding corners is fine) and
scale down freely. The Viso UI re-encodes uploads to a square PNG within
these bounds, but treat dimensions as advisory — a hand-rolled publisher
may lie, so cap what you render.

## Slot: `fields`

Custom profile fields the user defines in the Viso UI ("Custom fields"):
links, pronouns, a contact, anything `profile` has no room for.

CBOR array of `{ name: String, value: String }`, in the user's display order.

| rule | value |
|---|---|
| fields | ≤ 16 |
| `name` | 1 to 32 characters, unique within the list (case-sensitive), plain text |
| `value` | ≤ 280 characters, plain text, may be empty |

Names are free-form, so show the whole list or look up the names your app
cares about. Render both halves as text. Before turning a value into a
link, check that it is an `http://` or `https://` URL. Values are the
owner's own claims: a correct signature proves who wrote them, not that
they are true.

`viso-client` exposes `Identity::fields` and `Identity::field(name)`,
`viso-js` returns `fields`. A malformed slot yields an empty list rather
than failing the fetch. Ignore map keys you don't recognize.

The whole list is one slot, so an edit replaces all of it. An app that
stores its own structured data on a persona should use its own namespaced
slot instead (see "Adding a resource type").

## Slot: `ante`

A **proof of commitment** for this persona: evidence its owner spent a
measurable moment of CPU on it, so apps can tell it from a zero-cost
throwaway. Content is one CBOR `AnteProof` in the
[ante](https://github.com/soudasuwa/ante) v0.2.0 wire format, ground and
signed by the persona's own key.

| rule | value |
|---|---|
| `identity_vk` | **must** equal this persona's pubkey |
| `purpose` | **must** be `viso:persona-level:v1` |
| bits | recomputed from the nonce on verify — never stored, cannot be overstated |

Verify with `viso_ante::verify_slot(&pk, bytes)` (or `ante_core`'s
`AnteProof::verify` plus the two checks above). `viso-client` does this
for you and exposes `Identity::ante_bits`; a slot that fails is
`FetchError::Malformed`, like any other hostile well-known slot.

Policy is yours: accept a write when `ante_bits >= min_bits`, with
`min_bits` set so one persona's grind outweighs what one write is worth.
Rough guide: 16 bits (`Seeded`) is a speed bump, 20 (`Forged`) a real moment, 24 (`Veteran`) tens of
seconds in a browser. Each +1 bit doubles the cost. `viso_ante::tier_for_bits` maps these three UI badge thresholds.

**Scope.** A level shows a key *cost something*. It does **not** show the
persona is unique, human-held, or not one of many an attacker ground —
each costs the same. Treat personas independently; reputation and ghost
keys sit above this. The proof has no freshness (`ts` is not trusted).

The identity contract does not inspect this slot (any correctly signed
slot is valid there), so adding it changed no contract bytes and no
address.

## Slot: `poh:<provider>` (e.g. `poh:github`, `poh:google`)

An **anonymous Proof-of-Personhood attestation** issued via RFC 9474 Blind
RSA (`RSABSSA-SHA384-PSS-Randomized`). Proves the persona belongs to a
verified off-chain account (for example a GitHub `User` account at least
365 days old, or a verified-email Google account) without revealing the external account, and without letting the
issuer link the external account to the persona's public key.

Content is CBOR `PohAttestationV1 { version: 1, key_id: String, msg_randomizer: bytes(32), sig: bytes }`,
verifying `"viso-poh-v1" ‖ u32le(len(key_id)) ‖ key_id ‖ pubkey(32)`
against the pinned `POH_ISSUERS` registry in `viso-core`. An unrecognized or
invalid `poh:*` slot is ignored by `viso-client` (`Identity::poh`), not a
hard `FetchError`.

## Slot: `ghostkey`

An optional **Freenet ghostkey badge** proving the persona is vouched for by a
Freenet ghostkey certificate chain back to the Freenet master key.

Content is a CBOR `SignedBundle { scoped_payload: bytes, signature: bytes, certificate_pem: String }`
produced by the ghostkeys delegate over `ScopedPayload { requestor, payload }`,
where `payload` must equal `"viso-ghostkey-v1:" ‖ pubkey(32)`. `viso-client`
and `viso-js` verify the certificate chain, Ed25519 signature, and identity
binding client-side, exposing `GhostkeyBadge { fingerprint, info }` (where
`fingerprint` is the base58-encoded first 8 bytes of `blake3(verifying_key)`,
and `info` is the notary metadata such as `donation_amount:20`). An absent or
invalid `ghostkey` slot yields `None` rather than failing the fetch.

## Slot: `revoked:<app key>`

The persona **revokes an app key** it authorized by signing in with a
`wd1.<app key>.<nonce>` challenge. `<app key>` is the Ed25519 key as 64
lowercase hex characters.

| rule | value |
|---|---|
| content | exactly the byte `1` (`0x31`); ignore the slot otherwise |
| effect | every certificate for that key with `ts` ≤ the slot's `time_ms` is void |

A certificate signed later is valid again: the user signed in once more.
One slot per key, so revocations from two devices merge. `viso-client`
exposes them as `Identity::revoked_app_keys` and
`Identity::is_app_key_revoked`, `viso-js` as `revokedAppKeys`. The slot
verifies offline with `viso_core::app_keys::check_revocation`, so an app
contract can take it as input. Only apps that check it enforce it: see
[dapp-integration.md, "Honouring revocations"](dapp-integration.md#honouring-revocations).

The slot is public: it shows that this persona revoked that key, not which
app the key belonged to. The identity contract does not inspect it, so adding
it changed no contract bytes and no address.

## Lifecycle

- **Tombstoned slot** (empty content, newer timestamp): the resource was
  deleted. `viso-client` hides these; treat as absent.
- **Destroyed identity**: the state carries only a signed destruction
  marker. This is permanent. Drop cached resources and stop rendering the
  identity (`viso-client` returns `FetchError::Destroyed`).

## Connect flow ("sign in with Viso")

An app can ask the user to prove they own a persona. Open the Viso site
URL with:

```
?connect=v1&challenge=<nonce>&return=<url-encoded callback URL>
```

- `challenge`: random, one-time, URL-safe (`[A-Za-z0-9._~-]`, ≤ 256 chars).
  Store it; you must recognize it on the callback.
- `return`: absolute http(s) URL, no fragment. Viso shows its origin to
  the user and binds the proof to its **origin+path** (`return_base`) —
  path included because apps on the same Freenet node share the node's
  HTTP origin.

Viso returns to the callback — in the same tab when it is a contract app
on the same node (via the shell's `navigate` postMessage bridge), in a new
tab otherwise (the sandboxed app cannot top-navigate to a foreign origin) —
with either `viso=denied` (or `whoiam=denied` for backwards compat), or:

```
viso=ok&pk=<hex 32B>&sig=<hex 64B>&challenge=<echo>&ts=<unix ms>
```

Verify (reference: `common/src/connect.rs`, exercised by `demo/`):

1. `challenge` is one you issued — then burn it (one-time). A pure
   client-side page inside the Freenet sandbox has no storage that
   survives the bounce, so this bookkeeping belongs to your backend or
   your app's delegate.
2. `ts` is fresh (Viso signs at click time; ±10 min is reasonable).
3. ed25519-verify `sig` with `pk` over
   `"whoiam-connect-v1" ‖ pk ‖ u32le len ‖ return_base ‖ u32le len ‖ challenge ‖ u64le ts`
   where `return_base` is your own origin+path.

The binding makes a proof issued for another app useless to a replaying
attacker; the challenge makes each proof single-use. The proof carries no
profile data: a verified `pk` is the persona's identity key — fetch its
contract per this document for name/bio/avatar. The `demo/` app does
exactly that (verify, then fetch and render, checking every slot
signature); publish it to a node with `scripts/publish-demo.sh`.

## Adding a resource type

New well-known slots get documented here (format, caps, rendering hints)
before apps consume them. Namespace experimental slots with an app prefix
(e.g. `freebird:banner`) to avoid collisions.
