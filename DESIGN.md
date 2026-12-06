# Endoauth — Design Specification

Status: planned. No gameplay code written yet.

## Purpose

Endoauth is an authentication mod for **offline / cracked Minecraft servers**, optionally hosting premium players too. It stops one cracked player from stealing another player's identity (name, inventory, claims, permissions) by claiming their username.

Non-goals:

- Replacing Mojang authentication for cracked players (impossible without them).
- Protecting player data from the server operator. Minecraft is server-authoritative; the operator can always read traffic, rewrite profiles, and reassign identities.
- Encrypting gameplay transport in v1.
- Supporting Velocity / BungeeCord in v1. Direct connections only.
- Hiding from scanners by obfuscating the auth protocol.

## Threat model

Protected against:

- cracked player joining with a victim's username
- stolen/replayed credentials (no reusable secret exists)
- key harvesting by a fake server (server identity pinning)
- database leaks (only public keys stored)
- device loss/theft (per-device keys, individually revocable)

Not protected against:

- malware on the player's computer stealing its private key (mitigated by revocation, not prevention)
- malicious or compromised server operator
- passive network observers reading gameplay traffic (traffic is plaintext in v1)
- Mojang session-server outages (premium logins fail closed)
- identity-assertion compromise at enrollment (the trust root — see below)

## Identity model

Two layers, never conflated:

1. **Internal ID** — a random stable identifier, primary key in our store. Owns keys, whitelist entry, audit history, aliases. Never sent to clients.
2. **Profile UUID** — what goes in the Game Profile:
   - cracked players: the vanilla **offline UUID** derived from their first registered name
   - premium players: their **Mojang UUID** from `hasJoined`

Rationale: keeping vanilla UUID semantics means inventories, claims, homes, permissions and SkinRestorer all keep working. A synthetic UUID in the profile would break every UUID-keyed mod. Our internal ID gives us name-change stability without touching other mods.

Name changes: a cracked player identifies by key, not name. If the login name differs from the stored one, treat it as a rename — update the display name, emit an audit entry, **keep the profile UUID**. Store old names as aliases so old whitelist/ban entries still resolve. If a new player later claims an old name, they get a different profile UUID (we control it), so no data collision.

Premium name changes are detected naturally: `hasJoined` returns the same UUID with a new name.

Mode (`premium` | `key`) is locked at registration and only changed by an explicit, audited migration. Switching modes changes the profile UUID and therefore cannot be transparently remapped across third-party mods.

## Approval modes

Whitelist entry is the only source of mode. It must exist before any handshake. Two issuers of the same assertion:

- `manual` — op command (`/shauth approve <name>`, `/shauth authorize` with mode)
- `automated` — invite code, Discord role check, or web portal

Automated is not "no verification": it still needs an eligibility policy (single-use invite, role, domain). Otherwise it regresses to first-come-first-served, which lets an attacker claim an unregistered premium player's name on the key path.

## Cracked path: credentials and handshake

- Each **device** generates an Ed25519 keypair. Private key stays in a local encrypted keystore / passphrase-protected config, never transmitted.
- Server stores only **public keys**, bound to an internal ID. Multiple public keys per account = multiple devices.
- Server also holds a long-term Ed25519 identity key. Its fingerprint is shipped **out-of-band in the enrollment/invite link**, so first contact is verified rather than blind TOFU.
- Login:
  1. server sends a challenge: random nonce + server ID + server identity key + timestamp
  2. client verifies the server signature against its pinned fingerprint
  3. client signs the transcript (server key, client key, server ID, nonce, timestamp) with its device private key
  4. server verifies against stored public key for that account, consumes the nonce, applies replay window
- No secret crosses the wire; captured proofs are useless to another server (domain separation) or after the nonce expires (replay protection).

### Enrollment

The enrollment boundary is the security root — treat it as the most sensitive code:

- new device generates a keypair and shows a pairing code / QR derived from its fingerprint
- enrollment requires confirmation from an **already-enrolled device or the op/portal** — an untrusted device cannot self-approve
- first device or lost-all-devices: single-use, short-TTL enrollment link from manual/automated approval
- every add/revoke writes an audit entry; add alerts, cooldown and revoke-all on suspicious enrollment
- ops must themselves authenticate with a key; no op exemption

### Device management

`/shauth devices list|approve|revoke` — revoking one device does not affect the others. Private keys are never copied between machines.

## Premium path

Implemented on Fabric:

- Known `KEY` accounts (matched by current name) skip vanilla auth and use the Ed25519 challenge.
- Known `PREMIUM` accounts and unknown names are forced through vanilla `State.KEY` as a premium probe.
  The initial login name is only an untrusted routing hint.
- Vanilla performs its own Mojang session join; server `hasJoined` returns the verified profile.
  Do **not** trust the name/UUID in `Login Start` — both are client-claimed.
- Verified profiles are matched by Mojang UUID: existing premium accounts refresh their current
  name; legacy manually pinned premium rows pin/check on first verified login; unseen UUIDs
  auto-bind when `whitelist_gate=false` or already vanilla-whitelisted, otherwise they enter the
  pending-approval queue and are disconnected.
- If `hasJoined` fails for a non-premium/unknown name, the server delays briefly (configurable
  `premium_probe_delay_ms`, default 900 ms plus jitter) and falls back to the Fabric key challenge.
  A small client mixin lets modded cracked clients send `ServerboundKeyPacket` after their local
  Mojang `joinServer` fails; the server still rejects it in `hasJoined` before fallback.
- Known premium accounts fail closed on Mojang errors/outages. Never downgrade a bound premium
  account to key auth; a stolen key must not bypass verification.
- No client mod required for genuine premium players.
- Login routing uses current names only, not historical aliases. Renamed premium players are found
  by verified UUID; renamed key players are found by enrolled public key.
- Mixed/key servers must run with `enforce-secure-profile=false`. Cracked/modded clients cannot
  present Mojang chat-signing keys; leaving it enabled fails their login/chat for reasons unrelated
  to the Endoauth proof. Startup compat checks should warn (or block in strict mode) if it is on.

## Resolved on Fabric: premium mode is no longer preselected by username

The first implementation required an op to pre-authorize the player's exact current username with
`mode=premium`. If that step was missed, the login fell into the key path and was kicked with
`requires_mod` (observed in local testing). Fabric now premium-probes unknown names and binds by
verified Mojang UUID instead.

Why this is flawed:

- The pre-auth username is client-claimed and mutable; mode should not be finalized from it alone.
- Ops must know the correct name spelling and mode before the first join.
- Name changes, typos, and previously unseen premium players all break the flow.
- The response type can leak whether a name is registered for the premium or key path.
- A cracked player can claim a name before an op registers it as premium.

Implemented direction:

- Treat the initial login name only as an untrusted routing hint.
- For unknown names, run premium verification first (force vanilla `State.KEY`) and bind the account
  to the verified Mojang UUID, or place the verified UUID into a pending-approval queue without
  granting play access. Renamed premium players are found by verified UUID, not by current name.
  A small client fallback is needed so modded cracked clients still send `ServerboundKeyPacket`
  after their local Mojang `joinServer` fails; the server then falls back from failed `hasJoined`
  to the Fabric key challenge.
- Add a small randomized routing delay (roughly 0.6–1.5 s, configurable) plus per-IP throttling
  before unknown-name fallback. This blunts timing enumeration and Mojang probe abuse; it is not
  proof. A Mojang name lookup may be used only as a cached, rate-limited hint — never as the
  authentication decision, because it is stale, rate-limited, and name-based.
- Key accounts stay bound by enrolled public key + internal ID. If a name later verifies as a
  premium UUID, lock/migrate the mode explicitly, audit it, and invalidate the key path. A failed
  premium probe may fall back to the key challenge only when the name is not reserved by a verified
  premium UUID/account.
- Remaining: NeoForge parity/runtime test for this probe flow, and startup compat checks for
  `enforce-secure-profile` / No Chat Reports presence.

## Storage

- `config/endoauth/`
  - config: `endoauth.properties` (`auto_enroll`, `whitelist_gate`, `premium_probe_delay_ms`)
  - accounts: internal ID, mode, current name, aliases, profile UUID, public keys, metadata
  - pending premium approvals: verified Mojang UUID, name, IP, timestamp
  - audit log: timestamp, actor, action, target, result
  - replay nonces with expiry
  - server identity keypair (generated on first run)
- Public keys only; no shared secrets, no hashes of passwords. Java serialization replaced with an explicit, versioned format (JSON or similar) to avoid `ObjectInputStream` hazards.

## Protocol

Custom login-channel messages, unique namespace `endoauth`:

- `challenge` — server → client: nonce, server ID, server identity key, timestamp, signature
- `proof` — client → server: public key, signed transcript, client version
- `result` — server → client: accepted/rejected and a **specific** reason code
  (`unknown_key`, `bad_signature`, `not_whitelisted`, `requires_mod`, `rate_limited`, `replay`,
  `challenge_mismatch`, `name_taken`, `premium_pending`, ...), rendered as a formatted kick message

Distinct kick messages are a requirement, not polish.

## Compatibility constraints (verified by decompiling reference jars)

- **SkinRestorer 2.11.1+26.3** mixes into `ServerLoginPacketListenerImpl#verifyLoginAndFinishConnectionSetup` at `PlayerList.canPlayerLogin`, reads the `authenticatedProfile` **field**, keys skins by `profile.id()`, applies by `player.getUUID()`, mixin priority `1100`. We must set identity where `authenticatedProfile` is established (not only on the method argument), and avoid cancelling at the same injection point. Its presence confirms keeping vanilla UUIDs.
- **proxy-protocol-support 1.2.2** only redirects `ServerConnectionListener#startTcpServerListener`'s `childHandler`, sets `Connection.address` from the PROXY header, and uses CIDR allowlists. No overlap with our login mixins; its IP would be usable for rate limiting. Not needed in v1 (direct connections only).
- Our log-flattening mixin must not collide with either mod's injection points.

## Platform / build

- Minecraft **26.3**, Java **25** (SkinRestorer and current tooling require it; our earlier JAVA_21 assumption is void).
- Stonecutter with `common`, `fabric`, `neoforge` source sets. Common holds loader-agnostic logic (storage, crypto, policy, rate limiting, audit). Loaders hold thin adapters for login channels and mixins.
- Fabric first; NeoForge added once the Fabric path works. Avoid a wide version matrix initially.
- MC 26.3 uses unobfuscated/official mappings; verify against actual dependencies when scaffolding.

## Implemented after the first pass

- Premium probe: `PremiumLoginMixin` forces vanilla `State.KEY` for known premium and unknown
  names, `handleKey` performs `hasJoined`, verified profiles bind by Mojang UUID (auto-bind or
  pending approval), and failed probes for non-premium names fall back to the key challenge.
- Stable profile UUID for key accounts: the same mixin replaces the `startClientVerification`
  argument with the account's stored UUID, so renames keep inventories/claims/skins.
- Encrypted client keys: `KeystoreCrypto` (PBKDF2-HMAC-SHA256 + AES-GCM) with the passphrase from
  `ENDOAUTH_KEYSTORE_PASSPHRASE`; plaintext fallback with a warning.
- Vanilla whitelist sync: Fabric authorize/unauthorize mirror into `UserWhiteList`, and the login
  mixin re-syncs the effective profile before `canPlayerLogin`, so a `white-list=true` server does
  not second-guess a successful Endoauth proof.
- Runtime verification (Fabric): local client/server smoke tests passed for commands, manual and
  automatic first-device enrollment, renamed-key fallback, repeat key login, in-game join,
  whitelist auto-sync, premium pending approval, and premium auto-bind with the gate off.

## Deferred

- Out-of-band server fingerprint in invite links (v1 uses TOFU pinning with hard-fail on change).
- AEAD transport layer: ephemeral X25519 + HKDF-SHA256 → AES-GCM / ChaCha20-Poly1305. Protects gameplay from network observers, **not** from the server. Not E2E between players.
- Player-to-player encrypted chat: possible with our public-key directory, but destroys chat moderation and breaks every chat-inspecting mod.
- Proxy support, post-quantum hybrid, metrics, honeypots, shadow-ban, multi-version matrix, signed releases.
- Full Floodgate/Geyser identity routing (compat scan detects Floodgate presence; Bedrock-specific
  verified-UUID handling still needs a Floodgate runtime test).
- NeoForge renamed-key login with the vanilla whitelist enabled: NeoForge runs the key proof in the
  configuration phase after vanilla `canPlayerLogin`, so a renamed account may need the new name
  whitelisted there first. Fabric does not have this limitation.

## Resolved: login phase timing

**The core assumption holds on Fabric 26.3.** Fabric API's own
`net.fabricmc.fabric.mixin.networking.ServerLoginPacketListenerImplMixin` `@Redirect`s the call to
`verifyLoginAndFinishConnectionSetup` inside `tick` and only invokes it when `addon.queryTick()` reports that
all login queries have completed. Our login-channel handshake therefore finishes **before** vanilla finalizes
the profile, so we can set `authenticatedProfile` and the stable profile UUID before SkinRestorer reads it.

Targets verified against the 26.3 merged Minecraft jar:
- `private GameProfile authenticatedProfile`
- `public void handleHello(ServerboundHelloPacket)`
- `private void verifyLoginAndFinishConnectionSetup(GameProfile)`

Consequence: if a client never answers our query, `verifyLoginAndFinishConnectionSetup` is never called — our
deny path must send a login disconnect and close the connection itself. With SkinRestorer priority `1100`,
our identity override must happen where `authenticatedProfile` is established, not only on the method argument.
