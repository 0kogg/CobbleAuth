<img src="assets/icon.svg" width="64" height="64" alt="">

# Endoauth

Created in [T3 Code](https://t3.codes).

Authentication for offline and mixed Minecraft servers. See [DESIGN.md](DESIGN.md) for the full specification,
[RELEASE.md](RELEASE.md) for release notes and checksums, and [ROADMAP.md](ROADMAP.md) for the handover plan.

## Build

Requires a **full JDK 25** (not just a JRE) and Gradle 9.9.1 via the wrapper.

```sh
./gradlew build
```

Jars are produced in `versions/26.3-fabric/build/libs/` and `versions/26.3-neoforge/build/libs/`.
The NeoForge side uses MDG's binary-patch pipeline (`disableRecompilation`) because NeoForm's
recompile step requires a JDK whose compiler supports `--release 25`.

## Server setup

For mixed offline/premium servers use `online-mode=false` and `enforce-secure-profile=false`.
No Chat Reports is an optional suggested companion for setups that hit profile-key/chat-signing
issues; Endoauth does not hard-depend on it. Runtime defaults live in `config/endoauth.properties`
(`auto_enroll=true`, `whitelist_gate=false`, `premium_probe_delay_ms=900`): like password
registration, a first key device enrolls automatically and a first verified premium UUID binds
automatically unless the operator opts into the whitelist gate. Previously authorized accounts
always work.

## Data files & backups

Back up these files under your instance `config/` directory before upgrading or moving servers:

- **Server (`config/`):**
  - `server.key` — server Ed25519 identity keypair (**secret**; rotating it breaks existing client TOFU pins)
  - `accounts.properties` — enrolled accounts, profile UUIDs, aliases, and public keys
  - `pending.properties` — verified premium UUIDs awaiting `/endoauth approve`
  - `endoauth.properties` — runtime settings (`auto_enroll`, `whitelist_gate`, `premium_probe_delay_ms`)
  - `audit.log` — append-only log of security-relevant actions
- **Client (`config/`):**
  - `client.key` — per-device Ed25519 private key (**secret**; encrypted when `ENDOAUTH_KEYSTORE_PASSPHRASE` is set)
  - `client.pub` — corresponding device public key
  - `servers.properties` — TOFU server fingerprint pins

> **Warning:** Never share or commit `server.key` or `client.key`.

## Current state

- Loader-agnostic core: Ed25519 crypto, account store, pending premium approvals, audit log,
  replay cache, rate limiter, verifier, and runtime config (`auto_enroll`, `whitelist_gate`,
  `premium_probe_delay_ms`).
- Fabric: full `challenge → proof → result` login handshake with challenge binding, client device
  keystore, per-address server fingerprint pinning (TOFU, hard-fail on change), pretty kick
  messages, and owner commands (`authorize`, `pending`, `approve`, `devices`, `revoke`, etc.).
- Automatic by default: first key devices auto-enroll and first verified premium UUIDs auto-bind
  unless the operator enables `whitelist_gate=true`. With the gate on, Fabric checks the vanilla
  whitelist for auto-enrollment and only auto-binds premium UUIDs already whitelisted; other
  verified premium UUIDs land in `/endoauth pending`.
- Premium probe: known key accounts skip vanilla auth; known premium accounts and unknown names
  are forced through vanilla `State.KEY`. A verified Mojang profile is matched by UUID; a failed
  probe for a non-premium name falls back to the key challenge after a randomized delay.
- Stable profile UUID across renames via `PremiumLoginMixin`; authorization also syncs with
  vanilla's whitelist so `white-list=true` servers do not block Endoauth-authorized players.
- Passphrase-protected client keys via `ENDOAUTH_KEYSTORE_PASSPHRASE` (PBKDF2 + AES-GCM;
  plaintext fallback with a warning).
- NeoForge: login-phase custom query handshake (`ClientboundCustomQueryPacket` /
  `ServerboundCustomQueryAnswerPacket`, wire-compatible with Fabric), shared `ClientKeystore` in
  `dev.endoauth.common`, and owner commands; full login/premium-probe/whitelist parity including
  renamed key accounts with `white-list=true`.
- 20 unit tests for Ed25519 crypto, client keystore/pinning, verifier/enrollment logic, and the
  compatibility report (`./gradlew test`).

Both Fabric and NeoForge were runtime-verified locally (2026-12-06) across the full acceptance matrix
(`white-list` off and `white-list=true` + `whitelist_gate=true`, with a local mock Mojang discovery/session
server): key auto-enrollment, repeat login, wrong-key rejection, renamed-key fallback with stable UUID,
unseen/known/renamed premium accounts, key-vs-premium collisions, pending approval, and modless rejections
all passed.

