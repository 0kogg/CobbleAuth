# Endoauth — Roadmap & Handover

Last updated: 2026-12-06 (`v0.1.0`, commit `a5c89aa`)

This document is the handover plan for the next maintainer. It assumes the current
architecture in [DESIGN.md](DESIGN.md) and the release scope in [V1.md](V1.md).

## Current state (v0.1.0)

- Minecraft **26.3**, Java **25**, Stonecutter multi-loader (`26.3-fabric`, `26.3-neoforge`).
- Fabric is the reference implementation and is runtime-tested locally.
- NeoForge basic key login and renamed-account fallback are runtime-tested locally
  (vanilla whitelist disabled for the renamed test; see caveat below).
- Mixed servers run with `online-mode=false` and `enforce-secure-profile=false`.
- Cracked/key players authenticate with per-device Ed25519 keys. No reusable password exists.
- Premium players are verified by vanilla encryption + Mojang `hasJoined`, bound by verified
  Mojang UUID, and do not need the Endoauth client mod.
- Unknown names are premium-probed first; failed probes for non-premium names fall back to the
  Ed25519 challenge after a randomized delay.
- Automatic by default (`auto_enroll=true`, `whitelist_gate=false`):
  first key device enrolls automatically; first verified premium UUID binds automatically.
  Operators can opt into `whitelist_gate=true` to require the vanilla whitelist for auto-enroll
  and premium auto-bind; otherwise unseen verified premium UUIDs go to `/endoauth pending`.
- Compatibility reporting exists (`/endoauth compat`): online-mode, secure-profile setting,
  No Chat Reports presence, Floodgate presence, and known conflicting mod IDs.
- GitHub Actions builds on push/PR and attaches jars on published releases.

## Security hardening backlog (audit, do early)

These are concrete reliability/security gaps found in the v0.1.0 implementation. Treat them as
the first hardening sprint unless a release blocker takes precedence:

- **Atomic storage writes + key permissions.** `Accounts`, `PendingApprovals`, server identity,
  and client keystore writes currently overwrite in place. Switch to same-directory
  `<file>.tmp` + flush/fsync + atomic move, and write `server.key`/`client.key` owner-only
  (`0600`) where POSIX permissions are supported. Acceptance: interrupted-write test leaves the
  previous file intact.
- **Bound in-memory security state.** `RateLimiter` and `ReplayCache` grow without eviction
  (`ReplayCache` also scans all entries per login); `PendingApprovals` is uncapped and rewrites
  its file on every add. Cap/evict all three, move the premium-probe delay off the authenticator
  thread (scheduled/async or a bounded semaphore acquired before sleeping), and count attempts —
  not only failures — at `handleHello`. Acceptance: 50k synthetic IPs/nonces keep map sizes bounded.
- **Pin identity keying.** Client pins are currently keyed by resolved IP with a bare
  `serverId` fallback, which breaks on DNS/dual-stack changes and can collide across servers.
  Key by normalized `host:port` first (resolved IP only as fallback, never bare `serverId`), and
  disconnect with a clear mismatch screen instead of returning `null` and hanging.
- **Name-squatting / reclaim flow.** With `auto_enroll=true` and the gate off, a cracked player who
  claims a premium player's name first can lock the real owner out. Add an explicit, audited
  reclaim/convert flow (with UUID-change confirmation; inventories/claims do **not** silently
  transfer) and per-account throttling in addition to per-IP throttling.
- **Audit/format safety.** Escape tabs/newlines in `audit.log` fields (or move to JSONL) and
  sanitize commas in names/aliases so log injection cannot forge entries.

## Non-negotiable invariants

Do not break these without an explicit design review:

1. **No reusable shared secret.** Never transmit or store a password-like login secret.
   Private device keys stay on the client; servers store public keys only.
2. **Premium means Mojang-verified.** A bound premium account must never fall back to key auth.
   Mojang outage = fail closed for premium accounts.
3. **Name is not identity.** Login routing may use the current name as a hint, but premium
   binding is by verified Mojang UUID and key binding is by enrolled public key + internal ID.
   Historical aliases are audit/admin metadata, not routing identity.
4. **Vanilla UUIDs on the wire.** Key accounts keep their stored offline-derived profile UUID;
   premium accounts keep their Mojang UUID. Do not put a synthetic UUID in the GameProfile —
   inventories, claims, permissions, and SkinRestorer key off the profile UUID.
5. **Stable profile before whitelist checks.** Where the loader allows it, apply the stable
   profile before `PlayerList.canPlayerLogin` reads it (Fabric does this; NeoForge has a caveat).
6. **Replay/rate-limit/audit every security action.** Enrollment, approval, revocation, resets,
   mode changes, and failed proofs must be auditable.
7. **Direct connections only for now.** No Velocity/BungeeCord assumptions in the core verifier.
   Proxy support, if added, must be an explicit adapter with a trusted-forwarding contract.
8. **`enforce-secure-profile=false` for mixed/key servers.** Cracked/modded clients cannot present
   Mojang chat-signing keys. No Chat Reports is a suggested companion, never a copied/hard dependency.

## Phase 0 — Release stabilization (v0.1.x patches)

Goal: make `v0.1.0` safe to publish and easy to reproduce.

- [x] Publish the GitHub Release for tag `v0.1.0` and confirm CI attaches both loader jars.
- [x] Decide whether release assets should include `-sources.jar` or only the mod jars
      (runnable mod jars only + `SHA256SUMS.txt`; `-sources.jar` excluded).
- [x] Add a short `RELEASE.md` or release-notes template: supported versions, config snippet,
      known limitations, upgrade notes, and jar checksums.
- [x] Smoke test a clean downloaded jar on a fresh server directory (no existing `run/config`)
      (checksums, clean Fabric 26.3 boot, config generation, `CompatScan` `OK`, and console commands
      verified; interactive key/premium client joins can be confirmed manually with a live client/Mojang account).
- [x] Verify Modrinth metadata if/when published: title, icon, license (MIT), versions, loaders
      (256x256 `icon.png` rendered from `assets/icon.svg`, metadata verified, and checklist recorded in `RELEASE.md`).
- [x] Document backup files explicitly:
      server: `server.key`, `accounts.properties`, `pending.properties`, `endoauth.properties`, `audit.log`;
      client: `client.key`, `client.pub`, `servers.properties` (documented in `README.md` and `RELEASE.md`).

Acceptance: a new operator can install from the release page, set the two `server.properties`
values above, join once with a key client, and join once with a premium client.

## Phase 1 — NeoForge parity hardening (v0.2.0)

Goal: NeoForge should be a first-class loader, not just compiling.

Resolved strategy: moved NeoForge's custom query handshake from the configuration phase into the
**login phase** via `ServerLoginQueryMixin`, `ClientLoginQueryMixin`, and the custom-query payload
mixins (`LoginPayloads`), updating `authenticatedProfile` and syncing the vanilla whitelist before
`PlayerList.canPlayerLogin` (matching Fabric).

Tasks:

- [x] Runtime-test NeoForge premium probe end to end:
      unseen premium → auto-bind/pending; known premium rename → join by UUID;
      premium name colliding with a key account → rejected.
- [x] Decide and implement one renamed-whitelist strategy for NeoForge:
      moved the proof into the login phase (`ServerLoginQueryMixin` + `LoginPayloads`) and updated
      `authenticatedProfile` + vanilla whitelist before `PlayerList.canPlayerLogin`.
- [x] Runtime-test NeoForge with `white-list=true` and `whitelist_gate=true`:
      auto-enroll allowed/denied, premium auto-bind allowed/denied, pending approve flow.
- [x] Deduplicate remaining client keystore code between Fabric and NeoForge if low-risk
      (moved into `dev.endoauth.common.ClientKeystore` with `ClientKeystoreTest`).
- [x] Replace NeoForge deprecated metadata warnings if any remain in logs
      (updated `neoforge.mods.toml` `logoFile` and `build.neoforge.gradle.kts` `providers.gradleProperty`;
      zero NeoForge metadata/build warnings observed).

Acceptance: a matrix of Fabric/NeoForge × {key same name, key renamed, premium known,
premium unseen, premium renamed, unknown/no-mod} passes with `white-list` on and off.
*(Verified on standalone Fabric 26.3 and NeoForge 26.3.0.101 servers via `EndoauthMatrixHarness`
with a local mock Mojang discovery/hasJoined server.)*

## Phase 2 — Operator UX and safety (v0.2.x)

Goal: make the automatic default safe for busy server owners.

- [x] **Out-of-band server pinning.** Add `/endoauth fingerprint` and an invite string
      (`endoauth://pin?host=...&fp=...` or `<host>#endoauth=<fp>`). Client should accept a
      pre-pinned fingerprint before first connect and offer an explicit re-pin flow after
      operator-announced `server.key` rotation. Keep TOFU only as fallback. *(Client GUI
      mismatch/re-pin & address pre-pin screens are compile/unit-verified; server invite
      generation and pinning logic verified in runtime matrix + unit tests.)*
- [x] **Encrypted client key UX.** Today `ENDOAUTH_KEYSTORE_PASSPHRASE` is env-only and a
      missing passphrase on an encrypted keystore crashes launch. Defer decryption to first
      multiplayer join, prompt in-game, and add “encrypt existing key / change passphrase”.
      OS keyring is optional later. *(Deferred unlock, in-game passphrase prompt, and keystore
      encryption/re-key screen implemented and compile/unit-verified.)*
- [x] **Backup/export.** Add owner-only `/endoauth export` producing a timestamped snapshot of
      config/accounts/pending/audit (and optionally `server.key` behind an explicit flag/warning).
      Document restore steps.
- [x] **Import/migration.** Importers for vanilla `whitelist.json` and common password-auth
      exports (AuthMe/EasyAuth-style username lists) that create pending/manual accounts without
      importing passwords. Never import password hashes as login secrets.
- [x] **Device/session administration.** List last-seen IP/time per device, revoke-all,
      rename-device labels, max devices per account, and “revoke all + require re-enroll” break-glass.
- [x] **First-join claim protections.** With auto-enroll on, add optional controls:
      reserved-name list, premium-name reservation after a verified probe, join-rate limits per IP,
      and alerts on first enrollment from a new country/ASN (opt-in, privacy-documented). *(Implemented
      `reserved_names`, `reserve_probed_premium_names`, `max_enrollments_per_ip_per_hour`, and operator
      log/chat alerts on new enrollments; country/ASN anomaly alerts remain paired with Phase 5's
      opt-in GeoIP module.)*
- [x] **Operator UX.** Clickable approve/deny/revoke actions in `pending`/`devices` output,
      `/endoauth info <name|uuid>`, `/endoauth deny <name|uuid>` for pending entries, and
      `/endoauth reload` for `endoauth.properties` without restart (audited).
- [x] **Self-service devices.** Non-op `/endoauth mydevices` list/revoke for the caller's own
      enrolled keys, with the active session's key protected by an explicit confirmation.
- [x] **Stats/audit querying.** In-memory counters (`auth_success`, failures by reason, probes,
      fallbacks, rate-limited, enrollments) via `/endoauth stats`, plus `/endoauth audit` tail/query.
      Optional `redact_kick_reasons=true` collapses pre-auth client kicks to a generic message
      while keeping exact codes in server logs/audit.

Acceptance: an operator can rotate a server key, back up/restore, revoke a stolen laptop,
and onboard a returning player without hand-editing properties files. *(Server login/command flows
runtime-verified on standalone NeoForge 26.3.0.101 and Fabric 26.3 via `EndoauthMatrixHarness`; client
GUI screens compile-verified across both loaders and core keystore/invite flows unit-tested.)*

## Phase 3 — Compatibility scanner strictness (v0.2.x)

Goal: turn the basic report into a trustworthy preflight.

- [x] Add `compat_mode=warn|strict|off` to `endoauth.properties`. Default `warn`.
      In `strict`, abort startup on ERROR-level results (`SERVER_STARTING` on Fabric;
      `ServerAboutToStartEvent` on NeoForge before `Done`).
- [x] Escalate current findings:
      `online-mode=true` → WARN “premium-only; key fallback disabled”;
      `enforce-secure-profile=true` without No Chat Reports → WARN/ERROR for mixed servers (reading
      configured `DedicatedServerProperties.enforceSecureProfile` directly);
      conflicting auth/proxy mod IDs → WARN/ERROR.
- [x] Add mixin-target scanning: inspect loaded mods’ mixin configs (and nested jars where
      feasible) for targets touching `ServerLoginPacketListenerImpl`, `handleHello`,
      `handleKey`, `verifyLoginAndFinishConnectionSetup`, `authenticatedProfile`,
      `PlayerList.canPlayerLogin`, or GameProfile creation (`MixinScanner` + `java.lang.classfile` +
      `MiniJson`). Exclude Endoauth and known-safe companions/substrates (Fabric API networking,
      SkinRestorer with a note, No Chat Reports).
- [x] Keep detection metadata/reflection-only for optional companions (No Chat Reports,
      Floodgate). Never hard-link optional mods.
- [x] Surface the same report in `/endoauth compat` with a stable, copy-pasteable format.

Acceptance: with a dummy conflicting mixin mod present, strict mode fails startup and warn mode
prints the exact mod/mixin/reason; without it, a normal Fabric+SkinRestorer server reports OK.
*(Verified with 13 `CompatScanTest` unit tests per loader and standalone Fabric `26.3` / NeoForge
`26.3.0.101` runtime scenarios `S1`–`S5` via `CompatRuntimeVerifier`.)*

## Phase 4 — Floodgate / Geyser (v0.3.0)

Goal: Bedrock players via Geyser+Floodgate can join without a Java client mod.

Design constraints:

- Bedrock/Geyser clients cannot answer Fabric/NeoForge Java login challenges and cannot do
  Mojang Java `hasJoined`. Do not route them through the Ed25519 challenge or premium probe.
- Floodgate identity must be verified through Floodgate itself (API or reflection shim),
  never by username prefix/Gamertag alone.
- Bind accounts by Floodgate UUID/XUID-derived identity; keep the Java username/Gamertag as
  mutable display metadata. Decide canonical profile UUID handling with a real Floodgate test.

Tasks:

- [x] Add a runtime test environment with Geyser + Floodgate for MC 26.3 (Fabric first).
- [x] Add a `FLOODGATE`/`BEDROCK` mode or a verified-identity flag that skips `hasJoined`
      and key challenge only for connections Floodgate positively identifies.
- [x] Handle whitelist sync, pending approval, skins/capes, chat signing, and `enforce-secure-profile`
      interactions for Bedrock clients.
- [x] Prove a cracked Java client cannot spoof a Floodgate identity or claim a Bedrock name.

Acceptance: a Bedrock client joins a mixed server without Endoauth installed, binds to the
correct Floodgate UUID, survives a Gamertag/display-name change, and cannot be impersonated
by a Java client using the same display name.
*(Verified with 7 `FloodgatePolicyTest` + 14 `CompatScanTest` unit tests per loader (48 total/loader) and
standalone Fabric `26.3` (`0.20.1`) + NeoForge `26.3.0.101` runtime scenarios `F1`–`F7` against
Floodgate `2.2.7-b69` + Geyser `2.12.1-b1318`, including `floodgate_mode=enforce|shadow|off`,
Gamertag rename, `white-list=true` + `whitelist_gate=true` pending/approve, Java anti-spoof
blocks, and `enforce-secure-profile=true` strict preflight abort.)*

## Phase 5 — Abuse, privacy, and transport (v0.3.x–v1.0)

Goal: harden busy/public servers without breaking small private servers.

- [ ] Handshake fuzzing: malformed/truncated login payloads, oversized frames, slow-loris
      connections, and rapid reconnect loops must kick cleanly without hanging login tasks.
- [ ] Stronger per-IP/ASN rate limits and optional GeoIP/country anomaly alerts (opt-in,
      documented privacy impact, off by default).
- [ ] Optional gameplay transport encryption module (X25519 + HKDF-SHA256 → AES-GCM or
      ChaCha20-Poly1305) installed after any PROXY handler in the Netty pipeline.
      Document honestly: this is link encryption, not player-to-player E2E and not protection
      from the server operator.
- [ ] Optional player-to-player encrypted chat only as a separate, clearly experimental module.
      It breaks chat moderation/plugins by design; do not fold it into core auth.
- [ ] Metrics hooks/counters (joins, failures, pending approvals, enrollments) behind config;
      Prometheus only if there is a real consumer.
- [ ] Webhook/Discord alerts for brute-force bursts, pending approvals, and enrollments (opt-in).

Acceptance: public-server abuse tests (scanner, credential stuffing, slow login) degrade
gracefully, and operators can send alerts without exporting unnecessary player data.

## Phase 6 — Developer platform and releases (v1.0)

- [ ] Public API/events for other mods: `KeyEnrolled`, `KeyRevoked`, `AuthSucceeded`,
      `AuthFailed`, `PremiumBound`, `PendingApprovalCreated` (loader-agnostic common records).
- [ ] Protocol specification doc (`docs/PROTOCOL.md`) so compatible/headless test clients can be
      written without reading mixins.
- [ ] Headless protocol test client + Docker version/loader matrix in CI.
- [ ] `SECURITY.md` (reporting, threat model, `server.key`/`client.key` compromise runbook) and
      `CONTRIBUTING.md` (Stonecutter conventions, smoke-test recipes, mixin-priority rules).
      Explicit non-goals: no web portal/OAuth/Discord bot or external DB in core, no password
      fallback commands, no HWID/IP-lock defaults, no silent server-key re-pinning.
- [ ] Reproducible builds and signed releases; verify jars from CI match local builds.
- [ ] Modrinth/CurseForge publishing automation from GitHub Releases (Forgejo remains the
      primary git host; GitHub is the release/CI mirror).
- [ ] Translations for kick messages/commands if community demand appears.

## Additional handover ideas (review pass)

Small, concrete tickets worth doing alongside the phases above:

- **Storage versioning + migrations.** Add `storage.version` to `accounts.properties` /
  `pending.properties` now, before the format grows fields. Every future format change ships a
  migration plus fixture tests (old file → new file) so upgrades never wipe enrollments.
- **Automatic config backups.** Before rewriting accounts/pending/server-key files, keep the
  last N timestamped snapshots in `<config>/backups/` (configurable count, default small).
  Cheap insurance against a bad write or a bad command; pair with the atomic-write work above.
- **Config validation with friendly errors.** Invalid `endoauth.properties` values (bad booleans,
  out-of-range delay, unknown keys) should log one clear ERROR naming the key/value and fall back
  to defaults — never a stack-trace wall or silent clamp.
- **Session policy.** Decide and document one-session-per-account behavior: kick the old session
  on new login, allow concurrent devices, or allow concurrent sessions. Add `max_devices_per_account`
  (0 = unlimited) and an optional `max_sessions_per_account` to slow account farming.
- **Singleplayer/LAN guard.** Explicitly define behavior in integrated/singleplayer worlds:
  bypass auth for the local player, never premium-probe or kick the host, and do not create
  misleading pending entries from LAN guests unless the operator opts in.
- **Privacy retention for audit logs.** Configurable IP redaction/truncation and audit rotation
  (max file size / days). Security logs are useful; they are also personal data on public servers.
- **Message localization.** Move kick/command text behind a small language-key table so community
  translations do not require code edits. Keep machine-readable reason codes stable regardless.
- **Dependency and release automation.** Dependabot/Renovate for GitHub Actions + Gradle deps,
  SBOM generation on releases, and jar signing (e.g. minisign/signatures published next to jars).
  Verify one CI build from a clean checkout produces the same jar names as a local build.
- **Floodgate shadow mode first (done in Phase 4).** Shipped `floodgate_mode=enforce|shadow|off`
  (`floodgate_shadow` audit + compat report status), proved Java clients cannot spoof Floodgate
  accounts, and verified both `shadow` and `enforce` in runtime scenarios `F1`–`F7`.
- **NeoForge whitelist interim workaround (superseded).** Resolved in Phase 1 by moving NeoForge
  proofs into the login phase (`ServerLoginQueryMixin`) before `PlayerList.canPlayerLogin`.
- **Client keystore dedupe (done in Phase 1).** Merged Fabric and NeoForge client keystore/pin code
  into `dev.endoauth.common.ClientKeystore` with `ClientKeystoreTest`.

## Ideas parking lot (pick only with a user/problem attached)

- Invite codes: single-use, short-TTL codes that create a pending/manual slot without chat leakage.
- Discord/portal approval: bot button or web login that creates the same verified pending record.
- Temporary/event keys: expiring device enrollments for testers/guests.
- Multi-server shared store (SQLite/MySQL/Redis) only if a network actually needs it.
- Proxy support (Velocity) as a verifier adapter with signed forwarding; never silent downgrade.
- Post-quantum hybrid handshake. Explicitly low priority: complexity and compatibility cost are
  high, benefit for this threat model is speculative.
- Shadow-ban/honeypot/tarpit tricks. Explicitly deprioritized: easy to abuse, hard to operate,
  and they complicate support. Prefer rate limits, audit, and clear kicks.

## Suggested first tickets for the new maintainer

1. Publish `v0.1.0` GitHub Release and verify both jars attach.
2. NeoForge `white-list=true` renamed-login test; document or fix.
3. `/endoauth fingerprint` + invite pin string (server command only first).
4. `/endoauth export` + restore documentation.
5. Compat strict mode for `enforce-secure-profile=true` without No Chat Reports.
6. Floodgate spike: prove how a Floodgate profile reaches `startClientVerification` on Fabric.

## Local development quick reference

- Build: `./gradlew build --no-daemon`
- Tests: `./gradlew test`
- Fabric dev server: `./gradlew :26.3-fabric:runServer`
- Fabric dev client (fixed username + quickplay):
  `./gradlew :26.3-fabric:runClient --args='--username <name> --quickPlayMultiplayer 127.0.0.1:25565'`
- NeoForge dev server: `./gradlew :26.3-neoforge:runServer`
- NeoForge dev client:
  `./gradlew :26.3-neoforge:runClient -Pendoauth.testUsername=<name> -Pendoauth.testServer=127.0.0.1:25565`
- RCON in the local test `run/server.properties` is enabled with password `endoauth`
  (local test secret only; never reuse in production or commit real credentials).
- Runtime files live directly in the loader config dir (`run/config/` locally):
  `endoauth.properties`, `accounts.properties`, `pending.properties`, `audit.log`, `server.key`,
  and on clients `client.key`, `client.pub`, `servers.properties`.

## Definition of done for a change

- `./gradlew build` passes for both loaders.
- Relevant unit tests added/updated.
- Fabric runtime smoke test for login-path changes; NeoForge smoke test for loader changes.
- Docs updated in the same commit (`README.md` for users, `DESIGN.md` for invariants,
  `V1.md`/`ROADMAP.md` for scope).
- Commit and push to both remotes (Forgejo `origin`, GitHub `github`).
