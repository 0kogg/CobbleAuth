# CobbleAuth 1 — Roadmap & Handover (Completed in `1.0.0`)

Last updated: 2026-12-06 (`v1.0.0`, rebranded from Endoauth)

This document records the completed v1.0.0 roadmap. See [DESIGN.md](DESIGN.md) for the
architecture specification, [docs/PROTOCOL.md](docs/PROTOCOL.md) for the wire protocol,
[SECURITY.md](SECURITY.md) for threat model and key-compromise runbooks, and
[CONTRIBUTING.md](CONTRIBUTING.md) for developer conventions.

## Current state (v1.0.0)

- Rebranded from Endoauth to **CobbleAuth** (`cobbleauth`, `dev.cobbleauth`, `/cobbleauth`) with
  automatic migration of `config/endoauth.properties`, `ENDOAUTH_KEYSTORE_PASSPHRASE` fallback,
  and legacy `endoauth://pin?` / `#endoauth=` invite parsing.
- Minecraft **26.1.2**, **26.2**, **26.3**, Java **25**, Stonecutter `0.10` (`fabric` + `neoforge`).
- Both Fabric and NeoForge run login-phase handshakes (`CobbleAuth` / `PremiumLoginMixin` /
  `ServerHandshake`), apply stable profile UUIDs + vanilla whitelist sync before
  `PlayerList.canPlayerLogin`, and share `CobbleAuthCommands`, `ClientKeystore`, `HandshakeWire`,
  `ServerHandshakeLogic`, and `ClientHandshakeLogic`.

## Security hardening backlog (completed)

- [x] **Atomic storage writes + key permissions.** `StorageFiles` writes to same-directory
  `<file>.tmp` + `FileChannel.force(true)` + atomic move (`ATOMIC_MOVE` with fallback) across
  `Accounts`, `PendingApprovals`, `CobbleAuth` (`server.key`, `cobbleauth.properties`), and
  `ClientKeystore` (`client.key`, `client.pub`, `servers.properties`), enforcing POSIX `0600` on
  `server.key` and `client.key`.
- [x] **Bound in-memory security state + non-blocking probe delay.** `RateLimiter` bounds IP,
  `/24`/`/48` subnet, and per-account maps at `10,000` entries each and counts attempts at
  `handleHello`; `ReplayCache` uses a bounded (`50,000`) O(1)-amortized eviction queue;
  `PendingApprovals` caps at `1,000` entries; `LoginAuthFallbackMixin` schedules probe delays
  non-blockingly via `CobbleAuth.scheduler()` and a bounded 64-slot `Semaphore`.
- [x] **Pin identity keying.** `InvitePin.normalizePinKey` keys strictly by normalized `host:port`
  (resolved socket IP:port fallback only, never bare `serverId`), and `ClientHandshake` disconnects
  with `CobbleAuthPinMismatchScreen` on mismatch.
- [x] **Name-squatting / non-destructive reclaim & rename flow.** Mojang-verified collisions with existing `KEY` accounts
  queue a `reclaim` candidate in `PendingApprovals`. `/cobbleauth reclaim <name> [mojangUuid] [move <newName>|wipe] confirm`
  defaults to moving the earlier `KEY` account to `<name>_1` (preserving its `internalId`, `profileUuid`, enrolled keys,
  inventory, claims, and whitelist slot) while binding `<name>` to the verified Mojang `PREMIUM` player, alongside
  `/cobbleauth rename <name> <newName>` and reservation checks blocking key renames onto reserved/pending/probed names.
- [x] **Audit/format safety.** `AuditLog.escapeField` escapes `\`, `\t`, `\r`, `\n`; `Accounts` and
  `PendingApprovals` sanitize commas/tabs/newlines in names, aliases, and device labels.

## Non-negotiable invariants

1. **No reusable shared secret.** Private device keys stay on the client; servers store public keys only.
2. **Premium means Mojang-verified.** Bound premium accounts never fall back to key auth.
3. **Name is not identity.** Premium binds by Mojang UUID; key binds by enrolled public key + internal ID; Floodgate binds by Floodgate UUID + XUID.
4. **Vanilla UUIDs on the wire.** Inventories, claims, permissions, and SkinRestorer key off the profile UUID.
5. **Stable profile before whitelist checks.** Both Fabric and NeoForge set `authenticatedProfile` and sync whitelist before `PlayerList.canPlayerLogin`.
6. **Replay/rate-limit/audit every security action.**
7. **Direct connections only in core.**
8. **`enforce-secure-profile=false` for mixed/key/Bedrock servers.**

## Phase 0 — Release stabilization (completed)

- [x] Runnable mod jars + `SHA256SUMS.txt` release staging (`-sources.jar` excluded).
- [x] `RELEASE.md` with setup, known limitations, upgrade/restore steps, and checksums.
- [x] Clean boot smoke-test, `256x256` icon rendered from `assets/icon.svg`, and explicit backup files documented.

## Phase 1 — NeoForge parity hardening (completed)

- [x] Login-phase custom query handshake (`ServerLoginQueryMixin`, `ClientLoginQueryMixin`, `LoginPayloads`) before `PlayerList.canPlayerLogin`.
- [x] NeoForge premium probe, renamed-key whitelist parity, `ClientKeystore` deduplication, and deprecated metadata cleanup.

## Phase 2 — Operator UX and safety (completed)

- [x] Out-of-band server pinning (`/cobbleauth fingerprint [host]`, `cobbleauth://pin?...`, `<host>#cobbleauth=...`, mismatch screen, TOFU fallback).
- [x] Deferred encrypted client key unlock (`CobbleAuthPassphraseScreen`, `CobbleAuthKeystoreScreen`).
- [x] `/cobbleauth export [include-key]`, `/cobbleauth import whitelist|usernames`.
- [x] Device administration (`devices`, `label`, `allow-enroll`, `revoke`, `revoke-all`, `mydevices`), claim protections, clickable UX, `info`/`deny`/`reload`/`stats`/`audit`, `redact_kick_reasons`.

## Phase 3 — Compatibility scanner strictness (completed)

- [x] `compat_mode=warn|strict|off`, `MixinScanner` (`java.lang.classfile`) across mods and nested jars, reflection-only companion detection, `/cobbleauth compat`.

## Phase 4 — Floodgate / Geyser (completed)

- [x] Reflection-only Floodgate verification (`FloodgateBridge`, `FloodgatePolicy`, `floodgate_mode=enforce|shadow|off`), canonical Floodgate UUID + XUID persistence, Gamertag rename survival, Java anti-spoof enforcement.

## Phase 5 — Abuse, privacy, and transport (completed)

- [x] **Handshake fuzzing & hardening:** Strict pre-allocation length caps in `HandshakeWire`, `login_timeout_seconds` enforcement against slow-loris logins, and fuzz test coverage (`Phase5And6Test`).
- [x] **Subnet rate limits & opt-in GeoIP anomaly alerts:** Per-`/24` & `/48` subnet throttling in `RateLimiter` plus local-only opt-in `GeoIpAdvisor` (`geoip_anomaly_alerts=false`, `config/geoip.tsv`).
- [x] **Optional gameplay transport encryption:** `TransportCrypto` (`X25519 + HKDF-SHA256 → AES-256-GCM`) and `NettyTransportCipher` (`transport_encryption=false`), installed after any `PROXY` handler (`cobbleauth_decrypt`/`cobbleauth_encrypt`) and documented as link encryption (not player-to-player E2E or operator-opaque).
- [x] **Optional experimental E2E chat:** Separate `ExperimentalEncryptedChat` module behind `experimental_e2e_chat=false`.
- [x] **Metrics & Prometheus exporter:** `Stats` + `MetricsServer` (`metrics_enabled=false`, loopback `127.0.0.1:<metrics_prometheus_port>/metrics`, and `/cobbleauth metrics`).
- [x] **Opt-in Webhook/Discord alerts:** Async `WebhookNotifier` (`webhook_url=`, `webhook_events=bruteforce,pending,enroll`, `webhook_include_ip=false`).

## Phase 6 — Developer platform and releases (completed)

- [x] **Public API/events:** `dev.cobbleauth.api.CobbleAuthApi` with `KeyEnrolled`, `KeyRevoked`, `AuthSucceeded`, `AuthFailed`, `PremiumBound`, and `PendingApprovalCreated`.
- [x] **Protocol specification doc:** [docs/PROTOCOL.md](docs/PROTOCOL.md).
- [x] **Headless protocol test client + Docker CI:** Headless client & fuzz tests in `Phase5And6Test` plus `docker/Dockerfile` and `.github/workflows/build.yml` `docker-matrix` job.
- [x] **`SECURITY.md` and `CONTRIBUTING.md`:** Added threat model, key-compromise runbooks, non-goals, Stonecutter conventions, and mixin rules.
- [x] **Reproducible builds, SBOM & signing hooks:** Deterministic archive timestamps/ordering in Gradle, `SBOM.spdx.json` generation, and optional `MINISIGN_SECRET_KEY` signing hook in `.github/workflows/build.yml`.
- [x] **Dependency & release publishing automation:** `.github/dependabot.yml` plus release-triggered `publish` job hooks for `MODRINTH_TOKEN` / `CURSEFORGE_TOKEN`.
- [x] **Message localization:** `Localization` backed by bundled `assets/cobbleauth/lang/en_us.json` and `config/lang/<locale>.json` overrides, preserving stable machine-readable reason codes.

## Additional handover items (completed)

- [x] **Storage versioning + migrations:** `storage.version=1` in `accounts.properties` and `pending.properties` with v0 → v1 migration and fixture tests, plus automatic `endoauth.properties` → `cobbleauth.properties` migration.
- [x] **Automatic config backups:** Rolling snapshots in `config/backups/` (`max_config_backups=5`) via `StorageFiles.snapshotBackup`.
- [x] **Config validation with friendly errors:** `CobbleAuthConfig` logs clear `ERROR` messages naming invalid/out-of-range/unknown keys and falls back to defaults.
- [x] **Session policy:** `session_policy=allow_concurrent|kick_old|reject_new` and `max_sessions_per_account` enforced across login and cleaned up on disconnect.
- [x] **Singleplayer/LAN guard:** Memory connections always bypass; singleplayer LAN guests bypass unless `lan_auth_enabled=true`.
- [x] **Privacy retention for audit logs:** `audit_redact_ips`, `audit_max_bytes`, and `audit_retention_days` in `AuditLog`.
- [x] **Whitelist UX, kick formatting & default enrollment cap:** `/cawhitelist` synced with `whitelist_gate` and `whitelist.json`, unified `[CobbleAuth]` gradient + `Solution:` kick screens for both modded and unmodded clients (including `premium_unverified` on failed Mojang checks), and a default `max_enrollments_per_ip_per_hour=5`.

---

## Completed Roadmaps (Included in `v1.0.0`)

### Phase 7 — Player Recovery, Client Polish & Cleanup (Completed)

- [x] **One-time recovery & PC-transfer bundles:** Added single-use hashed recovery codes (`/cobbleauth mydevices recovery` + `/cobbleauth recover <name> <code>` enabling `allowNextDeviceEnroll`), plus PBKDF2 + AES-GCM encrypted client device bundle export/import (`ClientKeystore.exportEncryptedBundle` / `importEncryptedBundle`) and keypair rotation in `CobbleAuthBundleScreen`.
- [x] **In-game pinned servers manager:** Upgraded `CobbleAuthClientScreen` (`Device & Key`, `Pins` with copy/unpin/invite-save, `Client Config`, and `Transfer / Rotate`) plus 128-bit (`32`-hex) fingerprints across `Crypto`, `InvitePin`, and `servers.properties`.
- [x] **Stale account pruning & pending TTL:** Added `createdAt` / `lastLoginAt` tracking in `Accounts`, `/cobbleauth prune <days> [confirm]`, and automatic `pending_ttl_hours=168` expiration in `PendingApprovals`.
- [x] **Community localizations:** Shipped built-in translations for `en_us`, `es_es`, `pt_br`, `vi_vn`, `id_id`, and `ru_ru` with `Solution:` disconnect styling.

### Phase 8 — Moderation, Policy & Observability (Completed)

- [x] **Optional minimum client version gate:** Added `min_client_version` in `CobbleAuthConfig` + enforcement in `ServerHandshakeLogic` (`client_outdated` kick screen).
- [x] **Operator IP / subnet investigation:** Added `/cobbleauth lookup <ip|subnet|name>` across accounts/aliases/devices/pending/audit logs, plus aliases/timestamps/recovery count in `/cobbleauth info`.
- [x] **Interactive webhook formatting & account merge:** Added `webhook_format=text|discord|auto` (Discord embed payloads in `WebhookNotifier`) and `/cobbleauth merge <source> <target> [confirm]`.

### Phase 9 — Proxy Forwarding & Hardware Identity Foundation (Completed Core / Optional External Plugins)

- [x] **Signed proxy forwarding envelope (`cobbleauth-proxy-v1`):** Implemented `ProxyForwarding` (`signEnvelope`, `encodeEnvelope`, `decodeEnvelope`, `verifyEnvelope`) with `proxy_forwarding=off|verify`, `proxy_public_key`, and `proxy_max_skew_seconds` in core (`docs/PROTOCOL.md`).
- [x] **Hardware / PKCS#11 keystore provider hook:** Implemented `HardwareKeySupport` (`SunPKCS11` detection, provider configuration, and token key loader).
- [ ] **External standalone proxy companion jars (optional future companion repo):** Standalone Velocity / BungeeCord proxy plugins that emit `cobbleauth-proxy-v1` envelopes live outside this Fabric/NeoForge Stonecutter mod repository.

---

## Planned & Ongoing Roadmap (`1.1.0` & Future `v2`)

### Phase 10 — Protocol Versioning, Non-Breaking Negotiation & Mismatch UX (`1.1.0` Groundwork)

- [x] **Frozen header-first outer envelope (`HandshakeWire`):** Prefix every `Challenge`, `Proof`, and `AuthResult` packet with `ProtocolHeader` (`[magic=0x43415631, minProtocol, maxProtocol, modVersion, downloadUrl, capabilities]`) *before* crypto or payload decoding so breaking changes in future major versions never trigger `DecoderException`, `requires_mod`, or false MITM errors on older clients. Channel IDs (`cobbleauth:challenge`, `cobbleauth:result`) remain permanent.
- [x] **Privacy-preserving protocol floor & download knobs:** Always send integer protocol bounds independently of `send_client_version=false` (`"hidden"`), plus `min_protocol` (default `1`) and configurable `download_url` (default GitHub Releases) in `CobbleAuthConfig` / `cobbleauth.properties`.
- [x] **Friendly Version Mismatch UX (`CobbleAuthVersionMismatchScreen` + `upgrade_required`):** Pre-crypto client checks & disconnect-safe `ClientHandshakePacketListenerImplMixin` hook open an interactive mismatch screen comparing local vs server versions (plus one-click `[Enable & Reconnect]` when `send_client_version=false`, `[Open Download Page]`, `[Copy Link]`, and `[Back]`), backed by localized `upgrade_required` / `client_outdated` disconnect reasons across all 6 bundled languages and `crowdin.yml` community translation config.
- [x] **Codebase cleanup & adapter parity:** Shared `LoginProfileHelper` + `ServerHandshakeLogic.remoteIp`/`normalizeName` across Fabric & NeoForge, reused per-handler `Cipher` instances in `NettyTransportCipher`, and removed unwired `ExperimentalEncryptedChat` bloat (`experimental_e2e_chat` ignored safely on config upgrade).

### Phase 11 — CAKE ("CobbleAuth Key Exchange"), Shared Vault & Full GUI Localization (`1.1.0`)

- [x] **Shared Per-PC Identity Vault (`ClientConfig` + `ClientKeystore`):** Added `vault_scope=shared|instance` (default `shared`), resolving OS-standard user data folders (`%APPDATA%\CobbleAuth`, `~/Library/Application Support/CobbleAuth`, `$XDG_DATA_HOME/cobbleauth` / `~/.local/share/cobbleauth`) with writability fallback, per-vault OS keyring scoping, and safe non-destructive migration from legacy instance configs.
- [x] **CAKE Signed Whitelist Invites (`InviteTokens` + `/cawhitelist invite`):** Ed25519-signed invite links embedded inside `#cobbleauth=<fp>&invite=<token>` / `cobbleauth://pin?...&invite=<token>`, transported over port `25565` in `HandshakeWire.Proof` (`CAP_INVITE_TOKEN`), redeemed post-signature, and synced with `whitelist.json`.
- [x] **CAKE Live New-PC Linking (`DeviceLinkCodes` + `CobbleAuthDeviceLinkScreen`):** 5-minute 6-character pairing codes (`/cobbleauth mydevices link`, `/cobbleauth devices <player> link`), online session `[Allow Next Device Once]` prompt (`/cobbleauth mydevices allow-once`), and an interactive disconnect screen supporting pairing & recovery codes (`CAP_LINK_CODE`).
- [x] **CAKE Multiplayer HTTPS Padlock (`StatusBeacon` + `status_beacon=true`):** Signed Ed25519 status JSON in `ClientboundStatusResponsePacket` verified against saved server pins with temporary crisp pixel-art padlocks and localized tooltips on server list entries (custom designer icons pluggable).
- [x] **100% Crowdin GUI Localization:** Migrated all client GUI screens to `Component.translatable("cobbleauth.gui...")` with full key and placeholder parity across all 6 bundled locales (`en_us`, `es_es`, `pt_br`, `vi_vn`, `id_id`, `ru_ru`).

- [ ] **Future `v2` non-breaking multi-codec & storage migration:** When `v2` protocol features are added, negotiate `Math.min(serverMax, clientMax)`, gate optional features behind `capabilities` flags, keep Packet #1 (`Challenge`) `v1`-compatible with side-by-side `case 1` / `case 2` dispatch, and snapshot `.v1.bak` backups before bumping `storage.version`.
- [ ] **Future ideas (unscheduled):** Minecraft `1.21.x` backport if community demand warrants maintaining an additional Stonecutter branch.
