# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-08

### Added

- **CAKE ("CobbleAuth Key Exchange") Suite over Port `25565`:**
  - **Signed Whitelist Invites (`InviteTokens`, `/cawhitelist invite [uses] [hours]`):** Servers generate Ed25519-signed single- or multi-use invite links (`<host>#cobbleauth=<fp>&invite=<token>` / `cobbleauth://pin?...&invite=<token>`) with `list` / `revoke`, automatically pinning the server identity and whitelisting new invited players inside the login handshake (`CAP_INVITE_TOKEN`) without opening extra ports.
  - **Live New-PC Device Linking (`DeviceLinkCodes`, `CobbleAuthDeviceLinkScreen`):** Added 5-minute 6-character pairing codes (`/cobbleauth mydevices link`, `/cobbleauth devices <player> link`), online `[Allow Next Device Once]` alerts (`/cobbleauth mydevices allow-once`), and an interactive disconnect screen on `unknown_key` supporting pairing codes and backup recovery codes (`CAP_LINK_CODE`).
  - **Multiplayer HTTPS Authenticity Padlock (`StatusBeacon`, `status_beacon=true`):** Servers embed an Ed25519-signed status beacon inside `ClientboundStatusResponsePacket` JSON (ignored cleanly by vanilla clients); modded clients verify against saved pins and render status padlocks (`Verified`, `Protected`, `Update Required`, `Key Mismatch`) with localized tooltips next to ping bars.
- **Shared Per-PC Identity Vault (`vault_scope=shared|instance`):**
  - Client keys and server pins now default to a shared per-PC folder (`%APPDATA%\CobbleAuth` on Windows, `~/Library/Application Support/CobbleAuth` on macOS, `$XDG_DATA_HOME/cobbleauth` / `~/.local/share/cobbleauth` on Linux) so players switch Prism/Modrinth/modpack instances without re-enrolling every launch, with safe legacy migration and automatic fallback to instance `config/` when unwritable.
- **Protocol Version Negotiation, Version Mismatch UI & 100% Crowdin GUI Localization:**
  - Added frozen header-first `ProtocolHeader` framing (`0x43415631`, `minProtocol`, `maxProtocol`, `modVersion`, `downloadUrl`, `capabilities`) across `Challenge`, `Proof`, and `AuthResult`, server `min_protocol` / `download_url`, `upgrade_required`, interactive `CobbleAuthVersionMismatchScreen`, `crowdin.yml`, and full `cobbleauth.gui.*` localization across all 6 bundled locales (`en_us`, `es_es`, `pt_br`, `vi_vn`, `id_id`, `ru_ru`).
- **Vanilla-Style `/cawhitelist` & Renovated `/cobbleauth` UX:**
  - Switched `[CobbleAuth]` branding to a green gradient and renovated `/cawhitelist` (`commands.whitelist.*` localization, online-player `add` suggestions, single-line clickable `status` & `list`) and `/cobbleauth` menus/outputs (`Mode` badges, relative timestamps, tab completions, and `/cobbleauth alerts [on|off]` with `notify_enrollments_in_chat=false` by default).

### Changed

- **Transport Cipher & Cleanup:** `NettyTransportCipher.Encoder` and `Decoder` now reuse a per-handler `AES/GCM/NoPadding` `Cipher` instance (`TransportCrypto.newAesGcmCipher()`), Fabric/NeoForge handshake adapters share `LoginProfileHelper` / `ServerHandshakeLogic` helpers cleanly, and removed the unwired `ExperimentalEncryptedChat` module (`experimental_e2e_chat` legacy property remains safely ignored on upgrade).

## [1.0.0] - 2026-12-06 (CobbleAuth 1)

### Added

- **Non-destructive `/cobbleauth reclaim` & `/cobbleauth rename`:** Reclaiming a username for a verified Mojang owner now defaults to moving the earlier `KEY` account to the next free Minecraft-valid suffixed name (e.g., `<name>_1`, preserving its `internalId`, `profileUuid`, enrolled keys, inventory, claims, and whitelist access; `move <newName>` and destructive `wipe` remain available). Added `/cobbleauth rename <name> <newName>` for operator renames of `KEY` accounts, plus reservation checks preventing enrolled `KEY` accounts from renaming onto reserved, pending, or probed-premium names.
- **Friendly `Solution:` kick screens (including modless clients) & 6 locales:** Unified `Messages` disconnect formatting with the gradient `[CobbleAuth]` header and highlighted `Solution:` steps across pre-auth, Floodgate, `client_outdated`, and failed Mojang `hasJoined` (`premium_unverified`) disconnects, plus bundled translations for `en_us`, `es_es`, `pt_br`, `vi_vn`, `id_id`, and `ru_ru`.
- **128-bit fingerprints (`32` hex):** Upgraded `Crypto.fingerprint` and `InvitePin` server pins from 64-bit (`16` hex) to 128-bit (`32` hex) ahead of `v1.0.0`.
- **Recovery, bundles, pruning, moderation & core proxy forwarding:** Added one-time recovery codes (`/cobbleauth mydevices recovery`, `/cobbleauth recover <name> <code>`), encrypted `.bundle` device transfer & key rotation (`CobbleAuthBundleScreen`), `/cobbleauth prune <days> [confirm]`, `pending_ttl_hours=168`, `min_client_version`, `/cobbleauth lookup <ip|subnet|name>`, `/cobbleauth merge <source> <target> [confirm]`, `webhook_format=text|discord|auto`, `ProxyForwarding` (`cobbleauth-proxy-v1`), `HardwareKeySupport` (`SunPKCS11`), and default `max_enrollments_per_ip_per_hour=5`.

## [0.4.0-beta.1] - 2026-12-06

### Added

- **Rebrand to CobbleAuth (`dev.cobbleauth`):** Renamed mod ID (`cobbleauth`), command (`/cobbleauth`), packages, resources, icon, and docs to CobbleAuth (`https://github.com/0kogg/CobbleAuth`), with automatic migration of `config/endoauth.properties`, `ENDOAUTH_KEYSTORE_PASSPHRASE` fallback, and legacy `endoauth://` / `#endoauth=` invite parsing.
- **Security hardening & storage safety:** Added `StorageFiles` (same-dir `.tmp` + `fsync` + atomic move, POSIX `0600` on `server.key` and `client.key`, rolling backups under `config/backups/`), `storage.version=1` migrations in `Accounts` and `PendingApprovals`, comma/field sanitization, reversible TSV escaping + IP redaction + size/age rotation in `AuditLog`, bounded `RateLimiter` (IP + `/24`/`/48` subnet + account), bounded O(1) `ReplayCache`, non-blocking scheduled probe fallback in `LoginAuthFallbackMixin`, friendly `CobbleAuthConfig` validation, and explicit two-step `/cobbleauth reclaim <name> [mojangUuid] [confirm]` for squatted names.
- **Session & singleplayer/LAN guards:** Added `session_policy` (`allow_concurrent|kick_old|reject_new`), `max_sessions_per_account`, disconnect cleanup hooks on Fabric & NeoForge, and `lan_auth_enabled=false` singleplayer/LAN bypass.
- **Abuse, privacy, alerts & optional transport (`Phase 5`):** Added strict bounded wire framing (`HandshakeWire`, `ServerHandshakeLogic`, `ClientHandshakeLogic`), `login_timeout_seconds`, opt-in local `GeoIpAdvisor`, opt-in IP-minimized `WebhookNotifier`, opt-in loopback Prometheus `MetricsServer` + `/cobbleauth metrics`, opt-in `X25519 + HKDF-SHA256 -> AES-256-GCM` Netty link encryption (`TransportCrypto`, `NettyTransportCipher`), and separate experimental `ExperimentalEncryptedChat`.
- **Developer platform & release automation (`Phase 6`):** Added public event bus (`dev.cobbleauth.api`: `KeyEnrolled`, `KeyRevoked`, `AuthSucceeded`, `AuthFailed`, `PremiumBound`, `PendingApprovalCreated`), `Localization` (`assets/cobbleauth/lang/en_us.json` + `config/lang/` overrides), `docs/PROTOCOL.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docker/Dockerfile`, `.github/dependabot.yml`, deterministic archive builds, SPDX SBOM generation, and release publishing hooks in CI, plus `SecurityHardeningTest` and `Phase5And6Test` (headless protocol client & handshake fuzzing).
- **Client GUI, OS Keyring & `/cawhitelist` (`0.4.0-beta.1`):** Added `ClientConfig` (`config/cobbleauth-client.properties`), Cloth Config primary UI (`CobbleAuthClothConfig`) + improved fallback GUI (`CobbleAuthClientScreen`) + optional Mod Menu & NeoForge Config hooks, cross-platform `OsKeyring` wrapping (`auto` / `os_keyring` / `passphrase` / `game_folder` `cobbleauth-DoNotCopyThisFolder` / `manual`), randomized passphrase generator (`CobbleAuthPassphraseManageScreen`), hidden on-screen keys/fingerprints, `UpdateChecker`, and `/cawhitelist` (`/cobbleauth whitelist`) with `WhitelistSupport` enforcement that preserves enrolled device keys when unwhitelisting.

### Historical Pre-Rebrand Notes (`Endoauth` pre-1.0.0)

- **Floodgate / Geyser Bedrock integration (`v0.3.0`):** Added reflection-only Floodgate channel verification (`FloodgateBridge`, `ConnectionAccessor`, `FloodgateLoginState`) cross-checking the `floodgate-player` Netty channel attribute against `FloodgateApi.getInstance().getPlayer(...)`, `Accounts.Mode.FLOODGATE` with persisted `xuid` and canonical Floodgate UUID (`getCorrectUniqueId()`), `FloodgatePolicy` (auto-bind, Gamertag rename + alias tracking, linked Bedrock -> `PREMIUM` handling, `whitelist_gate=true` + `PendingApprovals` mode/xuid persistence, vanilla whitelist sync, skin/property preservation), Java anti-spoof enforcement (`floodgate_spoof_blocked` audit), `floodgate_mode=enforce|shadow|off`, and `CompatScan` updates (known-safe companion exclusions for Floodgate/Geyser + `enforce-secure-profile=true` ERROR escalation even with `online-mode=true`), with `FloodgatePolicyTest` and `CompatScanTest` expanding the suite to 48 unit tests per loader (96 total).
- **Compatibility preflight strictness & mixin scanning:** Added `compat_mode=warn|strict|off` (`endoauth.properties`), `MixinScanner` (`java.lang.classfile` + `MiniJson`) inspecting common/server mixin configs and nested jars (`META-INF/jars/`, `META-INF/jarjar/`) for targets touching `ServerLoginPacketListenerImpl`, `handleHello`, `handleKey`, `verifyLoginAndFinishConnectionSetup`, `authenticatedProfile`, `PlayerList.canPlayerLogin`, or `GameProfile` creation, reflection-only Floodgate detection (`org.geysermc.floodgate.api.FloodgateApi`), SkinRestorer known-safe companion exclusion + note, escalated `online-mode` / `enforce-secure-profile` / auth & proxy conflict findings reading `DedicatedServerProperties.enforceSecureProfile`, and a stable copy-pasteable `/endoauth compat` format with `CompatScanTest` expanded to 13 tests (40 per loader, 80 total).
- **Out-of-band server pinning:** Added `/endoauth fingerprint [host]` (`endoauth://pin?host=...&fp=...` and `<host>#endoauth=<fp>`), `InvitePin` parsing/formatting, client pre-pinning from multiplayer server addresses (`ServerAddressMixin` / `ConnectScreenMixin`), and `EndoauthPinMismatchScreen` for explicit confirmation after `server.key` rotation (preserving TOFU as fallback).
- **In-game client keystore UX:** Deferred encrypted `client.key` unlocking to the first multiplayer join (`JoinMultiplayerScreenMixin`, `EndoauthPassphraseScreen`) and added `EndoauthKeystoreScreen` to encrypt a plaintext key or change passphrases.
- **Backup & import:** Added owner-only `/endoauth export [include-key]` (`BackupExport` writing timestamped `config/exports/endoauth-backup-*.zip` + `MANIFEST.txt`) and `/endoauth import whitelist` / `/endoauth import usernames <filename>` (`AccountImporter` supporting CSV/TSV/JSON/plain lists while ignoring password hashes).
- **Device/session administration & self-service:** Tracked per-device `label`, `lastIp`, `lastSeen`, and `enrolledAt` in `Accounts`; added `max_devices_per_account`, `/endoauth devices <name> label <index> <label>`, `/endoauth devices <name> allow-enroll`, `/endoauth revoke-all <name>`, and non-op `/endoauth mydevices [label|revoke <index> [confirm]]`.
- **First-join claim protections & redaction:** Added `reserved_names`, `reserve_probed_premium_names`, `max_enrollments_per_ip_per_hour`, `redact_kick_reasons`, `server_host`, and online operator chat + log alerts on new device enrollment.
- **Operator UX & telemetry:** Added `/endoauth info <target>`, `/endoauth deny <target>`, `/endoauth reload`, clickable `[Approve]`/`[Deny]`/`[Revoke]` links in `pending`/`devices`, `/endoauth stats`, and `/endoauth audit [count] [filter]` with tab/newline log sanitization.

### Changed

- **NeoForge login-phase parity:** Replaced NeoForge's configuration-phase payload/task handshake with login-phase custom query mixins (`ClientboundCustomQueryPacketMixin`, `ServerboundCustomQueryAnswerPacketMixin`, `ServerLoginQueryMixin`, `ClientLoginQueryMixin`, `LoginPayloads`), applying stable profile UUIDs and vanilla whitelist sync before `PlayerList.canPlayerLogin` (resolving the `white-list=true` renamed-key caveat).
- **Hardened login disconnect & premium guards:** Added an `endoauth$disconnected` guard at `verifyLoginAndFinishConnectionSetup` head in `PremiumLoginMixin` and connection/UUID-premium checks in Fabric `ServerHandshake`.
- **Deduplicated `ClientKeystore`:** Consolidated Fabric and NeoForge client key/pin management into `dev.endoauth.common.ClientKeystore` with unit tests (`ClientKeystoreTest`), expanding the suite to 30 tests per loader (60 total).
- **NeoForge metadata & build cleanup:** Updated `neoforge.mods.toml` (`logoFile`, `endoauth.neoforge.mixins.json`) and replaced deprecated `project.findProperty` calls in `build.neoforge.gradle.kts` with `providers.gradleProperty`.

## [0.1.0] - 2026-12-06

### Added

- Loader-agnostic core (`dev.endoauth.common`): Ed25519 crypto, domain-separated challenge/proof transcripts, account store (`accounts.properties`), pending premium approval queue (`pending.properties`), append-only audit log (`audit.log`), in-memory replay cache, per-IP rate limiter, and runtime config (`endoauth.properties` with `auto_enroll=true`, `whitelist_gate=false`, `premium_probe_delay_ms=900`).
- Fabric login-phase adapter (`26.3-fabric`): `challenge -> proof -> result` handshake, TOFU server fingerprint pinning (`servers.properties`) with hard-fail on change, pretty kick messages, and vanilla whitelist auto-sync.
- Premium probe and stable identity (`PremiumLoginMixin`, `LoginAuthFallbackMixin`): forces vanilla `State.KEY` for known premium accounts and unknown names, binds verified Mojang UUIDs automatically (or queues in `/endoauth pending` when `whitelist_gate=true`), falls back to the key challenge after a randomized delay for non-premium names, and preserves profile UUIDs across renames for key accounts.
- Passphrase-encrypted client device keystore (`KeystoreCrypto`) via `ENDOAUTH_KEYSTORE_PASSPHRASE` (PBKDF2-HMAC-SHA256 + AES-GCM), with a plaintext fallback and warning when unset.
- NeoForge configuration-phase adapter (`26.3-neoforge`) with key handshake and owner commands (basic key login and renamed-account fallback smoke-tested locally with vanilla whitelist disabled).
- Startup compatibility scan (`CompatScan` and `/endoauth compat`): checks `online-mode`, `enforce-secure-profile`, optional No Chat Reports (`nochatreports`), Floodgate presence (detection only), and known conflicting auth/proxy mods.
- Owner management commands: `/endoauth help`, `authorize`, `unauthorize`, `reset`, `list`, `compat`, `pending`, `approve`, `devices`, and `revoke`.
- 17 unit tests covering Ed25519 crypto, keystore encryption, verifier/enrollment policy, and compatibility reporting.
- Deduplicated shared Brigadier command handlers (`EndoauthCommands`) and kick message formatting (`Messages`) into `dev.endoauth.common`.
- Audited and aligned `README.md`, `DESIGN.md`, and `V1.md` with the current implementation.
- Release stabilization: added `RELEASE.md` (supported versions, setup, known limitations, checksum verification, Modrinth metadata checklist, release-notes template), documented explicit server/client backup files in `README.md`, updated `assets/endoauth/icon.png` to a 256x256 PNG rendered from `assets/icon.svg`, and updated GitHub Actions release staging to attach runnable mod jars only plus `SHA256SUMS.txt`.
