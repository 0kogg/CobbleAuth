# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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
