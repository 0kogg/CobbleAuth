<img src="assets/icon.svg" width="64" height="64" alt="">

# CobbleAuth

Created in [T3 Code](https://t3.codes). (Formerly *Endoauth*.)

Authentication for offline, cracked, Bedrock (Floodgate), and mixed Minecraft servers on **Minecraft 26.3** (Fabric & NeoForge). See [DESIGN.md](DESIGN.md) for the specification, [docs/PROTOCOL.md](docs/PROTOCOL.md) for the wire protocol, [SECURITY.md](SECURITY.md) for the threat model & runbooks, [CONTRIBUTING.md](CONTRIBUTING.md) for developer setup, [RELEASE.md](RELEASE.md) for release notes/checksums, and [ROADMAP.md](ROADMAP.md) for the completed roadmap.

## Build

Requires a **full JDK 25** (not just a JRE) and Gradle 9.9.1 via the wrapper.

```sh
./gradlew build
```

Jars are produced in `versions/26.3-fabric/build/libs/` and `versions/26.3-neoforge/build/libs/`.
Both loaders use deterministic/reproducible archive settings.

## Server setup

For mixed offline/premium or Bedrock (Geyser + Floodgate) servers use `online-mode=false` and `enforce-secure-profile=false` (even with `online-mode=true`, Floodgate requires `enforce-secure-profile=false` unless No Chat Reports is installed).
No Chat Reports is an optional suggested companion for setups that hit profile-key/chat-signing issues; CobbleAuth does not hard-depend on it.

Runtime defaults live in `config/cobbleauth.properties` (legacy `config/endoauth.properties` is automatically migrated on first boot):

- Core & enrollment: `auto_enroll=true`, `whitelist_gate=false`, `premium_probe_delay_ms=900`, `max_devices_per_account=0`, `reserved_names=`, `reserve_probed_premium_names=true`, `max_enrollments_per_ip_per_hour=0`, `redact_kick_reasons=false`, `server_host=`
- Compatibility & Bedrock: `compat_mode=warn` (`warn|strict|off`), `floodgate_mode=enforce` (`enforce|shadow|off`)
- Storage, retention & localization: `max_config_backups=5`, `audit_redact_ips=false`, `audit_max_bytes=5242880`, `audit_retention_days=0`, `locale=en_us`
- Session & singleplayer/LAN guard: `session_policy=allow_concurrent` (`allow_concurrent|kick_old|reject_new`), `max_sessions_per_account=0`, `lan_auth_enabled=false`
- Abuse, privacy, alerts & optional transport: `login_timeout_seconds=30`, `geoip_anomaly_alerts=false`, `transport_encryption=false`, `experimental_e2e_chat=false`, `metrics_enabled=false`, `metrics_prometheus_port=0`, `webhook_url=`, `webhook_events=bruteforce,pending,enroll`, `webhook_include_ip=false`

## Data files & backups

Back up these files under your instance `config/` directory before upgrading or moving servers, or
run `/cobbleauth export` (owner-only) to generate a snapshot zip under `config/exports/` (CobbleAuth also keeps rolling backups under `config/backups/` before rewriting stores):

- **Server (`config/`):**
  - `server.key` — server Ed25519 identity keypair (**secret**, `0600` on POSIX; omitted from `/cobbleauth export` unless `include-key` is passed)
  - `accounts.properties` — versioned (`storage.version=1`) enrolled accounts, profile UUIDs, `xuid`, aliases, and public keys with per-device metadata
  - `pending.properties` — versioned (`storage.version=1`) verified premium, Floodgate, or reclaim identities awaiting `/cobbleauth approve`, `/cobbleauth reclaim`, or `/cobbleauth deny`
  - `cobbleauth.properties` — validated runtime configuration
  - `audit.log` — escaped, rotatable append-only security log (queryable via `/cobbleauth audit [count] [filter]`)
  - `lang/<locale>.json` — optional server localization overrides for kick messages
  - `geoip.tsv` — optional local-only CIDR → country/ASN table when `geoip_anomaly_alerts=true`
  - `backups/` & `exports/` — rolling snapshots and `/cobbleauth export` archives
  - `imports/` — operator-placed CSV/TSV/JSON/plain username lists for `/cobbleauth import usernames <filename>` (password hashes are never imported)
- **Client (`config/`):**
  - `client.key` — per-device Ed25519 private key (**secret**, `0600` on POSIX; PBKDF2 + AES-GCM encrypted when protected via in-game passphrase or `COBBLEAUTH_KEYSTORE_PASSPHRASE` / legacy `ENDOAUTH_KEYSTORE_PASSPHRASE`)
  - `client.pub` — corresponding device public key
  - `servers.properties` — normalized `host:port` server fingerprint pins

> **Warning:** Never share or commit `server.key` or `client.key`. To restore from an export archive,
> stop the server, unpack the desired files from `config/exports/cobbleauth-backup-*.zip` back into
> `config/` (`MANIFEST.txt` lists the snapshot metadata), and start the server again.

## Features

- **Loader-agnostic core & public API (`dev.cobbleauth.api`)**: Ed25519 crypto, atomic storage writes + `0600` key permissions, versioned migrations, rolling backups, friendly config validation, bounded `RateLimiter` (IP + subnet + account), bounded O(1) `ReplayCache`, escaped/rotatable `AuditLog`, `SessionTracker` policies, singleplayer/LAN guard, `Localization`, and `CobbleAuthApi` events (`KeyEnrolled`, `KeyRevoked`, `AuthSucceeded`, `AuthFailed`, `PremiumBound`, `PendingApprovalCreated`).
- **Shared login handshake & out-of-band server pinning**: full `challenge → proof → result` login handshake across Fabric and NeoForge with `/cobbleauth fingerprint [host]` invite generation (`cobbleauth://pin?host=...&fp=...` and `<host>#cobbleauth=<fp>`, with legacy `endoauth` invites accepted), pre-pinning, mismatch/re-pin confirmation screen, and TOFU fallback.
- **Client keystore & in-game UX**: deferred decryption to multiplayer join, in-game passphrase unlock prompt, and keystore management screen to encrypt keys or rotate passphrases.
- **Operator & player commands (`/cobbleauth`)**:
  - Owner commands: `authorize`, `unauthorize`, `reset`, `list`, `compat`, `fingerprint [host]`, `info <target>`, `pending` (clickable `[Approve]`/`[Reclaim]`/`[Deny]`), `approve <target>`, `deny <target>`, `reclaim <name> [mojangUuid] [confirm]`, `devices <name>` (clickable `[Revoke]`, `label`, `allow-enroll`), `revoke`, `revoke-all`, `reload`, `stats`, `metrics`, `audit [count] [filter]`, `export [include-key]`, `import whitelist`, and `import usernames <filename>`.
  - Non-op self-service: `/cobbleauth mydevices`, `/cobbleauth mydevices label <index> <label>`, and `/cobbleauth mydevices revoke <index> [confirm]`.
- **Name-squatting reclaim & protections**: `reserved_names`, `reserve_probed_premium_names`, `max_enrollments_per_ip_per_hour`, `max_devices_per_account`, per-account rate throttling, and explicit two-step `/cobbleauth reclaim` for Mojang-verified collisions.
- **Abuse, privacy, alerts & transport**: non-blocking scheduled probe delays, login timeout enforcement, strict frame bounds in `HandshakeWire`, opt-in local `GeoIpAdvisor`, opt-in `WebhookNotifier` (IP-redacted by default), opt-in Prometheus `MetricsServer` (`127.0.0.1:<port>/metrics`), opt-in `X25519 + HKDF-SHA256 → AES-256-GCM` link-layer transport encryption (`NettyTransportCipher`), and separate experimental E2E chat (`ExperimentalEncryptedChat`).
- **Startup compatibility preflight & mixin scanning (`CompatScan`, `MixinScanner`)**: `compat_mode=warn|strict|off`, scanning loaded mods and nested jars with `java.lang.classfile`.
- **Floodgate / Geyser Bedrock support (`FloodgateBridge`, `FloodgatePolicy`)**: reflection-only verification with `floodgate_mode=enforce|shadow|off`, canonical Floodgate UUID + XUID persistence, Gamertag rename survival, and Java anti-spoof enforcement.
