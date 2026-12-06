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

For mixed offline/premium or Bedrock (Geyser + Floodgate) servers use `online-mode=false` and `enforce-secure-profile=false` (even with `online-mode=true`, Floodgate requires `enforce-secure-profile=false` unless No Chat Reports is installed).
No Chat Reports is an optional suggested companion for setups that hit profile-key/chat-signing
issues; Endoauth does not hard-depend on it. Runtime defaults live in `config/endoauth.properties`
(`auto_enroll=true`, `whitelist_gate=false`, `premium_probe_delay_ms=900`, `max_devices_per_account=0`,
`reserved_names=`, `reserve_probed_premium_names=true`, `max_enrollments_per_ip_per_hour=0`,
`redact_kick_reasons=false`, `server_host=`, `compat_mode=warn`, `floodgate_mode=enforce`): like password registration, a first
key device enrolls automatically and a first verified premium or Floodgate UUID binds automatically unless the
operator opts into the whitelist gate. Previously authorized accounts always work.

## Data files & backups

Back up these files under your instance `config/` directory before upgrading or moving servers, or
run `/endoauth export` (owner-only) to generate a snapshot zip under `config/exports/`:

- **Server (`config/`):**
  - `server.key` — server Ed25519 identity keypair (**secret**; only included by `/endoauth export include-key`; rotating it breaks existing client pins unless clients re-pin via invite or explicit confirmation)
  - `accounts.properties` — enrolled accounts, profile UUIDs, `xuid` (for Floodgate accounts), aliases, and public keys with per-device labels and last-seen metadata
  - `pending.properties` — verified premium or Bedrock (Floodgate) UUIDs awaiting `/endoauth approve` or `/endoauth deny`
  - `endoauth.properties` — runtime settings (`auto_enroll`, `whitelist_gate`, `premium_probe_delay_ms`, `max_devices_per_account`, `reserved_names`, `reserve_probed_premium_names`, `max_enrollments_per_ip_per_hour`, `redact_kick_reasons`, `server_host`, `compat_mode`, `floodgate_mode`)
  - `audit.log` — append-only log of security-relevant actions (queryable via `/endoauth audit [count] [filter]`)
  - `exports/` — timestamped `endoauth-backup-*.zip` archives created by `/endoauth export`
  - `imports/` — operator-placed CSV/TSV/JSON/plain username lists for `/endoauth import usernames <filename>` (password hashes are never imported)
- **Client (`config/`):**
  - `client.key` — per-device Ed25519 private key (**secret**; PBKDF2 + AES-GCM encrypted when protected by passphrase or `ENDOAUTH_KEYSTORE_PASSPHRASE`)
  - `client.pub` — corresponding device public key
  - `servers.properties` — pre-pinned / TOFU server fingerprint pins

> **Warning:** Never share or commit `server.key` or `client.key`. To restore from an export archive,
> stop the server, unpack the desired files from `config/exports/endoauth-backup-*.zip` back into
> `config/` (`MANIFEST.txt` lists the snapshot metadata), and start the server again.

## Current state

- Loader-agnostic core: Ed25519 crypto, account store with per-device metadata (`label`, `lastIp`,
  `lastSeen`, `enrolledAt`), pending premium approvals, tab-safe audit log + querying, in-memory stats
  counters, session tracker, replay cache, rate limiter, backup exporter, username/whitelist importers,
  and hot-reloadable runtime config (`endoauth.properties`).
- Shared login handshake & out-of-band server pinning: full `challenge → proof → result` login
  handshake across Fabric and NeoForge with `/endoauth fingerprint [host]` invite generation
  (`endoauth://pin?host=...&fp=...` and `<host>#endoauth=<fp>`), pre-pinning via `#endoauth=<fp>`
  server addresses, an in-game mismatch/re-pin confirmation screen after `server.key` rotation, and
  TOFU fallback for unpinned hosts.
- Client keystore & in-game UX: passphrase-protected keys (`PBKDF2` + `AES-GCM` via
  `ENDOAUTH_KEYSTORE_PASSPHRASE` or in-game passphrase prompt deferred to multiplayer join), plus an
  in-game keystore screen to encrypt an existing key or change its passphrase.
- Operator & player commands (`EndoauthCommands`):
  - Owner commands: `authorize`, `unauthorize`, `reset`, `list`, `compat`, `fingerprint [host]`,
    `info <target>`, `pending` (with clickable `[Approve]` / `[Deny]`), `approve <target>`,
    `deny <target>`, `devices <name>` (with clickable `[Revoke]`), `devices <name> label <index> <label>`,
    `devices <name> allow-enroll`, `revoke <name> <index>`, `revoke-all <name>`, `reload`, `stats`,
    `audit [count] [filter]`, `export [include-key]`, `import whitelist`, and `import usernames <filename>`.
  - Non-op self-service: `/endoauth mydevices`, `/endoauth mydevices label <index> <label>`, and
    `/endoauth mydevices revoke <index> [confirm]` (requiring `confirm` to revoke the active session key).
- Claim protections & kick redaction: `reserved_names`, `reserve_probed_premium_names`,
  `max_enrollments_per_ip_per_hour`, `max_devices_per_account`, online operator alerts + log entries
  on new enrollments, and optional `redact_kick_reasons=true` while preserving detailed codes in server
  logs and `audit.log`.
- Startup compatibility preflight & mixin scanning (`CompatScan`, `MixinScanner`): supports
  `compat_mode=warn|strict|off` (default `warn`; `strict` aborts startup on `ERROR` findings via
  `SERVER_STARTING` on Fabric and `ServerAboutToStartEvent` on NeoForge), inspects loaded mods and
  nested jars (`META-INF/jars/` and `META-INF/jarjar/`) with `java.lang.classfile` for mixins
  touching `ServerLoginPacketListenerImpl`, `handleHello`, `handleKey`,
  `verifyLoginAndFinishConnectionSetup`, `authenticatedProfile`, `PlayerList.canPlayerLogin`, or
  `GameProfile` creation, reads configured `DedicatedServerProperties.enforceSecureProfile` directly
  so `online-mode=false` + `enforce-secure-profile=true` is caught without No Chat Reports,
  excludes Endoauth and known-safe companions/substrates (Fabric API networking, SkinRestorer with a
  note, No Chat Reports), detects optional companions via metadata/reflection only (never
  hard-linked), and exposes the same copy-pasteable report in `/endoauth compat`.
- Floodgate / Geyser Bedrock support (`FloodgateBridge`, `FloodgatePolicy`, `PremiumLoginMixin`):
  reflection-only verification (no compile-time Floodgate dependency) reads Floodgate's per-connection
  Netty channel attribute (`floodgate-player`) and cross-checks it against `FloodgateApi.getInstance().getPlayer(...)`
  before skipping `hasJoined` and Ed25519 queries. Binds `Accounts.Mode.FLOODGATE` by canonical
  Floodgate UUID (`getCorrectUniqueId()`) and persisted XUID (`account.<id>.xuid`), preserves UUIDs
  and skins across Gamertag renames, supports `whitelist_gate=true` + `/endoauth pending|approve|deny`
  + vanilla whitelist sync, routes Floodgate-linked accounts to `PREMIUM`, blocks Java clients from
  claiming or renaming onto bound/pending Bedrock names (`floodgate_spoof_blocked`), supports
  `floodgate_mode=enforce|shadow|off`, excludes Geyser/Floodgate as known-safe companions in `CompatScan`,
  and escalates `enforce-secure-profile=true` + Floodgate without No Chat Reports to `ERROR` even when
  `online-mode=true`.
- Fabric & NeoForge parity: login-phase handshake, stable profile UUIDs across renames via
  `PremiumLoginMixin`, vanilla whitelist sync (`white-list=true`), and shared Brigadier commands across
  both loaders.
- 48 unit tests per loader (96 total across Fabric and NeoForge) covering Ed25519 crypto, client
  keystore/pinning, invite URI/fragment parsing, verifier/enrollment protections, stats/audit,
  backup export/import, mod compatibility / mixin bytecode scanning, and Floodgate policy rules
  (`./gradlew build test --no-daemon`).

Both Fabric and NeoForge were runtime-verified locally (2026-12-06) across the full acceptance matrix
(`white-list` off, `white-list=true` + `whitelist_gate=true`, and Phase 2 operator/protection/export/import
flows, with a local mock Mojang discovery/session server): all 29 matrix checks (`A1a`–`A7`, `B1`–`B7`,
`C1`–`C9`) passed on both standalone NeoForge `26.3.0.101` and Fabric `26.3` (`0.20.1`), all
5 Phase 3 compatibility preflight checks (`S1`–`S5`: SkinRestorer OK in strict mode, dummy login-mixin
conflict abort in strict mode and report in warn mode, unmitigated `enforce-secure-profile=true` abort
in strict mode, and `compat_mode=off` bypass) passed on both loaders, and all 7 Phase 4 Floodgate/Geyser
runtime scenarios (`F1`–`F7` with real Floodgate `2.2.7-b69` + Geyser `2.12.1-b1318`: strict preflight boot,
modless Bedrock auto-bind, Gamertag rename preserving UUID + alias, anti-spoof rejection of modless/forged/key
Java clients, `white-list=true` + `whitelist_gate=true` pending approval + rename, `floodgate_mode=shadow`
audit without binding, and `enforce-secure-profile=true` + Floodgate strict abort) passed on both standalone
Fabric `26.3` (`0.20.1`) and NeoForge `26.3.0.101`.

