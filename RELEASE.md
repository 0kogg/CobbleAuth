# CobbleAuth 1 (`v1.0.0`) Release Guide & Notes Template

## Release assets policy

GitHub Releases attach runnable mod jars only, plus a checksum manifest and SPDX SBOM:

- `cobbleauth-fabric-<version>+<mc>.jar`
- `cobbleauth-neoforge-<version>+<mc>.jar`
- `SHA256SUMS.txt`
- `SBOM.spdx.json`

`-sources.jar` artifacts are intentionally excluded from GitHub Release assets; GitHub generates source archives automatically per tag.

## Supported versions & dependencies (`v1.0.0`)

- **Minecraft:** `26.1`, `26.1.1`, `26.1.2`, `26.2`, `26.3`
- **Java:** `25+` (a **full JDK 25** is required to build from source)
- **Fabric:** Fabric Loader `>=0.18.4` (`0.19.5` / `0.20.1` tested) and **Fabric API** (required)
- **NeoForge:** `26.1.x`, `26.2.x`, `26.3.x`
- **Recommended client mods:** [Cloth Config](https://modrinth.com/mod/cloth-config) (`cloth-config` on Fabric / `cloth_config` on NeoForge) and [Mod Menu](https://modrinth.com/mod/modmenu) on Fabric (built-in fallback UI included if absent)
- **Optional suggested companion:** No Chat Reports (`nochatreports`) for mixed/offline/Bedrock setups

## Minimal server configuration

Set these in `server.properties` for mixed offline/premium or Bedrock (Geyser + Floodgate) servers:

```properties
online-mode=false
enforce-secure-profile=false
```

CobbleAuth writes default runtime settings to `config/cobbleauth.properties` on first launch
(migrating any existing `config/endoauth.properties` automatically):

```properties
auto_enroll=true
whitelist_gate=false
premium_probe_delay_ms=900
max_enrollments_per_ip_per_hour=5
```

To use whitelist mode in-game, run `/cawhitelist on` and `/cawhitelist add <player>` (supports offline/cracked and Mojang usernames while keeping `whitelist_gate` synced with `whitelist.json`).

## Known limitations (`v1.0.0`)

- **Direct connections only:** No Velocity or BungeeCord signed forwarding adapter in core.
- **Link encryption is opt-in:** `transport_encryption=true` protects bytes on the wire from passive observers, not from the server operator.

## Upgrade notes & backup files

Existing `v0.1.0`–`v0.3.0` (`Endoauth`) `accounts.properties`, `pending.properties`,
`endoauth.properties`, `server.key`, `client.key`, and `servers.properties` files migrate
automatically to `CobbleAuth` (`storage.version=1`, `config/cobbleauth.properties`).

Back up these files before upgrading, migrating servers, or editing configs, or run
`/cobbleauth export` (owner-only) to create a timestamped archive under `config/exports/`:

- **Server (`config/`):**
  - `server.key` *(secret, `0600` on POSIX — omitted from `/cobbleauth export` by default; pass `/cobbleauth export include-key` to include it)*
  - `accounts.properties`
  - `pending.properties`
  - `cobbleauth.properties`
  - `audit.log`
- **Client (`config/` & game folder):**
  - `client.key` *(secret, `0600` on POSIX — wrapped by OS keyring in `auto`/`os_keyring` mode, PBKDF2 + AES-GCM encrypted in `passphrase` mode, or stored in `<gameDir>/cobbleauth-DoNotCopyThisFolder/` when `keystore_mode=game_folder`)*
  - `client.pub`
  - `cobbleauth-client.properties`
  - `servers.properties`

Never commit or share `server.key` or `client.key`.

### Restore steps

1. Stop the Minecraft server cleanly before modifying files under `config/`.
2. Locate the snapshot archive under `config/exports/cobbleauth-backup-<timestamp>.zip` (or rolling snapshots under `config/backups/`).
3. Extract `cobbleauth.properties`, `accounts.properties`, `pending.properties`, and `audit.log` back into the server's `config/` directory.
4. If migrating host hardware and preserving existing client pins, restore `server.key` (`chmod 600 server.key`). If generating a new `server.key`, share the new `/cobbleauth fingerprint [host]` invite so clients can explicitly re-pin.
5. Start the server (or run `/cobbleauth reload` if only `cobbleauth.properties` was updated while running) and verify `/cobbleauth list`, `/cobbleauth pending`, and `/cobbleauth fingerprint`.

## Verifying jar checksums

```sh
sha256sum -c --ignore-missing SHA256SUMS.txt
```

## Modrinth metadata checklist

- **Title:** `CobbleAuth 1`
- **Slug / Mod ID:** `cobbleauth`
- **License:** `MIT`
- **Icon:** [`src/main/resources/assets/cobbleauth/icon.png`](src/main/resources/assets/cobbleauth/icon.png) (`256x256` RGBA PNG rendered from [`assets/icon.svg`](assets/icon.svg), designed by [XxsansxV](https://github.com/XxsansxV))
- **Minecraft versions:** `26.1`, `26.1.1`, `26.1.2`, `26.2`, `26.3`
- **Loaders:** `Fabric`, `NeoForge`
- **Environment / Side:** Client & Server (required on server and key/cracked clients; optional for genuine premium and Floodgate clients)
- **Dependencies:**
  - Fabric required: `fabric-api`
  - Client recommended: `cloth-config` (Fabric) / `cloth_config` (NeoForge), `modmenu` (Fabric)
  - Optional / suggested: `nochatreports`
- **Source / Issues URLs:** `https://github.com/0kogg/CobbleAuth` (`https://github.com/0kogg/CobbleAuth/issues`)
