# Endoauth Release Guide & Notes Template

## Release assets policy

GitHub Releases attach runnable mod jars only, plus a checksum manifest:

- `endoauth-fabric-<version>+<mc>.jar`
- `endoauth-neoforge-<version>+<mc>.jar`
- `SHA256SUMS.txt`

`-sources.jar` artifacts are intentionally excluded from GitHub Release assets; GitHub generates source archives automatically per tag.

## Supported versions & dependencies (`v0.1.0`)

- **Minecraft:** `26.3`
- **Java:** `25+` (a **full JDK 25** is required to build from source)
- **Fabric:** Fabric Loader `>=0.20` (`0.20.1` tested) and Fabric API (`0.165.2+26.3` tested)
- **NeoForge:** `[26.3, 26.4)` (`26.3.0.101` tested)
- **Optional suggested companion:** No Chat Reports (`nochatreports`) for mixed/offline setups hitting profile-key or chat-signing issues

## Minimal server configuration

Set these in `server.properties` for mixed offline/premium or key-only servers:

```properties
online-mode=false
enforce-secure-profile=false
```

Endoauth writes default runtime settings to `config/endoauth.properties` on first launch:

```properties
auto_enroll=true
whitelist_gate=false
premium_probe_delay_ms=900
```

## Known limitations (`v0.1.0`)

- **Direct connections only:** No Velocity or BungeeCord forwarding support in v1.
- **No extra gameplay transport encryption:** Traffic uses vanilla framing after login.
- **NeoForge whitelist & parity caveat:** NeoForge runs key proofs in the configuration phase after vanilla `PlayerList.canPlayerLogin`, so a renamed key account on a `white-list=true` NeoForge server may need the new name whitelisted first. Full NeoForge premium-probe parity is targeted for `v0.2.0`.
- **Floodgate / Geyser:** `CompatScan` (`/endoauth compat`) detects Floodgate presence only; full Bedrock identity routing is targeted for `v0.3.0`.
- **Client keystore & server pinning:** Client key encryption reads `ENDOAUTH_KEYSTORE_PASSPHRASE` from the environment (falling back to plaintext with a warning when unset). Server identity pinning uses TOFU per address with a hard fail on key change.

## Upgrade notes & backup files

`v0.1.0` is the initial public release; no data migration is required (and `v0.2.x` remains
compatible with existing `v0.1.0` `accounts.properties`, `endoauth.properties`, and
`servers.properties` files).

Back up these files before upgrading, migrating servers, or editing configs, or run
`/endoauth export` (owner-only) to create a timestamped archive under `config/exports/`:

- **Server (`config/`):**
  - `server.key` *(secret — omitted from `/endoauth export` by default; pass `/endoauth export include-key` to include it, and store that archive securely; rotating or deleting `server.key` breaks existing client server pins until clients re-pin)*
  - `accounts.properties`
  - `pending.properties`
  - `endoauth.properties`
  - `audit.log`
- **Client (`config/`):**
  - `client.key` *(secret — per-device private key; PBKDF2 + AES-GCM encrypted when protected via in-game passphrase or `ENDOAUTH_KEYSTORE_PASSPHRASE`)*
  - `client.pub`
  - `servers.properties`

Never commit or share `server.key` or `client.key`.

### Restore steps

1. Stop the Minecraft server cleanly before modifying files under `config/`.
2. Locate the snapshot archive under `config/exports/endoauth-backup-<timestamp>.zip` (inspect `MANIFEST.txt` inside the archive to verify what was exported).
3. Extract `endoauth.properties`, `accounts.properties`, `pending.properties`, and `audit.log` back into the server's `config/` directory.
4. If migrating host hardware and preserving existing client pins, restore `server.key` from an archive created with `/endoauth export include-key` (or from your secure backup). If generating a new `server.key`, share the new `/endoauth fingerprint [host]` invite so clients can explicitly re-pin.
5. Start the server (or run `/endoauth reload` if only `endoauth.properties` was updated while running) and verify `/endoauth list`, `/endoauth pending`, and `/endoauth fingerprint`.

## Verifying jar checksums

Download `SHA256SUMS.txt` alongside your jar(s) and verify:

```sh
# If you downloaded both loader jars:
sha256sum -c SHA256SUMS.txt

# If you downloaded only one loader jar:
sha256sum -c --ignore-missing SHA256SUMS.txt
```

## Modrinth metadata checklist

Verify these fields match before publishing to Modrinth:

- **Title:** `Endoauth`
- **Slug / Mod ID:** `endoauth`
- **License:** `MIT`
- **Icon:** [`src/main/resources/assets/endoauth/icon.png`](src/main/resources/assets/endoauth/icon.png) (`256x256` PNG rendered from [`assets/icon.svg`](assets/icon.svg))
- **Minecraft version:** `26.3`
- **Loaders:** `Fabric`, `NeoForge`
- **Environment / Side:** Client & Server (required on server and key/cracked clients; optional for genuine premium clients)
- **Dependencies:**
  - Fabric required: `fabric-api`
  - Optional / suggested: `nochatreports`
- **Source / Issues URLs:** `https://github.com/0kogg/Endoauth` (`https://github.com/0kogg/Endoauth/issues`)

---

## GitHub Release notes template

```markdown
## Endoauth vX.Y.Z

### Highlights
- ...

### Supported Versions
- Minecraft `26.3` (Java `25+`)
- Fabric Loader `>=0.20` + Fabric API
- NeoForge `[26.3, 26.4)`

### Server Setup (`server.properties`)
```properties
online-mode=false
enforce-secure-profile=false
```
Default `config/endoauth.properties`: `auto_enroll=true`, `whitelist_gate=false`, `premium_probe_delay_ms=900`.

### Known Limitations
- ...

### Upgrade Notes & Backups
- Back up `config/server.key` (secret), `config/accounts.properties`, `config/pending.properties`, `config/endoauth.properties`, and `config/audit.log` on servers, and `config/client.key` (secret), `config/client.pub`, and `config/servers.properties` on clients.

### Checksum Verification
```sh
sha256sum -c --ignore-missing SHA256SUMS.txt
```
```
