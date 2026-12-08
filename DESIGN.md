# CobbleAuth — Design Specification

Status: **v1.1.0** implemented on Fabric and NeoForge (Minecraft 26.1.2 / 26.2 / 26.3). (Formerly *Endoauth*.)

## Purpose

CobbleAuth is an authentication mod for **offline / cracked, Bedrock (Floodgate), and mixed Minecraft servers**. It stops one cracked player from stealing another player's identity (name, inventory, claims, permissions) by claiming their username.

Non-goals:

- Replacing Mojang authentication for cracked players (impossible without them).
- Protecting player data from the server operator. Minecraft is server-authoritative; the operator can always read traffic, rewrite profiles, and reassign identities.
- Supporting Velocity / BungeeCord in core. Direct connections only unless an explicit trusted-forwarding adapter is introduced.
- Hiding from scanners by obfuscating the auth protocol.

## Threat model

Protected against:

- cracked player joining with a victim's username
- stolen/replayed credentials (no reusable secret exists)
- key harvesting by a fake server (server identity pinning)
- database leaks (only public keys stored)
- device loss/theft (per-device keys, individually revocable)
- Java clients spoofing Floodgate/Bedrock accounts (verified via Floodgate channel attribute + API)

Not protected against:

- malware on the player's computer stealing an unlocked private key (mitigated by passphrase encryption and revocation)
- malicious or compromised server operator
- passive network observers reading gameplay traffic when `transport_encryption=false` (opt-in `transport_encryption=true` adds X25519 + AES-256-GCM link encryption, which does not hide traffic from the server operator)
- Mojang session-server outages (premium logins fail closed)
- identity-assertion compromise at enrollment (the trust root)

## Identity model

Two layers, never conflated:

1. **Internal ID** — a random stable identifier, primary key in `accounts.properties`. Owns keys, whitelist entry, audit history, aliases. Never sent to clients.
2. **Profile UUID** — what goes in the Game Profile:
   - cracked players: the vanilla **offline UUID** derived from their first registered name
   - premium players: their **Mojang UUID** from `hasJoined`
   - Floodgate (Bedrock) players: their canonical **Floodgate UUID** (`FloodgatePlayer.getCorrectUniqueId()`, or their linked Java Mojang UUID when Floodgate links them to a `PREMIUM` account), with their XUID persisted in `accounts.properties` (`xuid`)

Rationale: keeping vanilla UUID semantics means inventories, claims, homes, permissions, and SkinRestorer all keep working. A synthetic UUID in the profile would break UUID-keyed mods.

Name changes: a cracked player identifies by key, not name. If the login name differs from the stored one, treat it as a rename — update the display name, emit an audit entry, **keep the profile UUID**. Store old names as aliases for audit/admin lookup only (never login routing).

Mode (`premium` | `key` | `floodgate`) is locked at registration and only changed by an explicit, audited operator reclaim (`/cobbleauth reclaim <name> [mojangUuid] confirm`), which revokes old keys and warns that inventories/claims tied to the old UUID do not silently transfer.

## Cracked path, handshake, and optional link encryption

- Each **device** generates an Ed25519 keypair (`client.key` written atomically with `0600` on POSIX; wrapped automatically via `OsKeyring` on Linux Secret Service / KWallet / macOS Keychain / Windows DPAPI when available, or optionally stored via `passphrase`, `<gameDir>/cobbleauth-DoNotCopyThisFolder/`, or a custom `manual` path configured in `cobbleauth-client.properties`).
- Server stores only **public keys** and per-device metadata (`label`, `lastIp`, `lastSeen`, `enrolledAt`). Whitelist enforcement (`whitelist_gate` / `white-list=true` via `WhitelistSupport` and `/cawhitelist`) updates renamed whitelisted profiles cleanly without re-adding unwhitelisted players.
- Server holds a long-term Ed25519 identity key (`server.key`, `0600` on POSIX). Operators can distribute out-of-band pins via `/cobbleauth fingerprint [host]` (`cobbleauth://pin?host=...&fp=...` and `<host>#cobbleauth=<fp>`). Clients key pins by normalized `host:port` (never bare `serverId`) and show an explicit re-pin confirmation screen on key mismatch.
- Login handshake (see [docs/PROTOCOL.md](docs/PROTOCOL.md)):
  1. server sends `cobbleauth:challenge` (nonce, server ID, server key, timestamp, signature, optional ephemeral X25519 key)
  2. client verifies pin + server signature and signs transcript with its device private key
  3. server verifies signature, consumes nonce in bounded O(1) `ReplayCache`, enforces rate limits & session policy, sends `cobbleauth:result`
  4. if `transport_encryption=true` was negotiated, both endpoints install `NettyTransportCipher` (`X25519 + HKDF-SHA256 → AES-256-GCM`) immediately before `decrypt`/`splitter` and `encrypt`/`prepender` (keeping any PROXY protocol handler ahead of encryption).

## Storage, validation, and privacy

- `config/` (atomic `.tmp` + `fsync` + `ATOMIC_MOVE`, rolling backups in `config/backups/`):
  - `cobbleauth.properties` — validated by `CobbleAuthConfig` (friendly ERROR logging on invalid/unknown keys, automatic migration from legacy `endoauth.properties`)
  - `accounts.properties` — `storage.version=1`, comma-safe fields
  - `pending.properties` — `storage.version=1`, capped at 1,000 entries
  - `audit.log` — escaped TSV (`\\`, `\t`, `\r`, `\n`), configurable IP redaction (`audit_redact_ips`) and size/age rotation (`audit_max_bytes`, `audit_retention_days`)
  - `server.key` (`0600`), `client.key` (`0600`), `client.pub`, `servers.properties`
  - `lang/<locale>.json` overrides, optional local `geoip.tsv`, `exports/`, `imports/`

## Platform / build

- Minecraft **26.3**, Java **25**, Stonecutter `0.10` (`26.3-fabric`, `26.3-neoforge`, `vcsVersion = 26.3-fabric`).
- Shared source tree (`dev.cobbleauth.api`, `dev.cobbleauth.common`, `dev.cobbleauth.client`, `dev.cobbleauth.fabric`, `dev.cobbleauth.neoforge`, `dev.cobbleauth.mixin`).
- Both Fabric and NeoForge run login-phase custom query handshakes and apply `authenticatedProfile` + whitelist sync before `PlayerList.canPlayerLogin` (and before SkinRestorer priority `1100`).
