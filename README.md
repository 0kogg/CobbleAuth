<img src="assets/icon.png" width="64" height="64" alt="">

# CobbleAuth

Passwordless Ed25519 + Mojang + Floodgate authentication for **Minecraft 26.3** (Fabric & NeoForge).
*(Formerly Endoauth; existing `endoauth.properties` and pin invites migrate automatically.)*

- **Spec & Wire Protocol:** [DESIGN.md](DESIGN.md) · [docs/PROTOCOL.md](docs/PROTOCOL.md)
- **Security & Ops:** [SECURITY.md](SECURITY.md) · [RELEASE.md](RELEASE.md)
- **Development:** [CONTRIBUTING.md](CONTRIBUTING.md) · [ROADMAP.md](ROADMAP.md)

## Features

- **Cracked / offline accounts:** Per-device Ed25519 keys (`client.key` stays on the player's machine, optional passphrase encryption in-game or via `COBBLEAUTH_KEYSTORE_PASSPHRASE`). No `/login` passwords.
- **Modless premium support:** Unknown names probe Mojang `hasJoined` first, bind by verified Mojang UUID, and fall back to the key challenge for non-premium players.
- **Bedrock (Geyser + Floodgate):** Verified via Floodgate's channel/API, preserves UUIDs across Gamertag changes, and blocks Java impersonation.
- **Server pinning & protections:** Out-of-band invites (`cobbleauth://pin?...`, `<host>#cobbleauth=...`), explicit key-change confirmation, IP/subnet/account rate limits, and `/cobbleauth reclaim` for squatted names.
- **Ops & optional extras:** Compatibility/mixin preflight (`/cobbleauth compat`), backup zip export/import, Prometheus metrics, webhooks, and opt-in `X25519` + `AES-256-GCM` link encryption.

## Server setup

In `server.properties` (mixed offline/premium or Floodgate servers):

```properties
online-mode=false
enforce-secure-profile=false
```

Defaults are generated in `config/cobbleauth.properties` (`auto_enroll=true`, `whitelist_gate=false`, `compat_mode=warn`, `floodgate_mode=enforce`).

## Commands

- **Players:** `/cobbleauth mydevices`, `mydevices label <index> <label>`, `mydevices revoke <index> [confirm]`
- **Operators:** `/cobbleauth authorize|unauthorize|reset|list|info`, `pending|approve|deny|reclaim`, `devices|revoke|revoke-all`, `fingerprint [host]`, `compat`, `stats|metrics|audit`, `export [include-key]`, `import whitelist|usernames`, `reload`

## Data files

- **Server (`config/`):** `server.key` *(keep secret)*, `accounts.properties`, `pending.properties`, `cobbleauth.properties`, `audit.log`, `backups/`, `exports/`
- **Client (`config/`):** `client.key` *(keep secret)*, `client.pub`, `servers.properties`

## Build

Requires **JDK 25**:

```sh
./gradlew build
```

Jars are written to `versions/26.3-fabric/build/libs/` and `versions/26.3-neoforge/build/libs/`.
