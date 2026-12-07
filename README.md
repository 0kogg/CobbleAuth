<div align="center">
  <img src="assets/icon.svg" width="88" height="88" alt="CobbleAuth logo">
  <h1>CobbleAuth</h1>
  <p>
    <strong>Seamless, passwordless authentication for offline, Bedrock, and mixed Minecraft servers.</strong><br>
    No <code>/login</code> commands. No shared passwords. Just join and play.
  </p>
  <p>
    <a href="https://github.com/0kogg/CobbleAuth/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/0kogg/CobbleAuth/build.yml?branch=main&style=flat-square" alt="Build"></a>
    <img src="https://img.shields.io/badge/Minecraft-26.1%20--%2026.3-62B47A?style=flat-square" alt="Minecraft 26.1 - 26.3">
    <img src="https://img.shields.io/badge/Loaders-Fabric%20%7C%20NeoForge-38BDF8?style=flat-square" alt="Fabric and NeoForge">
    <img src="https://img.shields.io/badge/Java-25+-ED8B00?style=flat-square" alt="Java 25+">
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-slate?style=flat-square" alt="MIT License"></a>
  </p>
</div>

---

## Why CobbleAuth?

Running an `online-mode=false` server normally lets anyone impersonate another player just by typing their username. Traditional auth plugins fix this with `/register` and `/login` chat passwords, which are annoying to type and easy to leak.

**CobbleAuth verifies players automatically during login:**

| Player type | Client mod needed? | How they sign in |
| --- | :---: | --- |
| **Mojang / Premium** | No | Verified automatically against Mojang's session server |
| **Offline / Cracked** | Yes *(CobbleAuth)* | Signed automatically with a private key stored on their device |
| **Bedrock (Geyser + Floodgate)** | No | Verified through Floodgate so Java clients cannot spoof Bedrock names |

- **Keeps inventories & skins safe:** UUIDs stay consistent even if a player changes their username.
- **No passwords stored anywhere:** Servers only store public keys; optional passphrases lock your local key file (`client.key`) in-game.
- **Built-in server pinning:** Share invite links (`/cobbleauth fingerprint`) so players know they're connecting to the real server.

---

## Quick Start

### For Server Owners

1. Drop the **CobbleAuth** jar (`fabric` or `neoforge`) into your server's `mods/` folder.
2. Set these two lines in `server.properties`:
   ```properties
   online-mode=false
   enforce-secure-profile=false
   ```
3. Start the server! By default, first-time players enroll automatically (`auto_enroll=true`). To lock the server down with a traditional whitelist, run `/cawhitelist on` and `/cawhitelist add <player>` (works for both offline/cracked and Mojang usernames, and syncs `whitelist_gate=true` with `whitelist.json`).

> [!TIP]
> Running into chat-signing issues on mixed servers? [No Chat Reports](https://modrinth.com/mod/no-chat-reports) is a great optional companion.

### For Offline / Cracked Players

1. Install **CobbleAuth** on your client (Fabric with **Fabric API** required, or NeoForge).
   - **Recommended client mods:** [Cloth Config](https://modrinth.com/mod/cloth-config) (for the primary client config UI, with a built-in fallback screen if absent) and [Mod Menu](https://modrinth.com/mod/modmenu) on Fabric.
2. Join the server: your device key is created and enrolled automatically.
3. Open the **CobbleAuth** client GUI from the Multiplayer screen, **Mod Menu** (Fabric), or **Mods > Config** (NeoForge) anytime to manage your keystore mode (`auto` OS keyring, `game_folder`, `passphrase`, `manual`), pinned servers, and client settings (`config/cobbleauth-client.properties`).

> [!CAUTION]
> - **Never share `client.key`, `server.key`, or `cobbleauth-DoNotCopyThisFolder/`:** Anyone who gets `client.key` can sign in as you on enrolled servers. Strip `config/client.key`, `cobbleauth-DoNotCopyThisFolder/`, and `config/server.key` before zipping or sharing modpacks, instances, or backups.
> - **Do not blindly accept key changes:** If you see a **Server Key Changed** warning, only click **Accept New Pin** if the server owner actually announced a `server.key` rotation.
> - **Direct server connections only:** CobbleAuth 1 (`v1.0.0`) targets direct Fabric/NeoForge connections (no Velocity or BungeeCord forwarding adapter in core; signed backend forwarding envelopes are supported via `proxy_forwarding=verify`). Back up `config/` or run `/cobbleauth export` before upgrading.

---

## Common Commands

| Command | Who | What it does |
| --- | --- | --- |
| `/cobbleauth mydevices` | Players | View, label, or revoke your own enrolled devices |
| `/cawhitelist <on\|off\|add\|remove\|list\|reload>` | Ops | Traditional whitelist command (`add <name> [key\|premium]`, synced with `whitelist_gate` & `whitelist.json`; alias `/cobbleauth whitelist`) |
| `/cobbleauth list` · `info <player>` | Ops | Inspect accounts, UUIDs, and aliases |
| `/cobbleauth pending` · `approve` · `deny` | Ops | Manage pending players (with clickable chat buttons) |
| `/cobbleauth reclaim <name> [move <newName>\|wipe]` | Ops | Move an earlier `KEY` account to `<name>_1` (preserving its UUID/keys/items) and bind `<name>` to its Mojang owner |
| `/cobbleauth rename <name> <newName>` | Ops | Rename a `KEY` account while keeping its UUID, keys, and whitelist entry |
| `/cobbleauth fingerprint [host]` | Ops | Generate an out-of-band server pin invite |
| `/cobbleauth compat` | Ops | Check for conflicting auth mods or server settings |
| `/cobbleauth export` · `reload` · `update` | Ops | Create a backup zip, hot-reload config, or check for updates |

---

## Building from Source

Requires **JDK 25**:

```sh
./gradlew build
```

Built jars are output to `versions/<mc>-<loader>/build/libs/` (`26.1.2`, `26.2`, and `26.3` for Fabric and NeoForge).

---

## Usage of AI

AI is mainly used for code reviews, documentation, and cleaning up frustrated debugging comments (replacing classic "pray to God this works" notes with actual explanations).

---

## Credits

- **[Okögg](https://github.com/0kogg)**: Project creator and maintainer.
- **[XxsansxV](https://github.com/XxsansxV)**: Major CobbleAuth implementation and logo design.

---

## Documentation

- [Design & Threat Model](DESIGN.md) · [Security Policy](SECURITY.md)
- [Wire Protocol Spec](docs/PROTOCOL.md) · [Release Guide](RELEASE.md)
- [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
