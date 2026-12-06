# Security Policy

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities (authentication bypasses,
replay issues, privilege escalation, or key exposure).

Instead, report vulnerabilities privately via GitHub Security Advisories at:
`https://github.com/0kogg/CobbleAuth/security/advisories/new`

Include:
- CobbleAuth version, Minecraft version, and loader (`fabric` or `neoforge`)
- Configuration summary (without sharing `server.key` or `client.key`)
- Steps or a minimal test case to reproduce the issue

## Threat Model Summary

### Protected against
- Cracked/offline players impersonating another player's username
- Stolen or replayed login proofs (short-lived random nonces, replay cache, transcript domain separation)
- Rogue servers harvesting device keys or spoofing identities (server Ed25519 signature + pin verification)
- Server database compromise (only public keys are stored; no reusable passwords exist)
- Lost/stolen client device (per-device Ed25519 keys, individually revocable)
- Java clients spoofing Floodgate/Bedrock usernames (verified via Floodgate channel attribute + API)

### Not protected against
- Malware on a player's device exfiltrating an unlocked private key (`client.key`)
- A malicious or compromised Minecraft server operator (Minecraft is server-authoritative)
- Passive network observers when `transport_encryption=false` (link encryption is opt-in and
  does not hide gameplay from the server operator)
- Mojang session-server outages for `PREMIUM` accounts (premium accounts intentionally fail closed)

### Explicit Non-Goals
- No web portal, OAuth service, Discord bot, or external SQL/Redis database in core
- No password fallback commands (`/login`, `/register`)
- No default HWID or IP-lock enforcement
- No silent server-key re-pinning on mismatch

## Key Compromise Runbooks

### If a client device key (`client.key`) is stolen or lost
1. On another enrolled device or via an operator:
   - Self-service: `/cobbleauth mydevices` → `/cobbleauth mydevices revoke <index> confirm`
   - Operator: `/cobbleauth devices <player>` → `/cobbleauth revoke <player> <index>`
   - Break-glass (revokes all devices & kicks active sessions): `/cobbleauth revoke-all <player>`
2. Audit recent logins with `/cobbleauth audit 50 <player>`.
3. Generate a fresh key on the clean client by removing `config/client.key` and `config/client.pub`
   and protecting the new key with an in-game passphrase (or `COBBLEAUTH_KEYSTORE_PASSPHRASE`).

### If the server identity key (`config/server.key`) is exposed or rotated
1. Stop the server.
2. Back up `config/` (without exposing the compromised `server.key`), delete `config/server.key`,
   and start the server so a fresh Ed25519 identity keypair is generated (`0600`).
3. Run `/cobbleauth fingerprint <host[:port]>` to obtain the new `cobbleauth://pin?...` and
   `<host>#cobbleauth=...` invite strings.
4. Distribute the new fingerprint to players out-of-band so they can explicitly confirm the
   key rotation on the mismatch screen (CobbleAuth never re-pins silently).
