# CobbleAuth Protocol Specification (v1)

This document defines CobbleAuth's wire protocol, routing state machine, and cryptographic
transcripts so compatible clients and headless test harnesses can be implemented without
inspecting loader mixins.

## 1. Login Channels

CobbleAuth uses Minecraft login-phase custom query packets (`ClientboundCustomQueryPacket` /
`ServerboundCustomQueryAnswerPacket`) under the `cobbleauth` namespace:

- `cobbleauth:challenge` — Server → Client challenge; Client → Server proof response
- `cobbleauth:result` — Server → Client authentication outcome; Client → Server empty ack

On Fabric, responses arrive via `ServerLoginNetworking` on the originating query channel.
On NeoForge, `ServerLoginQueryMixin` and `ClientLoginQueryMixin` intercept raw custom query
packets in the login phase (`0x4341xxxx` transaction IDs) before `PlayerList.canPlayerLogin`.

All integers (`VarInt`, `Long`) and strings (`VarInt` byte length + UTF-8) follow standard
Minecraft `FriendlyByteBuf` framing (`HandshakeWire`).

## 2. Routing State Machine (`ServerLoginPacketListenerImpl`)

1. **Singleplayer / LAN guard**:
   - Local memory connections (`isMemoryConnection()`) always bypass CobbleAuth.
   - In integrated singleplayer (`server.isSingleplayer()`), remote LAN guests bypass CobbleAuth
     unless `lan_auth_enabled=true`.
2. **`handleHello(ServerboundHelloPacket)`**:
   - Attempts are counted against the bounded per-IP, per-subnet (`/24` / `/48`), and
     per-account `RateLimiter` before proceeding.
   - Non-Floodgate connections claiming a bound or pending `FLOODGATE` name are rejected
     immediately (`floodgate_only` / `floodgate_pending`).
   - Known `KEY` accounts skip vanilla `State.KEY` and proceed directly to `cobbleauth:challenge`.
   - Known `PREMIUM` accounts and unknown names force vanilla `State.KEY` encryption +
     Mojang `hasJoined` verification.
3. **Floodgate / Bedrock (`FloodgateBridge` + `FloodgatePolicy`)**:
   - Verified solely via Floodgate's Netty channel attribute (`floodgate-player`) cross-checked
     against `FloodgateApi.getInstance().getPlayer(...)`.
   - Verified Bedrock connections skip `hasJoined` and `cobbleauth:challenge` when
     `floodgate_mode=enforce`.
4. **Mojang `hasJoined` outcomes**:
   - **Verified Mojang UUID**: Bound or matched by Mojang UUID (`Accounts.Mode.PREMIUM`), queued
     in `pending.properties` if `whitelist_gate=true` and not whitelisted, or queued as a
     `reclaim` candidate (`reclaim_pending`) if colliding with an existing `KEY` account.
   - **Failed `hasJoined` (`unverified_username`)**:
     - Known `PREMIUM` and `FLOODGATE` accounts **fail closed** (disconnected).
     - Unknown names fall back via `LoginAuthFallbackMixin` after a non-blocking scheduled delay
       (`premium_probe_delay_ms + random(0..599)` ms, bounded by 64 concurrent slots) to the
       Ed25519 `cobbleauth:challenge` path.

## 3. Wire Messages

### 3.1 `cobbleauth:challenge` (Server → Client)

| Field | Type | Max Bounds | Notes |
| --- | --- | --- | --- |
| `nonce` | UTF-8 string | 64 chars | 24 random bytes, Base64-encoded |
| `serverId` | UTF-8 string | 64 chars | `"cobbleauth-server"` |
| `encodedServerKey` | UTF-8 string | 2048 chars | Base64 X.509 Ed25519 public key |
| `timestamp` | `int64` | 8 bytes | Unix epoch seconds |
| `serverSignature` | Byte array | 512 bytes | Ed25519 signature over challenge transcript |
| `hasTransport` *(optional)* | `boolean` | 1 byte | Present & `true` when `transport_encryption=true` |
| `serverX25519Public` *(if `hasTransport`)* | UTF-8 string | 256 chars | Base64 X.509 ephemeral X25519 public key |

**Challenge signature transcript** (UTF-8 bytes):

- Without transport key:
  `cobbleauth-challenge-v1|<serverId>|<serverFingerprint>|<nonce>|<timestamp>`
- With transport key:
  `cobbleauth-challenge-v1|<serverId>|<serverFingerprint>|<nonce>|<timestamp>|<serverX25519Public>`

Where `<serverFingerprint>` is the lowercase hex encoding of the first 16 bytes (128 bits) of
`SHA-256(serverPublicKey.getEncoded())` (32 hex characters).

### 3.2 `cobbleauth:challenge` response — Proof (Client → Server)

| Field | Type | Max Bounds | Notes |
| --- | --- | --- | --- |
| `clientKey` | UTF-8 string | 2048 chars | Base64 X.509 Ed25519 device public key |
| `signature` | Byte array | 512 bytes | Ed25519 signature over proof transcript |
| `nonce` | UTF-8 string | 64 chars | Must echo `challenge.nonce` |
| `timestamp` | `int64` | 8 bytes | Must echo `challenge.timestamp` |
| `version` | UTF-8 string | 64 chars | Client mod version string |
| `clientX25519Public` *(optional)* | UTF-8 string | 256 chars | Base64 X.509 ephemeral X25519 public key |

**Proof signature transcript** (UTF-8 bytes):

- Without transport key:
  `cobbleauth-v1|<serverId>|<serverFingerprint>|<nonce>|<clientKey>|<timestamp>`
- With transport key:
  `cobbleauth-v1|<serverId>|<serverFingerprint>|<nonce>|<clientKey>|<timestamp>|<clientX25519Public>`

### 3.3 `cobbleauth:result` (Server → Client, followed by empty Client → Server ack)

| Field | Type | Max Bounds | Notes |
| --- | --- | --- | --- |
| `accepted` | `boolean` | 1 byte | `true` on authentication success |
| `reason` | UTF-8 string | 128 chars | `"ok"` or stable machine-readable reason code |
| `transportEncryption` *(optional)* | `boolean` | 1 byte | Present & `true` when AEAD framing activates |

## 4. Optional Link-Layer Transport Encryption

When both server and client exchange ephemeral X25519 keys and `result.transportEncryption=true`:

1. Both sides compute the X25519 shared secret `SS`.
2. `PRK = HKDF-Extract(salt = UTF8("cobbleauth-transport-v1|" + serverFingerprint + "|" + nonce), ikm = SS)`.
3. Derive:
   - `c2s-key` (32 bytes, AES-256) and `c2s-iv` (4 bytes)
   - `s2c-key` (32 bytes, AES-256) and `s2c-iv` (4 bytes)
4. Each encrypted frame is `[4-byte big-endian length <= 8 MiB][AES-256-GCM ciphertext + 16-byte tag]`,
   using 12-byte nonce `ivPrefix[0..3] || sequence[0..7]` and AAD `sequence[0..7]`.
5. Handlers (`cobbleauth_decrypt`, `cobbleauth_encrypt`) are inserted immediately before
   `decrypt`/`splitter` and `encrypt`/`prepender`, keeping any upstream `PROXY` protocol handler
   ahead of encryption:
   - Server sends `result`, installs `cobbleauth_encrypt`, waits for client's `result` ack,
     then installs `cobbleauth_decrypt` before releasing login completion.
   - Client receives `result`, installs `cobbleauth_decrypt`, sends `result` ack, then installs
     `cobbleauth_encrypt`.

## 5. Server Pin Formats

- Invite URI: `cobbleauth://pin?host=<host[:port]>&fp=<32hex>`
- Server list address fragment: `<host[:port]>#cobbleauth=<32hex>`
- Legacy `endoauth://pin?...` and `#endoauth=` strings remain accepted when parsing.
- Pin storage keys in `servers.properties` use normalized `<lowercase-host>:<port>` (default port
  `25565`; bracketed `[ipv6]:port` for IPv6), falling back to resolved remote socket `host:port`
  and never bare `serverId`.

## 6. Stable Machine-Readable Reason Codes

`ok`, `not_whitelisted`, `unknown_key`, `requires_mod`, `rate_limited`, `name_taken`,
`name_reserved`, `premium_reserved`, `premium_unverified`, `max_devices_reached`,
`max_sessions_reached`, `session_active`, `session_replaced`, `login_timeout`,
`invalid_mode`, `premium_pending`, `reclaim_pending`, `floodgate_pending`,
`floodgate_only`, `client_outdated`, `replay`, `challenge_mismatch`, `bad_signature`,
`invalid_key`, `malformed_proof`, `internal_error`.

## 7. Signed Proxy Forwarding Envelope (`cobbleauth-proxy-v1`)

Backend servers with `proxy_forwarding=verify` verify Ed25519-signed forwarding envelopes produced
by a companion proxy using `proxy_public_key`:

- Fields (`varint` length-prefixed UTF-8 strings + `int64` timestamp + signed byte array):
  `playerName`, `mode`, `profileUuid`, `internalId`, `clientIp`, `xuid`, `timestampSeconds`,
  `nonce`, `signature`.
- Transcript signed with proxy Ed25519 private key:
  `"cobbleauth-proxy-v1|<playerName>|<mode>|<profileUuid>|<internalId>|<clientIp>|<xuid>|<timestampSeconds>|<nonce>"`.
- Backends enforce clock skew (`proxy_max_skew_seconds`), Ed25519 signature validation, and
  replay protection (`ReplayCache` keyed by `"proxy:" + nonce`).
