<img src="assets/icon.svg" width="64" height="64" alt="">

# Endoauth

Created in [T3 Code](https://t3.codes).

Authentication for offline and mixed Minecraft servers. See [DESIGN.md](DESIGN.md) for the full specification.

## Build

Requires a **full JDK 25** (not just a JRE) and Gradle 9.9.1 via the wrapper.

```sh
./gradlew build
```

Jars are produced in `versions/26.3-fabric/build/libs/` and `versions/26.3-neoforge/build/libs/`.
The NeoForge side uses MDG's binary-patch pipeline (`disableRecompilation`) because NeoForm's
recompile step requires a JDK whose compiler supports `--release 25`.

## Server setup

For mixed offline/premium servers use `online-mode=false` and `enforce-secure-profile=false`.
No Chat Reports is an optional suggested companion for setups that hit profile-key/chat-signing
issues; Endoauth does not hard-depend on it. Runtime defaults live in `config/endoauth/endoauth.properties`
(`auto_enroll=true`, `whitelist_gate=false`): like password registration, a first key device enrolls
automatically and a first verified premium UUID binds automatically unless the operator opts into the
whitelist gate. Previously authorized accounts always work.

## Current state

- Loader-agnostic core: Ed25519 crypto, account store, audit log, replay cache, rate limiter, verifier.
- Fabric: full `challenge → proof → result` login handshake with challenge binding, client device
  keystore, per-address server fingerprint pinning (TOFU, hard-fail on change), and the login-phase trace mixin.
- NeoForge: configuration-phase login adapter implemented; not yet runtime-tested end to end.
- 13 unit tests for Ed25519 crypto, verifier logic, and keystore encryption (`./gradlew test`).
- Owner commands and first-device enrollment are implemented. Authorization also syncs
  authorization/removal with vanilla's whitelist so `white-list=true` servers do not block
  Endoauth-authorized players after a successful proof.
- Premium path (vanilla encryption + `hasJoined` forced on offline servers), stable profile
  UUID across renames via `PremiumLoginMixin`, and passphrase-protected client keys via
  `ENDOAUTH_KEYSTORE_PASSPHRASE` (PBKDF2 + AES-GCM; plaintext fallback with a warning) are implemented.

Fabric was smoke-tested locally on 2026-12-06: commands, first-device enrollment, repeat key
login, in-game join, vanilla whitelist auto-sync, and premium `hasJoined` login with UUID
pinning all worked.

Known flaw: premium accounts currently must be manually pre-authorized by exact username.
That manual premium-by-name step is tracked as a fix-list item in [DESIGN.md](DESIGN.md) and
[V1.md](V1.md); mode should eventually be bound to the verified Mojang UUID, not a typed name.

