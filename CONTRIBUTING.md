# Contributing to CobbleAuth

## Repository Layout & Stonecutter Conventions

CobbleAuth uses **Stonecutter 0.10** across `26.3-fabric` and `26.3-neoforge` with a shared
source tree under `src/main/java` and `src/test/java`:

- `dev.cobbleauth.common` — loader-agnostic core (crypto, storage, rate limiting, audit, policy,
  shared Brigadier commands, compatibility scanner, transport crypto, webhook/metrics/GeoIP helpers)
- `dev.cobbleauth.api` — public loader-agnostic event records and `CobbleAuthApi`
- `dev.cobbleauth.client` — shared Minecraft GUI screens (keystore, passphrase unlock, pin mismatch)
- `dev.cobbleauth.fabric` / `dev.cobbleauth.neoforge` — thin loader adapters
- `dev.cobbleauth.mixin` — shared and NeoForge-specific mixins

`vcsVersion` is `26.3-fabric` (`settings.gradle.kts`). Any loader-specific code in shared source
files uses Stonecutter comments:

```java
//? if fabric {
...
//?}
```

```java
//? if neoforge {
/*...
*///?}
```

Never leave the active Stonecutter branch switched to `26.3-neoforge` in committed files.

## Mixin Priority & Compatibility Rules

- **SkinRestorer compatibility**: `SkinRestorer` runs at priority `1100` in
  `verifyLoginAndFinishConnectionSetup`. Always establish `authenticatedProfile` (stable UUID +
  current name) before `PlayerList.canPlayerLogin` (in `startClientVerification` / login-phase
  custom query completion) and avoid cancelling at SkinRestorer's injection point.
- **Optional companions**: Never add compile-time hard dependencies on No Chat Reports,
  SkinRestorer, Geyser, or Floodgate. Use metadata or reflection-only probes (`CompatScan`,
  `FloodgateBridge`).
- **Keep core invariants intact**: see [DESIGN.md](DESIGN.md) for the non-negotiable invariants
  (no reusable shared secrets, Mojang-verified premium accounts fail closed, vanilla UUIDs on the wire).

## Building & Testing

Requires a **full JDK 25** (not just a JRE).

```sh
# Build both loaders and run all unit tests
./gradlew build --no-daemon

# Run unit tests only across both loaders
./gradlew test --no-daemon

# Local Fabric dev server / client
./gradlew :26.3-fabric:runServer
./gradlew :26.3-fabric:runClient --args='--username Alice --quickPlayMultiplayer 127.0.0.1:25565'

# Local NeoForge dev server / client
./gradlew :26.3-neoforge:runServer
./gradlew :26.3-neoforge:runClient -Pcobbleauth.testUsername=Alice -Pcobbleauth.testServer=127.0.0.1:25565
```

### Containerized Build Verification

```sh
docker build -f docker/Dockerfile -t cobbleauth-ci .
docker run --rm cobbleauth-ci
```

## Definition of Done

- `./gradlew build --no-daemon` passes for both `26.3-fabric` and `26.3-neoforge`.
- Relevant unit tests added/updated under `src/test/java/dev/cobbleauth/common/`.
- Fabric and NeoForge runtime smoke checks pass for login-path or loader changes.
- Documentation (`README.md`, `DESIGN.md`, `docs/PROTOCOL.md`, `ROADMAP.md`) stays aligned with code.

## Community Translations

Language files live under `src/main/resources/assets/cobbleauth/lang/` with `en_us.json` as the source locale (`crowdin.yml` is preconfigured for Crowdin GitHub sync). Keep `"Solution:\n"` headers and `%s` placeholders intact when translating — the test suite validates key and placeholder parity across all bundled locales.
