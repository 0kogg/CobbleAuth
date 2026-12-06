package dev.cobbleauth.api;

import java.time.Instant;

/** Fired when a verified Mojang UUID is bound (auto-bound, approved, or reclaimed) to a PREMIUM account. */
public record PremiumBound(
        String internalId,
        String playerName,
        String mojangUuid,
        String actor,
        boolean reclaimed,
        Instant timestamp) {
}
