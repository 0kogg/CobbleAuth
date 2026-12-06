package dev.cobbleauth.api;

import java.time.Instant;

/** Fired after an account authenticates (KEY, PREMIUM, or FLOODGATE). */
public record AuthSucceeded(
        String internalId,
        String playerName,
        String profileUuid,
        String mode,
        String keyFingerprint,
        String ip,
        Instant timestamp) {
}
