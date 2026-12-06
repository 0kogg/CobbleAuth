package dev.cobbleauth.api;

import java.time.Instant;

/** Fired when a new device public key is enrolled for an account. */
public record KeyEnrolled(
        String internalId,
        String playerName,
        String profileUuid,
        String keyFingerprint,
        String ip,
        boolean autoEnrolled,
        Instant timestamp) {
}
