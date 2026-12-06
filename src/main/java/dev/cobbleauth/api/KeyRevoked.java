package dev.cobbleauth.api;

import java.time.Instant;

/** Fired when one or all device public keys are revoked from an account. */
public record KeyRevoked(
        String internalId,
        String playerName,
        String keyFingerprint,
        String actor,
        boolean allKeys,
        Instant timestamp) {
}
