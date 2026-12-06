package dev.cobbleauth.api;

import java.time.Instant;

/** Fired when a login attempt is rejected by CobbleAuth. */
public record AuthFailed(
        String playerName,
        String reasonCode,
        String ip,
        Instant timestamp) {
}
