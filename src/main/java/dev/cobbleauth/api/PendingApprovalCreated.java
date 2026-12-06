package dev.cobbleauth.api;

import java.time.Instant;

/** Fired when a verified premium or Floodgate identity is queued for operator approval/reclaim. */
public record PendingApprovalCreated(
        String uuid,
        String playerName,
        String mode,
        String ip,
        boolean reclaim,
        Instant timestamp) {
}
