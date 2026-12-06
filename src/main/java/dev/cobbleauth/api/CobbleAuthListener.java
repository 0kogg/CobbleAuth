package dev.cobbleauth.api;

/** Listener interface for third-party mods integrating with CobbleAuth authentication events. */
public interface CobbleAuthListener {
    default void onKeyEnrolled(KeyEnrolled event) {}

    default void onKeyRevoked(KeyRevoked event) {}

    default void onAuthSucceeded(AuthSucceeded event) {}

    default void onAuthFailed(AuthFailed event) {}

    default void onPremiumBound(PremiumBound event) {}

    default void onPendingApprovalCreated(PendingApprovalCreated event) {}
}
