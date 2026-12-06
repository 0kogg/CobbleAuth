package dev.cobbleauth.api;

import dev.cobbleauth.common.CobbleAuth;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Loader-agnostic public event bus for CobbleAuth.
 * Listener callbacks are invoked synchronously or on the server thread; implementations must not block.
 */
public final class CobbleAuthApi {
    private static final List<CobbleAuthListener> LISTENERS = new CopyOnWriteArrayList<>();

    private CobbleAuthApi() {
    }

    public static void registerListener(CobbleAuthListener listener) {
        if (listener != null && !LISTENERS.contains(listener)) {
            LISTENERS.add(listener);
        }
    }

    public static void unregisterListener(CobbleAuthListener listener) {
        if (listener != null) {
            LISTENERS.remove(listener);
        }
    }

    public static void clearListeners() {
        LISTENERS.clear();
    }

    public static void fireKeyEnrolled(KeyEnrolled event) {
        for (CobbleAuthListener listener : LISTENERS) {
            try {
                listener.onKeyEnrolled(event);
            } catch (RuntimeException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Listener failed on KeyEnrolled", e);
            }
        }
    }

    public static void fireKeyRevoked(KeyRevoked event) {
        for (CobbleAuthListener listener : LISTENERS) {
            try {
                listener.onKeyRevoked(event);
            } catch (RuntimeException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Listener failed on KeyRevoked", e);
            }
        }
    }

    public static void fireAuthSucceeded(AuthSucceeded event) {
        for (CobbleAuthListener listener : LISTENERS) {
            try {
                listener.onAuthSucceeded(event);
            } catch (RuntimeException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Listener failed on AuthSucceeded", e);
            }
        }
    }

    public static void fireAuthFailed(AuthFailed event) {
        for (CobbleAuthListener listener : LISTENERS) {
            try {
                listener.onAuthFailed(event);
            } catch (RuntimeException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Listener failed on AuthFailed", e);
            }
        }
    }

    public static void firePremiumBound(PremiumBound event) {
        for (CobbleAuthListener listener : LISTENERS) {
            try {
                listener.onPremiumBound(event);
            } catch (RuntimeException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Listener failed on PremiumBound", e);
            }
        }
    }

    public static void firePendingApprovalCreated(PendingApprovalCreated event) {
        for (CobbleAuthListener listener : LISTENERS) {
            try {
                listener.onPendingApprovalCreated(event);
            } catch (RuntimeException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                        "Listener failed on PendingApprovalCreated", e);
            }
        }
    }
}
