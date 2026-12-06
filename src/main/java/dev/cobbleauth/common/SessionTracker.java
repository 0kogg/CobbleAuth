package dev.cobbleauth.common;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Tracks active authenticated sessions per account UUID and enforces the configured
 * {@link SessionPolicy} and {@code max_sessions_per_account} cap.
 */
public final class SessionTracker {
    public enum SessionPolicy {
        ALLOW_CONCURRENT,
        KICK_OLD,
        REJECT_NEW;

        public String configValue() {
            return name().toLowerCase(Locale.ROOT);
        }

        public static SessionPolicy parse(String raw, Consumer<String> onInvalid) {
            if (raw == null || raw.isBlank()) {
                return ALLOW_CONCURRENT;
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT)) {
                case "allow_concurrent" -> ALLOW_CONCURRENT;
                case "kick_old" -> KICK_OLD;
                case "reject_new" -> REJECT_NEW;
                default -> {
                    if (onInvalid != null) {
                        onInvalid.accept("[CobbleAuth] Invalid session_policy '" + raw.trim()
                                + "'; valid values are allow_concurrent|kick_old|reject_new. Falling back to 'allow_concurrent'.");
                    }
                    yield ALLOW_CONCURRENT;
                }
            };
        }
    }

    public record ActiveSession(String sessionId, UUID playerUuid, String encodedKey, Runnable kickAction) {
    }

    private final ConcurrentHashMap<UUID, String> activeKeyByPlayer = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, CopyOnWriteArrayList<ActiveSession>> activeSessions = new ConcurrentHashMap<>();

    public void record(UUID playerUuid, String encodedKey) {
        if (playerUuid != null && encodedKey != null && !encodedKey.isEmpty()) {
            activeKeyByPlayer.put(playerUuid, encodedKey);
        }
    }

    /**
     * Registers a live session for {@code playerUuid}, applying {@code policy} and {@code maxSessions}.
     * Returns {@code null} when allowed, or a rejection reason code ({@code session_active} /
     * {@code max_sessions_reached}).
     */
    public synchronized String openSession(
            UUID playerUuid,
            String sessionId,
            String encodedKey,
            SessionPolicy policy,
            int maxSessions,
            Runnable kickAction) {
        if (playerUuid == null) {
            return null;
        }
        CopyOnWriteArrayList<ActiveSession> list =
                activeSessions.computeIfAbsent(playerUuid, ignored -> new CopyOnWriteArrayList<>());
        SessionPolicy effectivePolicy = policy == null ? SessionPolicy.ALLOW_CONCURRENT : policy;

        if (effectivePolicy == SessionPolicy.REJECT_NEW && !list.isEmpty()) {
            return "session_active";
        }
        if (effectivePolicy == SessionPolicy.KICK_OLD && !list.isEmpty()) {
            List<ActiveSession> previous = new ArrayList<>(list);
            list.clear();
            for (ActiveSession old : previous) {
                if (old.kickAction() != null) {
                    try {
                        old.kickAction().run();
                    } catch (RuntimeException ignored) {
                        // Best-effort disconnect of replaced session
                    }
                }
            }
        } else if (maxSessions > 0 && list.size() >= maxSessions) {
            return "max_sessions_reached";
        }

        if (encodedKey != null && !encodedKey.isEmpty()) {
            activeKeyByPlayer.put(playerUuid, encodedKey);
        }
        list.add(new ActiveSession(sessionId, playerUuid, encodedKey == null ? "" : encodedKey, kickAction));
        return null;
    }

    public synchronized void closeSession(UUID playerUuid, String sessionId) {
        if (playerUuid == null) {
            return;
        }
        CopyOnWriteArrayList<ActiveSession> list = activeSessions.get(playerUuid);
        if (list == null) {
            return;
        }
        if (sessionId != null) {
            list.removeIf(s -> sessionId.equals(s.sessionId()));
        } else {
            list.clear();
        }
        if (list.isEmpty()) {
            activeSessions.remove(playerUuid);
            activeKeyByPlayer.remove(playerUuid);
        } else {
            String lastKey = list.get(list.size() - 1).encodedKey();
            if (!lastKey.isEmpty()) {
                activeKeyByPlayer.put(playerUuid, lastKey);
            }
        }
    }

    public int activeCount(UUID playerUuid) {
        if (playerUuid == null) {
            return 0;
        }
        CopyOnWriteArrayList<ActiveSession> list = activeSessions.get(playerUuid);
        return list == null ? 0 : list.size();
    }

    public String currentKey(UUID playerUuid) {
        return playerUuid == null ? null : activeKeyByPlayer.get(playerUuid);
    }

    public synchronized void clear(UUID playerUuid) {
        if (playerUuid != null) {
            activeKeyByPlayer.remove(playerUuid);
            activeSessions.remove(playerUuid);
        }
    }

    public synchronized void clearAll() {
        activeKeyByPlayer.clear();
        activeSessions.clear();
    }
}
