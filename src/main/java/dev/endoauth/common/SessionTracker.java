package dev.endoauth.common;

import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Tracks the encoded public key used by currently authenticated online key-mode players. */
public final class SessionTracker {
    private final ConcurrentHashMap<UUID, String> activeKeyByPlayer = new ConcurrentHashMap<>();

    public void record(UUID playerUuid, String encodedKey) {
        if (playerUuid != null && encodedKey != null && !encodedKey.isEmpty()) {
            activeKeyByPlayer.put(playerUuid, encodedKey);
        }
    }

    public String currentKey(UUID playerUuid) {
        return playerUuid == null ? null : activeKeyByPlayer.get(playerUuid);
    }

    public void clear(UUID playerUuid) {
        if (playerUuid != null) {
            activeKeyByPlayer.remove(playerUuid);
        }
    }

    public void clearAll() {
        activeKeyByPlayer.clear();
    }
}
