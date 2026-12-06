package dev.endoauth.common;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** One-shot nonces with a bounded lifetime, so captured proofs cannot be replayed. */
public final class ReplayCache {
    private static final Duration WINDOW = Duration.ofMinutes(5);
    private final Map<String, Instant> seen = new ConcurrentHashMap<>();

    public boolean consume(String nonce) {
        if (nonce == null || nonce.isEmpty()) {
            return false;
        }
        Instant now = Instant.now();
        seen.entrySet().removeIf(entry -> Duration.between(entry.getValue(), now).compareTo(WINDOW) > 0);
        return seen.putIfAbsent(nonce, now) == null;
    }
}
