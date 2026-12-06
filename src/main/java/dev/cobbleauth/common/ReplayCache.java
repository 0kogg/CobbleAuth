package dev.cobbleauth.common;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;

/** Bounded, O(1)-amortized one-shot nonce cache preventing proof replay. */
public final class ReplayCache {
    public static final int MAX_ENTRIES = 50_000;
    private static final Duration WINDOW = Duration.ofMinutes(5);

    private record Entry(String nonce, Instant createdAt) {
    }

    private final Map<String, Instant> seen = new HashMap<>();
    private final Deque<Entry> order = new ArrayDeque<>();

    public synchronized boolean consume(String nonce) {
        if (nonce == null || nonce.isEmpty()) {
            return false;
        }
        Instant now = Instant.now();
        evictExpiredHead(now);
        if (seen.containsKey(nonce)) {
            return false;
        }
        while (seen.size() >= MAX_ENTRIES && !order.isEmpty()) {
            Entry oldest = order.removeFirst();
            Instant stored = seen.get(oldest.nonce());
            if (stored != null && stored.equals(oldest.createdAt())) {
                seen.remove(oldest.nonce());
            }
        }
        seen.put(nonce, now);
        order.addLast(new Entry(nonce, now));
        return true;
    }

    public synchronized int size() {
        return seen.size();
    }

    private void evictExpiredHead(Instant now) {
        while (!order.isEmpty()) {
            Entry head = order.peekFirst();
            if (Duration.between(head.createdAt(), now).compareTo(WINDOW) <= 0) {
                break;
            }
            order.removeFirst();
            Instant stored = seen.get(head.nonce());
            if (stored != null && stored.equals(head.createdAt())) {
                seen.remove(head.nonce());
            }
        }
    }
}
