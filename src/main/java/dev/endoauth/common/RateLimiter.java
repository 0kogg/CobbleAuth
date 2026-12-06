package dev.endoauth.common;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Per-IP attempt limiter with a failure backoff. */
public final class RateLimiter {
    private static final int MAX_ATTEMPTS = 12;
    private static final Duration WINDOW = Duration.ofMinutes(1);

    private final Map<String, Deque<Instant>> failures = new ConcurrentHashMap<>();

    public boolean allow(String ip) {
        Deque<Instant> attempts = failures.computeIfAbsent(ip, ignored -> new ArrayDeque<>());
        synchronized (attempts) {
            Instant now = Instant.now();
            attempts.removeIf(time -> Duration.between(time, now).compareTo(WINDOW) > 0);
            return attempts.size() < MAX_ATTEMPTS;
        }
    }

    public void recordFailure(String ip) {
        Deque<Instant> attempts = failures.computeIfAbsent(ip, ignored -> new ArrayDeque<>());
        synchronized (attempts) {
            attempts.addLast(Instant.now());
        }
    }
}
