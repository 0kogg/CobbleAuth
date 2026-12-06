package dev.cobbleauth.common;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Bounded rate limiter tracking per-IP attempts and failures, per-subnet (/24 / /48)
 * connection bursts, and per-account attempt rates.
 */
public final class RateLimiter {
    private static final int MAX_IP_FAILURES = 12;
    private static final int MAX_IP_ATTEMPTS = 24;
    private static final int MAX_SUBNET_ATTEMPTS = 60;
    private static final int MAX_ACCOUNT_ATTEMPTS = 16;
    private static final int MAX_TRACKED_KEYS = 10_000;
    private static final Duration WINDOW = Duration.ofMinutes(1);

    private static final class Bucket {
        final Deque<Instant> attempts = new ArrayDeque<>();
        final Deque<Instant> failures = new ArrayDeque<>();
    }

    private final Map<String, Bucket> byIp = boundedMap();
    private final Map<String, Bucket> bySubnet = boundedMap();
    private final Map<String, Bucket> byAccount = boundedMap();

    private static Map<String, Bucket> boundedMap() {
        return new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Bucket> eldest) {
                return size() > MAX_TRACKED_KEYS;
            }
        };
    }

    public synchronized boolean allow(String ip) {
        String key = normalizeKey(ip);
        Instant now = Instant.now();
        Bucket ipBucket = byIp.get(key);
        if (ipBucket != null) {
            prune(ipBucket.failures, now);
            prune(ipBucket.attempts, now);
            if (ipBucket.failures.size() >= MAX_IP_FAILURES
                    || ipBucket.attempts.size() >= MAX_IP_ATTEMPTS) {
                return false;
            }
        }
        String subnet = subnetOf(key);
        if (subnet != null) {
            Bucket subnetBucket = bySubnet.get(subnet);
            if (subnetBucket != null) {
                prune(subnetBucket.attempts, now);
                if (subnetBucket.attempts.size() >= MAX_SUBNET_ATTEMPTS) {
                    return false;
                }
            }
        }
        return true;
    }

    /** Checks and records a connection/login attempt at {@code handleHello}. */
    public synchronized boolean allowAndRecordAttempt(String ip) {
        if (!allow(ip)) {
            return false;
        }
        recordAttempt(ip);
        return true;
    }

    public synchronized void recordAttempt(String ip) {
        String key = normalizeKey(ip);
        Instant now = Instant.now();
        Bucket ipBucket = byIp.computeIfAbsent(key, ignored -> new Bucket());
        prune(ipBucket.attempts, now);
        ipBucket.attempts.addLast(now);

        String subnet = subnetOf(key);
        if (subnet != null) {
            Bucket subnetBucket = bySubnet.computeIfAbsent(subnet, ignored -> new Bucket());
            prune(subnetBucket.attempts, now);
            subnetBucket.attempts.addLast(now);
        }
    }

    public synchronized void recordFailure(String ip) {
        String key = normalizeKey(ip);
        Instant now = Instant.now();
        Bucket ipBucket = byIp.computeIfAbsent(key, ignored -> new Bucket());
        prune(ipBucket.failures, now);
        ipBucket.failures.addLast(now);
    }

    public synchronized boolean allowAccount(String accountKey) {
        if (accountKey == null || accountKey.isBlank()) {
            return true;
        }
        String key = accountKey.trim().toLowerCase(Locale.ROOT);
        Bucket bucket = byAccount.get(key);
        if (bucket == null) {
            return true;
        }
        Instant now = Instant.now();
        prune(bucket.attempts, now);
        prune(bucket.failures, now);
        return bucket.attempts.size() < MAX_ACCOUNT_ATTEMPTS
                && bucket.failures.size() < MAX_IP_FAILURES;
    }

    public synchronized void recordAccountAttempt(String accountKey) {
        if (accountKey == null || accountKey.isBlank()) {
            return;
        }
        String key = accountKey.trim().toLowerCase(Locale.ROOT);
        Instant now = Instant.now();
        Bucket bucket = byAccount.computeIfAbsent(key, ignored -> new Bucket());
        prune(bucket.attempts, now);
        bucket.attempts.addLast(now);
    }

    public synchronized void recordAccountFailure(String accountKey) {
        if (accountKey == null || accountKey.isBlank()) {
            return;
        }
        String key = accountKey.trim().toLowerCase(Locale.ROOT);
        Instant now = Instant.now();
        Bucket bucket = byAccount.computeIfAbsent(key, ignored -> new Bucket());
        prune(bucket.failures, now);
        bucket.failures.addLast(now);
    }

    /** Removes completely idle/expired buckets; useful for periodic cleanup and testing. */
    public synchronized void evictExpired() {
        Instant now = Instant.now();
        evictMap(byIp, now);
        evictMap(bySubnet, now);
        evictMap(byAccount, now);
    }

    public synchronized int trackedIpCount() {
        return byIp.size();
    }

    public synchronized int trackedSubnetCount() {
        return bySubnet.size();
    }

    public synchronized int trackedAccountCount() {
        return byAccount.size();
    }

    /** Returns failures recorded in the current window for {@code ip} (for burst alert thresholds). */
    public synchronized int recentFailures(String ip) {
        Bucket bucket = byIp.get(normalizeKey(ip));
        if (bucket == null) {
            return 0;
        }
        prune(bucket.failures, Instant.now());
        return bucket.failures.size();
    }

    private static void evictMap(Map<String, Bucket> map, Instant now) {
        Iterator<Map.Entry<String, Bucket>> it = map.entrySet().iterator();
        while (it.hasNext()) {
            Bucket b = it.next().getValue();
            prune(b.attempts, now);
            prune(b.failures, now);
            if (b.attempts.isEmpty() && b.failures.isEmpty()) {
                it.remove();
            }
        }
    }

    private static void prune(Deque<Instant> times, Instant now) {
        while (!times.isEmpty() && Duration.between(times.peekFirst(), now).compareTo(WINDOW) > 0) {
            times.removeFirst();
        }
    }

    private static String normalizeKey(String ip) {
        return (ip == null || ip.isBlank()) ? "unknown" : ip.trim();
    }

    static String subnetOf(String ip) {
        if (ip == null || ip.isEmpty() || "unknown".equals(ip)) {
            return null;
        }
        int lastDot = ip.lastIndexOf('.');
        if (lastDot > 0 && ip.indexOf(':') < 0) {
            return ip.substring(0, lastDot) + ".0/24";
        }
        int colon = ip.indexOf(':');
        if (colon >= 0) {
            String[] parts = ip.split(":", -1);
            if (parts.length >= 3) {
                return parts[0] + ":" + parts[1] + ":" + parts[2] + "::/48";
            }
        }
        return null;
    }
}
