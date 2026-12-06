package dev.cobbleauth.common;

import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/** In-memory operational counters exposed via /cobbleauth stats. */
public final class Stats {
    private final LongAdder authSuccess = new LongAdder();
    private final LongAdder premiumProbes = new LongAdder();
    private final LongAdder keyFallbacks = new LongAdder();
    private final LongAdder rateLimited = new LongAdder();
    private final LongAdder enrollments = new LongAdder();
    private final LongAdder premiumAutoBinds = new LongAdder();
    private final LongAdder premiumPending = new LongAdder();
    private final LongAdder floodgateLogins = new LongAdder();
    private final LongAdder floodgateAutoBinds = new LongAdder();
    private final LongAdder floodgatePending = new LongAdder();
    private final LongAdder reloads = new LongAdder();
    private final ConcurrentHashMap<String, LongAdder> failuresByReason = new ConcurrentHashMap<>();

    public void recordAuthSuccess() {
        authSuccess.increment();
    }

    public void recordFailure(String reason) {
        String key = (reason == null || reason.isBlank()) ? "unknown" : reason;
        failuresByReason.computeIfAbsent(key, ignored -> new LongAdder()).increment();
    }

    public void recordPremiumProbe() {
        premiumProbes.increment();
    }

    public void recordKeyFallback() {
        keyFallbacks.increment();
    }

    public void recordRateLimited() {
        rateLimited.increment();
    }

    public void recordEnrollment() {
        enrollments.increment();
    }

    public void recordPremiumAutoBind() {
        premiumAutoBinds.increment();
    }

    public void recordPremiumPending() {
        premiumPending.increment();
    }

    public void recordFloodgateLogin() {
        floodgateLogins.increment();
    }

    public void recordFloodgateAutoBind() {
        floodgateAutoBinds.increment();
    }

    public void recordFloodgatePending() {
        floodgatePending.increment();
    }

    public void recordReload() {
        reloads.increment();
    }

    public long authSuccess() {
        return authSuccess.sum();
    }

    public long premiumProbes() {
        return premiumProbes.sum();
    }

    public long keyFallbacks() {
        return keyFallbacks.sum();
    }

    public long rateLimited() {
        return rateLimited.sum();
    }

    public long enrollments() {
        return enrollments.sum();
    }

    public long premiumAutoBinds() {
        return premiumAutoBinds.sum();
    }

    public long premiumPending() {
        return premiumPending.sum();
    }

    public long floodgateLogins() {
        return floodgateLogins.sum();
    }

    public long floodgateAutoBinds() {
        return floodgateAutoBinds.sum();
    }

    public long floodgatePending() {
        return floodgatePending.sum();
    }

    public long reloads() {
        return reloads.sum();
    }

    public Map<String, Long> failuresByReason() {
        Map<String, Long> snapshot = new TreeMap<>();
        failuresByReason.forEach((reason, adder) -> snapshot.put(reason, adder.sum()));
        return snapshot;
    }

    public String format() {
        StringBuilder out = new StringBuilder("[CobbleAuth] Runtime statistics:");
        out.append("\n  auth_success: ").append(authSuccess());
        out.append("\n  enrollments: ").append(enrollments());
        out.append("\n  premium_probes: ").append(premiumProbes());
        out.append("\n  key_fallbacks: ").append(keyFallbacks());
        out.append("\n  premium_auto_binds: ").append(premiumAutoBinds());
        out.append("\n  premium_pending: ").append(premiumPending());
        out.append("\n  floodgate_logins: ").append(floodgateLogins());
        out.append("\n  floodgate_auto_binds: ").append(floodgateAutoBinds());
        out.append("\n  floodgate_pending: ").append(floodgatePending());
        out.append("\n  rate_limited: ").append(rateLimited());
        out.append("\n  config_reloads: ").append(reloads());
        Map<String, Long> failures = failuresByReason();
        if (failures.isEmpty()) {
            out.append("\n  failures: none");
        } else {
            out.append("\n  failures:");
            failures.forEach((reason, count) ->
                    out.append("\n    ").append(reason).append(": ").append(count));
        }
        return out.toString();
    }
}
