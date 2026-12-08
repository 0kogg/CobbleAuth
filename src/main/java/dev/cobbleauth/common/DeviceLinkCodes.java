package dev.cobbleauth.common;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory 5-minute 6-character device pairing codes for CAKE live multi-PC linking
 * ({@code /cobbleauth mydevices link} or {@code /cobbleauth devices link <player>}).
 */
public final class DeviceLinkCodes {
    public static final long DEFAULT_TTL_SECONDS = 300L;
    private static final String ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    private static final SecureRandom RANDOM = new SecureRandom();

    public record LinkEntry(String accountId, String rawCode, String formattedCode, long expiresAtEpochSec) {
        public boolean isExpired(long nowEpochSec) {
            return nowEpochSec > this.expiresAtEpochSec;
        }
    }

    public enum CheckStatus {
        VALID,
        INVALID,
        EXPIRED
    }

    private final Map<String, LinkEntry> byAccount = new ConcurrentHashMap<>();

    public DeviceLinkCodes() {
    }

    /** Generates or replaces a 5-minute 6-character pairing code for {@code accountId}. */
    public LinkEntry createCode(String accountId) {
        return createCode(accountId, DEFAULT_TTL_SECONDS);
    }

    public synchronized LinkEntry createCode(String accountId, long ttlSeconds) {
        if (accountId == null || accountId.isBlank()) {
            throw new IllegalArgumentException("accountId must not be empty");
        }
        long now = Instant.now().getEpochSecond();
        long expiresAt = now + Math.max(15L, ttlSeconds);
        String raw = randomSixChars();
        String formatted = raw.substring(0, 3) + "-" + raw.substring(3);
        LinkEntry entry = new LinkEntry(accountId, raw, formatted, expiresAt);
        this.byAccount.put(accountId, entry);
        return entry;
    }

    public synchronized Optional<LinkEntry> activeCode(String accountId) {
        if (accountId == null || accountId.isBlank()) {
            return Optional.empty();
        }
        LinkEntry entry = this.byAccount.get(accountId);
        if (entry == null || entry.isExpired(Instant.now().getEpochSecond())) {
            this.byAccount.remove(accountId);
            return Optional.empty();
        }
        return Optional.of(entry);
    }

    public synchronized CheckStatus check(String rawInput, String accountId) {
        String normalized = normalizeCode(rawInput);
        if (normalized.isEmpty() || accountId == null || accountId.isBlank()) {
            return CheckStatus.INVALID;
        }
        LinkEntry entry = this.byAccount.get(accountId);
        if (entry == null || !entry.rawCode().equals(normalized)) {
            return CheckStatus.INVALID;
        }
        if (entry.isExpired(Instant.now().getEpochSecond())) {
            return CheckStatus.EXPIRED;
        }
        return CheckStatus.VALID;
    }

    public synchronized boolean consume(String rawInput, String accountId) {
        if (check(rawInput, accountId) != CheckStatus.VALID) {
            return false;
        }
        this.byAccount.remove(accountId);
        return true;
    }

    public synchronized void clear(String accountId) {
        if (accountId != null) {
            this.byAccount.remove(accountId);
        }
    }

    public static String normalizeCode(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (Character.isLetterOrDigit(c)) {
                out.append(Character.toUpperCase(c));
            }
        }
        return out.toString();
    }

    private static String randomSixChars() {
        StringBuilder sb = new StringBuilder(6);
        for (int i = 0; i < 6; i++) {
            sb.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
        }
        return sb.toString();
    }
}
