package dev.cobbleauth.common;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Append-only record of security-relevant actions with escaping, rotation, and optional IP redaction. */
public final class AuditLog {
    private static final int DEFAULT_MAX_ROTATED = 5;
    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "\\b(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})\\.(\\d{1,3})\\b");
    private static final Pattern IPV6_PATTERN = Pattern.compile(
            "([0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}:[0-9a-fA-F:]+)");

    private final Path file;
    private volatile boolean redactIps;
    private volatile long maxBytes;
    private volatile int retentionDays;

    public AuditLog(Path directory) {
        this.file = directory.resolve("audit.log");
    }

    public void configure(boolean redactIps, long maxBytes, int retentionDays) {
        this.redactIps = redactIps;
        this.maxBytes = Math.max(0L, maxBytes);
        this.retentionDays = Math.max(0, retentionDays);
    }

    public synchronized void record(String action, String actor, String target, String detail) {
        String safeActor = redactIfEnabled(actor);
        String safeDetail = redactIfEnabled(detail);
        String line = Instant.now()
                + "\t" + escapeField(action)
                + "\t" + escapeField(safeActor)
                + "\t" + escapeField(target)
                + "\t" + escapeField(safeDetail)
                + System.lineSeparator();
        try {
            Files.createDirectories(file.getParent());
            rotateIfNeeded();
            Files.writeString(file, line, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to write audit log", e);
        }
    }

    public synchronized List<String> tail(int limit, String filter) {
        if (!Files.exists(file)) {
            return List.of();
        }
        int clamped = Math.max(1, Math.min(100, limit));
        String needle = (filter == null || filter.isBlank()) ? null : filter.toLowerCase(Locale.ROOT);
        try {
            List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            List<String> matched = new ArrayList<>();
            for (String line : lines) {
                if (line.isEmpty()) {
                    continue;
                }
                if (needle == null || line.toLowerCase(Locale.ROOT).contains(needle)) {
                    matched.add(line);
                }
            }
            if (matched.size() <= clamped) {
                return List.copyOf(matched);
            }
            return List.copyOf(matched.subList(matched.size() - clamped, matched.size()));
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to read audit log", e);
            return List.of();
        }
    }

    private void rotateIfNeeded() throws IOException {
        if (maxBytes <= 0 || !Files.exists(file)) {
            pruneExpiredRotated();
            return;
        }
        if (Files.size(file) >= maxBytes) {
            for (int i = DEFAULT_MAX_ROTATED; i >= 1; i--) {
                Path src = i == 1 ? file : file.resolveSibling("audit.log." + (i - 1));
                Path dst = file.resolveSibling("audit.log." + i);
                if (Files.exists(src)) {
                    Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING);
                }
            }
        }
        pruneExpiredRotated();
    }

    private void pruneExpiredRotated() throws IOException {
        if (retentionDays <= 0) {
            return;
        }
        Instant cutoff = Instant.now().minus(Duration.ofDays(retentionDays));
        for (int i = 1; i <= DEFAULT_MAX_ROTATED; i++) {
            Path rotated = file.resolveSibling("audit.log." + i);
            if (Files.exists(rotated) && Files.getLastModifiedTime(rotated).toInstant().isBefore(cutoff)) {
                Files.deleteIfExists(rotated);
            }
        }
    }

    private String redactIfEnabled(String value) {
        if (!redactIps || value == null || value.isEmpty()) {
            return value;
        }
        return redactIpText(value);
    }

    /** Truncates IPv4 addresses to /24 (a.b.c.x) and IPv6 addresses to /48-ish prefix (a:b:c:x). */
    public static String redactIpText(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String maskedV4 = IPV4_PATTERN.matcher(text).replaceAll("$1.x");
        Matcher m = IPV6_PATTERN.matcher(maskedV4);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String full = m.group(1);
            String[] parts = full.split(":", -1);
            String redacted;
            if (parts.length >= 3) {
                redacted = parts[0] + ":" + parts[1] + ":" + parts[2] + "::x";
            } else {
                redacted = parts[0] + "::x";
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(redacted));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /** Escapes backslashes, tabs, and newlines so log entries remain single-line, unambiguous TSV. */
    public static String escapeField(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\' -> out.append("\\\\");
                case '\t' -> out.append("\\t");
                case '\r' -> out.append("\\r");
                case '\n' -> out.append("\\n");
                default -> out.append(c);
            }
        }
        return out.toString();
    }
}
