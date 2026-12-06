package dev.endoauth.common;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Append-only record of security-relevant actions. */
public final class AuditLog {
    private final Path file;

    public AuditLog(Path directory) {
        this.file = directory.resolve("audit.log");
    }

    public synchronized void record(String action, String actor, String target, String detail) {
        String line = Instant.now()
                + "\t" + sanitize(action)
                + "\t" + sanitize(actor)
                + "\t" + sanitize(target)
                + "\t" + sanitize(detail)
                + System.lineSeparator();
        try {
            Files.createDirectories(file.getParent());
            Files.writeString(file, line, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to write audit log", e);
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
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to read audit log", e);
            return List.of();
        }
    }

    private static String sanitize(String value) {
        if (value == null) {
            return "";
        }
        return value.replace('\t', ' ').replace('\r', ' ').replace('\n', ' ');
    }
}
