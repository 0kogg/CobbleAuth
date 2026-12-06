package dev.endoauth.common;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;

/** Append-only record of security-relevant actions. */
public final class AuditLog {
    private final Path file;

    public AuditLog(Path directory) {
        this.file = directory.resolve("audit.log");
    }

    public void record(String action, String actor, String target, String detail) {
        String line = Instant.now() + "\t" + action + "\t" + actor + "\t" + target + "\t" + detail + System.lineSeparator();
        try {
            Files.createDirectories(file.getParent());
            Files.writeString(file, line, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to write audit log", e);
        }
    }
}
