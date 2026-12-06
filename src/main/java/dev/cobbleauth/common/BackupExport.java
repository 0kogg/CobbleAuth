package dev.cobbleauth.common;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Creates timestamped zip backups of CobbleAuth configuration, account store, and audit log. */
public final class BackupExport {
    private static final DateTimeFormatter FILE_STAMP =
            DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC);
    private static final List<String> STANDARD_FILES = List.of(
            "cobbleauth.properties",
            "endoauth.properties",
            "accounts.properties",
            "pending.properties",
            "audit.log");

    public record ExportResult(Path archivePath, List<String> includedFiles, boolean includedServerKey) {
    }

    private BackupExport() {
    }

    public static ExportResult export(Path configDir, boolean includeServerKey) throws IOException {
        if (configDir == null) {
            throw new IllegalArgumentException("Config directory is required");
        }
        Path exportsDir = configDir.resolve("exports");
        Files.createDirectories(exportsDir);

        Instant now = Instant.now();
        String stamp = FILE_STAMP.format(now);
        Path archive = exportsDir.resolve("cobbleauth-backup-" + stamp + ".zip");
        int suffix = 1;
        while (Files.exists(archive)) {
            archive = exportsDir.resolve("cobbleauth-backup-" + stamp + "-" + suffix++ + ".zip");
        }

        List<String> filesToInclude = new ArrayList<>();
        for (String name : STANDARD_FILES) {
            if (Files.isRegularFile(configDir.resolve(name))) {
                filesToInclude.add(name);
            }
        }
        if (includeServerKey && Files.isRegularFile(configDir.resolve("server.key"))) {
            filesToInclude.add("server.key");
        }

        Path temp = exportsDir.resolve(archive.getFileName() + ".tmp");
        try {
            try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(temp))) {
                for (String name : filesToInclude) {
                    Path source = configDir.resolve(name);
                    zip.putNextEntry(new ZipEntry(name));
                    Files.copy(source, zip);
                    zip.closeEntry();
                }

                String manifest = "created_utc=" + now + "\n"
                        + "server_key_included=" + (includeServerKey && filesToInclude.contains("server.key")) + "\n"
                        + "files=" + String.join(",", filesToInclude) + "\n";
                zip.putNextEntry(new ZipEntry("MANIFEST.txt"));
                zip.write(manifest.getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
            }
            Files.move(temp, archive);
        } finally {
            Files.deleteIfExists(temp);
        }

        return new ExportResult(archive, List.copyOf(filesToInclude),
                includeServerKey && filesToInclude.contains("server.key"));
    }
}
