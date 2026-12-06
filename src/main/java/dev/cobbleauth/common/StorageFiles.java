package dev.cobbleauth.common;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Properties;
import java.util.Set;

/** Atomic file persistence, POSIX 0600 key permissions, and rolling config backups. */
public final class StorageFiles {
    private static final Set<PosixFilePermission> OWNER_ONLY = PosixFilePermissions.fromString("rw-------");
    private static final DateTimeFormatter BACKUP_STAMP =
            DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss-SSS").withZone(ZoneOffset.UTC);

    private StorageFiles() {
    }

    /** Writes {@code bytes} atomically via a same-directory temp file, fsync, and atomic move. */
    public static void writeAtomic(Path target, byte[] bytes, boolean ownerOnlyPosix) throws IOException {
        if (target == null) {
            throw new IllegalArgumentException("Target path is required");
        }
        Path parent = target.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path temp = target.resolveSibling(target.getFileName() + ".tmp");
        try {
            try (FileChannel channel = FileChannel.open(
                    temp,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer buffer = ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }
                channel.force(true);
            }
            if (ownerOnlyPosix) {
                setOwnerOnlyPermissions(temp);
            }
            try {
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
            if (ownerOnlyPosix) {
                setOwnerOnlyPermissions(target);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /** Serializes {@link Properties} in memory and writes atomically. */
    public static void storePropertiesAtomic(Path target, Properties properties, String comments)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        properties.store(out, comments);
        writeAtomic(target, out.toByteArray(), false);
    }

    /** Sets POSIX 0600 permissions when supported; no-op on non-POSIX filesystems. */
    public static void setOwnerOnlyPermissions(Path path) {
        if (path == null || !Files.exists(path)) {
            return;
        }
        try {
            Files.setPosixFilePermissions(path, OWNER_ONLY);
        } catch (UnsupportedOperationException | IOException ignored) {
            // Non-POSIX filesystem or permission attribute unsupported
        }
    }

    /**
     * Copies {@code target} into {@code <configDir>/backups/<name>.<timestamp>} before overwriting,
     * keeping at most {@code maxBackups} snapshots per file.
     */
    public static void snapshotBackup(Path configDir, Path target, int maxBackups, boolean ownerOnlyPosix) {
        if (configDir == null || target == null || maxBackups <= 0 || !Files.isRegularFile(target)) {
            return;
        }
        try {
            Path backupsDir = configDir.resolve("backups");
            Files.createDirectories(backupsDir);
            String baseName = target.getFileName().toString();
            String stamp = BACKUP_STAMP.format(Instant.now());
            Path dest = backupsDir.resolve(baseName + "." + stamp + ".bak");
            int suffix = 1;
            while (Files.exists(dest)) {
                dest = backupsDir.resolve(baseName + "." + stamp + "-" + suffix++ + ".bak");
            }
            byte[] data = Files.readAllBytes(target);
            writeAtomic(dest, data, ownerOnlyPosix);
            pruneOldBackups(backupsDir, baseName + ".", ".bak", maxBackups);
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                    "Failed creating config backup for " + target.getFileName(), e);
        }
    }

    private static void pruneOldBackups(Path backupsDir, String prefix, String suffix, int keep)
            throws IOException {
        List<Path> matches = new ArrayList<>();
        try (var stream = Files.list(backupsDir)) {
            for (Path p : stream.toList()) {
                String name = p.getFileName().toString();
                if (Files.isRegularFile(p) && name.startsWith(prefix) && name.endsWith(suffix)) {
                    matches.add(p);
                }
            }
        }
        if (matches.size() <= keep) {
            return;
        }
        matches.sort(Comparator.comparing(p -> p.getFileName().toString()));
        int toDelete = matches.size() - keep;
        for (int i = 0; i < toDelete; i++) {
            Files.deleteIfExists(matches.get(i));
        }
    }
}
