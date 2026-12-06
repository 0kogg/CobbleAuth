package dev.cobbleauth.common;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;

/** Verified premium or Floodgate identities waiting for operator approval or reclaim. Keyed by UUID. */
public final class PendingApprovals {
    public static final int CURRENT_STORAGE_VERSION = 1;
    public static final int MAX_ENTRIES = 1000;

    public record PendingApproval(
            String uuid,
            String name,
            String ip,
            long createdEpochMillis,
            Accounts.Mode mode,
            String xuid,
            boolean reclaim) {
        public PendingApproval(
                String uuid,
                String name,
                String ip,
                long createdEpochMillis,
                Accounts.Mode mode,
                String xuid) {
            this(uuid, name, ip, createdEpochMillis, mode, xuid, false);
        }
    }

    private final Path directory;
    private final Path file;
    private final Map<String, PendingApproval> byUuid = new LinkedHashMap<>();
    private int loadedStorageVersion = CURRENT_STORAGE_VERSION;

    private PendingApprovals(Path directory, Path file) {
        this.directory = directory;
        this.file = file;
    }

    public static PendingApprovals load(Path directory) throws IOException {
        PendingApprovals store = new PendingApprovals(directory, directory.resolve("pending.properties"));
        if (!Files.exists(store.file)) {
            return store;
        }
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(store.file)) {
            properties.load(in);
        }
        int version = parseVersion(properties.getProperty("storage.version"));
        store.loadedStorageVersion = version;
        String uuids = properties.getProperty("pending", "");
        for (String uuid : uuids.split(",")) {
            if (uuid.isEmpty()) continue;
            String prefix = "pending." + uuid + ".";
            long created = 0;
            try {
                created = Long.parseLong(properties.getProperty(prefix + "created", "0"));
            } catch (NumberFormatException ignored) {
                // keep 0
            }
            Accounts.Mode mode = parseMode(properties.getProperty(prefix + "mode"));
            String xuid = sanitize(properties.getProperty(prefix + "xuid", ""));
            boolean reclaim = Boolean.parseBoolean(properties.getProperty(prefix + "reclaim", "false"));
            store.byUuid.put(uuid, new PendingApproval(
                    uuid,
                    sanitize(properties.getProperty(prefix + "name", "")),
                    sanitize(properties.getProperty(prefix + "ip", "")),
                    created,
                    mode,
                    xuid,
                    reclaim));
        }
        store.enforceCap();
        if (version < CURRENT_STORAGE_VERSION) {
            store.loadedStorageVersion = CURRENT_STORAGE_VERSION;
            store.save();
        }
        return store;
    }

    public int storageVersion() {
        return loadedStorageVersion;
    }

    public synchronized void save() throws IOException {
        Properties properties = new Properties();
        properties.setProperty("storage.version", Integer.toString(CURRENT_STORAGE_VERSION));
        properties.setProperty("pending", String.join(",", byUuid.keySet()));
        for (PendingApproval pending : byUuid.values()) {
            String prefix = "pending." + pending.uuid() + ".";
            properties.setProperty(prefix + "name", sanitize(pending.name()));
            properties.setProperty(prefix + "ip", sanitize(pending.ip()));
            properties.setProperty(prefix + "created", Long.toString(pending.createdEpochMillis()));
            properties.setProperty(prefix + "mode", pending.mode().name());
            if (pending.xuid() != null && !pending.xuid().isEmpty()) {
                properties.setProperty(prefix + "xuid", sanitize(pending.xuid()));
            }
            if (pending.reclaim()) {
                properties.setProperty(prefix + "reclaim", "true");
            }
        }
        StorageFiles.snapshotBackup(directory, file, CobbleAuth.maxConfigBackups(), false);
        StorageFiles.storePropertiesAtomic(file, properties, "CobbleAuth pending identity approvals");
        loadedStorageVersion = CURRENT_STORAGE_VERSION;
    }

    public synchronized PendingApproval add(String uuid, String name, String ip) throws IOException {
        return add(uuid, name, ip, Accounts.Mode.PREMIUM, "", false);
    }

    public synchronized PendingApproval add(
            String uuid, String name, String ip, Accounts.Mode mode, String xuid) throws IOException {
        return add(uuid, name, ip, mode, xuid, false);
    }

    public synchronized PendingApproval add(
            String uuid, String name, String ip, Accounts.Mode mode, String xuid, boolean reclaim)
            throws IOException {
        Accounts.Mode effectiveMode = mode == null ? Accounts.Mode.PREMIUM : mode;
        String effectiveXuid = sanitize(xuid);
        PendingApproval pending = new PendingApproval(
                uuid, sanitize(name), sanitize(ip), System.currentTimeMillis(),
                effectiveMode, effectiveXuid, reclaim);
        byUuid.remove(uuid);
        byUuid.put(uuid, pending);
        enforceCap();
        save();
        return pending;
    }

    private void enforceCap() {
        if (byUuid.size() <= MAX_ENTRIES) {
            return;
        }
        Iterator<String> it = byUuid.keySet().iterator();
        while (byUuid.size() > MAX_ENTRIES && it.hasNext()) {
            it.next();
            it.remove();
        }
    }

    public synchronized int pruneExpired(int ttlHours) throws IOException {
        if (ttlHours <= 0 || byUuid.isEmpty()) {
            return 0;
        }
        long cutoff = System.currentTimeMillis() - (long) ttlHours * 3_600_000L;
        int removed = 0;
        Iterator<Map.Entry<String, PendingApproval>> it = byUuid.entrySet().iterator();
        while (it.hasNext()) {
            PendingApproval entry = it.next().getValue();
            if (entry.createdEpochMillis() > 0 && entry.createdEpochMillis() < cutoff) {
                it.remove();
                removed++;
            }
        }
        if (removed > 0) {
            save();
        }
        return removed;
    }

    public synchronized Optional<PendingApproval> byUuid(String uuid) {
        if (uuid == null || uuid.isEmpty()) return Optional.empty();
        return Optional.ofNullable(byUuid.get(uuid));
    }

    public synchronized Optional<PendingApproval> byName(String name) {
        if (name == null || name.isEmpty()) return Optional.empty();
        String needle = name.toLowerCase(Locale.ROOT);
        for (PendingApproval pending : byUuid.values()) {
            if (pending.name().toLowerCase(Locale.ROOT).equals(needle)) return Optional.of(pending);
        }
        return Optional.empty();
    }

    public synchronized boolean remove(String uuid) throws IOException {
        boolean removed = byUuid.remove(uuid) != null;
        if (removed) {
            save();
        }
        return removed;
    }

    public synchronized List<PendingApproval> all() {
        return new ArrayList<>(byUuid.values());
    }

    public synchronized int size() {
        return byUuid.size();
    }

    private static Accounts.Mode parseMode(String raw) {
        if (raw == null || raw.isBlank()) {
            return Accounts.Mode.PREMIUM;
        }
        try {
            return Accounts.Mode.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ignored) {
            return Accounts.Mode.PREMIUM;
        }
    }

    private static int parseVersion(String raw) {
        if (raw == null || raw.isBlank()) {
            return 0;
        }
        try {
            return Math.max(0, Integer.parseInt(raw.trim()));
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    private static String sanitize(String value) {
        if (value == null) {
            return "";
        }
        return value.replace(',', ' ')
                .replace('\t', ' ')
                .replace('\r', ' ')
                .replace('\n', ' ')
                .trim();
    }
}
