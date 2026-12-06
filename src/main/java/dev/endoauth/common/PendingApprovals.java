package dev.endoauth.common;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;

/** Verified premium UUIDs waiting for operator approval. Keyed by Mojang UUID, not by name. */
public final class PendingApprovals {
    public record PendingApproval(String uuid, String name, String ip, long createdEpochMillis) {
    }

    private final Path file;
    private final Map<String, PendingApproval> byUuid = new LinkedHashMap<>();

    private PendingApprovals(Path file) {
        this.file = file;
    }

    public static PendingApprovals load(Path directory) throws IOException {
        PendingApprovals store = new PendingApprovals(directory.resolve("pending.properties"));
        if (!Files.exists(store.file)) {
            return store;
        }
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(store.file)) {
            properties.load(in);
        }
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
            store.byUuid.put(uuid, new PendingApproval(
                    uuid,
                    properties.getProperty(prefix + "name", ""),
                    properties.getProperty(prefix + "ip", ""),
                    created));
        }
        return store;
    }

    public synchronized void save() throws IOException {
        Properties properties = new Properties();
        properties.setProperty("pending", String.join(",", byUuid.keySet()));
        for (PendingApproval pending : byUuid.values()) {
            String prefix = "pending." + pending.uuid() + ".";
            properties.setProperty(prefix + "name", pending.name());
            properties.setProperty(prefix + "ip", pending.ip());
            properties.setProperty(prefix + "created", Long.toString(pending.createdEpochMillis()));
        }
        try (OutputStream out = Files.newOutputStream(file)) {
            properties.store(out, "Endoauth pending premium approvals");
        }
    }

    public synchronized PendingApproval add(String uuid, String name, String ip) throws IOException {
        PendingApproval pending = new PendingApproval(uuid, name, ip, System.currentTimeMillis());
        byUuid.put(uuid, pending);
        save();
        return pending;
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
}
