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

/** Verified premium or Floodgate identities waiting for operator approval. Keyed by UUID, not by name. */
public final class PendingApprovals {
    public record PendingApproval(
            String uuid,
            String name,
            String ip,
            long createdEpochMillis,
            Accounts.Mode mode,
            String xuid) {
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
            Accounts.Mode mode = parseMode(properties.getProperty(prefix + "mode"));
            String xuid = properties.getProperty(prefix + "xuid", "");
            store.byUuid.put(uuid, new PendingApproval(
                    uuid,
                    properties.getProperty(prefix + "name", ""),
                    properties.getProperty(prefix + "ip", ""),
                    created,
                    mode,
                    xuid));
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
            properties.setProperty(prefix + "mode", pending.mode().name());
            if (pending.xuid() != null && !pending.xuid().isEmpty()) {
                properties.setProperty(prefix + "xuid", pending.xuid());
            }
        }
        try (OutputStream out = Files.newOutputStream(file)) {
            properties.store(out, "Endoauth pending identity approvals");
        }
    }

    public synchronized PendingApproval add(String uuid, String name, String ip) throws IOException {
        return add(uuid, name, ip, Accounts.Mode.PREMIUM, "");
    }

    public synchronized PendingApproval add(
            String uuid, String name, String ip, Accounts.Mode mode, String xuid) throws IOException {
        Accounts.Mode effectiveMode = mode == null ? Accounts.Mode.PREMIUM : mode;
        String effectiveXuid = xuid == null ? "" : xuid;
        PendingApproval pending = new PendingApproval(
                uuid, name, ip, System.currentTimeMillis(), effectiveMode, effectiveXuid);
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
}
