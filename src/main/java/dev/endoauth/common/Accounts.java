package dev.endoauth.common;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;

/** Persistent account records. Only public keys are stored; no reusable secrets. */
public final class Accounts {
    public enum Mode { PREMIUM, KEY, FLOODGATE }

    public static final class DeviceInfo {
        public final String publicKey;
        public final String fingerprint;
        public String label;
        public String lastIp;
        public long lastSeenEpochMillis;
        public long enrolledEpochMillis;

        private DeviceInfo(String publicKey, String fingerprint) {
            this.publicKey = publicKey;
            this.fingerprint = fingerprint;
            this.label = "";
            this.lastIp = "";
        }
    }

    public static final class Account {
        public final String internalId;
        public String name;
        public Mode mode;
        public String profileUuid;
        public String floodgateXuid = "";
        public final Set<String> publicKeys = new LinkedHashSet<>();
        public final List<String> aliases = new ArrayList<>();
        public final Map<String, DeviceInfo> deviceMetadata = new LinkedHashMap<>();
        public boolean allowNextDeviceEnroll;

        private Account(String internalId, String name, Mode mode, String profileUuid) {
            this.internalId = internalId;
            this.name = name;
            this.mode = mode;
            this.profileUuid = profileUuid;
        }
    }

    private final Path file;
    private final Map<String, Account> byId = new LinkedHashMap<>();

    private Accounts(Path file) {
        this.file = file;
    }

    public static Accounts load(Path directory) throws IOException {
        Accounts store = new Accounts(directory.resolve("accounts.properties"));
        if (!Files.exists(store.file)) {
            return store;
        }
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(store.file)) {
            properties.load(in);
        }
        String ids = properties.getProperty("accounts", "");
        for (String id : ids.split(",")) {
            if (id.isEmpty()) continue;
            String prefix = "account." + id + ".";
            Account account = new Account(
                    id,
                    properties.getProperty(prefix + "name", ""),
                    Mode.valueOf(properties.getProperty(prefix + "mode", Mode.KEY.name())),
                    properties.getProperty(prefix + "profileUuid", UUID.randomUUID().toString()));
            String keys = properties.getProperty(prefix + "keys", "");
            Collections.addAll(account.publicKeys, keys.split(","));
            account.publicKeys.remove("");
            String aliases = properties.getProperty(prefix + "aliases", "");
            Collections.addAll(account.aliases, aliases.split(","));
            account.aliases.remove("");
            account.allowNextDeviceEnroll = Boolean.parseBoolean(
                    properties.getProperty(prefix + "allowEnroll", "false"));
            account.floodgateXuid = properties.getProperty(prefix + "xuid", "");
            for (String encodedKey : account.publicKeys) {
                String fp = fingerprintOf(encodedKey);
                String devPrefix = prefix + "dev." + fp + ".";
                DeviceInfo info = new DeviceInfo(encodedKey, fp);
                info.label = properties.getProperty(devPrefix + "label", "");
                info.lastIp = properties.getProperty(devPrefix + "lastIp", "");
                info.lastSeenEpochMillis = parseLong(properties.getProperty(devPrefix + "lastSeen", "0"));
                info.enrolledEpochMillis = parseLong(properties.getProperty(devPrefix + "enrolledAt", "0"));
                account.deviceMetadata.put(encodedKey, info);
            }
            store.byId.put(id, account);
        }
        return store;
    }

    public synchronized void save() throws IOException {
        Properties properties = new Properties();
        properties.setProperty("accounts", String.join(",", byId.keySet()));
        for (Account account : byId.values()) {
            String prefix = "account." + account.internalId + ".";
            properties.setProperty(prefix + "name", account.name);
            properties.setProperty(prefix + "mode", account.mode.name());
            properties.setProperty(prefix + "profileUuid", account.profileUuid);
            properties.setProperty(prefix + "keys", String.join(",", account.publicKeys));
            properties.setProperty(prefix + "aliases", String.join(",", account.aliases));
            if (account.floodgateXuid != null && !account.floodgateXuid.isEmpty()) {
                properties.setProperty(prefix + "xuid", account.floodgateXuid);
            }
            if (account.allowNextDeviceEnroll) {
                properties.setProperty(prefix + "allowEnroll", "true");
            }
            for (String encodedKey : account.publicKeys) {
                DeviceInfo info = account.deviceMetadata.get(encodedKey);
                if (info == null) {
                    continue;
                }
                String devPrefix = prefix + "dev." + info.fingerprint + ".";
                if (info.label != null && !info.label.isEmpty()) {
                    properties.setProperty(devPrefix + "label", info.label);
                }
                if (info.lastIp != null && !info.lastIp.isEmpty()) {
                    properties.setProperty(devPrefix + "lastIp", info.lastIp);
                }
                if (info.lastSeenEpochMillis > 0) {
                    properties.setProperty(devPrefix + "lastSeen", Long.toString(info.lastSeenEpochMillis));
                }
                if (info.enrolledEpochMillis > 0) {
                    properties.setProperty(devPrefix + "enrolledAt", Long.toString(info.enrolledEpochMillis));
                }
            }
        }
        try (OutputStream out = Files.newOutputStream(file)) {
            properties.store(out, "Endoauth accounts - public keys only");
        }
    }

    public synchronized Account create(String name, Mode mode, String profileUuid) throws IOException {
        Account account = new Account(UUID.randomUUID().toString(), name, mode, profileUuid);
        byId.put(account.internalId, account);
        save();
        return account;
    }

    public synchronized Optional<Account> byName(String name) {
        if (name == null || name.isEmpty()) return Optional.empty();
        String needle = name.toLowerCase(Locale.ROOT);
        for (Account account : byId.values()) {
            if (account.name.toLowerCase(Locale.ROOT).equals(needle)) return Optional.of(account);
            for (String alias : account.aliases) {
                if (alias.toLowerCase(Locale.ROOT).equals(needle)) return Optional.of(account);
            }
        }
        return Optional.empty();
    }

    /** Login routing lookup: current display name only, never historical aliases. */
    public synchronized Optional<Account> byCurrentName(String name) {
        if (name == null || name.isEmpty()) return Optional.empty();
        String needle = name.toLowerCase(Locale.ROOT);
        for (Account account : byId.values()) {
            if (account.name.toLowerCase(Locale.ROOT).equals(needle)) return Optional.of(account);
        }
        return Optional.empty();
    }

    public synchronized Optional<Account> byProfileUuid(String profileUuid) {
        if (profileUuid == null || profileUuid.isEmpty()) return Optional.empty();
        for (Account account : byId.values()) {
            if (profileUuid.equalsIgnoreCase(account.profileUuid)) return Optional.of(account);
        }
        return Optional.empty();
    }

    public synchronized Optional<Account> byFloodgateXuid(String xuid) {
        if (xuid == null || xuid.isEmpty()) return Optional.empty();
        for (Account account : byId.values()) {
            if (xuid.equals(account.floodgateXuid)) return Optional.of(account);
        }
        return Optional.empty();
    }

    public synchronized void setFloodgateXuid(Account account, String xuid) throws IOException {
        account.floodgateXuid = xuid == null ? "" : xuid;
        save();
    }

    public synchronized Optional<Account> byPublicKey(String encodedKey) {
        if (encodedKey == null || encodedKey.isEmpty()) return Optional.empty();
        for (Account account : byId.values()) {
            if (account.publicKeys.contains(encodedKey)) return Optional.of(account);
        }
        return Optional.empty();
    }

    public synchronized void addKey(Account account, String encodedKey) throws IOException {
        account.publicKeys.add(encodedKey);
        DeviceInfo info = account.deviceMetadata.computeIfAbsent(
                encodedKey, k -> new DeviceInfo(k, fingerprintOf(k)));
        if (info.enrolledEpochMillis <= 0) {
            info.enrolledEpochMillis = System.currentTimeMillis();
        }
        save();
    }

    public synchronized void revokeKey(Account account, String encodedKey) throws IOException {
        account.publicKeys.remove(encodedKey);
        account.deviceMetadata.remove(encodedKey);
        save();
    }

    public synchronized void clearKeys(Account account) throws IOException {
        account.publicKeys.clear();
        account.deviceMetadata.clear();
        account.allowNextDeviceEnroll = false;
        save();
    }

    public synchronized void revokeAllKeys(Account account) throws IOException {
        account.publicKeys.clear();
        account.deviceMetadata.clear();
        account.allowNextDeviceEnroll = false;
        save();
    }

    public synchronized void recordKeyLogin(Account account, String encodedKey, String ip, long epochMillis)
            throws IOException {
        if (!account.publicKeys.contains(encodedKey)) {
            return;
        }
        DeviceInfo info = account.deviceMetadata.computeIfAbsent(
                encodedKey, k -> new DeviceInfo(k, fingerprintOf(k)));
        info.lastIp = ip == null ? "" : ip;
        info.lastSeenEpochMillis = epochMillis;
        if (info.enrolledEpochMillis <= 0) {
            info.enrolledEpochMillis = epochMillis;
        }
        save();
    }

    public synchronized void setKeyLabel(Account account, String encodedKey, String label) throws IOException {
        if (!account.publicKeys.contains(encodedKey)) {
            return;
        }
        DeviceInfo info = account.deviceMetadata.computeIfAbsent(
                encodedKey, k -> new DeviceInfo(k, fingerprintOf(k)));
        info.label = sanitizeLabel(label);
        save();
    }

    public synchronized void setAllowNextDeviceEnroll(Account account, boolean allowed) throws IOException {
        account.allowNextDeviceEnroll = allowed;
        save();
    }

    public synchronized Optional<DeviceInfo> deviceInfo(Account account, String encodedKey) {
        if (account == null || encodedKey == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(account.deviceMetadata.get(encodedKey));
    }

    public synchronized List<DeviceInfo> devices(Account account) {
        List<DeviceInfo> out = new ArrayList<>(account.publicKeys.size());
        for (String encodedKey : account.publicKeys) {
            DeviceInfo info = account.deviceMetadata.computeIfAbsent(
                    encodedKey, k -> new DeviceInfo(k, fingerprintOf(k)));
            out.add(info);
        }
        return out;
    }

    public synchronized boolean delete(Account account) throws IOException {
        if (byId.remove(account.internalId) == null) {
            return false;
        }
        save();
        return true;
    }

    public synchronized List<Account> all() {
        return new ArrayList<>(byId.values());
    }

    public synchronized List<String> keys(Account account) {
        return new ArrayList<>(account.publicKeys);
    }

    public synchronized void setProfileUuid(Account account, String uuid) throws IOException {
        account.profileUuid = uuid;
        save();
    }

    /** Preserves the profile UUID; the new name is what other mods display. */
    public synchronized void rename(Account account, String newName) throws IOException {
        if (!account.aliases.contains(account.name) && !account.name.isEmpty()) {
            account.aliases.add(account.name);
        }
        account.name = newName;
        save();
    }

    private static String fingerprintOf(String encodedKey) {
        try {
            return Crypto.fingerprint(Crypto.decodePublicKey(encodedKey));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return "invalid";
        }
    }

    private static long parseLong(String raw) {
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException ignored) {
            return 0L;
        }
    }

    private static String sanitizeLabel(String label) {
        if (label == null) {
            return "";
        }
        return label.replace(',', ' ')
                .replace('\t', ' ')
                .replace('\r', ' ')
                .replace('\n', ' ')
                .trim();
    }
}
