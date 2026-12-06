package dev.cobbleauth.common;

import java.io.IOException;
import java.io.InputStream;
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
import java.util.function.Predicate;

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

    public static final int CURRENT_STORAGE_VERSION = 1;

    private final Path directory;
    private final Path file;
    private final Map<String, Account> byId = new LinkedHashMap<>();
    private int loadedStorageVersion = CURRENT_STORAGE_VERSION;

    private Accounts(Path directory, Path file) {
        this.directory = directory;
        this.file = file;
    }

    public static Accounts load(Path directory) throws IOException {
        Accounts store = new Accounts(directory, directory.resolve("accounts.properties"));
        if (!Files.exists(store.file)) {
            return store;
        }
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(store.file)) {
            properties.load(in);
        }
        int version = parseVersion(properties.getProperty("storage.version"));
        store.loadedStorageVersion = version;
        String ids = properties.getProperty("accounts", "");
        for (String id : ids.split(",")) {
            if (id.isEmpty()) continue;
            String prefix = "account." + id + ".";
            Account account = new Account(
                    id,
                    sanitizeField(properties.getProperty(prefix + "name", "")),
                    parseMode(properties.getProperty(prefix + "mode", Mode.KEY.name())),
                    properties.getProperty(prefix + "profileUuid", UUID.randomUUID().toString()));
            String keys = properties.getProperty(prefix + "keys", "");
            Collections.addAll(account.publicKeys, keys.split(","));
            account.publicKeys.remove("");
            String aliases = properties.getProperty(prefix + "aliases", "");
            for (String alias : aliases.split(",")) {
                String cleanAlias = sanitizeField(alias);
                if (!cleanAlias.isEmpty() && !account.aliases.contains(cleanAlias)) {
                    account.aliases.add(cleanAlias);
                }
            }
            account.allowNextDeviceEnroll = Boolean.parseBoolean(
                    properties.getProperty(prefix + "allowEnroll", "false"));
            account.floodgateXuid = sanitizeField(properties.getProperty(prefix + "xuid", ""));
            for (String encodedKey : account.publicKeys) {
                String fp = fingerprintOf(encodedKey);
                String devPrefix = prefix + "dev." + fp + ".";
                DeviceInfo info = new DeviceInfo(encodedKey, fp);
                info.label = sanitizeLabel(properties.getProperty(devPrefix + "label", ""));
                info.lastIp = sanitizeField(properties.getProperty(devPrefix + "lastIp", ""));
                info.lastSeenEpochMillis = parseLong(properties.getProperty(devPrefix + "lastSeen", "0"));
                info.enrolledEpochMillis = parseLong(properties.getProperty(devPrefix + "enrolledAt", "0"));
                account.deviceMetadata.put(encodedKey, info);
            }
            store.byId.put(id, account);
        }
        if (version < CURRENT_STORAGE_VERSION) {
            store.migrateFrom(version);
            store.save();
        }
        return store;
    }

    public int storageVersion() {
        return loadedStorageVersion;
    }

    private void migrateFrom(int fromVersion) {
        if (fromVersion < 1) {
            long now = System.currentTimeMillis();
            for (Account account : byId.values()) {
                account.name = sanitizeField(account.name);
                for (DeviceInfo info : account.deviceMetadata.values()) {
                    if (info.enrolledEpochMillis <= 0) {
                        info.enrolledEpochMillis = info.lastSeenEpochMillis > 0 ? info.lastSeenEpochMillis : now;
                    }
                }
            }
        }
        loadedStorageVersion = CURRENT_STORAGE_VERSION;
    }

    public synchronized void save() throws IOException {
        Properties properties = new Properties();
        properties.setProperty("storage.version", Integer.toString(CURRENT_STORAGE_VERSION));
        properties.setProperty("accounts", String.join(",", byId.keySet()));
        for (Account account : byId.values()) {
            String prefix = "account." + account.internalId + ".";
            properties.setProperty(prefix + "name", sanitizeField(account.name));
            properties.setProperty(prefix + "mode", account.mode.name());
            properties.setProperty(prefix + "profileUuid", account.profileUuid);
            properties.setProperty(prefix + "keys", String.join(",", account.publicKeys));
            List<String> cleanAliases = new ArrayList<>(account.aliases.size());
            for (String alias : account.aliases) {
                String clean = sanitizeField(alias);
                if (!clean.isEmpty()) {
                    cleanAliases.add(clean);
                }
            }
            properties.setProperty(prefix + "aliases", String.join(",", cleanAliases));
            if (account.floodgateXuid != null && !account.floodgateXuid.isEmpty()) {
                properties.setProperty(prefix + "xuid", sanitizeField(account.floodgateXuid));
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
                    properties.setProperty(devPrefix + "label", sanitizeLabel(info.label));
                }
                if (info.lastIp != null && !info.lastIp.isEmpty()) {
                    properties.setProperty(devPrefix + "lastIp", sanitizeField(info.lastIp));
                }
                if (info.lastSeenEpochMillis > 0) {
                    properties.setProperty(devPrefix + "lastSeen", Long.toString(info.lastSeenEpochMillis));
                }
                if (info.enrolledEpochMillis > 0) {
                    properties.setProperty(devPrefix + "enrolledAt", Long.toString(info.enrolledEpochMillis));
                }
            }
        }
        StorageFiles.snapshotBackup(directory, file, CobbleAuth.maxConfigBackups(), false);
        StorageFiles.storePropertiesAtomic(file, properties, "CobbleAuth accounts - public keys only");
        loadedStorageVersion = CURRENT_STORAGE_VERSION;
    }

    public synchronized Account create(String name, Mode mode, String profileUuid) throws IOException {
        Account account = new Account(UUID.randomUUID().toString(), sanitizeField(name), mode, profileUuid);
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
        String cleanNew = sanitizeField(newName);
        if (!account.aliases.contains(account.name) && !account.name.isEmpty()) {
            account.aliases.add(sanitizeField(account.name));
        }
        account.name = cleanNew;
        save();
    }

    public static boolean isValidMinecraftUsername(String name) {
        if (name == null || name.isEmpty() || name.length() > 16) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /** Allocates the next free Minecraft-valid suffixed name (e.g. {@code base_1}) within 16 chars. */
    public synchronized String nextAvailableSuffixedName(String baseName) {
        return nextAvailableSuffixedName(baseName, candidate -> byCurrentName(candidate).isEmpty());
    }

    public synchronized String nextAvailableSuffixedName(String baseName, Predicate<String> isAvailable) {
        StringBuilder sanitized = new StringBuilder();
        String source = sanitizeField(baseName);
        for (int i = 0; i < source.length(); i++) {
            char c = source.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '_') {
                sanitized.append(c);
            }
        }
        String stem = sanitized.isEmpty() ? "player" : sanitized.toString();
        for (int i = 1; i < 10_000; i++) {
            String suffix = "_" + i;
            int maxStemLen = Math.max(1, 16 - suffix.length());
            String prefix = stem.length() > maxStemLen ? stem.substring(0, maxStemLen) : stem;
            String candidate = prefix + suffix;
            if (byCurrentName(candidate).isEmpty() && (isAvailable == null || isAvailable.test(candidate))) {
                return candidate;
            }
        }
        throw new IllegalStateException("No available suffixed username for " + baseName);
    }

    /**
     * Non-destructive reclaim: renames the squatted KEY account to {@code movedKeyName} (preserving
     * its {@code internalId}, {@code profileUuid}, keys, and device metadata) and creates a new
     * verified {@code PREMIUM} account for {@code verifiedName}/{@code mojangUuid}.
     */
    public synchronized Account reclaimByMovingKeyAccount(
            Account keyAccount, String movedKeyName, String mojangUuid, String verifiedName)
            throws IOException {
        if (keyAccount.mode != Mode.KEY) {
            throw new IllegalArgumentException("Expected KEY account, got " + keyAccount.mode);
        }
        String cleanMoved = sanitizeField(movedKeyName);
        String cleanVerified = sanitizeField(verifiedName);
        if (cleanVerified.isEmpty()) {
            cleanVerified = sanitizeField(keyAccount.name);
        }
        if (cleanMoved.isEmpty()) {
            throw new IllegalArgumentException("Target name for moved KEY account cannot be empty");
        }
        if (cleanMoved.equalsIgnoreCase(cleanVerified)) {
            throw new IllegalArgumentException("Moved KEY name cannot match reclaimed PREMIUM name");
        }
        Optional<Account> existingMoved = byCurrentName(cleanMoved);
        if (existingMoved.isPresent() && !existingMoved.get().internalId.equals(keyAccount.internalId)) {
            throw new IllegalArgumentException("Target name already in use: " + cleanMoved);
        }
        if (byProfileUuid(mojangUuid).isPresent()) {
            throw new IllegalArgumentException("Mojang UUID already bound: " + mojangUuid);
        }

        String previousName = keyAccount.name;
        boolean addedAlias = false;
        if (!keyAccount.name.isEmpty()
                && !keyAccount.name.equalsIgnoreCase(cleanMoved)
                && !keyAccount.aliases.contains(keyAccount.name)) {
            keyAccount.aliases.add(sanitizeField(keyAccount.name));
            addedAlias = true;
        }
        keyAccount.name = cleanMoved;

        Account premium = new Account(
                UUID.randomUUID().toString(), cleanVerified, Mode.PREMIUM, mojangUuid);
        byId.put(premium.internalId, premium);
        try {
            save();
        } catch (IOException | RuntimeException e) {
            byId.remove(premium.internalId);
            keyAccount.name = previousName;
            if (addedAlias && !keyAccount.aliases.isEmpty()) {
                keyAccount.aliases.remove(keyAccount.aliases.size() - 1);
            }
            throw e;
        }
        return premium;
    }

    /**
     * Destructive fallback reclaim: converts a squatted KEY account to a verified Mojang PREMIUM
     * account, revoking all enrolled keys and updating the profile UUID.
     */
    public synchronized void reclaimToPremium(Account account, String mojangUuid, String verifiedName)
            throws IOException {
        String cleanName = sanitizeField(verifiedName);
        if (!account.name.isEmpty()
                && !account.name.equals(cleanName)
                && !account.aliases.contains(account.name)) {
            account.aliases.add(sanitizeField(account.name));
        }
        account.mode = Mode.PREMIUM;
        account.profileUuid = mojangUuid;
        if (!cleanName.isEmpty()) {
            account.name = cleanName;
        }
        account.publicKeys.clear();
        account.deviceMetadata.clear();
        account.allowNextDeviceEnroll = false;
        account.floodgateXuid = "";
        save();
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

    private static Mode parseMode(String raw) {
        try {
            return Mode.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (RuntimeException ignored) {
            return Mode.KEY;
        }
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

    private static String sanitizeField(String value) {
        if (value == null) {
            return "";
        }
        return value.replace(',', ' ')
                .replace('\t', ' ')
                .replace('\r', ' ')
                .replace('\n', ' ')
                .trim();
    }

    private static String sanitizeLabel(String label) {
        return sanitizeField(label);
    }
}
