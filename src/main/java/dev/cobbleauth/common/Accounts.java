package dev.cobbleauth.common;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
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
        public final List<String> recoveryHashes = new ArrayList<>();
        public boolean allowNextDeviceEnroll;
        public long createdEpochMillis;
        public long lastLoginEpochMillis;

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
            account.createdEpochMillis = parseLong(properties.getProperty(prefix + "createdAt", "0"));
            account.lastLoginEpochMillis = parseLong(properties.getProperty(prefix + "lastLoginAt", "0"));
            String recHashes = properties.getProperty(prefix + "recoveryHashes", "");
            for (String hash : recHashes.split(",")) {
                String clean = sanitizeField(hash);
                if (!clean.isEmpty() && !account.recoveryHashes.contains(clean)) {
                    account.recoveryHashes.add(clean);
                }
            }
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
            if (account.createdEpochMillis > 0) {
                properties.setProperty(prefix + "createdAt", Long.toString(account.createdEpochMillis));
            }
            if (account.lastLoginEpochMillis > 0) {
                properties.setProperty(prefix + "lastLoginAt", Long.toString(account.lastLoginEpochMillis));
            }
            if (!account.recoveryHashes.isEmpty()) {
                properties.setProperty(prefix + "recoveryHashes", String.join(",", account.recoveryHashes));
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
        account.createdEpochMillis = System.currentTimeMillis();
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
        account.lastLoginEpochMillis = Math.max(account.lastLoginEpochMillis, epochMillis);
        if (account.createdEpochMillis <= 0) {
            account.createdEpochMillis = epochMillis;
        }
        save();
    }

    public synchronized void touchLogin(Account account, long epochMillis) throws IOException {
        if (account == null || epochMillis <= 0) {
            return;
        }
        account.lastLoginEpochMillis = Math.max(account.lastLoginEpochMillis, epochMillis);
        if (account.createdEpochMillis <= 0) {
            account.createdEpochMillis = epochMillis;
        }
        save();
    }

    private static final String RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    /** Replaces the account's one-time recovery codes and returns the plaintext codes once. */
    public synchronized List<String> generateRecoveryCodes(Account account, int count) throws IOException {
        if (account.mode != Mode.KEY) {
            throw new IllegalArgumentException("Recovery codes apply only to KEY accounts");
        }
        int effectiveCount = Math.max(1, Math.min(count, 10));
        List<String> plaintext = new ArrayList<>(effectiveCount);
        account.recoveryHashes.clear();
        for (int i = 0; i < effectiveCount; i++) {
            byte[] random = Crypto.randomBytes(12);
            StringBuilder code = new StringBuilder(14);
            for (int c = 0; c < 12; c++) {
                if (c > 0 && c % 4 == 0) {
                    code.append('-');
                }
                int idx = Byte.toUnsignedInt(random[c]) % RECOVERY_ALPHABET.length();
                code.append(RECOVERY_ALPHABET.charAt(idx));
            }
            String formatted = code.toString();
            plaintext.add(formatted);
            account.recoveryHashes.add(hashRecoveryCode(formatted));
        }
        save();
        return Collections.unmodifiableList(plaintext);
    }

    /** Non-consuming check whether {@code rawCode} matches one of {@code account}'s unused recovery codes. */
    public synchronized boolean matchesRecoveryCode(Account account, String rawCode) {
        return findRecoveryCodeIndex(account, rawCode) >= 0;
    }

    /** Verifies and consumes a single-use recovery code, enabling next-device enrollment on success. */
    public synchronized boolean consumeRecoveryCode(Account account, String rawCode) throws IOException {
        int matchedIndex = findRecoveryCodeIndex(account, rawCode);
        if (matchedIndex < 0) {
            return false;
        }
        account.recoveryHashes.remove(matchedIndex);
        account.allowNextDeviceEnroll = true;
        save();
        return true;
    }

    private int findRecoveryCodeIndex(Account account, String rawCode) {
        String candidateHash = hashRecoveryCode(rawCode);
        if (candidateHash == null || account == null || account.recoveryHashes.isEmpty()) {
            return -1;
        }
        byte[] candidateBytes = candidateHash.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < account.recoveryHashes.size(); i++) {
            byte[] storedBytes = account.recoveryHashes.get(i).getBytes(StandardCharsets.UTF_8);
            if (MessageDigest.isEqual(candidateBytes, storedBytes)) {
                return i;
            }
        }
        return -1;
    }

    private static String hashRecoveryCode(String rawCode) {
        if (rawCode == null) {
            return null;
        }
        StringBuilder normalized = new StringBuilder();
        for (int i = 0; i < rawCode.length(); i++) {
            char c = Character.toUpperCase(rawCode.charAt(i));
            if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
                normalized.append(c);
            }
        }
        if (normalized.length() < 8) {
            return null;
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(normalized.toString().getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(64);
            for (byte b : digest) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public synchronized long lastActivityEpochMillis(Account account) {
        long latest = Math.max(account.lastLoginEpochMillis, account.createdEpochMillis);
        for (DeviceInfo info : account.deviceMetadata.values()) {
            latest = Math.max(latest, Math.max(info.lastSeenEpochMillis, info.enrolledEpochMillis));
        }
        return latest;
    }

    /** Finds inactive KEY accounts whose known last activity is older than {@code cutoffEpochMillis}. */
    public synchronized List<Account> findInactiveKeyAccounts(long cutoffEpochMillis) {
        List<Account> stale = new ArrayList<>();
        for (Account account : byId.values()) {
            if (account.mode != Mode.KEY) {
                continue;
            }
            long activity = lastActivityEpochMillis(account);
            if (activity > 0 && activity < cutoffEpochMillis) {
                stale.add(account);
            }
        }
        return stale;
    }

    /** Merges keys, metadata, aliases, and recovery codes from {@code source} into {@code target} and removes {@code source}. */
    public synchronized int mergeKeyAccounts(Account source, Account target) throws IOException {
        if (source == null || target == null || source.internalId.equals(target.internalId)) {
            throw new IllegalArgumentException("Source and target must be two distinct accounts");
        }
        if (source.mode != Mode.KEY || target.mode != Mode.KEY) {
            throw new IllegalArgumentException("Only KEY accounts can be merged");
        }
        int movedKeys = 0;
        for (String key : source.publicKeys) {
            if (target.publicKeys.add(key)) {
                movedKeys++;
            }
            DeviceInfo info = source.deviceMetadata.get(key);
            if (info != null && !target.deviceMetadata.containsKey(key)) {
                target.deviceMetadata.put(key, info);
            }
        }
        if (!source.name.isEmpty() && !target.name.equalsIgnoreCase(source.name)
                && !target.aliases.contains(source.name)) {
            target.aliases.add(sanitizeField(source.name));
        }
        for (String alias : source.aliases) {
            if (!alias.isEmpty() && !target.name.equalsIgnoreCase(alias) && !target.aliases.contains(alias)) {
                target.aliases.add(alias);
            }
        }
        for (String hash : source.recoveryHashes) {
            if (!target.recoveryHashes.contains(hash)) {
                target.recoveryHashes.add(hash);
            }
        }
        target.lastLoginEpochMillis = Math.max(target.lastLoginEpochMillis, source.lastLoginEpochMillis);
        byId.remove(source.internalId);
        try {
            save();
        } catch (IOException | RuntimeException e) {
            byId.put(source.internalId, source);
            throw e;
        }
        return movedKeys;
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
