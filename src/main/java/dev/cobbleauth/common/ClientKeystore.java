package dev.cobbleauth.common;

import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Collections;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.TreeMap;

/** Client-side device key, OS keyring / manual keystore integration, and server fingerprint pin store. */
public final class ClientKeystore {
    public enum PrePinResult {
        PINNED,
        ALREADY_MATCHES,
        MISMATCH
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    private static Path baseConfigDirectory;
    private static Path vaultDirectory;
    private static Path keyFile;
    private static Path publicFile;
    private static Path pinFile;
    private static PrivateKey privateKey;
    private static String encodedPublicKey;
    private static String encryptedKeyMaterial;
    private static boolean encryptedOnDisk;
    private static boolean osKeyringBacked;
    private static boolean manualModeActive;
    private static boolean sharedVaultActive;
    private static boolean sharedVaultFallbackActive;
    private static boolean locked;
    private static volatile Path sharedVaultOverrideForTest;
    private static OsKeyring.Detection keyringDetection =
            new OsKeyring.Detection(OsKeyring.Kind.NONE, "Not probed yet");
    private static Properties pins;

    private ClientKeystore() {
    }

    static void setSharedVaultOverrideForTest(Path override) {
        sharedVaultOverrideForTest = override;
    }

    public static void init(Path configDirectory) {
        initInternal(configDirectory, passphrase(), ClientConfig.values());
    }

    static synchronized void init(Path configDirectory, char[] passphrase) {
        initInternal(
                configDirectory,
                passphrase,
                ClientConfig.Values.defaults()
                        .withVaultScope(ClientConfig.VaultScope.INSTANCE)
                        .withKeystoreMode(ClientConfig.KeystoreMode.MANUAL));
    }

    static synchronized void initWithConfig(
            Path configDirectory, ClientConfig.Values config, char[] passphrase) {
        initInternal(configDirectory, passphrase, config);
    }

    public static synchronized void reloadFromConfig() {
        if (baseConfigDirectory != null) {
            initInternal(baseConfigDirectory, passphrase(), ClientConfig.values());
        }
    }

    private static synchronized void initInternal(
            Path configDirectory, char[] passphrase, ClientConfig.Values cfg) {
        try {
            Files.createDirectories(configDirectory);
            baseConfigDirectory = configDirectory;
            privateKey = null;
            encodedPublicKey = null;
            encryptedKeyMaterial = null;
            encryptedOnDisk = false;
            osKeyringBacked = false;
            sharedVaultActive = false;
            sharedVaultFallbackActive = false;
            locked = false;

            ClientConfig.Values effectiveCfg = cfg != null ? cfg : ClientConfig.Values.defaults();
            ClientConfig.KeystoreMode mode = effectiveCfg.keystoreMode();
            manualModeActive = mode == ClientConfig.KeystoreMode.MANUAL;
            keyringDetection = OsKeyring.detect();

            Path effectiveVaultDir = resolveActiveVaultDir(configDirectory, effectiveCfg);
            vaultDirectory = effectiveVaultDir;
            boolean sharedKeysAllowed = mode != ClientConfig.KeystoreMode.GAME_FOLDER
                    && mode != ClientConfig.KeystoreMode.MANUAL;
            sharedVaultActive = sharedKeysAllowed && !effectiveVaultDir.equals(configDirectory);

            if (!effectiveVaultDir.equals(configDirectory)) {
                migrateLegacyVaultFiles(configDirectory, effectiveVaultDir, sharedKeysAllowed);
            }

            pinFile = effectiveVaultDir.resolve("servers.properties");
            Path[] resolvedPaths = resolveKeyPaths(configDirectory, effectiveVaultDir, effectiveCfg);
            keyFile = resolvedPaths[0];
            publicFile = resolvedPaths[1];
            if (keyFile.getParent() != null) {
                Files.createDirectories(keyFile.getParent());
            }

            boolean allowKeyring = mode == ClientConfig.KeystoreMode.AUTO
                    || mode == ClientConfig.KeystoreMode.OS_KEYRING;
            Path keyringDir = keyringDirectory();

            if (mode == ClientConfig.KeystoreMode.GAME_FOLDER && keyFile.getParent() != null) {
                Path notice = keyFile.getParent().resolve("DO_NOT_COPY_OR_SHARE.txt");
                if (!Files.exists(notice)) {
                    StorageFiles.writeAtomic(
                            notice,
                            ("This folder holds your personal CobbleAuth device private key (client.key).\n"
                                    + "Do NOT copy, zip, or upload cobbleauth-DoNotCopyThisFolder/ when sharing modpacks or logs.\n")
                                    .getBytes(StandardCharsets.UTF_8),
                            false);
                }
            }

            if (Files.exists(keyFile) && Files.exists(publicFile)) {
                StorageFiles.setOwnerOnlyPermissions(keyFile);
                String stored = Files.readString(keyFile, StandardCharsets.UTF_8).trim();
                encodedPublicKey = Files.readString(publicFile, StandardCharsets.UTF_8).trim();
                if (KeystoreCrypto.isEncrypted(stored)) {
                    encryptedOnDisk = true;
                    encryptedKeyMaterial = stored;
                    boolean tryKeyringDecrypt = (allowKeyring || mode == ClientConfig.KeystoreMode.PASSPHRASE)
                            && keyringDetection.available();
                    if (passphrase != null && passphrase.length > 0) {
                        String decrypted = KeystoreCrypto.decrypt(stored, passphrase);
                        privateKey = Crypto.decodePrivateKey(decrypted);
                        locked = false;
                    } else if (tryKeyringDecrypt && keyringDir != null) {
                        Optional<String> secret = OsKeyring.loadSecret(keyringDir);
                        if (secret.isPresent()) {
                            try {
                                String decrypted = KeystoreCrypto.decrypt(stored, secret.get().toCharArray());
                                privateKey = Crypto.decodePrivateKey(decrypted);
                                osKeyringBacked = true;
                                locked = false;
                            } catch (GeneralSecurityException wrongSecret) {
                                locked = true;
                            }
                        } else {
                            locked = true;
                        }
                    } else {
                        locked = true;
                        CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                                "Client keystore is encrypted; decryption deferred until multiplayer join");
                    }
                } else {
                    privateKey = Crypto.decodePrivateKey(stored);
                    if (allowKeyring && keyringDetection.available() && keyringDir != null) {
                        wrapWithOsKeyring(keyringDir, stored);
                    }
                }
            } else {
                KeyPair pair = Crypto.generateKeyPair();
                privateKey = pair.getPrivate();
                encodedPublicKey = Crypto.encode(pair.getPublic());
                String stored = Crypto.encode(privateKey);
                if (passphrase != null && passphrase.length > 0) {
                    stored = KeystoreCrypto.encrypt(stored, passphrase);
                    encryptedOnDisk = true;
                    encryptedKeyMaterial = stored;
                } else if (allowKeyring && keyringDetection.available() && keyringDir != null) {
                    String secret = generateKeyringSecret();
                    if (OsKeyring.storeSecret(keyringDir, secret)) {
                        stored = KeystoreCrypto.encrypt(stored, secret.toCharArray());
                        encryptedOnDisk = true;
                        encryptedKeyMaterial = stored;
                        osKeyringBacked = true;
                    }
                }
                StorageFiles.writeAtomic(keyFile, stored.getBytes(StandardCharsets.UTF_8), true);
                StorageFiles.writeAtomic(publicFile, encodedPublicKey.getBytes(StandardCharsets.UTF_8), false);
            }

            pins = new Properties();
            if (Files.exists(pinFile)) {
                try (var in = Files.newInputStream(pinFile)) {
                    pins.load(in);
                }
            }
        } catch (IOException | GeneralSecurityException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to initialize client keystore", e);
            throw new IllegalStateException("Client keystore initialization failed", e);
        }
    }

    /** Returns the OS-standard per-user shared CobbleAuth vault directory. */
    public static Path defaultSharedVaultDirectory() {
        return resolveSharedVaultDirectory(
                System.getProperty("os.name"),
                System.getenv("APPDATA"),
                System.getProperty("user.home"),
                System.getenv("XDG_DATA_HOME"),
                System.getProperty("cobbleauth.shared.vault"));
    }

    static Path resolveSharedVaultDirectory(
            String osName, String appData, String userHome, String xdgDataHome, String explicitOverride) {
        if (explicitOverride != null && !explicitOverride.isBlank()) {
            return Path.of(explicitOverride.trim()).toAbsolutePath().normalize();
        }
        String home = (userHome == null || userHome.isBlank()) ? "." : userHome.trim();
        String os = osName == null ? "" : osName.toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            if (appData != null && !appData.isBlank()) {
                return Path.of(appData.trim(), "CobbleAuth").toAbsolutePath().normalize();
            }
            return Path.of(home, "AppData", "Roaming", "CobbleAuth").toAbsolutePath().normalize();
        }
        if (os.contains("mac")) {
            return Path.of(home, "Library", "Application Support", "CobbleAuth").toAbsolutePath().normalize();
        }
        if (xdgDataHome != null && !xdgDataHome.isBlank()) {
            return Path.of(xdgDataHome.trim(), "cobbleauth").toAbsolutePath().normalize();
        }
        return Path.of(home, ".local", "share", "cobbleauth").toAbsolutePath().normalize();
    }

    private static Path resolveActiveVaultDir(Path configDir, ClientConfig.Values cfg) {
        if (cfg.vaultScope() != ClientConfig.VaultScope.SHARED) {
            return configDir;
        }
        Path candidate = sharedVaultOverrideForTest != null
                ? sharedVaultOverrideForTest
                : defaultSharedVaultDirectory();
        if (candidate != null && isWritableDirectory(candidate)) {
            return candidate;
        }
        sharedVaultFallbackActive = true;
        CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                "Shared PC keystore vault is unavailable/unwritable at " + candidate
                        + "; falling back to instance directory " + configDir);
        return configDir;
    }

    private static boolean isWritableDirectory(Path candidate) {
        try {
            Files.createDirectories(candidate);
            if (!Files.isDirectory(candidate)) {
                return false;
            }
            Path probe = Files.createTempFile(candidate, ".cobbleauth-probe-", ".tmp");
            Files.deleteIfExists(probe);
            return true;
        } catch (IOException | SecurityException e) {
            return false;
        }
    }

    private static void migrateLegacyVaultFiles(Path legacyDir, Path sharedDir, boolean migrateKeys) {
        try {
            Path sharedKey = sharedDir.resolve("client.key");
            Path sharedPub = sharedDir.resolve("client.pub");
            Path legacyKey = legacyDir.resolve("client.key");
            Path legacyPub = legacyDir.resolve("client.pub");

            if (migrateKeys && Files.exists(legacyKey) && Files.exists(legacyPub)) {
                if (!Files.exists(sharedKey) && !Files.exists(sharedPub)) {
                    byte[] keyBytes = Files.readAllBytes(legacyKey);
                    String rawKey = new String(keyBytes, StandardCharsets.UTF_8).trim();
                    if (KeystoreCrypto.isEncrypted(rawKey) && keyringDetection.available()) {
                        Optional<String> legacySecret = OsKeyring.loadSecret(legacyDir);
                        if (legacySecret.isPresent()) {
                            try {
                                String plaintext = KeystoreCrypto.decrypt(
                                        rawKey, legacySecret.get().toCharArray());
                                String nextSecret = generateKeyringSecret();
                                if (OsKeyring.storeSecret(sharedDir, nextSecret)) {
                                    keyBytes = KeystoreCrypto.encrypt(plaintext, nextSecret.toCharArray())
                                            .getBytes(StandardCharsets.UTF_8);
                                } else {
                                    keyBytes = plaintext.getBytes(StandardCharsets.UTF_8);
                                }
                            } catch (GeneralSecurityException ignored) {
                                // Keep raw passphrase-encrypted material unchanged
                            }
                        }
                    }
                    StorageFiles.writeAtomic(sharedKey, keyBytes, true);
                    StorageFiles.writeAtomic(sharedPub, Files.readAllBytes(legacyPub), false);
                    CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                            "Migrated legacy instance keypair into shared PC vault: " + sharedDir);
                } else if (Files.exists(sharedPub)) {
                    String legacyPubStr = Files.readString(legacyPub, StandardCharsets.UTF_8).trim();
                    String sharedPubStr = Files.readString(sharedPub, StandardCharsets.UTF_8).trim();
                    if (!legacyPubStr.equals(sharedPubStr)) {
                        CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                                "Instance config contains a separate legacy keypair; using shared PC vault identity at "
                                        + sharedDir);
                    }
                }
            }

            Path sharedPins = sharedDir.resolve("servers.properties");
            Path legacyPins = legacyDir.resolve("servers.properties");
            if (!Files.exists(sharedPins) && Files.exists(legacyPins)) {
                StorageFiles.writeAtomic(sharedPins, Files.readAllBytes(legacyPins), false);
                CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                        "Migrated legacy server pins into shared PC vault: " + sharedPins);
            }
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                    "Legacy keystore vault migration skipped: " + e.getMessage());
        }
    }

    private static Path keyringDirectory() {
        if (keyFile != null && keyFile.getParent() != null) {
            return keyFile.getParent();
        }
        return vaultDirectory != null ? vaultDirectory : baseConfigDirectory;
    }

    private static Path[] resolveKeyPaths(Path configDir, Path effectiveVaultDir, ClientConfig.Values cfg) {
        if (cfg.keystoreMode() == ClientConfig.KeystoreMode.GAME_FOLDER) {
            Path gameDir = configDir.toAbsolutePath().normalize().getParent();
            if (gameDir == null) {
                gameDir = configDir;
            }
            Path folder = gameDir.resolve("cobbleauth-DoNotCopyThisFolder");
            return new Path[] { folder.resolve("client.key"), folder.resolve("client.pub") };
        }
        if (cfg.keystoreMode() != ClientConfig.KeystoreMode.MANUAL
                || cfg.manualKeystorePath() == null
                || cfg.manualKeystorePath().isBlank()) {
            return new Path[] { effectiveVaultDir.resolve("client.key"), effectiveVaultDir.resolve("client.pub") };
        }
        Path custom = Path.of(cfg.manualKeystorePath().trim());
        if (!custom.isAbsolute()) {
            custom = configDir.resolve(custom).normalize();
        }
        String fileName = custom.getFileName() == null ? "" : custom.getFileName().toString();
        if (Files.isDirectory(custom) || !fileName.endsWith(".key")) {
            return new Path[] { custom.resolve("client.key"), custom.resolve("client.pub") };
        }
        Path parent = custom.getParent() != null ? custom.getParent() : configDir;
        String pubName = "client.key".equals(fileName)
                ? "client.pub"
                : fileName.substring(0, fileName.length() - 4) + ".pub";
        return new Path[] { custom, parent.resolve(pubName) };
    }

    private static void wrapWithOsKeyring(Path configDir, String encodedPrivateKey)
            throws GeneralSecurityException, IOException {
        Optional<String> existingSecret = OsKeyring.loadSecret(configDir);
        String secret = existingSecret.orElseGet(ClientKeystore::generateKeyringSecret);
        if (existingSecret.isPresent() || OsKeyring.storeSecret(configDir, secret)) {
            String encrypted = KeystoreCrypto.encrypt(encodedPrivateKey, secret.toCharArray());
            StorageFiles.writeAtomic(keyFile, encrypted.getBytes(StandardCharsets.UTF_8), true);
            encryptedOnDisk = true;
            encryptedKeyMaterial = encrypted;
            osKeyringBacked = true;
        }
    }

    private static String generateKeyringSecret() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static char[] passphrase() {
        String value = System.getenv("COBBLEAUTH_KEYSTORE_PASSPHRASE");
        if (value == null || value.isEmpty()) {
            value = System.getenv("ENDOAUTH_KEYSTORE_PASSPHRASE");
        }
        return value == null || value.isEmpty() ? null : value.toCharArray();
    }

    public static synchronized OsKeyring.Detection osKeyringDetection() {
        return keyringDetection;
    }

    public static synchronized OsKeyring.Detection refreshKeyringDetection() {
        keyringDetection = OsKeyring.detect();
        return keyringDetection;
    }

    public static synchronized boolean isOsKeyringBacked() {
        return osKeyringBacked;
    }

    public static synchronized boolean needsUserPassphraseSetup() {
        return ClientConfig.values().keystoreMode() == ClientConfig.KeystoreMode.PASSPHRASE
                && (!encryptedOnDisk || osKeyringBacked);
    }

    public static synchronized boolean isManualMode() {
        return manualModeActive;
    }

    public static synchronized String keyFilePathString() {
        return keyFile == null ? "" : keyFile.toAbsolutePath().normalize().toString();
    }

    public static synchronized boolean isSharedVaultActive() {
        return sharedVaultActive;
    }

    public static synchronized boolean isSharedVaultFallback() {
        return sharedVaultFallbackActive;
    }

    public static synchronized Path vaultDirectory() {
        return vaultDirectory;
    }

    public static synchronized String pinFilePathString() {
        return pinFile == null ? "" : pinFile.toAbsolutePath().normalize().toString();
    }

    public static synchronized String activeStorageLabel() {
        String base;
        if (osKeyringBacked) {
            base = keyringDetection.available() ? keyringDetection.kind().displayName() : "OS Keyring";
        } else if (ClientConfig.values().keystoreMode() == ClientConfig.KeystoreMode.GAME_FOLDER) {
            return encryptedOnDisk ? "Game Folder (Passphrase)" : "Game Folder (DoNotCopy)";
        } else if (manualModeActive) {
            return encryptedOnDisk ? "Manual File (Passphrase)" : "Manual File";
        } else if (encryptedOnDisk) {
            base = "Passphrase File";
        } else {
            base = "Local File";
        }
        return sharedVaultActive ? "Shared Vault (" + base + ")" : base;
    }

    public static synchronized boolean tryUnlockWithOsKeyring() {
        Path keyringDir = keyringDirectory();
        if (!locked || keyringDir == null || encryptedKeyMaterial == null) {
            return !locked;
        }
        OsKeyring.Detection det = OsKeyring.detect();
        keyringDetection = det;
        if (!det.available()) {
            return false;
        }
        Optional<String> secret = OsKeyring.loadSecret(keyringDir);
        if (secret.isEmpty()) {
            return false;
        }
        try {
            String decrypted = KeystoreCrypto.decrypt(encryptedKeyMaterial, secret.get().toCharArray());
            privateKey = Crypto.decodePrivateKey(decrypted);
            osKeyringBacked = true;
            locked = false;
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    public static synchronized boolean isLocked() {
        return locked;
    }

    public static synchronized boolean isEncryptedOnDisk() {
        return encryptedOnDisk;
    }

    public static synchronized String publicKey() {
        return encodedPublicKey;
    }

    public static synchronized String publicKeyFingerprint() {
        if (encodedPublicKey == null || encodedPublicKey.isEmpty()) {
            return "none";
        }
        try {
            return Crypto.fingerprint(Crypto.decodePublicKey(encodedPublicKey));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return "invalid";
        }
    }

    public static synchronized PrivateKey privateKey() {
        return privateKey;
    }

    public static synchronized void unlock(char[] passphrase) throws GeneralSecurityException {
        if (!locked) {
            return;
        }
        if (passphrase == null || passphrase.length == 0) {
            throw new GeneralSecurityException("Passphrase required");
        }
        String decrypted = KeystoreCrypto.decrypt(encryptedKeyMaterial, passphrase);
        privateKey = Crypto.decodePrivateKey(decrypted);
        locked = false;
    }

    /** Clears the decrypted private key from memory if the keystore is encrypted on disk. */
    public static synchronized boolean lock() {
        if (!encryptedOnDisk || privateKey == null) {
            return false;
        }
        privateKey = null;
        locked = true;
        return true;
    }

    public static synchronized void encryptKey(char[] newPassphrase) throws IOException, GeneralSecurityException {
        if (locked) {
            throw new IllegalStateException("Unlock keystore before encrypting");
        }
        if (privateKey == null) {
            throw new IllegalStateException("Client keystore not initialized");
        }
        if (encryptedOnDisk && !osKeyringBacked) {
            throw new IllegalStateException("Keystore is already encrypted");
        }
        if (newPassphrase == null || newPassphrase.length == 0) {
            throw new GeneralSecurityException("Passphrase must not be empty");
        }
        String encrypted = KeystoreCrypto.encrypt(Crypto.encode(privateKey), newPassphrase);
        StorageFiles.writeAtomic(keyFile, encrypted.getBytes(StandardCharsets.UTF_8), true);
        Path keyringDir = keyringDirectory();
        if (osKeyringBacked && keyringDir != null) {
            OsKeyring.deleteSecret(keyringDir);
            osKeyringBacked = false;
        }
        encryptedOnDisk = true;
        encryptedKeyMaterial = encrypted;
    }

    public static synchronized void changePassphrase(char[] oldPassphrase, char[] newPassphrase)
            throws IOException, GeneralSecurityException {
        if (newPassphrase == null || newPassphrase.length == 0) {
            throw new GeneralSecurityException("New passphrase must not be empty");
        }
        if (!encryptedOnDisk || osKeyringBacked) {
            encryptKey(newPassphrase);
            return;
        }
        if (oldPassphrase == null || oldPassphrase.length == 0) {
            throw new GeneralSecurityException("Current passphrase is required");
        }
        String decrypted = KeystoreCrypto.decrypt(encryptedKeyMaterial, oldPassphrase);
        PrivateKey decoded = Crypto.decodePrivateKey(decrypted);
        String reEncrypted = KeystoreCrypto.encrypt(Crypto.encode(decoded), newPassphrase);
        StorageFiles.writeAtomic(keyFile, reEncrypted.getBytes(StandardCharsets.UTF_8), true);
        privateKey = decoded;
        encryptedKeyMaterial = reEncrypted;
        locked = false;
    }

    public static synchronized Path baseConfigDirectory() {
        return baseConfigDirectory;
    }

    /** Generates a fresh client Ed25519 keypair and persists it using the active protection mode. */
    public static synchronized String rotateKeyPair(char[] localPassphrase)
            throws IOException, GeneralSecurityException {
        if (keyFile == null || publicFile == null) {
            throw new IllegalStateException("Client keystore not initialized");
        }
        KeyPair pair = Crypto.generateKeyPair();
        persistImportedKeyPair(pair.getPrivate(), Crypto.encode(pair.getPublic()), localPassphrase);
        return publicKeyFingerprint();
    }

    /** Exports an encrypted backup bundle containing the device keypair and pinned servers. */
    public static synchronized Path exportEncryptedBundle(Path targetFile, char[] bundlePassphrase)
            throws IOException, GeneralSecurityException {
        if (locked || privateKey == null || encodedPublicKey == null) {
            throw new IllegalStateException("Unlock client keystore before exporting a bundle");
        }
        if (bundlePassphrase == null || bundlePassphrase.length == 0) {
            throw new GeneralSecurityException("Passphrase must not be empty");
        }
        Properties props = new Properties();
        props.setProperty("bundle.version", "1");
        props.setProperty("clientKey", Crypto.encode(privateKey));
        props.setProperty("clientPub", encodedPublicKey);
        if (pins != null) {
            for (String key : pins.stringPropertyNames()) {
                String value = pins.getProperty(key);
                if (value != null && !value.isBlank()) {
                    props.setProperty("pin." + key, value.trim());
                }
            }
        }
        StringWriter writer = new StringWriter();
        props.store(writer, "CobbleAuth encrypted device transfer bundle");
        String encrypted = KeystoreCrypto.encrypt(writer.toString(), bundlePassphrase);
        StorageFiles.writeAtomic(targetFile, encrypted.getBytes(StandardCharsets.UTF_8), true);
        return targetFile;
    }

    /** Imports an encrypted device transfer bundle, restoring its keypair and merging server pins. */
    public static synchronized int importEncryptedBundle(
            Path bundleFile, char[] bundlePassphrase, char[] localKeyPassphrase)
            throws IOException, GeneralSecurityException {
        if (keyFile == null || publicFile == null || baseConfigDirectory == null) {
            throw new IllegalStateException("Client keystore not initialized");
        }
        if (bundlePassphrase == null || bundlePassphrase.length == 0) {
            throw new GeneralSecurityException("Bundle passphrase is required");
        }
        String raw = Files.readString(bundleFile, StandardCharsets.UTF_8).trim();
        String decrypted = KeystoreCrypto.decrypt(raw, bundlePassphrase);
        Properties props = new Properties();
        props.load(new StringReader(decrypted));

        String encodedPriv = props.getProperty("clientKey", "").trim();
        String encodedPub = props.getProperty("clientPub", "").trim();
        if (encodedPriv.isEmpty() || encodedPub.isEmpty()) {
            throw new GeneralSecurityException("Bundle is missing client key material");
        }
        PrivateKey restoredPrivate = Crypto.decodePrivateKey(encodedPriv);
        Crypto.decodePublicKey(encodedPub);
        persistImportedKeyPair(restoredPrivate, encodedPub, localKeyPassphrase);

        int importedPins = 0;
        if (pins == null) {
            pins = new Properties();
        }
        for (String name : props.stringPropertyNames()) {
            if (name.startsWith("pin.")) {
                String hostKey = name.substring("pin.".length());
                String fp = props.getProperty(name, "").trim().toLowerCase(java.util.Locale.ROOT);
                if (!hostKey.isEmpty() && InvitePin.isValidFingerprint(fp)) {
                    pins.setProperty(hostKey, fp);
                    importedPins++;
                }
            }
        }
        savePins();
        return importedPins;
    }

    private static void persistImportedKeyPair(
            PrivateKey nextPrivate, String nextPublicEncoded, char[] localPassphrase)
            throws IOException, GeneralSecurityException {
        String encodedPriv = Crypto.encode(nextPrivate);
        String stored = encodedPriv;
        boolean nextEncrypted = false;
        boolean nextOsKeyring = false;
        String nextEncryptedMaterial = null;

        char[] effectivePass = (localPassphrase != null && localPassphrase.length > 0)
                ? localPassphrase
                : passphrase();
        ClientConfig.KeystoreMode mode = ClientConfig.values().keystoreMode();
        boolean allowKeyring = mode == ClientConfig.KeystoreMode.AUTO
                || mode == ClientConfig.KeystoreMode.OS_KEYRING;

        Path keyringDir = keyringDirectory();
        if (effectivePass != null && effectivePass.length > 0) {
            stored = KeystoreCrypto.encrypt(encodedPriv, effectivePass);
            nextEncrypted = true;
            nextEncryptedMaterial = stored;
            if (osKeyringBacked && keyringDir != null) {
                OsKeyring.deleteSecret(keyringDir);
            }
        } else if (allowKeyring && keyringDetection.available() && keyringDir != null) {
            Optional<String> existingSecret = OsKeyring.loadSecret(keyringDir);
            String secret = existingSecret.orElseGet(ClientKeystore::generateKeyringSecret);
            if (existingSecret.isPresent() || OsKeyring.storeSecret(keyringDir, secret)) {
                stored = KeystoreCrypto.encrypt(encodedPriv, secret.toCharArray());
                nextEncrypted = true;
                nextOsKeyring = true;
                nextEncryptedMaterial = stored;
            }
        }
        StorageFiles.writeAtomic(keyFile, stored.getBytes(StandardCharsets.UTF_8), true);
        StorageFiles.writeAtomic(publicFile, nextPublicEncoded.getBytes(StandardCharsets.UTF_8), false);
        privateKey = nextPrivate;
        encodedPublicKey = nextPublicEncoded;
        encryptedOnDisk = nextEncrypted;
        osKeyringBacked = nextOsKeyring;
        encryptedKeyMaterial = nextEncryptedMaterial;
        locked = false;
    }

    public static synchronized String getPin(String key) {
        if (pins == null || key == null || key.isEmpty()) {
            return null;
        }
        return pins.getProperty(key);
    }

    public static synchronized String getPin(String pinKey, String legacyKey) {
        String value = getPin(pinKey);
        if (value != null) {
            return value;
        }
        return getPin(legacyKey);
    }

    public static synchronized PrePinResult prePin(String pinKey, String fingerprint) {
        if (pins == null || pinKey == null || pinKey.isEmpty() || fingerprint == null || fingerprint.isEmpty()) {
            return PrePinResult.MISMATCH;
        }
        String previous = pins.getProperty(pinKey);
        if (previous == null) {
            pins.setProperty(pinKey, fingerprint);
            savePins();
            CobbleAuth.LOGGER.log(System.Logger.Level.INFO, "Pre-pinned server " + pinKey + " -> " + fingerprint);
            return PrePinResult.PINNED;
        }
        return previous.equals(fingerprint) ? PrePinResult.ALREADY_MATCHES : PrePinResult.MISMATCH;
    }

    public static synchronized void replacePin(String pinKey, String fingerprint) {
        if (pins == null || pinKey == null || pinKey.isEmpty() || fingerprint == null || fingerprint.isEmpty()) {
            return;
        }
        pins.setProperty(pinKey, fingerprint);
        savePins();
        CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Updated pinned fingerprint for " + pinKey + " -> " + fingerprint);
    }

    public static synchronized Map<String, String> listPins() {
        if (pins == null || pins.isEmpty()) {
            return Map.of();
        }
        TreeMap<String, String> sorted = new TreeMap<>();
        for (String key : pins.stringPropertyNames()) {
            String value = pins.getProperty(key);
            if (value != null && !value.isBlank()) {
                sorted.put(key, value);
            }
        }
        return Collections.unmodifiableMap(sorted);
    }

    public static synchronized boolean removePin(String pinKey) {
        if (pins == null || pinKey == null || pinKey.isEmpty()) {
            return false;
        }
        Object removed = pins.remove(pinKey);
        if (removed == null) {
            return false;
        }
        savePins();
        CobbleAuth.LOGGER.log(System.Logger.Level.INFO, "Removed server pin " + pinKey);
        return true;
    }

    /** Replaces the entire saved server pin table atomically (used by config UI list editors). */
    public static synchronized void replaceAllPins(Map<String, String> updatedPins) {
        if (pins == null) {
            return;
        }
        pins.clear();
        if (updatedPins != null) {
            for (Map.Entry<String, String> entry : updatedPins.entrySet()) {
                String k = entry.getKey();
                String v = entry.getValue();
                if (k != null && !k.isBlank() && v != null && !v.isBlank()) {
                    pins.setProperty(k.trim(), v.trim());
                }
            }
        }
        savePins();
    }

    public static synchronized boolean checkPin(String serverId, String fingerprint) {
        return checkPin(serverId, null, fingerprint, false);
    }

    public static synchronized boolean checkPin(String pinKey, String legacyKey, String fingerprint) {
        return checkPin(pinKey, legacyKey, fingerprint, false);
    }

    public static synchronized boolean checkPin(
            String pinKey, String legacyKey, String fingerprint, boolean strictPinning) {
        if (pins == null || pinKey == null || pinKey.isEmpty() || fingerprint == null || fingerprint.isEmpty()) {
            return false;
        }
        String previous = pins.getProperty(pinKey);
        if (previous == null && legacyKey != null && !legacyKey.isEmpty() && !legacyKey.equals(pinKey)) {
            String legacy = pins.getProperty(legacyKey);
            if (legacy != null) {
                if (!legacy.equals(fingerprint)) {
                    CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                            "Server identity for " + pinKey + " (legacy " + legacyKey + ") changed! expected "
                                    + legacy + ", got " + fingerprint);
                    return false;
                }
                pins.setProperty(pinKey, fingerprint);
                savePins();
                CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                        "Migrated server pin " + legacyKey + " -> " + pinKey + " (" + fingerprint + ")");
                return true;
            }
        }
        if (previous == null) {
            if (strictPinning) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                        "Strict pinning rejected unpinned server " + pinKey + " (" + fingerprint + ")");
                return false;
            }
            pins.setProperty(pinKey, fingerprint);
            savePins();
            CobbleAuth.LOGGER.log(System.Logger.Level.INFO, "Pinned server " + pinKey + " -> " + fingerprint);
            return true;
        }
        if (!previous.equals(fingerprint)) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                    "Server identity for " + pinKey + " changed! expected " + previous + ", got " + fingerprint);
            return false;
        }
        return true;
    }

    private static void savePins() {
        try {
            StorageFiles.storePropertiesAtomic(pinFile, pins, "CobbleAuth server fingerprints");
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to save server pins", e);
        }
    }
}
