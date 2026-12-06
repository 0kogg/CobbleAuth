package dev.cobbleauth.common;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.util.Collections;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;

/** Client-side device key and server fingerprint pin store. */
public final class ClientKeystore {
    public enum PrePinResult {
        PINNED,
        ALREADY_MATCHES,
        MISMATCH
    }

    private static Path keyFile;
    private static Path publicFile;
    private static Path pinFile;
    private static PrivateKey privateKey;
    private static String encodedPublicKey;
    private static String encryptedKeyMaterial;
    private static boolean encryptedOnDisk;
    private static boolean locked;
    private static Properties pins;

    private ClientKeystore() {
    }

    public static void init(Path configDirectory) {
        init(configDirectory, passphrase());
    }

    static synchronized void init(Path configDirectory, char[] passphrase) {
        try {
            Files.createDirectories(configDirectory);
            keyFile = configDirectory.resolve("client.key");
            publicFile = configDirectory.resolve("client.pub");
            pinFile = configDirectory.resolve("servers.properties");
            privateKey = null;
            encodedPublicKey = null;
            encryptedKeyMaterial = null;
            encryptedOnDisk = false;
            locked = false;

            if (Files.exists(keyFile) && Files.exists(publicFile)) {
                StorageFiles.setOwnerOnlyPermissions(keyFile);
                String stored = Files.readString(keyFile, StandardCharsets.UTF_8).trim();
                encodedPublicKey = Files.readString(publicFile, StandardCharsets.UTF_8).trim();
                if (KeystoreCrypto.isEncrypted(stored)) {
                    encryptedOnDisk = true;
                    encryptedKeyMaterial = stored;
                    if (passphrase == null || passphrase.length == 0) {
                        locked = true;
                        CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                                "Client keystore is encrypted; decryption deferred until multiplayer join");
                    } else {
                        String decrypted = KeystoreCrypto.decrypt(stored, passphrase);
                        privateKey = Crypto.decodePrivateKey(decrypted);
                        locked = false;
                    }
                } else {
                    privateKey = Crypto.decodePrivateKey(stored);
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
                } else {
                    CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                            "COBBLEAUTH_KEYSTORE_PASSPHRASE not set; client key stored in plaintext");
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

    private static char[] passphrase() {
        String value = System.getenv("COBBLEAUTH_KEYSTORE_PASSPHRASE");
        if (value == null || value.isEmpty()) {
            value = System.getenv("ENDOAUTH_KEYSTORE_PASSPHRASE");
        }
        return value == null || value.isEmpty() ? null : value.toCharArray();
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
        if (encryptedOnDisk) {
            throw new IllegalStateException("Keystore is already encrypted");
        }
        if (privateKey == null) {
            throw new IllegalStateException("Client keystore not initialized");
        }
        if (newPassphrase == null || newPassphrase.length == 0) {
            throw new GeneralSecurityException("Passphrase must not be empty");
        }
        String encrypted = KeystoreCrypto.encrypt(Crypto.encode(privateKey), newPassphrase);
        StorageFiles.writeAtomic(keyFile, encrypted.getBytes(StandardCharsets.UTF_8), true);
        encryptedOnDisk = true;
        encryptedKeyMaterial = encrypted;
    }

    public static synchronized void changePassphrase(char[] oldPassphrase, char[] newPassphrase)
            throws IOException, GeneralSecurityException {
        if (newPassphrase == null || newPassphrase.length == 0) {
            throw new GeneralSecurityException("New passphrase must not be empty");
        }
        if (!encryptedOnDisk) {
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
