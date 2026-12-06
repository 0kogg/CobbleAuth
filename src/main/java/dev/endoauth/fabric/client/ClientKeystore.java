package dev.endoauth.fabric.client;

//? if fabric {
import dev.endoauth.common.Crypto;
import dev.endoauth.common.Endoauth;
import dev.endoauth.common.KeystoreCrypto;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.util.Properties;

/**
 * Client-side device key and server fingerprint pin store.
 *
 * TODO: encrypt the private key with a passphrase or OS keyring before release.
 */
public final class ClientKeystore {
    private static Path pinFile;
    private static PrivateKey privateKey;
    private static String encodedPublicKey;
    private static Properties pins;

    private ClientKeystore() {
    }

    public static void init(Path configDirectory) {
        try {
            Files.createDirectories(configDirectory);
            Path keyFile = configDirectory.resolve("client.key");
            Path publicFile = configDirectory.resolve("client.pub");
            if (Files.exists(keyFile) && Files.exists(publicFile)) {
                String stored = Files.readString(keyFile, StandardCharsets.UTF_8).trim();
                if (KeystoreCrypto.isEncrypted(stored)) {
                    char[] passphrase = passphrase();
                    if (passphrase == null) {
                        throw new IllegalStateException(
                                "Keystore is encrypted; set ENDOAUTH_KEYSTORE_PASSPHRASE");
                    }
                    stored = KeystoreCrypto.decrypt(stored, passphrase);
                }
                privateKey = Crypto.decodePrivateKey(stored);
                encodedPublicKey = Files.readString(publicFile, StandardCharsets.UTF_8).trim();
            } else {
                KeyPair pair = Crypto.generateKeyPair();
                privateKey = pair.getPrivate();
                encodedPublicKey = Crypto.encode(pair.getPublic());
                char[] passphrase = passphrase();
                String stored = Crypto.encode(privateKey);
                if (passphrase != null) {
                    stored = KeystoreCrypto.encrypt(stored, passphrase);
                } else {
                    Endoauth.LOGGER.log(System.Logger.Level.WARNING,
                            "ENDOAUTH_KEYSTORE_PASSPHRASE not set; client key stored in plaintext");
                }
                Files.writeString(keyFile, stored, StandardCharsets.UTF_8);
                Files.writeString(publicFile, encodedPublicKey, StandardCharsets.UTF_8);
            }

            pinFile = configDirectory.resolve("servers.properties");
            pins = new Properties();
            if (Files.exists(pinFile)) {
                try (var in = Files.newInputStream(pinFile)) {
                    pins.load(in);
                }
            }
        } catch (IOException | GeneralSecurityException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to initialize client keystore", e);
            throw new IllegalStateException("Client keystore initialization failed", e);
        }
    }

    private static char[] passphrase() {
        String value = System.getenv("ENDOAUTH_KEYSTORE_PASSPHRASE");
        return value == null || value.isEmpty() ? null : value.toCharArray();
    }

    public static String publicKey() {
        return encodedPublicKey;
    }

    public static PrivateKey privateKey() {
        return privateKey;
    }

    public static synchronized boolean checkPin(String serverId, String fingerprint) {
        if (serverId == null || serverId.isEmpty() || fingerprint == null || fingerprint.isEmpty()) {
            return false;
        }
        String previous = pins.getProperty(serverId);
        if (previous == null) {
            pins.setProperty(serverId, fingerprint);
            savePins();
            Endoauth.LOGGER.log(System.Logger.Level.INFO, "Pinned server " + serverId + " -> " + fingerprint);
            return true;
        }
        if (!previous.equals(fingerprint)) {
            Endoauth.LOGGER.log(System.Logger.Level.WARNING,
                    "Server identity for " + serverId + " changed! expected " + previous + ", got " + fingerprint);
            return false;
        }
        return true;
    }

    private static void savePins() {
        try {
            try (var out = Files.newOutputStream(pinFile)) {
                pins.store(out, "Endoauth server fingerprints");
            }
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to save server pins", e);
        }
    }
}
//?}
