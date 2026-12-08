package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ClientKeystoreTest {
    @TempDir
    Path config;

    @AfterEach
    void cleanupMocks() {
        OsKeyring.setBackendForTest(null);
        ClientKeystore.setSharedVaultOverrideForTest(null);
        ClientConfig.init(null);
    }

    @Test
    void generatesAndReloadsPlaintextKeypair() {
        Path dir = config.resolve("plain");
        ClientKeystore.init(dir, null);
        String createdPublic = ClientKeystore.publicKey();
        assertNotNull(createdPublic);
        assertNotNull(ClientKeystore.privateKey());
        assertFalse(ClientKeystore.isEncryptedOnDisk());
        assertFalse(ClientKeystore.isLocked());
        assertTrue(Files.exists(dir.resolve("client.key")));
        assertTrue(Files.exists(dir.resolve("client.pub")));

        ClientKeystore.init(dir, null);
        assertEquals(createdPublic, ClientKeystore.publicKey());
    }

    @Test
    void defersDecryptionUntilUnlockAndSupportsEncryptAndRotatePassphrase() throws Exception {
        Path dir = config.resolve("deferred");
        ClientKeystore.init(dir, null);
        String originalPub = ClientKeystore.publicKey();
        assertFalse(ClientKeystore.isEncryptedOnDisk());

        char[] secret1 = "correct-horse-battery-staple".toCharArray();
        ClientKeystore.encryptKey(secret1);
        assertTrue(ClientKeystore.isEncryptedOnDisk());
        assertTrue(KeystoreCrypto.isEncrypted(Files.readString(dir.resolve("client.key"))));

        // Re-init without env passphrase defers decryption instead of throwing at launch
        ClientKeystore.init(dir, null);
        assertTrue(ClientKeystore.isEncryptedOnDisk());
        assertTrue(ClientKeystore.isLocked());
        assertNull(ClientKeystore.privateKey());
        assertEquals(originalPub, ClientKeystore.publicKey());

        assertThrows(java.security.GeneralSecurityException.class,
                () -> ClientKeystore.unlock("wrong-passphrase".toCharArray()));
        assertTrue(ClientKeystore.isLocked());

        ClientKeystore.unlock(secret1);
        assertFalse(ClientKeystore.isLocked());
        assertNotNull(ClientKeystore.privateKey());

        char[] secret2 = "rotated-passphrase-2".toCharArray();
        assertThrows(java.security.GeneralSecurityException.class,
                () -> ClientKeystore.changePassphrase("bad".toCharArray(), secret2));
        ClientKeystore.changePassphrase(secret1, secret2);

        ClientKeystore.init(dir, secret2);
        assertFalse(ClientKeystore.isLocked());
        assertEquals(originalPub, ClientKeystore.publicKey());
    }

    @Test
    void supportsPrePinReplacePinAndLegacyIpMigration() throws Exception {
        Path dir = config.resolve("pins");
        ClientKeystore.init(dir, null);

        String fp1 = "0123456789abcdef0123456789abcdef";
        String fp2 = "fedcba9876543210fedcba9876543210";
        String fpA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        String fpB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        String fpStrict = "11112222333344441111222233334444";
        String fpOne = "11111111111111111111111111111111";
        String fpTwo = "22222222222222222222222222222222";

        assertEquals(ClientKeystore.PrePinResult.PINNED,
                ClientKeystore.prePin("play.example.net:25565", fp1));
        assertEquals(ClientKeystore.PrePinResult.ALREADY_MATCHES,
                ClientKeystore.prePin("play.example.net:25565", fp1));
        assertEquals(ClientKeystore.PrePinResult.MISMATCH,
                ClientKeystore.prePin("play.example.net:25565", fp2));

        assertTrue(ClientKeystore.checkPin("play.example.net:25565", null, fp1));
        assertFalse(ClientKeystore.checkPin("play.example.net:25565", null, fp2));

        ClientKeystore.replacePin("play.example.net:25565", fp2);
        assertTrue(ClientKeystore.checkPin("play.example.net:25565", null, fp2));

        // Legacy bare-IP pin migrates seamlessly to normalized host:port key on match
        Files.writeString(dir.resolve("servers.properties"), "198.51.100.5=" + fpA + "\n");
        ClientKeystore.init(dir, null);
        assertFalse(ClientKeystore.checkPin("mc.example.org:25565", "198.51.100.5", fpB));
        assertEquals(fpA, ClientKeystore.getPin("mc.example.org:25565", "198.51.100.5"));
        assertTrue(ClientKeystore.checkPin("mc.example.org:25565", "198.51.100.5", fpA));
        assertEquals(fpA, ClientKeystore.getPin("mc.example.org:25565"));

        Map<String, String> listed = ClientKeystore.listPins();
        assertEquals(2, listed.size());
        assertTrue(ClientKeystore.removePin("198.51.100.5"));
        assertFalse(ClientKeystore.removePin("198.51.100.5"));
        assertEquals(Map.of("mc.example.org:25565", fpA), ClientKeystore.listPins());

        // Strict pinning rejects unpinned servers without auto-pinning them
        assertFalse(ClientKeystore.checkPin("strict.example.net:25565", null, fpStrict, true));
        assertNull(ClientKeystore.getPin("strict.example.net:25565"));
        assertTrue(ClientKeystore.checkPin("mc.example.org:25565", null, fpA, true));

        ClientKeystore.replaceAllPins(Map.of(
                "one.example.net:25565", fpOne,
                "two.example.net:25565", fpTwo));
        assertEquals(Map.of(
                "one.example.net:25565", fpOne,
                "two.example.net:25565", fpTwo), ClientKeystore.listPins());
    }

    @Test
    void lockClearsPrivateKeyOnlyWhenEncrypted() throws Exception {
        Path dir = config.resolve("lock");
        ClientKeystore.init(dir, null);
        assertFalse(ClientKeystore.lock());
        assertNotNull(ClientKeystore.privateKey());

        char[] secret = "lock-test-passphrase".toCharArray();
        ClientKeystore.encryptKey(secret);
        String fp = ClientKeystore.publicKeyFingerprint();
        assertTrue(ClientKeystore.lock());
        assertTrue(ClientKeystore.isLocked());
        assertNull(ClientKeystore.privateKey());
        assertEquals(fp, ClientKeystore.publicKeyFingerprint());

        ClientKeystore.unlock(secret);
        assertFalse(ClientKeystore.isLocked());
        assertNotNull(ClientKeystore.privateKey());
    }

    @Test
    void osKeyringWrapsAndAutoUnlocksWithoutPassphrasePrompt() throws Exception {
        Map<String, String> keyringStore = new HashMap<>();
        OsKeyring.setBackendForTest(new OsKeyring.Backend() {
            @Override
            public OsKeyring.Detection detect() {
                return new OsKeyring.Detection(OsKeyring.Kind.LINUX_SECRET_SERVICE, "mock-gnome");
            }

            @Override
            public Optional<String> loadSecret(Path configDir, String account) {
                return Optional.ofNullable(keyringStore.get(account));
            }

            @Override
            public boolean storeSecret(Path configDir, String account, String secret) {
                keyringStore.put(account, secret);
                return true;
            }

            @Override
            public void deleteSecret(Path configDir, String account) {
                keyringStore.remove(account);
            }
        });

        Path dir = config.resolve("keyring-instance/config");
        ClientConfig.Values autoCfg = ClientConfig.Values.defaults()
                .withVaultScope(ClientConfig.VaultScope.INSTANCE)
                .withKeystoreMode(ClientConfig.KeystoreMode.AUTO);
        ClientKeystore.initWithConfig(dir, autoCfg, null);

        assertTrue(ClientKeystore.isEncryptedOnDisk());
        assertTrue(ClientKeystore.isOsKeyringBacked());
        assertFalse(ClientKeystore.isLocked());
        assertTrue(KeystoreCrypto.isEncrypted(Files.readString(dir.resolve("client.key"))));
        String firstPub = ClientKeystore.publicKey();

        // Reload without passphrase unlocks automatically from the OS keyring
        ClientKeystore.initWithConfig(dir, autoCfg, null);
        assertFalse(ClientKeystore.isLocked());
        assertTrue(ClientKeystore.isOsKeyringBacked());
        assertEquals(firstPub, ClientKeystore.publicKey());

        // Switching to Passphrase mode keeps the OS-keyring-wrapped key unlocked until user sets a passphrase
        ClientConfig.Values passCfg = autoCfg.withKeystoreMode(ClientConfig.KeystoreMode.PASSPHRASE);
        ClientConfig.save(passCfg);
        ClientKeystore.initWithConfig(dir, passCfg, null);
        assertFalse(ClientKeystore.isLocked());
        assertTrue(ClientKeystore.isOsKeyringBacked());
        assertTrue(ClientKeystore.needsUserPassphraseSetup());

        char[] userSecret = "my-custom-passphrase".toCharArray();
        ClientKeystore.encryptKey(userSecret);
        assertFalse(ClientKeystore.isOsKeyringBacked());
        assertFalse(ClientKeystore.needsUserPassphraseSetup());
        assertTrue(keyringStore.isEmpty());

        ClientKeystore.initWithConfig(dir, passCfg, null);
        assertTrue(ClientKeystore.isLocked());
        ClientKeystore.unlock(userSecret);
        assertEquals(firstPub, ClientKeystore.publicKey());
    }

    @Test
    void supportsGameFolderDoNotCopyAndManualCustomPath() throws Exception {
        Path instanceRoot = config.resolve("game-instance");
        Path cfgDir = instanceRoot.resolve("config");
        ClientConfig.Values gameFolderCfg = ClientConfig.Values.defaults()
                .withKeystoreMode(ClientConfig.KeystoreMode.GAME_FOLDER);
        ClientKeystore.initWithConfig(cfgDir, gameFolderCfg, null);

        Path doNotCopyDir = instanceRoot.resolve("cobbleauth-DoNotCopyThisFolder");
        assertTrue(Files.exists(doNotCopyDir.resolve("client.key")));
        assertTrue(Files.exists(doNotCopyDir.resolve("client.pub")));
        assertTrue(Files.exists(doNotCopyDir.resolve("DO_NOT_COPY_OR_SHARE.txt")));
        String gameFolderPub = ClientKeystore.publicKey();

        Path customKey = config.resolve("portable/alt.key");
        ClientConfig.Values manualCfg = ClientConfig.Values.defaults()
                .withKeystoreMode(ClientConfig.KeystoreMode.MANUAL)
                .withManualKeystorePath(customKey.toString());
        ClientKeystore.initWithConfig(cfgDir, manualCfg, null);

        assertTrue(Files.exists(customKey));
        assertTrue(Files.exists(config.resolve("portable/alt.pub")));
        assertTrue(ClientKeystore.isManualMode());
        assertFalse(gameFolderPub.equals(ClientKeystore.publicKey()));
    }

    @Test
    void handshakeRespectsRequireTransportEncryptionAndHideClientVersion() throws Exception {
        Path dir = config.resolve("handshake-opts");
        ClientKeystore.init(dir, null);
        KeyPair serverKeys = Crypto.generateKeyPair();
        String nonce = java.util.HexFormat.of().formatHex(Crypto.randomBytes(16));
        long now = System.currentTimeMillis();
        String serverFp = Crypto.fingerprint(serverKeys.getPublic());
        byte[] serverSig = Crypto.sign(
                serverKeys.getPrivate(),
                Crypto.challengeTranscript("cobbleauth-server", serverFp, nonce, now, ""));
        byte[] challengeBytes = HandshakeWire.encodeChallenge(new HandshakeWire.Challenge(
                nonce,
                "cobbleauth-server",
                Crypto.encode(serverKeys.getPublic()),
                now,
                serverSig,
                ""));

        ClientConfig.save(ClientConfig.Values.defaults().withRequireTransportEncryption(true));
        ClientHandshakeLogic.ChallengeOutcome rejected = ClientHandshakeLogic.processChallenge(
                challengeBytes, "127.0.0.1:25565", null);
        assertFalse(rejected.ok());
        assertTrue(rejected.errorMessage().contains("transport encryption"));

        ClientConfig.save(ClientConfig.Values.defaults()
                .withRequireTransportEncryption(false)
                .withSendClientVersion(false));
        ClientHandshakeLogic.ChallengeOutcome accepted = ClientHandshakeLogic.processChallenge(
                challengeBytes, "127.0.0.1:25565", null);
        assertTrue(accepted.ok());
        HandshakeWire.Proof proof = HandshakeWire.readProof(
                io.netty.buffer.Unpooled.wrappedBuffer(accepted.proofBytes()));
        assertEquals("hidden", proof.version());
    }

    @Test
    void exportsImportsEncryptedDeviceBundleAndRotatesKeypair() throws Exception {
        Path srcDir = config.resolve("bundle-src");
        ClientKeystore.init(srcDir, null);
        String originalPub = ClientKeystore.publicKey();
        String originalFp = ClientKeystore.publicKeyFingerprint();
        assertEquals(32, originalFp.length());
        ClientKeystore.prePin("play.example.net:25565", "0123456789abcdef0123456789abcdef");

        Path bundle = config.resolve("transfer/device.bundle");
        ClientKeystore.exportEncryptedBundle(bundle, "transfer-pass".toCharArray());
        assertTrue(Files.exists(bundle));

        Path dstDir = config.resolve("bundle-dst");
        ClientKeystore.init(dstDir, null);
        assertNotEquals(originalPub, ClientKeystore.publicKey());

        assertThrows(java.security.GeneralSecurityException.class,
                () -> ClientKeystore.importEncryptedBundle(bundle, "wrong-pass".toCharArray(), null));

        int importedPins = ClientKeystore.importEncryptedBundle(bundle, "transfer-pass".toCharArray(), null);
        assertEquals(1, importedPins);
        assertEquals(originalPub, ClientKeystore.publicKey());
        assertEquals(originalFp, ClientKeystore.publicKeyFingerprint());
        assertEquals("0123456789abcdef0123456789abcdef", ClientKeystore.getPin("play.example.net:25565"));

        String rotatedFp = ClientKeystore.rotateKeyPair(null);
        assertEquals(32, rotatedFp.length());
        assertNotEquals(originalFp, rotatedFp);
    }

    @Test
    void sharesPerPcVaultAcrossInstancesMigratesLegacyAndFallsBackWhenUnwritable() throws Exception {
        Path legacyConfig = config.resolve("instance-1/config");
        ClientConfig.Values legacyCfg = ClientConfig.Values.defaults()
                .withVaultScope(ClientConfig.VaultScope.INSTANCE)
                .withKeystoreMode(ClientConfig.KeystoreMode.MANUAL);
        ClientKeystore.initWithConfig(legacyConfig, legacyCfg, null);
        String legacyPub = ClientKeystore.publicKey();
        ClientKeystore.prePin("legacy.example.net:25565", "abcdef0123456789abcdef0123456789");

        Path sharedVault = config.resolve("shared-pc-vault");
        ClientKeystore.setSharedVaultOverrideForTest(sharedVault);
        ClientConfig.Values sharedCfg = ClientConfig.Values.defaults()
                .withVaultScope(ClientConfig.VaultScope.SHARED)
                .withKeystoreMode(ClientConfig.KeystoreMode.AUTO);
        ClientKeystore.initWithConfig(legacyConfig, sharedCfg, null);

        assertTrue(ClientKeystore.isSharedVaultActive());
        assertEquals(legacyPub, ClientKeystore.publicKey());
        assertTrue(Files.exists(sharedVault.resolve("client.key")));
        assertEquals("abcdef0123456789abcdef0123456789", ClientKeystore.getPin("legacy.example.net:25565"));

        // Second completely separate Minecraft instance shares the same identity and pins automatically
        Path instance2Config = config.resolve("instance-2/config");
        ClientKeystore.initWithConfig(instance2Config, sharedCfg, null);
        assertTrue(ClientKeystore.isSharedVaultActive());
        assertEquals(legacyPub, ClientKeystore.publicKey());
        assertEquals("abcdef0123456789abcdef0123456789", ClientKeystore.getPin("legacy.example.net:25565"));

        // Unwritable vault path (e.g. blocked by a regular file) falls back cleanly to instance config dir
        Path blockedVault = config.resolve("blocked-vault-file");
        Files.writeString(blockedVault, "not-a-directory");
        ClientKeystore.setSharedVaultOverrideForTest(blockedVault);
        Path instance3Config = config.resolve("instance-3/config");
        ClientKeystore.initWithConfig(instance3Config, sharedCfg, null);
        assertFalse(ClientKeystore.isSharedVaultActive());
        assertTrue(ClientKeystore.isSharedVaultFallback());
        assertTrue(Files.exists(instance3Config.resolve("client.key")));
    }

    @Test
    void resolvesSharedVaultPathsAcrossOperatingSystems() {
        assertEquals(
                Path.of("C:/Users/Alex/AppData/Roaming/CobbleAuth").toAbsolutePath().normalize(),
                ClientKeystore.resolveSharedVaultDirectory(
                        "Windows 11", "C:/Users/Alex/AppData/Roaming", "C:/Users/Alex", null, null));
        assertEquals(
                Path.of("/Users/alex/Library/Application Support/CobbleAuth").toAbsolutePath().normalize(),
                ClientKeystore.resolveSharedVaultDirectory(
                        "Mac OS X", null, "/Users/alex", null, null));
        assertEquals(
                Path.of("/custom/xdg/cobbleauth").toAbsolutePath().normalize(),
                ClientKeystore.resolveSharedVaultDirectory(
                        "Linux", null, "/home/alex", "/custom/xdg", null));
        assertEquals(
                Path.of("/home/alex/.local/share/cobbleauth").toAbsolutePath().normalize(),
                ClientKeystore.resolveSharedVaultDirectory(
                        "Linux", null, "/home/alex", null, null));
    }
}
