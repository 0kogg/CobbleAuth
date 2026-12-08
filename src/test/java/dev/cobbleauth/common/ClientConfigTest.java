package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ClientConfigTest {
    @TempDir
    Path tempDir;

    @AfterEach
    void resetStaticConfig() {
        ClientConfig.init(null);
    }

    @Test
    void createsDefaultsAndPersistsSavesAndReset() throws Exception {
        ClientConfig.init(tempDir);
        ClientConfig.Values defaults = ClientConfig.values();
        assertEquals(ClientConfig.VaultScope.SHARED, defaults.vaultScope());
        assertEquals(ClientConfig.KeystoreMode.AUTO, defaults.keystoreMode());
        assertEquals("", defaults.manualKeystorePath());
        assertFalse(defaults.strictPinning());
        assertFalse(defaults.requireTransportEncryption());
        assertTrue(defaults.autoAcceptInvitePins());
        assertFalse(defaults.lockKeystoreOnDisconnect());
        assertTrue(defaults.sendClientVersion());
        assertTrue(defaults.showMultiplayerButton());
        assertTrue(defaults.updateChecker());
        assertTrue(defaults.showUpdateBadge());
        assertTrue(Files.exists(tempDir.resolve(ClientConfig.FILE_NAME)));

        ClientConfig.Values updated = defaults
                .withVaultScope(ClientConfig.VaultScope.INSTANCE)
                .withKeystoreMode(ClientConfig.KeystoreMode.GAME_FOLDER)
                .withManualKeystorePath("/custom/keys/alt.key")
                .withStrictPinning(true)
                .withRequireTransportEncryption(true)
                .withAutoAcceptInvitePins(false)
                .withLockKeystoreOnDisconnect(true)
                .withSendClientVersion(false)
                .withShowMultiplayerButton(false)
                .withUpdateChecker(false)
                .withShowUpdateBadge(false);
        ClientConfig.save(updated);

        ClientConfig.init(tempDir);
        assertEquals(updated, ClientConfig.values());

        ClientConfig.resetDefaults();
        ClientConfig.init(tempDir);
        assertEquals(defaults, ClientConfig.values());
    }

    @Test
    void logsInvalidModesBooleansAndUnknownKeysAndFallsBackToDefaults() throws Exception {
        Files.writeString(
                tempDir.resolve(ClientConfig.FILE_NAME),
                "vault_scope=moon\nkeystore_mode=galactic\nstrict_pinning=maybe\nrequire_transport_encryption=true\nmade_up_key=123\n");
        List<String> errors = new ArrayList<>();

        ClientConfig.init(tempDir, errors::add);
        assertEquals(ClientConfig.VaultScope.SHARED, ClientConfig.values().vaultScope());
        assertEquals(ClientConfig.KeystoreMode.AUTO, ClientConfig.values().keystoreMode());
        assertFalse(ClientConfig.values().strictPinning());
        assertTrue(ClientConfig.values().requireTransportEncryption());
        assertTrue(errors.stream().anyMatch(e -> e.contains("vault_scope")));
        assertTrue(errors.stream().anyMatch(e -> e.contains("keystore_mode")));
        assertTrue(errors.stream().anyMatch(e -> e.contains("strict_pinning")));
        assertTrue(errors.stream().anyMatch(e -> e.contains("made_up_key")));
    }
}
