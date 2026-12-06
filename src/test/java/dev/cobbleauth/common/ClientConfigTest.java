package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ClientConfigTest {
    @TempDir
    Path tempDir;

    @Test
    void createsDefaultsAndPersistsSavesAndReset() throws Exception {
        ClientConfig.init(tempDir);
        ClientConfig.Values defaults = ClientConfig.values();
        assertFalse(defaults.strictPinning());
        assertTrue(defaults.showMultiplayerButton());
        assertTrue(defaults.updateChecker());
        assertFalse(defaults.lockKeystoreOnDisconnect());
        assertTrue(Files.exists(tempDir.resolve(ClientConfig.FILE_NAME)));

        ClientConfig.Values updated = defaults
                .withStrictPinning(true)
                .withShowMultiplayerButton(false)
                .withUpdateChecker(false)
                .withLockKeystoreOnDisconnect(true);
        ClientConfig.save(updated);

        ClientConfig.init(tempDir);
        assertEquals(updated, ClientConfig.values());

        ClientConfig.resetDefaults();
        ClientConfig.init(tempDir);
        assertEquals(defaults, ClientConfig.values());
    }

    @Test
    void logsInvalidBooleansAndUnknownKeysAndFallsBackToDefaults() throws Exception {
        Files.writeString(
                tempDir.resolve(ClientConfig.FILE_NAME),
                "strict_pinning=maybe\nshow_multiplayer_button=false\nmade_up_key=123\n");
        List<String> errors = new ArrayList<>();

        ClientConfig.init(tempDir, errors::add);
        assertFalse(ClientConfig.values().strictPinning());
        assertFalse(ClientConfig.values().showMultiplayerButton());
        assertTrue(ClientConfig.values().updateChecker());
        assertTrue(errors.stream().anyMatch(e -> e.contains("strict_pinning")));
        assertTrue(errors.stream().anyMatch(e -> e.contains("made_up_key")));
    }
}
