package dev.endoauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ClientKeystoreTest {
    @TempDir
    Path config;

    @Test
    void generatesAndReloadsPlaintextKeypair() {
        Path dir = config.resolve("plain");
        ClientKeystore.init(dir, null);
        String createdPublic = ClientKeystore.publicKey();
        assertNotNull(createdPublic);
        assertNotNull(ClientKeystore.privateKey());
        assertTrue(Files.exists(dir.resolve("client.key")));
        assertTrue(Files.exists(dir.resolve("client.pub")));

        ClientKeystore.init(dir, null);
        assertEquals(createdPublic, ClientKeystore.publicKey());
    }

    @Test
    void encryptsReloadsAndRejectsMissingOrWrongPassphrase() throws Exception {
        Path dir = config.resolve("encrypted");
        char[] secret = "correct-horse-battery-staple".toCharArray();
        ClientKeystore.init(dir, secret);
        String createdPublic = ClientKeystore.publicKey();
        String stored = Files.readString(dir.resolve("client.key"));
        assertTrue(KeystoreCrypto.isEncrypted(stored));

        assertThrows(IllegalStateException.class, () -> ClientKeystore.init(dir, null));
        assertThrows(IllegalStateException.class,
                () -> ClientKeystore.init(dir, "wrong-passphrase".toCharArray()));

        ClientKeystore.init(dir, secret);
        assertEquals(createdPublic, ClientKeystore.publicKey());
    }

    @Test
    void pinsServerFingerprintOnFirstConnectAndRejectsChange() {
        Path dir = config.resolve("pins");
        ClientKeystore.init(dir, null);

        assertTrue(ClientKeystore.checkPin("play.example.net:25565", "fp-one"));
        assertTrue(ClientKeystore.checkPin("play.example.net:25565", "fp-one"));
        assertFalse(ClientKeystore.checkPin("play.example.net:25565", "fp-two"));

        ClientKeystore.init(dir, null);
        assertTrue(ClientKeystore.checkPin("play.example.net:25565", "fp-one"));
        assertFalse(ClientKeystore.checkPin("play.example.net:25565", "fp-two"));
    }
}
