package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;

class CryptoTest {
    @Test
    void signsAndVerifies() throws Exception {
        KeyPair pair = Crypto.generateKeyPair();
        byte[] message = "hello".getBytes(StandardCharsets.UTF_8);
        byte[] signature = Crypto.sign(pair.getPrivate(), message);
        assertTrue(Crypto.verify(pair.getPublic(), message, signature));
    }

    @Test
    void rejectsTamperedMessage() throws Exception {
        KeyPair pair = Crypto.generateKeyPair();
        byte[] signature = Crypto.sign(pair.getPrivate(), "hello".getBytes(StandardCharsets.UTF_8));
        assertFalse(Crypto.verify(pair.getPublic(), "hullo".getBytes(StandardCharsets.UTF_8), signature));
    }

    @Test
    void rejectsTamperedSignature() throws Exception {
        KeyPair first = Crypto.generateKeyPair();
        KeyPair second = Crypto.generateKeyPair();
        byte[] message = "hello".getBytes(StandardCharsets.UTF_8);
        byte[] signature = Crypto.sign(first.getPrivate(), message);
        assertFalse(Crypto.verify(second.getPublic(), message, signature));
    }

    @Test
    void transcriptIsDomainSeparated() {
        byte[] a = Crypto.transcript("server-a", "fp", "nonce", "key", 1L);
        byte[] b = Crypto.transcript("server-b", "fp", "nonce", "key", 1L);
        byte[] c = Crypto.transcript("server-a", "other-fp", "nonce", "key", 1L);
        assertNotEquals(new String(a), new String(b));
        assertNotEquals(new String(a), new String(c));
    }

    @Test
    void keystoreEncryptionRoundTripsAndRejectsWrongPassphrase() throws Exception {
        String secret = "private-key-material";
        String encrypted = KeystoreCrypto.encrypt(secret, "correct".toCharArray());
        assertTrue(KeystoreCrypto.isEncrypted(encrypted));
        assertEquals(secret, KeystoreCrypto.decrypt(encrypted, "correct".toCharArray()));
        assertThrows(java.security.GeneralSecurityException.class,
                () -> KeystoreCrypto.decrypt(encrypted, "wrong".toCharArray()));
    }

    @Test
    void fingerprintsAreStableAndKeySpecific() throws Exception {
        KeyPair first = Crypto.generateKeyPair();
        KeyPair second = Crypto.generateKeyPair();
        String fingerprint = Crypto.fingerprint(first.getPublic());
        assertEquals(32, fingerprint.length());
        assertArrayEquals(fingerprint.getBytes(StandardCharsets.UTF_8),
                Crypto.fingerprint(first.getPublic()).getBytes(StandardCharsets.UTF_8));
        assertNotEquals(fingerprint, Crypto.fingerprint(second.getPublic()));
    }
}
