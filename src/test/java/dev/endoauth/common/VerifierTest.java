package dev.endoauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.security.KeyPair;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VerifierTest {
    @TempDir
    Path config;

    @BeforeEach
    void setUp() {
        Endoauth.init(config);
    }

    private static String nonce() {
        return java.util.Base64.getEncoder().encodeToString(Crypto.randomBytes(24));
    }

    private static Accounts.Account account(String name) throws Exception {
        return Endoauth.accounts().create(name, Accounts.Mode.KEY, UUID.randomUUID().toString());
    }

    private static KeyPair enroll(Accounts.Account account) throws Exception {
        KeyPair pair = Crypto.generateKeyPair();
        Endoauth.accounts().addKey(account, Crypto.encode(pair.getPublic()));
        return pair;
    }

    private static Verifier.Result verify(String ip, String name, KeyPair pair, String nonce) throws Exception {
        String encoded = Crypto.encode(pair.getPublic());
        long timestamp = System.currentTimeMillis() / 1000L;
        byte[] transcript = Verifier.transcript(nonce, encoded, timestamp);
        byte[] signature = Crypto.sign(pair.getPrivate(), transcript);
        return Verifier.verify(ip, name, encoded, signature, transcript, nonce);
    }

    @Test
    void validProofIsAccepted() throws Exception {
        Accounts.Account account = account("Alice");
        KeyPair pair = enroll(account);
        Verifier.Result result = verify("203.0.113.1", "Alice", pair, nonce());
        assertTrue(result.accepted(), result.reason());
        assertEquals(account.internalId, result.account().internalId);
    }

    @Test
    void replayIsRejected() throws Exception {
        Accounts.Account account = account("Alice");
        KeyPair pair = enroll(account);
        String nonce = nonce();
        assertTrue(verify("203.0.113.2", "Alice", pair, nonce).accepted());
        Verifier.Result replay = verify("203.0.113.2", "Alice", pair, nonce);
        assertFalse(replay.accepted());
        assertEquals("replay", replay.reason());
    }

    @Test
    void firstDeviceEnrollsForAuthorizedAccount() throws Exception {
        Accounts.Account alice = account("Alice");
        KeyPair firstDevice = Crypto.generateKeyPair();
        Verifier.Result result = verify("203.0.113.3", "Alice", firstDevice, nonce());
        assertTrue(result.accepted(), result.reason());
        assertEquals(1, Endoauth.accounts().keys(alice).size());
    }

    @Test
    void unknownNameAutoEnrollsWhenAllowed() throws Exception {
        KeyPair stranger = Crypto.generateKeyPair();
        Verifier.Result result = verify("203.0.113.3", "Nobody", stranger, nonce());
        assertTrue(result.accepted(), result.reason());
        assertTrue(Endoauth.accounts().byCurrentName("Nobody").isPresent());
    }

    @Test
    void unknownNameIsRejectedWhenWhitelistGateDenies() throws Exception {
        Endoauth.setAutoEnrollGate(name -> false);
        KeyPair stranger = Crypto.generateKeyPair();
        Verifier.Result result = verify("203.0.113.3", "Nobody", stranger, nonce());
        assertFalse(result.accepted());
        assertEquals("not_whitelisted", result.reason());
    }

    @Test
    void badSignatureIsRejected() throws Exception {
        Accounts.Account account = account("Alice");
        KeyPair enrolled = enroll(account);
        KeyPair attacker = Crypto.generateKeyPair();
        Verifier.Result result = verify("203.0.113.4", "Alice", attacker, nonce());
        assertFalse(result.accepted());
        assertEquals("unknown_key", result.reason());

        String encoded = Crypto.encode(enrolled.getPublic());
        String nonce = nonce();
        long timestamp = System.currentTimeMillis() / 1000L;
        byte[] transcript = Verifier.transcript(nonce, encoded, timestamp);
        byte[] forged = Crypto.sign(attacker.getPrivate(), transcript);
        Verifier.Result forgedResult = Verifier.verify("203.0.113.4", "Alice", encoded, forged, transcript, nonce);
        assertFalse(forgedResult.accepted());
        assertEquals("bad_signature", forgedResult.reason());
    }

    @Test
    void anotherAccountsNameIsRejected() throws Exception {
        Accounts.Account alice = account("Alice");
        KeyPair aliceKey = enroll(alice);
        account("Bob");
        Verifier.Result result = verify("203.0.113.5", "Bob", aliceKey, nonce());
        assertFalse(result.accepted());
        assertEquals("name_taken", result.reason());
    }

    @Test
    void freeNameIsARenameAndKeepsTheAccount() throws Exception {
        Accounts.Account account = account("OldName");
        KeyPair pair = enroll(account);
        Verifier.Result result = verify("203.0.113.6", "NewName", pair, nonce());
        assertTrue(result.accepted(), result.reason());
        assertEquals(account.internalId, result.account().internalId);
        assertEquals("NewName", result.account().name);
        assertTrue(Endoauth.accounts().byName("NewName").isPresent());
    }
}
