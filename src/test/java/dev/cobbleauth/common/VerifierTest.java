package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VerifierTest {
    @TempDir
    Path config;

    @BeforeEach
    void setUp() {
        CobbleAuth.init(config);
    }

    private static String nonce() {
        return java.util.Base64.getEncoder().encodeToString(Crypto.randomBytes(24));
    }

    private static Accounts.Account account(String name) throws Exception {
        return CobbleAuth.accounts().create(name, Accounts.Mode.KEY, UUID.randomUUID().toString());
    }

    private static KeyPair enroll(Accounts.Account account) throws Exception {
        KeyPair pair = Crypto.generateKeyPair();
        CobbleAuth.accounts().addKey(account, Crypto.encode(pair.getPublic()));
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
        assertFalse(result.newlyEnrolled());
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
        assertTrue(result.newlyEnrolled());
        assertEquals(1, CobbleAuth.accounts().keys(alice).size());
    }

    @Test
    void unknownNameAutoEnrollsWhenAllowed() throws Exception {
        KeyPair stranger = Crypto.generateKeyPair();
        Verifier.Result result = verify("203.0.113.3", "Nobody", stranger, nonce());
        assertTrue(result.accepted(), result.reason());
        assertTrue(result.newlyEnrolled());
        assertTrue(CobbleAuth.accounts().byCurrentName("Nobody").isPresent());
    }

    @Test
    void unknownNameIsRejectedWhenWhitelistGateDenies() throws Exception {
        CobbleAuth.setAutoEnrollGate(name -> false);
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
        assertTrue(CobbleAuth.accounts().byName("NewName").isPresent());
    }

    @Test
    void enforcesMaxDevicesAndOneShotAllowEnrollAndPersistsDeviceMetadata() throws Exception {
        Files.writeString(config.resolve("cobbleauth.properties"),
                "auto_enroll=true\nmax_devices_per_account=2\n");
        CobbleAuth.reloadConfig();

        Accounts.Account alice = account("Alice");
        KeyPair key1 = enroll(alice);
        Verifier.Result first = verify("203.0.113.10", "Alice", key1, nonce());
        assertTrue(first.accepted());
        CobbleAuth.accounts().setKeyLabel(alice, Crypto.encode(key1.getPublic()), "work,laptop");

        KeyPair key2 = Crypto.generateKeyPair();
        assertEquals("unknown_key", verify("203.0.113.11", "Alice", key2, nonce()).reason());

        CobbleAuth.accounts().setAllowNextDeviceEnroll(alice, true);
        Verifier.Result second = verify("203.0.113.12", "Alice", key2, nonce());
        assertTrue(second.accepted(), second.reason());
        assertTrue(second.newlyEnrolled());
        assertFalse(alice.allowNextDeviceEnroll);

        KeyPair key3 = Crypto.generateKeyPair();
        CobbleAuth.accounts().setAllowNextDeviceEnroll(alice, true);
        assertEquals("max_devices_reached", verify("203.0.113.13", "Alice", key3, nonce()).reason());

        Accounts reloaded = Accounts.load(config);
        Accounts.Account loadedAlice = reloaded.byCurrentName("Alice").orElseThrow();
        List<Accounts.DeviceInfo> devs = reloaded.devices(loadedAlice);
        assertEquals(2, devs.size());
        assertEquals("work laptop", devs.get(0).label);
        assertEquals("203.0.113.10", devs.get(0).lastIp);
        assertTrue(devs.get(0).lastSeenEpochMillis > 0);
        assertEquals("203.0.113.12", devs.get(1).lastIp);

        reloaded.revokeAllKeys(loadedAlice);
        assertTrue(loadedAlice.publicKeys.isEmpty());
        assertTrue(loadedAlice.deviceMetadata.isEmpty());
    }

    @Test
    void enforcesClaimProtectionsAndKickReasonRedaction() throws Exception {
        Files.writeString(config.resolve("cobbleauth.properties"),
                "auto_enroll=true\nreserved_names=Admin,Moderator\nreserve_probed_premium_names=true\n"
                        + "max_enrollments_per_ip_per_hour=1\nredact_kick_reasons=true\n");
        CobbleAuth.reloadConfig();

        KeyPair key = Crypto.generateKeyPair();
        assertEquals("name_reserved", verify("203.0.113.20", "admin", key, nonce()).reason());

        CobbleAuth.reserveProbedPremiumName("Notch");
        assertEquals("premium_reserved", verify("203.0.113.20", "Notch", key, nonce()).reason());

        assertTrue(verify("203.0.113.21", "PlayerOne", key, nonce()).accepted());
        KeyPair secondKey = Crypto.generateKeyPair();
        assertEquals("rate_limited", verify("203.0.113.21", "PlayerTwo", secondKey, nonce()).reason());

        assertTrue(CobbleAuth.redactKickReasons());
        String redacted = Verifier.kickText("not_whitelisted");
        assertTrue(redacted.contains("Contact a server operator"));
        assertFalse(redacted.contains("Not whitelisted"));
    }

    @Test
    void movedKeyPlayerReconnectsByKeyAfterReclaimAndCannotRenameIntoReservedName() throws Exception {
        Files.writeString(config.resolve("cobbleauth.properties"),
                "auto_enroll=true\nreserved_names=StaffOnly\nreserve_probed_premium_names=true\n");
        CobbleAuth.reloadConfig();

        KeyPair crackedKey = Crypto.generateKeyPair();
        Verifier.Result enrolled = verify("203.0.113.30", "RandomGuy", crackedKey, nonce());
        assertTrue(enrolled.accepted(), enrolled.reason());
        Accounts.Account keyAccount = enrolled.account();
        String originalInternalId = keyAccount.internalId;
        String originalProfileUuid = keyAccount.profileUuid;

        String movedName = CobbleAuth.accounts().nextAvailableSuffixedName("RandomGuy");
        assertEquals("RandomGuy_1", movedName);
        CobbleAuth.accounts().reclaimByMovingKeyAccount(
                keyAccount, movedName, UUID.randomUUID().toString(), "RandomGuy");

        // Another cracked player trying the now-PREMIUM name is blocked.
        KeyPair strangerKey = Crypto.generateKeyPair();
        assertEquals("invalid_mode", verify("203.0.113.31", "RandomGuy", strangerKey, nonce()).reason());

        // Existing KEY player cannot rename onto a reserved or probed-premium name.
        assertEquals("name_reserved", verify("203.0.113.30", "StaffOnly", crackedKey, nonce()).reason());
        CobbleAuth.reserveProbedPremiumName("Notch");
        assertEquals("premium_reserved", verify("203.0.113.30", "Notch", crackedKey, nonce()).reason());

        // Once the cracked player updates their launcher username to RandomGuy_1, key auth restores their account.
        Verifier.Result rejoined = verify("203.0.113.30", "RandomGuy_1", crackedKey, nonce());
        assertTrue(rejoined.accepted(), rejoined.reason());
        assertEquals(originalInternalId, rejoined.account().internalId);
        assertEquals(originalProfileUuid, rejoined.account().profileUuid);
        assertEquals("RandomGuy_1", rejoined.account().name);
    }

    @Test
    void formatsKickAndPreAuthMessagesWithHeaderAndSolution() throws Exception {
        String premiumMsg = Verifier.kickText("premium_unverified");
        assertTrue(premiumMsg.contains("premium user already exists"));
        assertTrue(premiumMsg.contains("Solution:\n"));

        String stripped = Verifier.stripHeaderPrefix(
                "[CobbleAuth] Claim held by key account.\nSolution:\nAsk an op.");
        assertEquals("Claim held by key account.\nSolution:\nAsk an op.", stripped);

        String sessionReplaced = Verifier.kickText("session_replaced");
        assertFalse(sessionReplaced.contains("Solution:"));
    }
}
