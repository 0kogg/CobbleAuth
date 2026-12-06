package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class FloodgatePolicyTest {
    @TempDir
    Path config;

    @BeforeEach
    void setUp() {
        CobbleAuth.init(config);
    }

    private static UUID bedrockUuid(long xuidSuffix) {
        return new UUID(0L, xuidSuffix);
    }

    private static String nonce() {
        return java.util.Base64.getEncoder().encodeToString(Crypto.randomBytes(24));
    }

    private static Verifier.Result verifyJava(String ip, String name, KeyPair pair) throws Exception {
        String n = nonce();
        String encoded = Crypto.encode(pair.getPublic());
        long ts = System.currentTimeMillis() / 1000L;
        byte[] transcript = Verifier.transcript(n, encoded, ts);
        byte[] sig = Crypto.sign(pair.getPrivate(), transcript);
        return Verifier.verify(ip, name, encoded, sig, transcript, n);
    }

    @Test
    void autoBindsNewFloodgatePlayerAndPersistsXuid() throws Exception {
        UUID fgUuid = bedrockUuid(2535412345678901L);
        var id = new FloodgateBridge.Identity(
                fgUuid, ".BedrockBob", "BedrockBob", "2535412345678901", false, fgUuid);

        FloodgatePolicy.Decision d = FloodgatePolicy.evaluate(id, "198.51.100.10", false, false);
        assertEquals(FloodgatePolicy.Action.ALLOW, d.action());
        assertTrue(d.newlyBound());
        assertNotNull(d.account());
        assertEquals(Accounts.Mode.FLOODGATE, d.account().mode);
        assertEquals("2535412345678901", d.account().floodgateXuid);

        Accounts reloaded = Accounts.load(config);
        Accounts.Account persisted = reloaded.byProfileUuid(fgUuid.toString()).orElseThrow();
        assertEquals(Accounts.Mode.FLOODGATE, persisted.mode);
        assertEquals(".BedrockBob", persisted.name);
        assertEquals("2535412345678901", persisted.floodgateXuid);
        assertEquals(persisted.internalId, reloaded.byFloodgateXuid("2535412345678901").orElseThrow().internalId);
    }

    @Test
    void rejoinAndGamertagRenamePreservesFloodgateUuid() {
        UUID fgUuid = bedrockUuid(2535412345678902L);
        var first = new FloodgateBridge.Identity(
                fgUuid, ".BedrockBob", "BedrockBob", "2535412345678902", false, fgUuid);
        FloodgatePolicy.Decision d1 = FloodgatePolicy.evaluate(first, "198.51.100.10", false, false);
        assertEquals(FloodgatePolicy.Action.ALLOW, d1.action());
        assertFalse(d1.renamed());

        var renamed = new FloodgateBridge.Identity(
                fgUuid, ".BedrockBobNew", "BedrockBobNew", "2535412345678902", false, fgUuid);
        FloodgatePolicy.Decision d2 = FloodgatePolicy.evaluate(renamed, "198.51.100.11", false, false);
        assertEquals(FloodgatePolicy.Action.ALLOW, d2.action());
        assertFalse(d2.newlyBound());
        assertTrue(d2.renamed());
        assertEquals(".BedrockBob", d2.previousName());
        assertEquals(d1.account().internalId, d2.account().internalId);
        assertEquals(fgUuid.toString(), d2.account().profileUuid);
        assertEquals(".BedrockBobNew", d2.account().name);
        assertTrue(d2.account().aliases.contains(".BedrockBob"));
    }

    @Test
    void linkedBedrockJoinsExistingPremiumWhileUnlinkedCollisionRejected() throws Exception {
        UUID mojangUuid = UUID.fromString("11111111-2222-4333-8444-555555555501");
        Accounts.Account prem = CobbleAuth.accounts().create("MojangOwner", Accounts.Mode.PREMIUM, mojangUuid.toString());
        UUID fgJavaUuid = bedrockUuid(2535412345678903L);

        var unlinked = new FloodgateBridge.Identity(
                mojangUuid, "MojangOwner", "BedrockAlt", "2535412345678903", false, fgJavaUuid);
        FloodgatePolicy.Decision deniedUnlinked = FloodgatePolicy.evaluate(unlinked, "198.51.100.12", false, false);
        assertEquals(FloodgatePolicy.Action.DENY, deniedUnlinked.action());
        assertEquals("invalid_mode", deniedUnlinked.reasonCode());

        var linked = new FloodgateBridge.Identity(
                mojangUuid, "MojangOwner", "BedrockAlt", "2535412345678903", true, fgJavaUuid);
        FloodgatePolicy.Decision allowedLinked = FloodgatePolicy.evaluate(linked, "198.51.100.12", false, false);
        assertEquals(FloodgatePolicy.Action.ALLOW, allowedLinked.action());
        assertEquals(prem.internalId, allowedLinked.account().internalId);

        UUID keyUuid = UUID.randomUUID();
        CobbleAuth.accounts().create("KeyOwner", Accounts.Mode.KEY, keyUuid.toString());
        var collisionKey = new FloodgateBridge.Identity(
                keyUuid, "KeyOwner", "KeyOwner", "2535412345678904", true, fgJavaUuid);
        FloodgatePolicy.Decision deniedKey = FloodgatePolicy.evaluate(collisionKey, "198.51.100.12", false, false);
        assertEquals(FloodgatePolicy.Action.DENY, deniedKey.action());
        assertEquals("invalid_mode", deniedKey.reasonCode());
    }

    @Test
    void whitelistGateQueuesPendingFloodgateAndAllowsPreWhitelisted() throws Exception {
        Files.writeString(config.resolve("cobbleauth.properties"),
                "auto_enroll=true\nwhitelist_gate=true\nfloodgate_mode=enforce\n");
        CobbleAuth.reloadConfig();

        UUID gatedUuid = bedrockUuid(2535412345678905L);
        var gatedId = new FloodgateBridge.Identity(
                gatedUuid, ".BedrockGated", "BedrockGated", "2535412345678905", false, gatedUuid);
        FloodgatePolicy.Decision denied = FloodgatePolicy.evaluate(gatedId, "198.51.100.13", true, false);
        assertEquals(FloodgatePolicy.Action.DENY, denied.action());
        assertEquals("floodgate_pending", denied.reasonCode());

        PendingApprovals reloaded = PendingApprovals.load(config);
        PendingApprovals.PendingApproval pending = reloaded.byUuid(gatedUuid.toString()).orElseThrow();
        assertEquals(Accounts.Mode.FLOODGATE, pending.mode());
        assertEquals("2535412345678905", pending.xuid());

        UUID preWlUuid = bedrockUuid(2535412345678906L);
        var preWlId = new FloodgateBridge.Identity(
                preWlUuid, ".BedrockWL", "BedrockWL", "2535412345678906", false, preWlUuid);
        FloodgatePolicy.Decision allowed = FloodgatePolicy.evaluate(preWlId, "198.51.100.14", true, true);
        assertEquals(FloodgatePolicy.Action.ALLOW, allowed.action());
        assertTrue(allowed.newlyBound());
    }

    @Test
    void shadowAndOffModesDoNotBindAccounts() throws Exception {
        Files.writeString(config.resolve("cobbleauth.properties"),
                "auto_enroll=true\nfloodgate_mode=shadow\n");
        CobbleAuth.reloadConfig();

        UUID uuid = bedrockUuid(2535412345678907L);
        var id = new FloodgateBridge.Identity(
                uuid, ".BedrockShadow", "BedrockShadow", "2535412345678907", false, uuid);
        FloodgatePolicy.Decision shadowDecision = FloodgatePolicy.evaluate(id, "198.51.100.15", false, false);
        assertEquals(FloodgatePolicy.Action.IGNORE, shadowDecision.action());
        assertTrue(CobbleAuth.accounts().all().isEmpty());
        assertFalse(CobbleAuth.audit().tail(10, "floodgate_shadow").isEmpty());

        Files.writeString(config.resolve("cobbleauth.properties"),
                "auto_enroll=true\nfloodgate_mode=off\n");
        CobbleAuth.reloadConfig();
        FloodgatePolicy.Decision offDecision = FloodgatePolicy.evaluate(id, "198.51.100.15", false, false);
        assertEquals(FloodgatePolicy.Action.IGNORE, offDecision.action());
        assertTrue(CobbleAuth.accounts().all().isEmpty());
    }

    @Test
    void claimProtectionsEnforcedForFloodgate() throws Exception {
        Files.writeString(config.resolve("cobbleauth.properties"),
                "auto_enroll=true\nreserved_names=.ReservedBedrock\nreserve_probed_premium_names=true\n"
                        + "max_enrollments_per_ip_per_hour=1\n");
        CobbleAuth.reloadConfig();

        var reserved = new FloodgateBridge.Identity(
                bedrockUuid(101), ".ReservedBedrock", "ReservedBedrock", "101", false, bedrockUuid(101));
        assertEquals("name_reserved",
                FloodgatePolicy.evaluate(reserved, "198.51.100.20", false, false).reasonCode());

        CobbleAuth.reserveProbedPremiumName(".PremReserved");
        var premReserved = new FloodgateBridge.Identity(
                bedrockUuid(102), ".PremReserved", "PremReserved", "102", false, bedrockUuid(102));
        assertEquals("premium_reserved",
                FloodgatePolicy.evaluate(premReserved, "198.51.100.20", false, false).reasonCode());

        var first = new FloodgateBridge.Identity(
                bedrockUuid(103), ".BedrockFirst", "BedrockFirst", "103", false, bedrockUuid(103));
        assertEquals(FloodgatePolicy.Action.ALLOW,
                FloodgatePolicy.evaluate(first, "198.51.100.21", false, false).action());

        var secondSameIp = new FloodgateBridge.Identity(
                bedrockUuid(104), ".BedrockSecond", "BedrockSecond", "104", false, bedrockUuid(104));
        assertEquals("rate_limited",
                FloodgatePolicy.evaluate(secondSameIp, "198.51.100.21", false, false).reasonCode());
    }

    @Test
    void javaClientCannotClaimOrSquatFloodgateAccountOrPending() throws Exception {
        UUID fgUuid = bedrockUuid(2535412345678908L);
        var fg = new FloodgateBridge.Identity(
                fgUuid, ".BedrockOwner", "BedrockOwner", "2535412345678908", false, fgUuid);
        assertEquals(FloodgatePolicy.Action.ALLOW,
                FloodgatePolicy.evaluate(fg, "198.51.100.30", false, false).action());

        KeyPair attackerPair = Crypto.generateKeyPair();
        Verifier.Result claimResult = verifyJava("198.51.100.31", ".BedrockOwner", attackerPair);
        assertFalse(claimResult.accepted());
        assertEquals("invalid_mode", claimResult.reason());

        Accounts.Account javaBob = CobbleAuth.accounts().create("JavaBob", Accounts.Mode.KEY, UUID.randomUUID().toString());
        KeyPair javaBobPair = Crypto.generateKeyPair();
        CobbleAuth.accounts().addKey(javaBob, Crypto.encode(javaBobPair.getPublic()));
        Verifier.Result renameCollision = verifyJava("198.51.100.32", ".BedrockOwner", javaBobPair);
        assertFalse(renameCollision.accepted());
        assertEquals("name_taken", renameCollision.reason());

        Files.writeString(config.resolve("cobbleauth.properties"),
                "auto_enroll=true\nwhitelist_gate=true\nfloodgate_mode=enforce\n");
        CobbleAuth.reloadConfig();
        UUID pendingUuid = bedrockUuid(2535412345678909L);
        var pendingFg = new FloodgateBridge.Identity(
                pendingUuid, ".BedrockPending", "BedrockPending", "2535412345678909", false, pendingUuid);
        assertEquals("floodgate_pending",
                FloodgatePolicy.evaluate(pendingFg, "198.51.100.33", true, false).reasonCode());

        Verifier.Result squatPending = verifyJava("198.51.100.34", ".BedrockPending", attackerPair);
        assertFalse(squatPending.accepted());
        assertEquals("floodgate_pending", squatPending.reason());

        assertNull(FloodgateBridge.verifyPlayerObject(null));
        assertNull(FloodgateBridge.verifyPlayerObject("not-a-floodgate-player"));
    }
}
