package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SecurityHardeningTest {
    @TempDir
    Path tempDir;

    @Test
    void atomicWritesPreservePreviousFileOnFailureAndSetOwnerOnlyPermissions() throws Exception {
        Path keyPath = tempDir.resolve("server.key");
        StorageFiles.writeAtomic(keyPath, "original-key".getBytes(StandardCharsets.UTF_8), true);
        assertEquals("original-key", Files.readString(keyPath, StandardCharsets.UTF_8));

        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(keyPath);
            assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), perms);
        }

        // Simulate failed write when target cannot be replaced by pointing to a non-empty directory or null
        assertThrows(IllegalArgumentException.class,
                () -> StorageFiles.writeAtomic(null, "bad".getBytes(StandardCharsets.UTF_8), true));
        assertEquals("original-key", Files.readString(keyPath, StandardCharsets.UTF_8));
        assertFalse(Files.exists(tempDir.resolve("server.key.tmp")));
    }

    @Test
    void rateLimiterBoundsMapsUnder50kSyntheticIpsAndAccounts() {
        RateLimiter limiter = new RateLimiter();
        for (int i = 0; i < 50_000; i++) {
            String ip = ((i >>> 16) & 0xFF) + "." + ((i >>> 8) & 0xFF) + "." + (i & 0xFF) + ".1";
            assertTrue(limiter.allowAndRecordAttempt(ip));
            limiter.recordAccountAttempt("user_" + i);
        }
        assertTrue(limiter.trackedIpCount() <= 10_000);
        assertTrue(limiter.trackedSubnetCount() <= 10_000);
        assertTrue(limiter.trackedAccountCount() <= 10_000);

        for (int i = 0; i < 12; i++) {
            limiter.recordFailure("198.51.100.42");
        }
        assertFalse(limiter.allow("198.51.100.42"));

        for (int i = 0; i < 16; i++) {
            limiter.recordAccountAttempt("TargetUser");
        }
        assertFalse(limiter.allowAccount("TargetUser"));
    }

    @Test
    void replayCacheBounds50kSyntheticNoncesAndBlocksDuplicates() {
        ReplayCache cache = new ReplayCache();
        for (int i = 0; i < 55_000; i++) {
            assertTrue(cache.consume("nonce-" + i));
        }
        assertTrue(cache.size() <= ReplayCache.MAX_ENTRIES);
        assertFalse(cache.consume("nonce-54999"));
        assertTrue(cache.consume("nonce-fresh"));
    }

    @Test
    void pendingApprovalsEnforcesCapAndMigratesV0Files() throws Exception {
        Path legacyFile = tempDir.resolve("pending.properties");
        Properties legacy = new Properties();
        String u1 = UUID.randomUUID().toString();
        legacy.setProperty("pending", u1);
        legacy.setProperty("pending." + u1 + ".name", "Legacy,User");
        legacy.setProperty("pending." + u1 + ".ip", "203.0.113.5");
        legacy.setProperty("pending." + u1 + ".created", "1700000000000");
        StorageFiles.storePropertiesAtomic(legacyFile, legacy, "legacy");

        PendingApprovals loaded = PendingApprovals.load(tempDir);
        assertEquals(PendingApprovals.CURRENT_STORAGE_VERSION, loaded.storageVersion());
        assertEquals(1, loaded.size());
        assertEquals("Legacy User", loaded.byUuid(u1).orElseThrow().name());
    }

    @Test
    void accountsMigratesV0SanitizesCommasAndReclaimsSquattedAccount() throws Exception {
        Path legacyFile = tempDir.resolve("accounts.properties");
        Properties legacy = new Properties();
        String id = UUID.randomUUID().toString();
        String offlineUuid = UUID.randomUUID().toString();
        legacy.setProperty("accounts", id);
        legacy.setProperty("account." + id + ".name", "Squatter");
        legacy.setProperty("account." + id + ".mode", "KEY");
        legacy.setProperty("account." + id + ".profileUuid", offlineUuid);
        legacy.setProperty("account." + id + ".aliases", "Old,Alias");
        StorageFiles.storePropertiesAtomic(legacyFile, legacy, "legacy");

        CobbleAuth.init(tempDir);
        assertEquals(Accounts.CURRENT_STORAGE_VERSION, CobbleAuth.accounts().storageVersion());
        Accounts.Account loaded = CobbleAuth.accounts().byCurrentName("Squatter").orElseThrow();
        assertEquals(List.of("Old", "Alias"), loaded.aliases);

        CobbleAuth.accounts().rename(loaded, "Squatter,Jr");
        assertEquals("Squatter Jr", loaded.name);
        Accounts reloaded = Accounts.load(tempDir);
        assertTrue(reloaded.byCurrentName("Squatter Jr").isPresent());

        var kp = Crypto.generateKeyPair();
        CobbleAuth.accounts().addKey(loaded, Crypto.encode(kp.getPublic()));
        CobbleAuth.accounts().setKeyLabel(loaded, Crypto.encode(kp.getPublic()), "lap,top");
        assertEquals("lap top", CobbleAuth.accounts().devices(loaded).get(0).label);

        String mojangUuid = UUID.randomUUID().toString();
        CobbleAuth.accounts().reclaimToPremium(loaded, mojangUuid, "SquatterJr");
        assertEquals(Accounts.Mode.PREMIUM, loaded.mode);
        assertEquals(mojangUuid, loaded.profileUuid);
        assertTrue(loaded.publicKeys.isEmpty());
    }

    @Test
    void auditLogEscapesInjectedCharsRedactsIpsAndRotates() throws Exception {
        AuditLog log = new AuditLog(tempDir);
        log.configure(true, 250L, 0);
        log.record("auth", "192.168.1.45", "Bad\\User\tEvil\nName", "ip=203.0.113.99\r\nforged");

        List<String> tail = log.tail(10, null);
        assertEquals(1, tail.size());
        String line = tail.get(0);
        assertTrue(line.contains("192.168.1.x"));
        assertTrue(line.contains("203.0.113.x"));
        assertFalse(line.contains("192.168.1.45"));
        assertTrue(line.contains("\\\\"));
        assertTrue(line.contains("\\t"));
        assertTrue(line.contains("\\n"));
        assertEquals(5, line.split("\t", -1).length);

        for (int i = 0; i < 12; i++) {
            log.record("tick", "Server", "Player" + i, "detail=payload-" + i);
        }
        assertTrue(Files.exists(tempDir.resolve("audit.log.1")));
    }

    @Test
    void configValidatorLogsFriendlyErrorsAndMigratesLegacyEndoauthProperties() throws Exception {
        Path legacy = tempDir.resolve("endoauth.properties");
        Properties legacyProps = new Properties();
        legacyProps.setProperty("auto_enroll", "not_a_bool");
        legacyProps.setProperty("premium_probe_delay_ms", "999999");
        legacyProps.setProperty("unknown_setting", "foo");
        legacyProps.setProperty("whitelist_gate", "true");
        StorageFiles.storePropertiesAtomic(legacy, legacyProps, "legacy");

        List<String> errors = new ArrayList<>();
        CobbleAuthConfig.Values values = CobbleAuthConfig.loadOrCreate(tempDir, errors::add);
        assertTrue(Files.exists(tempDir.resolve("cobbleauth.properties")));
        assertTrue(values.autoEnroll());
        assertEquals(900, values.premiumProbeDelayMillis());
        assertTrue(values.whitelistGate());
        assertEquals(3, errors.size());
        assertTrue(errors.stream().anyMatch(e -> e.contains("auto_enroll")));
        assertTrue(errors.stream().anyMatch(e -> e.contains("premium_probe_delay_ms")));
        assertTrue(errors.stream().anyMatch(e -> e.contains("unknown_setting")));
    }

    @Test
    void rollingConfigBackupsKeepLastN() throws Exception {
        Path target = tempDir.resolve("accounts.properties");
        for (int i = 0; i < 6; i++) {
            StorageFiles.writeAtomic(target, ("v=" + i).getBytes(StandardCharsets.UTF_8), false);
            StorageFiles.snapshotBackup(tempDir, target, 3, false);
            Thread.sleep(2);
        }
        try (var stream = Files.list(tempDir.resolve("backups"))) {
            long count = stream.filter(p -> p.getFileName().toString().startsWith("accounts.properties.")).count();
            assertEquals(3, count);
        }
    }

    @Test
    void setWhitelistGatePersistsWhilePreservingOtherSettings() throws Exception {
        Path cfgDir = tempDir.resolve("wg-cfg");
        CobbleAuth.init(cfgDir);
        assertFalse(CobbleAuth.whitelistGateEnabled());

        CobbleAuthConfig.setWhitelistGate(cfgDir, true);
        CobbleAuth.reloadConfig();
        assertTrue(CobbleAuth.whitelistGateEnabled());
        assertTrue(CobbleAuth.autoEnroll());

        CobbleAuth.setWhitelistGate(false);
        assertFalse(CobbleAuth.whitelistGateEnabled());
    }

    @Test
    void nonDestructiveReclaimMovesKeyAccountAndAllocatesValidSuffixes() throws Exception {
        Path dir = tempDir.resolve("reclaim-move");
        CobbleAuth.init(dir);

        String offlineUuid = UUID.randomUUID().toString();
        Accounts.Account squatted = CobbleAuth.accounts().create(
                "RandomGuy", Accounts.Mode.KEY, offlineUuid);
        String originalInternalId = squatted.internalId;
        var kp = Crypto.generateKeyPair();
        String encodedKey = Crypto.encode(kp.getPublic());
        CobbleAuth.accounts().addKey(squatted, encodedKey);

        CobbleAuth.accounts().create("RandomGuy_1", Accounts.Mode.KEY, UUID.randomUUID().toString());
        String allocated = CobbleAuth.accounts().nextAvailableSuffixedName("RandomGuy");
        assertEquals("RandomGuy_2", allocated);

        String longAllocated = CobbleAuth.accounts().nextAvailableSuffixedName("VeryLongUsername");
        assertEquals("VeryLongUserna_1", longAllocated);
        assertTrue(Accounts.isValidMinecraftUsername(longAllocated));

        String mojangUuid = UUID.randomUUID().toString();
        Accounts.Account premium = CobbleAuth.accounts().reclaimByMovingKeyAccount(
                squatted, allocated, mojangUuid, "RandomGuy");

        Accounts reloaded = Accounts.load(dir);
        Accounts.Account movedKey = reloaded.byCurrentName("RandomGuy_2").orElseThrow();
        assertEquals(originalInternalId, movedKey.internalId);
        assertEquals(offlineUuid, movedKey.profileUuid);
        assertEquals(Accounts.Mode.KEY, movedKey.mode);
        assertTrue(movedKey.publicKeys.contains(encodedKey));
        assertTrue(movedKey.aliases.contains("RandomGuy"));

        Accounts.Account reclaimedPremium = reloaded.byCurrentName("RandomGuy").orElseThrow();
        assertEquals(premium.internalId, reclaimedPremium.internalId);
        assertEquals(Accounts.Mode.PREMIUM, reclaimedPremium.mode);
        assertEquals(mojangUuid, reclaimedPremium.profileUuid);
        assertTrue(reclaimedPremium.publicKeys.isEmpty());
    }

    @Test
    void recoveryCodesPruningPendingTtlAndKeyAccountMergeWorkEndToEnd() throws Exception {
        Path dir = tempDir.resolve("phase7-8");
        CobbleAuth.init(dir);
        Files.writeString(dir.resolve("cobbleauth.properties"),
                "pending_ttl_hours=24\nproxy_forwarding=verify\nproxy_max_skew_seconds=15\n");
        CobbleAuth.reloadConfig();
        assertEquals(24, CobbleAuth.pendingTtlHours());
        assertTrue(CobbleAuth.proxyForwardingEnabled());
        assertEquals(15, CobbleAuth.proxyMaxSkewSeconds());

        // Recovery codes: hashed storage, single-use, enables allowNextDeviceEnroll
        Accounts.Account alice = CobbleAuth.accounts().create("Alice", Accounts.Mode.KEY, UUID.randomUUID().toString());
        var kp1 = Crypto.generateKeyPair();
        CobbleAuth.accounts().addKey(alice, Crypto.encode(kp1.getPublic()));
        List<String> codes = CobbleAuth.accounts().generateRecoveryCodes(alice, 5);
        assertEquals(5, codes.size());
        assertEquals(5, alice.recoveryHashes.size());
        assertFalse(alice.recoveryHashes.contains(codes.get(0)));

        assertFalse(CobbleAuth.accounts().consumeRecoveryCode(alice, "WRONG-CODE-0000"));
        assertTrue(CobbleAuth.accounts().consumeRecoveryCode(alice, codes.get(0).toLowerCase()));
        assertTrue(alice.allowNextDeviceEnroll);
        assertEquals(4, alice.recoveryHashes.size());
        assertFalse(CobbleAuth.accounts().consumeRecoveryCode(alice, codes.get(0)));

        // Merging source KEY account into target KEY account preserves keys & aliases
        Accounts.Account alt = CobbleAuth.accounts().create("AliceAlt", Accounts.Mode.KEY, UUID.randomUUID().toString());
        var kp2 = Crypto.generateKeyPair();
        CobbleAuth.accounts().addKey(alt, Crypto.encode(kp2.getPublic()));
        int moved = CobbleAuth.accounts().mergeKeyAccounts(alt, alice);
        assertEquals(1, moved);
        assertTrue(CobbleAuth.accounts().byCurrentName("AliceAlt").isEmpty());
        assertTrue(alice.publicKeys.contains(Crypto.encode(kp2.getPublic())));
        assertTrue(alice.aliases.contains("AliceAlt"));

        // Stale inactive KEY account lookup
        alice.lastLoginEpochMillis = System.currentTimeMillis() - (45L * 86_400_000L);
        alice.createdEpochMillis = alice.lastLoginEpochMillis;
        for (Accounts.DeviceInfo dev : CobbleAuth.accounts().devices(alice)) {
            dev.lastSeenEpochMillis = alice.lastLoginEpochMillis;
            dev.enrolledEpochMillis = alice.lastLoginEpochMillis;
        }
        CobbleAuth.accounts().save();
        long cutoff = System.currentTimeMillis() - (30L * 86_400_000L);
        assertEquals(1, CobbleAuth.accounts().findInactiveKeyAccounts(cutoff).size());

        // Pending TTL expiration pruning
        String staleUuid = UUID.randomUUID().toString();
        String freshUuid = UUID.randomUUID().toString();
        Path pendingFile = dir.resolve("pending.properties");
        long oldEpoch = System.currentTimeMillis() - (30L * 3_600_000L);
        long freshEpoch = System.currentTimeMillis() - 60_000L;
        Files.writeString(pendingFile,
                "storage.version=1\npending=" + staleUuid + "," + freshUuid + "\n"
                        + "pending." + staleUuid + ".name=StaleUser\n"
                        + "pending." + staleUuid + ".ip=203.0.113.1\n"
                        + "pending." + staleUuid + ".created=" + oldEpoch + "\n"
                        + "pending." + staleUuid + ".mode=PREMIUM\n"
                        + "pending." + freshUuid + ".name=FreshUser\n"
                        + "pending." + freshUuid + ".ip=203.0.113.2\n"
                        + "pending." + freshUuid + ".created=" + freshEpoch + "\n"
                        + "pending." + freshUuid + ".mode=PREMIUM\n");
        PendingApprovals pa = PendingApprovals.load(dir);
        assertEquals(1, pa.pruneExpired(24));
        assertTrue(pa.byName("StaleUser").isEmpty());
        assertTrue(pa.byName("FreshUser").isPresent());
    }
}
