package dev.cobbleauth.common;

import dev.cobbleauth.api.AuthFailed;
import dev.cobbleauth.api.AuthSucceeded;
import dev.cobbleauth.api.CobbleAuthApi;
import dev.cobbleauth.api.KeyEnrolled;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

/** Core verification logic, shared by Fabric and NeoForge adapters. */
public final class Verifier {
    private static final int WEBHOOK_BURST_THRESHOLD = 6;

    public record Result(boolean accepted, String reason, Accounts.Account account, boolean newlyEnrolled) {
        public static Result ok(Accounts.Account account) {
            return new Result(true, "ok", account, false);
        }

        public static Result okEnrolled(Accounts.Account account) {
            return new Result(true, "ok", account, true);
        }

        public static Result denied(String reason) {
            return new Result(false, reason, null, false);
        }
    }

    private Verifier() {
    }

    public static byte[] transcript(String nonce, String encodedPublicKey, long timestamp) {
        return Crypto.transcript(CobbleAuth.SERVER_ID, CobbleAuth.serverFingerprint(),
                nonce, encodedPublicKey, timestamp);
    }

    public static Result verify(
            String ip, String name, String encodedPublicKey,
            byte[] signature, byte[] transcript, String nonce) {
        if (!CobbleAuth.limiter().allow(ip)) {
            CobbleAuth.stats().recordRateLimited();
            CobbleAuth.webhooks().notifyBruteForceBurst(ip, CobbleAuth.limiter().recentFailures(ip));
            return deny(name, ip, "rate_limited");
        }
        if (!CobbleAuth.limiter().allowAccount(name)) {
            CobbleAuth.stats().recordRateLimited();
            return deny(name, ip, "rate_limited");
        }
        CobbleAuth.limiter().recordAccountAttempt(name);

        Accounts.Account account = CobbleAuth.accounts().byPublicKey(encodedPublicKey).orElse(null);
        boolean enrolling = false;
        boolean autoEnroll = false;
        if (account == null) {
            Accounts.Account candidate = CobbleAuth.accounts().byCurrentName(name).orElse(null);
            if (candidate == null) {
                if (CobbleAuth.isReservedName(name)) {
                    recordFailure(ip, name);
                    return deny(name, ip, "name_reserved");
                }
                var pendingOpt = CobbleAuth.pendingApprovals().byName(name);
                if (pendingOpt.isPresent()) {
                    recordFailure(ip, name);
                    var pending = pendingOpt.get();
                    if (pending.reclaim()) {
                        return deny(name, ip, "reclaim_pending");
                    }
                    return pending.mode() == Accounts.Mode.FLOODGATE
                            ? deny(name, ip, "floodgate_pending")
                            : deny(name, ip, "premium_pending");
                }
                if (CobbleAuth.isProbedPremiumNameReserved(name)) {
                    recordFailure(ip, name);
                    return deny(name, ip, "premium_reserved");
                }
                String blockReason = CobbleAuth.autoEnrollBlockReason(name);
                if (blockReason != null) {
                    recordFailure(ip, name);
                    return deny(name, ip, blockReason);
                }
                if (!CobbleAuth.allowEnrollmentForIp(ip)) {
                    recordFailure(ip, name);
                    CobbleAuth.stats().recordRateLimited();
                    return deny(name, ip, "rate_limited");
                }
                autoEnroll = true;
            } else {
                if (candidate.mode != Accounts.Mode.KEY) {
                    recordFailure(ip, name);
                    return deny(name, ip, "invalid_mode");
                }
                if (!candidate.publicKeys.isEmpty() && !candidate.allowNextDeviceEnroll) {
                    recordFailure(ip, name);
                    return deny(name, ip, "unknown_key");
                }
                int maxDevices = CobbleAuth.maxDevicesPerAccount();
                if (maxDevices > 0 && candidate.publicKeys.size() >= maxDevices) {
                    recordFailure(ip, name);
                    return deny(name, ip, "max_devices_reached");
                }
                account = candidate;
                enrolling = true;
            }
        }

        if (account != null && account.mode != Accounts.Mode.KEY) {
            recordFailure(ip, name);
            return deny(name, ip, "invalid_mode");
        }

        if (!CobbleAuth.replays().consume(nonce)) {
            return deny(name, ip, "replay");
        }

        if (account != null && !enrolling) {
            // A key identifies its own account. An already-registered name owned by a
            // different account cannot be claimed. A free name is a legitimate rename.
            Accounts.Account claimed = CobbleAuth.accounts().byCurrentName(name).orElse(null);
            if (claimed != null && !claimed.internalId.equals(account.internalId)) {
                return deny(name, ip, "name_taken");
            }
        }

        java.security.PublicKey publicKey;
        try {
            publicKey = Crypto.decodePublicKey(encodedPublicKey);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            recordFailure(ip, name);
            return deny(name, ip, "invalid_key");
        }

        if (!Crypto.verify(publicKey, transcript, signature)) {
            recordFailure(ip, name);
            return deny(name, ip, "bad_signature");
        }

        String fp = Crypto.fingerprint(publicKey);
        if (autoEnroll) {
            try {
                String offlineUuid = UUID.nameUUIDFromBytes(
                        ("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8)).toString();
                account = CobbleAuth.accounts().create(name, Accounts.Mode.KEY, offlineUuid);
                CobbleAuth.accounts().addKey(account, encodedPublicKey);
                CobbleAuth.recordEnrollmentForIp(ip);
                CobbleAuth.stats().recordEnrollment();
                CobbleAuth.audit().record("auto_enroll_key", account.internalId, name,
                        "fp=" + fp + " ip=" + ip);
                CobbleAuthApi.fireKeyEnrolled(new KeyEnrolled(
                        account.internalId, account.name, account.profileUuid, fp, ip, true, Instant.now()));
                CobbleAuth.webhooks().notifyEnrollment(account.name, "KEY", fp, ip);
            } catch (java.io.IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist auto-enrolled key", e);
                return deny(name, ip, "internal_error");
            }
        } else if (enrolling) {
            try {
                account.allowNextDeviceEnroll = false;
                CobbleAuth.accounts().addKey(account, encodedPublicKey);
                CobbleAuth.stats().recordEnrollment();
                CobbleAuth.audit().record("enroll_key", account.internalId, name,
                        "fp=" + fp + " ip=" + ip);
                CobbleAuthApi.fireKeyEnrolled(new KeyEnrolled(
                        account.internalId, account.name, account.profileUuid, fp, ip, false, Instant.now()));
                CobbleAuth.webhooks().notifyEnrollment(account.name, "KEY", fp, ip);
            } catch (java.io.IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist enrolled key", e);
                return deny(name, ip, "internal_error");
            }
        }

        try {
            CobbleAuth.accounts().recordKeyLogin(account, encodedPublicKey, ip, System.currentTimeMillis());
        } catch (java.io.IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to update device metadata", e);
        }

        if (!account.name.equals(name)) {
            String oldName = account.name;
            try {
                CobbleAuth.accounts().rename(account, name);
                CobbleAuth.audit().record("name_change", account.internalId, name, "old=" + oldName);
            } catch (java.io.IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist rename", e);
            }
        }

        if (CobbleAuth.geoipAnomalyAlerts()) {
            GeoIpAdvisor.GeoTag previousGeo = CobbleAuth.geoIp().checkAndUpdateAnomaly(account.internalId, ip);
            if (previousGeo != null) {
                GeoIpAdvisor.GeoTag currentGeo = CobbleAuth.geoIp().lookup(ip);
                String newLabel = currentGeo == null ? "?" : currentGeo.label();
                CobbleAuth.audit().record("geoip_anomaly", account.internalId, account.name,
                        "prev=" + previousGeo.label() + " new=" + newLabel);
                CobbleAuth.webhooks().notifyGeoAnomaly(account.name, previousGeo.label(), newLabel);
            }
        }

        CobbleAuth.audit().record("auth_success", account.internalId, name, ip);
        CobbleAuth.stats().recordAuthSuccess();
        CobbleAuthApi.fireAuthSucceeded(new AuthSucceeded(
                account.internalId, account.name, account.profileUuid,
                account.mode.name(), fp, ip, Instant.now()));
        return (autoEnroll || enrolling) ? Result.okEnrolled(account) : Result.ok(account);
    }

    private static void recordFailure(String ip, String name) {
        CobbleAuth.limiter().recordFailure(ip);
        CobbleAuth.limiter().recordAccountFailure(name);
        int recent = CobbleAuth.limiter().recentFailures(ip);
        if (recent >= WEBHOOK_BURST_THRESHOLD) {
            CobbleAuth.webhooks().notifyBruteForceBurst(ip, recent);
        }
    }

    private static Result deny(String name, String ip, String reason) {
        CobbleAuth.stats().recordFailure(reason);
        CobbleAuthApi.fireAuthFailed(new AuthFailed(name, reason, ip, Instant.now()));
        return Result.denied(reason);
    }

    public static String kickText(String reasonCode) {
        String reason = reasonCode == null ? "unknown" : reasonCode.toLowerCase(Locale.ROOT);
        if (CobbleAuth.redactKickReasons()) {
            return Localization.get("cobbleauth.kick.redacted",
                    "Authentication failed\nContact a server operator if you believe this is an error.");
        }
        return switch (reason) {
            case "not_whitelisted" -> Localization.get("cobbleauth.kick.not_whitelisted",
                    "Not whitelisted\nThis name is not on the server whitelist yet.\nAsk an operator to add you, then rejoin.");
            case "unknown_key" -> Localization.get("cobbleauth.kick.unknown_key",
                    "Key not registered\nThis device is not enrolled yet.\nAsk an operator to authorize you, then rejoin to enroll this device.");
            case "requires_mod" -> Localization.get("cobbleauth.kick.requires_mod",
                    "CobbleAuth mod required\nThis server uses key authentication.\nInstall CobbleAuth on the client, then rejoin.");
            case "rate_limited" -> Localization.get("cobbleauth.kick.rate_limited",
                    "Too many attempts\nWait a moment, then try again.");
            case "name_taken" -> Localization.get("cobbleauth.kick.name_taken",
                    "Name already claimed\nThat name belongs to another account.");
            case "name_reserved" -> Localization.get("cobbleauth.kick.name_reserved",
                    "Name reserved\nThis username is reserved by the server operator.");
            case "premium_reserved" -> Localization.get("cobbleauth.kick.premium_reserved",
                    "Premium name reserved\nThis username matched a Mojang-verified account.");
            case "max_devices_reached" -> Localization.get("cobbleauth.kick.max_devices_reached",
                    "Device limit reached\nRevoke an older device or ask an operator to clear old keys.");
            case "max_sessions_reached" -> Localization.get("cobbleauth.kick.max_sessions_reached",
                    "Session limit reached\nToo many concurrent sessions are active for this account.");
            case "session_active" -> Localization.get("cobbleauth.kick.session_active",
                    "Already logged in\nAnother session is already active for this account.");
            case "session_replaced" -> Localization.get("cobbleauth.kick.session_replaced",
                    "Session replaced\nYour account signed in from another connection.");
            case "login_timeout" -> Localization.get("cobbleauth.kick.login_timeout",
                    "Authentication timed out\nPlease rejoin and try again.");
            case "invalid_mode" -> Localization.get("cobbleauth.kick.invalid_mode",
                    "Wrong authentication mode\nAsk an operator to check this account.");
            case "premium_pending" -> Localization.get("cobbleauth.kick.premium_pending",
                    "Premium approval pending\nYour premium identity was verified.\nAn operator still needs to approve you.");
            case "reclaim_pending" -> Localization.get("cobbleauth.kick.reclaim_pending",
                    "Name reclaim pending\nYour Mojang premium identity was verified, but this name is held by an existing key account.\nAsk an operator to run /cobbleauth reclaim.");
            case "floodgate_pending" -> Localization.get("cobbleauth.kick.floodgate_pending",
                    "Bedrock approval pending\nYour Floodgate identity was verified.\nAn operator still needs to approve you (/cobbleauth pending).");
            case "floodgate_only" -> Localization.get("cobbleauth.kick.floodgate_only",
                    "Bedrock account required\nThis account is bound to Bedrock (Floodgate) and cannot be joined via Java.");
            case "replay", "challenge_mismatch", "bad_signature", "invalid_key", "malformed_proof" ->
                Localization.get("cobbleauth.kick.auth_failed",
                        "Authentication failed\nPlease rejoin and try again.");
            case "internal_error" -> Localization.get("cobbleauth.kick.internal_error",
                    "Authentication failed\nThe server hit an internal error. Please try again later.");
            default -> Localization.format("cobbleauth.kick.default",
                    "Authentication failed\nPlease rejoin and try again. (%s)", reason);
        };
    }
}
