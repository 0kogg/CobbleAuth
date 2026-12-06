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
                String reservedReason = checkNameReservation(name);
                if (reservedReason != null) {
                    recordFailure(ip, name);
                    return deny(name, ip, reservedReason);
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
            // A key identifies its own account. An already-registered, pending, or reserved name
            // cannot be claimed by renaming. A free name is a legitimate rename.
            Accounts.Account claimed = CobbleAuth.accounts().byCurrentName(name).orElse(null);
            if (claimed != null && !claimed.internalId.equals(account.internalId)) {
                return deny(name, ip, "name_taken");
            }
            if (!account.name.equalsIgnoreCase(name)) {
                String reservedReason = checkNameReservation(name);
                if (reservedReason != null) {
                    recordFailure(ip, name);
                    return deny(name, ip, reservedReason);
                }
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

    private static String checkNameReservation(String name) {
        if (CobbleAuth.isReservedName(name)) {
            return "name_reserved";
        }
        var pendingOpt = CobbleAuth.pendingApprovals().byName(name);
        if (pendingOpt.isPresent()) {
            var pending = pendingOpt.get();
            if (pending.reclaim()) {
                return "reclaim_pending";
            }
            return pending.mode() == Accounts.Mode.FLOODGATE
                    ? "floodgate_pending"
                    : "premium_pending";
        }
        if (CobbleAuth.isProbedPremiumNameReserved(name)) {
            return "premium_reserved";
        }
        return null;
    }

    private static Result deny(String name, String ip, String reason) {
        CobbleAuth.stats().recordFailure(reason);
        CobbleAuthApi.fireAuthFailed(new AuthFailed(name, reason, ip, Instant.now()));
        return Result.denied(reason);
    }

    static String stripHeaderPrefix(String detailedText) {
        String text = detailedText == null ? "" : detailedText.stripLeading();
        if (text.startsWith("[CobbleAuth]")) {
            text = text.substring("[CobbleAuth]".length()).stripLeading();
        }
        return text;
    }

    public static String kickText(String reasonCode) {
        String reason = reasonCode == null ? "unknown" : reasonCode.toLowerCase(Locale.ROOT);
        if (CobbleAuth.redactKickReasons()) {
            return Localization.get("cobbleauth.kick.redacted",
                    "Authentication failed.\nContact a server operator if you believe this is an error.");
        }
        return switch (reason) {
            case "not_whitelisted" -> Localization.get("cobbleauth.kick.not_whitelisted",
                    "You are not on the server whitelist yet.\nSolution:\nAsk a server operator to add your username, then rejoin.");
            case "unknown_key" -> Localization.get("cobbleauth.kick.unknown_key",
                    "This device's key is not registered for that username.\nSolution:\nAsk a server operator to authorize your account or allow a new device, then rejoin.");
            case "requires_mod" -> Localization.get("cobbleauth.kick.requires_mod",
                    "CobbleAuth mod required for key authentication.\nSolution:\nInstall the CobbleAuth client mod for this Minecraft version, then rejoin.");
            case "rate_limited" -> Localization.get("cobbleauth.kick.rate_limited",
                    "Too many login attempts from your connection.\nSolution:\nWait about a minute before trying again.");
            case "name_taken" -> Localization.get("cobbleauth.kick.name_taken",
                    "That username is already claimed by another player.\nSolution:\nRename your username in your launcher, then rejoin.");
            case "name_reserved" -> Localization.get("cobbleauth.kick.name_reserved",
                    "This username is reserved by the server.\nSolution:\nRename your username in your launcher, then rejoin.");
            case "premium_reserved" -> Localization.get("cobbleauth.kick.premium_reserved",
                    "It seems like a premium user already exists with your username.\nSolution:\nRename your username in your launcher, or sign in with your Mojang account.");
            case "premium_unverified" -> Localization.get("cobbleauth.kick.premium_unverified",
                    "It seems like a premium user already exists with your username.\nSolution:\nSign in with an official Mojang/Microsoft account, or rename your username in your launcher.");
            case "max_devices_reached" -> Localization.get("cobbleauth.kick.max_devices_reached",
                    "This account has reached the server's device limit.\nSolution:\nRevoke an old device with /cobbleauth mydevices, or ask an operator to clear old keys.");
            case "max_sessions_reached" -> Localization.get("cobbleauth.kick.max_sessions_reached",
                    "Too many concurrent sessions are active for this account.\nSolution:\nClose one of your other sessions on this server, then rejoin.");
            case "session_active" -> Localization.get("cobbleauth.kick.session_active",
                    "Another session is already logged in with this account.\nSolution:\nDisconnect from your other session first, then rejoin.");
            case "session_replaced" -> Localization.get("cobbleauth.kick.session_replaced",
                    "Your session was replaced because this account signed in from another connection.");
            case "login_timeout" -> Localization.get("cobbleauth.kick.login_timeout",
                    "Authentication timed out.\nSolution:\nRejoin the server to try again.");
            case "invalid_mode" -> Localization.get("cobbleauth.kick.invalid_mode",
                    "That username uses a different login mode on this server.\nSolution:\nRename your username in your launcher, or ask a server operator to check this account.");
            case "premium_pending" -> Localization.get("cobbleauth.kick.premium_pending",
                    "Your Mojang account was verified, but you still need approval.\nSolution:\nAsk a server operator to approve or whitelist you (/cobbleauth pending).");
            case "reclaim_pending" -> Localization.get("cobbleauth.kick.reclaim_pending",
                    "Your Mojang account was verified, but an earlier key account currently holds this name.\nSolution:\nAsk a server operator to run /cobbleauth reclaim for your username.");
            case "floodgate_pending" -> Localization.get("cobbleauth.kick.floodgate_pending",
                    "Your Bedrock (Floodgate) account was verified, but you still need approval.\nSolution:\nAsk a server operator to approve you (/cobbleauth pending).");
            case "floodgate_only" -> Localization.get("cobbleauth.kick.floodgate_only",
                    "This username belongs to a Bedrock (Floodgate) account.\nSolution:\nJoin from Bedrock Edition, or rename your Java username in your launcher.");
            case "client_outdated" -> Localization.get("cobbleauth.kick.client_outdated",
                    "Your CobbleAuth client mod is outdated or hides its version.\nSolution:\nUpdate your CobbleAuth client mod and enable client version reporting, then rejoin.");
            case "replay", "challenge_mismatch", "bad_signature", "invalid_key", "malformed_proof" ->
                Localization.get("cobbleauth.kick.auth_failed",
                        "Key authentication failed.\nSolution:\nRejoin to try again, and make sure your CobbleAuth client mod is up to date.");
            case "internal_error" -> Localization.get("cobbleauth.kick.internal_error",
                    "Authentication failed because the server hit an internal error.");
            default -> Localization.format("cobbleauth.kick.default",
                    "Authentication failed. (%s)", reason);
        };
    }
}
