package dev.endoauth.common;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Locale;
import java.util.UUID;

/** Core verification logic, shared by Fabric and NeoForge adapters. */
public final class Verifier {
    private static final String REDACTED_KICK_TEXT =
            "Authentication failed\nContact a server operator if you believe this is an error.";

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
        return Crypto.transcript(Endoauth.SERVER_ID, Endoauth.serverFingerprint(),
                nonce, encodedPublicKey, timestamp);
    }

    public static Result verify(
            String ip, String name, String encodedPublicKey,
            byte[] signature, byte[] transcript, String nonce) {
        if (!Endoauth.limiter().allow(ip)) {
            Endoauth.stats().recordRateLimited();
            return deny("rate_limited");
        }

        Accounts.Account account = Endoauth.accounts().byPublicKey(encodedPublicKey).orElse(null);
        boolean enrolling = false;
        boolean autoEnroll = false;
        if (account == null) {
            Accounts.Account candidate = Endoauth.accounts().byCurrentName(name).orElse(null);
            if (candidate == null) {
                if (Endoauth.isReservedName(name)) {
                    Endoauth.limiter().recordFailure(ip);
                    return deny("name_reserved");
                }
                var pendingOpt = Endoauth.pendingApprovals().byName(name);
                if (pendingOpt.isPresent()) {
                    Endoauth.limiter().recordFailure(ip);
                    return pendingOpt.get().mode() == Accounts.Mode.FLOODGATE
                            ? deny("floodgate_pending")
                            : deny("premium_pending");
                }
                if (Endoauth.isProbedPremiumNameReserved(name)) {
                    Endoauth.limiter().recordFailure(ip);
                    return deny("premium_reserved");
                }
                String blockReason = Endoauth.autoEnrollBlockReason(name);
                if (blockReason != null) {
                    Endoauth.limiter().recordFailure(ip);
                    return deny(blockReason);
                }
                if (!Endoauth.allowEnrollmentForIp(ip)) {
                    Endoauth.limiter().recordFailure(ip);
                    Endoauth.stats().recordRateLimited();
                    return deny("rate_limited");
                }
                autoEnroll = true;
            } else {
                if (candidate.mode != Accounts.Mode.KEY) {
                    Endoauth.limiter().recordFailure(ip);
                    return deny("invalid_mode");
                }
                if (!candidate.publicKeys.isEmpty() && !candidate.allowNextDeviceEnroll) {
                    Endoauth.limiter().recordFailure(ip);
                    return deny("unknown_key");
                }
                int maxDevices = Endoauth.maxDevicesPerAccount();
                if (maxDevices > 0 && candidate.publicKeys.size() >= maxDevices) {
                    Endoauth.limiter().recordFailure(ip);
                    return deny("max_devices_reached");
                }
                account = candidate;
                enrolling = true;
            }
        }

        if (account != null && account.mode != Accounts.Mode.KEY) {
            Endoauth.limiter().recordFailure(ip);
            return deny("invalid_mode");
        }

        if (!Endoauth.replays().consume(nonce)) {
            return deny("replay");
        }

        if (account != null && !enrolling) {
            // A key identifies its own account. An already-registered name owned by a
            // different account cannot be claimed. A free name is a legitimate rename.
            Accounts.Account claimed = Endoauth.accounts().byCurrentName(name).orElse(null);
            if (claimed != null && !claimed.internalId.equals(account.internalId)) {
                return deny("name_taken");
            }
        }

        java.security.PublicKey publicKey;
        try {
            publicKey = Crypto.decodePublicKey(encodedPublicKey);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            Endoauth.limiter().recordFailure(ip);
            return deny("invalid_key");
        }

        if (!Crypto.verify(publicKey, transcript, signature)) {
            Endoauth.limiter().recordFailure(ip);
            return deny("bad_signature");
        }

        if (autoEnroll) {
            try {
                String offlineUuid = UUID.nameUUIDFromBytes(
                        ("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8)).toString();
                account = Endoauth.accounts().create(name, Accounts.Mode.KEY, offlineUuid);
                Endoauth.accounts().addKey(account, encodedPublicKey);
                Endoauth.recordEnrollmentForIp(ip);
                Endoauth.stats().recordEnrollment();
                Endoauth.audit().record("auto_enroll_key", account.internalId, name,
                        "fp=" + Crypto.fingerprint(publicKey) + " ip=" + ip);
            } catch (java.io.IOException e) {
                Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist auto-enrolled key", e);
                return deny("internal_error");
            }
        } else if (enrolling) {
            try {
                account.allowNextDeviceEnroll = false;
                Endoauth.accounts().addKey(account, encodedPublicKey);
                Endoauth.stats().recordEnrollment();
                Endoauth.audit().record("enroll_key", account.internalId, name,
                        "fp=" + Crypto.fingerprint(publicKey) + " ip=" + ip);
            } catch (java.io.IOException e) {
                Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist enrolled key", e);
                return deny("internal_error");
            }
        }

        try {
            Endoauth.accounts().recordKeyLogin(account, encodedPublicKey, ip, System.currentTimeMillis());
        } catch (java.io.IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to update device metadata", e);
        }

        if (!account.name.equals(name)) {
            String oldName = account.name;
            try {
                Endoauth.accounts().rename(account, name);
                Endoauth.audit().record("name_change", account.internalId, name, "old=" + oldName);
            } catch (java.io.IOException e) {
                Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist rename", e);
            }
        }

        Endoauth.audit().record("auth_success", account.internalId, name, ip);
        Endoauth.stats().recordAuthSuccess();
        return (autoEnroll || enrolling) ? Result.okEnrolled(account) : Result.ok(account);
    }

    private static Result deny(String reason) {
        Endoauth.stats().recordFailure(reason);
        return Result.denied(reason);
    }

    public static String kickText(String reasonCode) {
        String reason = reasonCode == null ? "unknown" : reasonCode.toLowerCase(Locale.ROOT);
        if (Endoauth.redactKickReasons()) {
            return REDACTED_KICK_TEXT;
        }
        return switch (reason) {
            case "not_whitelisted" -> "Not whitelisted\n"
                    + "This name is not on the server whitelist yet.\n"
                    + "Ask an operator to add you, then rejoin.";
            case "unknown_key" -> "Key not registered\n"
                    + "This device is not enrolled yet.\n"
                    + "Ask an operator to authorize you, then rejoin to enroll this device.";
            case "requires_mod" -> "Endoauth mod required\n"
                    + "This server uses key authentication.\n"
                    + "Install Endoauth on the client, then rejoin.";
            case "rate_limited" -> "Too many attempts\n"
                    + "Wait a moment, then try again.";
            case "name_taken" -> "Name already claimed\n"
                    + "That name belongs to another account.";
            case "name_reserved" -> "Name reserved\n"
                    + "This username is reserved by the server operator.";
            case "premium_reserved" -> "Premium name reserved\n"
                    + "This username matched a Mojang-verified account.";
            case "max_devices_reached" -> "Device limit reached\n"
                    + "Revoke an older device or ask an operator to clear old keys.";
            case "invalid_mode" -> "Wrong authentication mode\n"
                    + "Ask an operator to check this account.";
            case "premium_pending" -> "Premium approval pending\n"
                    + "Your premium identity was verified.\n"
                    + "An operator still needs to approve you.";
            case "floodgate_pending" -> "Bedrock approval pending\n"
                    + "Your Floodgate identity was verified.\n"
                    + "An operator still needs to approve you (/endoauth pending).";
            case "floodgate_only" -> "Bedrock account required\n"
                    + "This account is bound to Bedrock (Floodgate) and cannot be joined via Java.";
            case "replay", "challenge_mismatch", "bad_signature", "invalid_key", "malformed_proof" ->
                "Authentication failed\nPlease rejoin and try again.";
            case "internal_error" -> "Authentication failed\n"
                    + "The server hit an internal error. Please try again later.";
            default -> "Authentication failed\nPlease rejoin and try again. (" + reason + ")";
        };
    }
}
