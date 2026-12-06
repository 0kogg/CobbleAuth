package dev.endoauth.common;

import java.security.GeneralSecurityException;

/** Core verification logic, shared by Fabric and NeoForge adapters. */
public final class Verifier {
    public record Result(boolean accepted, String reason, Accounts.Account account) {
        public static Result ok(Accounts.Account account) {
            return new Result(true, "ok", account);
        }

        public static Result denied(String reason) {
            return new Result(false, reason, null);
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
            return Result.denied("rate_limited");
        }

        Accounts.Account account = Endoauth.accounts().byPublicKey(encodedPublicKey).orElse(null);
        boolean enrolling = false;
        boolean autoEnroll = false;
        if (account == null) {
            Accounts.Account candidate = Endoauth.accounts().byCurrentName(name).orElse(null);
            if (candidate == null) {
                String blockReason = Endoauth.autoEnrollBlockReason(name);
                if (blockReason != null) {
                    Endoauth.limiter().recordFailure(ip);
                    return Result.denied(blockReason);
                }
                if (Endoauth.pendingApprovals().byName(name).isPresent()) {
                    Endoauth.limiter().recordFailure(ip);
                    return Result.denied("premium_pending");
                }
                autoEnroll = true;
            } else {
                if (candidate.mode != Accounts.Mode.KEY) {
                    Endoauth.limiter().recordFailure(ip);
                    return Result.denied("invalid_mode");
                }
                if (!candidate.publicKeys.isEmpty()) {
                    Endoauth.limiter().recordFailure(ip);
                    return Result.denied("unknown_key");
                }
                account = candidate;
                enrolling = true;
            }
        }

        if (account != null && account.mode != Accounts.Mode.KEY) {
            Endoauth.limiter().recordFailure(ip);
            return Result.denied("invalid_mode");
        }

        if (!Endoauth.replays().consume(nonce)) {
            return Result.denied("replay");
        }

        if (account != null && !enrolling) {
            // A key identifies its own account. An already-registered name owned by a
            // different account cannot be claimed. A free name is a legitimate rename.
            Accounts.Account claimed = Endoauth.accounts().byCurrentName(name).orElse(null);
            if (claimed != null && !claimed.internalId.equals(account.internalId)) {
                return Result.denied("name_taken");
            }
        }

        java.security.PublicKey publicKey;
        try {
            publicKey = Crypto.decodePublicKey(encodedPublicKey);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            Endoauth.limiter().recordFailure(ip);
            return Result.denied("invalid_key");
        }

        if (!Crypto.verify(publicKey, transcript, signature)) {
            Endoauth.limiter().recordFailure(ip);
            return Result.denied("bad_signature");
        }

        if (autoEnroll) {
            try {
                String offlineUuid = java.util.UUID.nameUUIDFromBytes(
                        ("OfflinePlayer:" + name).getBytes(java.nio.charset.StandardCharsets.UTF_8)).toString();
                account = Endoauth.accounts().create(name, Accounts.Mode.KEY, offlineUuid);
                Endoauth.accounts().addKey(account, encodedPublicKey);
                Endoauth.audit().record("auto_enroll_key", account.internalId, name,
                        "fp=" + Crypto.fingerprint(publicKey) + " ip=" + ip);
            } catch (java.io.IOException e) {
                Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist auto-enrolled key", e);
                return Result.denied("internal_error");
            }
        } else if (enrolling) {
            try {
                Endoauth.accounts().addKey(account, encodedPublicKey);
                Endoauth.audit().record("enroll_key", account.internalId, name,
                        "fp=" + Crypto.fingerprint(publicKey) + " ip=" + ip);
            } catch (java.io.IOException e) {
                Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist enrolled key", e);
                return Result.denied("internal_error");
            }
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
        return Result.ok(account);
    }
}
