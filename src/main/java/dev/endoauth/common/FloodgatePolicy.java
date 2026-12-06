package dev.endoauth.common;

import java.io.IOException;
import java.util.Locale;

/** Loader-agnostic authentication & account binding policy for Floodgate-verified Bedrock clients. */
public final class FloodgatePolicy {
    public enum Action {
        ALLOW,
        DENY,
        IGNORE
    }

    public record Decision(
            Action action,
            String reasonCode,
            String detailedMessage,
            Accounts.Account account,
            boolean newlyBound,
            boolean renamed,
            String previousName) {

        static Decision allow(
                Accounts.Account account, boolean newlyBound, boolean renamed, String previousName) {
            return new Decision(Action.ALLOW, "ok", null, account, newlyBound, renamed, previousName);
        }

        static Decision deny(String reasonCode, String detailedMessage) {
            return new Decision(Action.DENY, reasonCode, detailedMessage, null, false, false, null);
        }

        static Decision ignore() {
            return new Decision(Action.IGNORE, "ignored", null, null, false, false, null);
        }
    }

    private FloodgatePolicy() {
    }

    public static Decision evaluate(
            FloodgateBridge.Identity identity,
            String ip,
            boolean vanillaWhitelistActive,
            boolean alreadyWhitelisted) {
        if (identity == null) {
            return Decision.ignore();
        }
        FloodgateBridge.Mode mode = Endoauth.floodgateMode();
        if (mode == FloodgateBridge.Mode.OFF) {
            return Decision.ignore();
        }
        String effectiveIp = (ip == null || ip.isBlank()) ? "unknown" : ip;
        if (mode == FloodgateBridge.Mode.SHADOW) {
            Endoauth.audit().record(
                    "floodgate_shadow",
                    identity.uuid().toString(),
                    identity.correctUsername(),
                    "xuid=" + identity.xuid() + " linked=" + identity.linked() + " ip=" + effectiveIp);
            Endoauth.LOGGER.log(System.Logger.Level.INFO,
                    "[Endoauth] Floodgate shadow detection for " + identity.correctUsername()
                            + " (uuid=" + identity.uuid() + ", xuid=" + identity.xuid()
                            + ", linked=" + identity.linked() + ")");
            return Decision.ignore();
        }

        if (!Endoauth.limiter().allow(effectiveIp)) {
            Endoauth.stats().recordRateLimited();
            Endoauth.stats().recordFailure("rate_limited");
            return Decision.deny("rate_limited", "[Endoauth] Too many attempts. Wait a moment, then try again.");
        }

        String fgUuid = identity.uuid().toString();
        String fgName = identity.correctUsername();
        String norm = fgName.toLowerCase(Locale.ROOT);

        Accounts.Account byUuid = Endoauth.accounts().byProfileUuid(fgUuid).orElse(null);
        Accounts.Account byName = Endoauth.accounts().byCurrentName(norm).orElse(null);

        if (byUuid != null) {
            return evaluateExistingUuid(identity, effectiveIp, fgUuid, fgName, byUuid, byName);
        }

        Accounts.Account byXuid = Endoauth.accounts().byFloodgateXuid(identity.xuid()).orElse(null);
        if (byXuid != null) {
            Endoauth.stats().recordFailure("invalid_mode");
            return Decision.deny("invalid_mode",
                    "[Endoauth] Bedrock XUID is already bound to another UUID.");
        }
        if (byName != null) {
            Endoauth.stats().recordFailure("name_taken");
            return Decision.deny("name_taken",
                    "[Endoauth] Bedrock username collides with an existing account: " + fgName);
        }
        if (Endoauth.isReservedName(fgName)) {
            Endoauth.stats().recordFailure("name_reserved");
            return Decision.deny("name_reserved", "[Endoauth] Username is reserved: " + fgName);
        }
        if (Endoauth.isProbedPremiumNameReserved(fgName)) {
            Endoauth.stats().recordFailure("premium_reserved");
            return Decision.deny("premium_reserved",
                    "[Endoauth] Username is reserved for a verified Mojang account: " + fgName);
        }

        boolean allowedToBind = !Endoauth.whitelistGateEnabled()
                || (vanillaWhitelistActive && alreadyWhitelisted);
        if (allowedToBind) {
            if (!Endoauth.allowEnrollmentForIp(effectiveIp)) {
                Endoauth.stats().recordRateLimited();
                Endoauth.stats().recordFailure("rate_limited");
                return Decision.deny("rate_limited",
                        "[Endoauth] Too many account enrollments from this IP. Try again later.");
            }
            try {
                Accounts.Account created = Endoauth.accounts().create(fgName, Accounts.Mode.FLOODGATE, fgUuid);
                Endoauth.accounts().setFloodgateXuid(created, identity.xuid());
                Endoauth.pendingApprovals().remove(fgUuid);
                Endoauth.recordEnrollmentForIp(effectiveIp);
                Endoauth.audit().record("floodgate_auto_bind", created.internalId, fgName,
                        "uuid=" + fgUuid + " xuid=" + identity.xuid() + " ip=" + effectiveIp);
                Endoauth.stats().recordFloodgateAutoBind();
                Endoauth.stats().recordFloodgateLogin();
                Endoauth.stats().recordAuthSuccess();
                return Decision.allow(created, true, false, null);
            } catch (IOException e) {
                Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to auto-bind Floodgate identity", e);
                Endoauth.stats().recordFailure("internal_error");
                return Decision.deny("internal_error", "[Endoauth] Failed to persist Bedrock identity.");
            }
        }

        try {
            Endoauth.pendingApprovals().add(
                    fgUuid, fgName, effectiveIp, Accounts.Mode.FLOODGATE, identity.xuid());
            Endoauth.audit().record("floodgate_pending", fgUuid, fgName,
                    "xuid=" + identity.xuid() + " ip=" + effectiveIp);
            Endoauth.stats().recordFloodgatePending();
            Endoauth.stats().recordFailure("floodgate_pending");
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to record pending Floodgate approval", e);
            Endoauth.stats().recordFailure("internal_error");
            return Decision.deny("internal_error", "[Endoauth] Failed to save pending Bedrock approval.");
        }
        return Decision.deny("floodgate_pending",
                "[Endoauth] Bedrock (Floodgate) identity verified for " + fgName
                        + ". Waiting for operator approval (/endoauth pending).");
    }

    private static Decision evaluateExistingUuid(
            FloodgateBridge.Identity identity,
            String ip,
            String fgUuid,
            String fgName,
            Accounts.Account byUuid,
            Accounts.Account byName) {
        if (byUuid.mode == Accounts.Mode.FLOODGATE) {
            if (byName != null && !byName.internalId.equals(byUuid.internalId)) {
                Endoauth.stats().recordFailure("name_taken");
                return Decision.deny("name_taken", "[Endoauth] Bedrock name collision for " + fgName);
            }
            boolean renamed = false;
            String oldName = null;
            try {
                if (byUuid.floodgateXuid == null || byUuid.floodgateXuid.isEmpty()) {
                    Endoauth.accounts().setFloodgateXuid(byUuid, identity.xuid());
                }
                Endoauth.pendingApprovals().remove(fgUuid);
                if (!byUuid.name.equals(fgName)) {
                    oldName = byUuid.name;
                    Endoauth.accounts().rename(byUuid, fgName);
                    Endoauth.audit().record("floodgate_name_change", byUuid.internalId, fgName,
                            "old=" + oldName + " xuid=" + identity.xuid());
                    renamed = true;
                }
                Endoauth.stats().recordFloodgateLogin();
                Endoauth.stats().recordAuthSuccess();
                Endoauth.audit().record("floodgate_auth", byUuid.internalId, fgName,
                        "xuid=" + identity.xuid() + " ip=" + ip);
                return Decision.allow(byUuid, false, renamed, oldName);
            } catch (IOException e) {
                Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist Floodgate login", e);
                Endoauth.stats().recordFailure("internal_error");
                return Decision.deny("internal_error", "[Endoauth] Failed to persist Bedrock account update.");
            }
        }

        if (byUuid.mode == Accounts.Mode.PREMIUM && identity.linked()) {
            if (byName != null && !byName.internalId.equals(byUuid.internalId)) {
                Endoauth.stats().recordFailure("name_taken");
                return Decision.deny("name_taken", "[Endoauth] Linked Bedrock name collision for " + fgName);
            }
            boolean renamed = false;
            String oldName = null;
            try {
                Endoauth.pendingApprovals().remove(fgUuid);
                if (!byUuid.name.equals(fgName)) {
                    oldName = byUuid.name;
                    Endoauth.accounts().rename(byUuid, fgName);
                    Endoauth.audit().record("floodgate_linked_name_change", byUuid.internalId, fgName,
                            "old=" + oldName + " xuid=" + identity.xuid());
                    renamed = true;
                }
                Endoauth.stats().recordFloodgateLogin();
                Endoauth.stats().recordAuthSuccess();
                Endoauth.audit().record("floodgate_linked_auth", byUuid.internalId, fgName,
                        "xuid=" + identity.xuid() + " ip=" + ip);
                return Decision.allow(byUuid, false, renamed, oldName);
            } catch (IOException e) {
                Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist linked Floodgate login", e);
                Endoauth.stats().recordFailure("internal_error");
                return Decision.deny("internal_error", "[Endoauth] Failed to persist linked Bedrock update.");
            }
        }

        Endoauth.stats().recordFailure("invalid_mode");
        return Decision.deny("invalid_mode", "[Endoauth] Floodgate UUID collision for " + fgName);
    }
}
