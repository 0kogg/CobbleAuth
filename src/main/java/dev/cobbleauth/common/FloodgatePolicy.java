package dev.cobbleauth.common;

import dev.cobbleauth.api.CobbleAuthApi;
import dev.cobbleauth.api.PendingApprovalCreated;
import java.io.IOException;
import java.time.Instant;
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
        FloodgateBridge.Mode mode = CobbleAuth.floodgateMode();
        if (mode == FloodgateBridge.Mode.OFF) {
            return Decision.ignore();
        }
        String effectiveIp = (ip == null || ip.isBlank()) ? "unknown" : ip;
        if (mode == FloodgateBridge.Mode.SHADOW) {
            CobbleAuth.audit().record(
                    "floodgate_shadow",
                    identity.uuid().toString(),
                    identity.correctUsername(),
                    "xuid=" + identity.xuid() + " linked=" + identity.linked() + " ip=" + effectiveIp);
            CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                    "[CobbleAuth] Floodgate shadow detection for " + identity.correctUsername()
                            + " (uuid=" + identity.uuid() + ", xuid=" + identity.xuid()
                            + ", linked=" + identity.linked() + ")");
            return Decision.ignore();
        }

        if (!CobbleAuth.limiter().allow(effectiveIp)) {
            CobbleAuth.stats().recordRateLimited();
            CobbleAuth.stats().recordFailure("rate_limited");
            return Decision.deny("rate_limited",
                    "Too many login attempts from your connection.\nSolution:\nWait a moment, then try again.");
        }

        String fgUuid = identity.uuid().toString();
        String fgName = identity.correctUsername();
        String norm = fgName.toLowerCase(Locale.ROOT);

        Accounts.Account byUuid = CobbleAuth.accounts().byProfileUuid(fgUuid).orElse(null);
        Accounts.Account byName = CobbleAuth.accounts().byCurrentName(norm).orElse(null);

        if (byUuid != null) {
            return evaluateExistingUuid(identity, effectiveIp, fgUuid, fgName, byUuid, byName);
        }

        Accounts.Account byXuid = CobbleAuth.accounts().byFloodgateXuid(identity.xuid()).orElse(null);
        if (byXuid != null) {
            CobbleAuth.stats().recordFailure("invalid_mode");
            return Decision.deny("invalid_mode",
                    "Your Bedrock XUID is already bound to another UUID.\nSolution:\nAsk a server operator to check your Floodgate account.");
        }
        if (byName != null) {
            CobbleAuth.stats().recordFailure("name_taken");
            return Decision.deny("name_taken",
                    "Bedrock username collides with an existing account: " + fgName + "\nSolution:\nAsk a server operator to resolve the name conflict.");
        }
        if (CobbleAuth.isReservedName(fgName)) {
            CobbleAuth.stats().recordFailure("name_reserved");
            return Decision.deny("name_reserved",
                    "Username is reserved by the server: " + fgName + "\nSolution:\nAsk a server operator or use another account.");
        }
        if (CobbleAuth.isProbedPremiumNameReserved(fgName)) {
            CobbleAuth.stats().recordFailure("premium_reserved");
            return Decision.deny("premium_reserved",
                    "Username is reserved for a verified Mojang account: " + fgName + "\nSolution:\nJoin with a Java Mojang account or ask a server operator.");
        }

        boolean allowedToBind = !CobbleAuth.whitelistGateEnabled()
                || (vanillaWhitelistActive && alreadyWhitelisted);
        if (allowedToBind) {
            if (!CobbleAuth.allowEnrollmentForIp(effectiveIp)) {
                CobbleAuth.stats().recordRateLimited();
                CobbleAuth.stats().recordFailure("rate_limited");
                return Decision.deny("rate_limited",
                        "Too many account enrollments from this IP.\nSolution:\nWait a while before trying again.");
            }
            try {
                Accounts.Account created = CobbleAuth.accounts().create(fgName, Accounts.Mode.FLOODGATE, fgUuid);
                CobbleAuth.accounts().setFloodgateXuid(created, identity.xuid());
                CobbleAuth.pendingApprovals().remove(fgUuid);
                CobbleAuth.recordEnrollmentForIp(effectiveIp);
                CobbleAuth.audit().record("floodgate_auto_bind", created.internalId, fgName,
                        "uuid=" + fgUuid + " xuid=" + identity.xuid() + " ip=" + effectiveIp);
                CobbleAuth.stats().recordFloodgateAutoBind();
                CobbleAuth.stats().recordFloodgateLogin();
                CobbleAuth.stats().recordAuthSuccess();
                CobbleAuth.webhooks().notifyEnrollment(fgName, "FLOODGATE", "", effectiveIp);
                return Decision.allow(created, true, false, null);
            } catch (IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to auto-bind Floodgate identity", e);
                CobbleAuth.stats().recordFailure("internal_error");
                return Decision.deny("internal_error", "[CobbleAuth] Failed to persist Bedrock identity.");
            }
        }

        try {
            CobbleAuth.pendingApprovals().add(
                    fgUuid, fgName, effectiveIp, Accounts.Mode.FLOODGATE, identity.xuid());
            CobbleAuth.audit().record("floodgate_pending", fgUuid, fgName,
                    "xuid=" + identity.xuid() + " ip=" + effectiveIp);
            CobbleAuth.stats().recordFloodgatePending();
            CobbleAuth.stats().recordFailure("floodgate_pending");
            CobbleAuthApi.firePendingApprovalCreated(new PendingApprovalCreated(
                    fgUuid, fgName, Accounts.Mode.FLOODGATE.name(), effectiveIp, false, Instant.now()));
            CobbleAuth.webhooks().notifyPending(fgUuid, fgName, "FLOODGATE", false, effectiveIp);
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to record pending Floodgate approval", e);
            CobbleAuth.stats().recordFailure("internal_error");
            return Decision.deny("internal_error", "[CobbleAuth] Failed to save pending Bedrock approval.");
        }
        return Decision.deny("floodgate_pending",
                "Bedrock (Floodgate) identity verified for " + fgName + ", waiting for approval.\n"
                        + "Solution:\nAsk a server operator to approve you (/cobbleauth pending).");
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
                CobbleAuth.stats().recordFailure("name_taken");
                return Decision.deny("name_taken", "[CobbleAuth] Bedrock name collision for " + fgName);
            }
            boolean renamed = false;
            String oldName = null;
            try {
                if (byUuid.floodgateXuid == null || byUuid.floodgateXuid.isEmpty()) {
                    CobbleAuth.accounts().setFloodgateXuid(byUuid, identity.xuid());
                }
                CobbleAuth.pendingApprovals().remove(fgUuid);
                if (!byUuid.name.equals(fgName)) {
                    oldName = byUuid.name;
                    CobbleAuth.accounts().rename(byUuid, fgName);
                    CobbleAuth.audit().record("floodgate_name_change", byUuid.internalId, fgName,
                            "old=" + oldName + " xuid=" + identity.xuid());
                    renamed = true;
                }
                CobbleAuth.stats().recordFloodgateLogin();
                CobbleAuth.stats().recordAuthSuccess();
                CobbleAuth.audit().record("floodgate_auth", byUuid.internalId, fgName,
                        "xuid=" + identity.xuid() + " ip=" + ip);
                return Decision.allow(byUuid, false, renamed, oldName);
            } catch (IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist Floodgate login", e);
                CobbleAuth.stats().recordFailure("internal_error");
                return Decision.deny("internal_error", "[CobbleAuth] Failed to persist Bedrock account update.");
            }
        }

        if (byUuid.mode == Accounts.Mode.PREMIUM && identity.linked()) {
            if (byName != null && !byName.internalId.equals(byUuid.internalId)) {
                CobbleAuth.stats().recordFailure("name_taken");
                return Decision.deny("name_taken", "[CobbleAuth] Linked Bedrock name collision for " + fgName);
            }
            boolean renamed = false;
            String oldName = null;
            try {
                CobbleAuth.pendingApprovals().remove(fgUuid);
                if (!byUuid.name.equals(fgName)) {
                    oldName = byUuid.name;
                    CobbleAuth.accounts().rename(byUuid, fgName);
                    CobbleAuth.audit().record("floodgate_linked_name_change", byUuid.internalId, fgName,
                            "old=" + oldName + " xuid=" + identity.xuid());
                    renamed = true;
                }
                CobbleAuth.stats().recordFloodgateLogin();
                CobbleAuth.stats().recordAuthSuccess();
                CobbleAuth.audit().record("floodgate_linked_auth", byUuid.internalId, fgName,
                        "xuid=" + identity.xuid() + " ip=" + ip);
                return Decision.allow(byUuid, false, renamed, oldName);
            } catch (IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist linked Floodgate login", e);
                CobbleAuth.stats().recordFailure("internal_error");
                return Decision.deny("internal_error", "[CobbleAuth] Failed to persist linked Bedrock update.");
            }
        }

        CobbleAuth.stats().recordFailure("invalid_mode");
        return Decision.deny("invalid_mode", "[CobbleAuth] Floodgate UUID collision for " + fgName);
    }
}
