package dev.cobbleauth.common;

import com.mojang.authlib.GameProfile;
import dev.cobbleauth.mixin.accessor.ServerLoginAccessor;
import java.util.UUID;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;

/** Shared server-side profile UUID stabilization and session policy enforcement across loaders. */
public final class LoginProfileHelper {
    private LoginProfileHelper() {
    }

    /**
     * Applies the bound account's canonical UUID/name onto the login handler before whitelist checks
     * and enforces session policy. Returns a kick reason code on session block, or {@code null} when clear.
     */
    public static String applyStableProfile(
            ServerLoginPacketListenerImpl handler,
            Connection connection,
            Accounts.Account account,
            String clientKey,
            Component replaceKickReason) {
        return applyStableProfile(handler, connection, account, clientKey, replaceKickReason, false, "");
    }

    /**
     * Applies the bound account's canonical UUID/name onto the login handler before whitelist checks,
     * honors CAKE redeemed invite tokens when adding to vanilla whitelist, and enforces session policy.
     */
    public static String applyStableProfile(
            ServerLoginPacketListenerImpl handler,
            Connection connection,
            Accounts.Account account,
            String clientKey,
            Component replaceKickReason,
            boolean inviteRedeemed,
            String pendingInviteToken) {
        if (account == null || account.profileUuid == null || account.profileUuid.isEmpty()) {
            return null;
        }
        try {
            UUID stable = UUID.fromString(account.profileUuid);
            ServerLoginAccessor accessor = (ServerLoginAccessor) (Object) handler;
            GameProfile current = accessor.getAuthenticatedProfile();
            if (current == null) {
                return null;
            }
            GameProfile effective = (stable.equals(current.id()) && account.name.equals(current.name()))
                    ? current
                    : new GameProfile(stable, account.name, current.properties());

            String sessionBlock = CobbleAuth.sessions().openSession(
                    effective.id(),
                    "login-" + System.identityHashCode(handler),
                    clientKey,
                    CobbleAuth.sessionPolicy(),
                    CobbleAuth.maxSessionsPerAccount(),
                    () -> {
                        if (connection != null && connection.isConnected()) {
                            connection.disconnect(replaceKickReason);
                        }
                    });
            if (sessionBlock != null) {
                return sessionBlock;
            }

            accessor.setAuthenticatedProfile(effective);
            var server = accessor.getServer();
            if (server != null && inviteRedeemed) {
                try {
                    WhitelistSupport.addToVanillaWhitelist(server, effective.name(), account);
                } catch (java.io.IOException e) {
                    CobbleAuth.LOGGER.log(System.Logger.Level.ERROR,
                            "Failed to add invited player " + effective.name() + " to whitelist", e);
                }
            } else if (server != null
                    && pendingInviteToken != null
                    && !pendingInviteToken.isBlank()
                    && !WhitelistSupport.isWhitelistedName(server.getPlayerList().getWhiteList(), effective.name())
                    && CobbleAuth.inviteTokens() != null) {
                InviteTokens.ValidationResult redeemed = CobbleAuth.inviteTokens()
                        .redeem(CobbleAuth.serverPublicKey(), pendingInviteToken);
                if (redeemed.valid()) {
                    try {
                        WhitelistSupport.addToVanillaWhitelist(server, effective.name(), account);
                        CobbleAuth.audit().record(
                                "invite_redeemed",
                                redeemed.record().id(),
                                effective.name(),
                                "uses=" + redeemed.record().usedCount() + "/" + redeemed.record().maxUses());
                    } catch (java.io.IOException e) {
                        CobbleAuth.LOGGER.log(System.Logger.Level.ERROR,
                                "Failed to add returning invited player " + effective.name() + " to whitelist", e);
                    }
                }
            }
            WhitelistSupport.syncOnLogin(server, effective, account);
            return null;
        } catch (RuntimeException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to apply stable profile", e);
            return null;
        }
    }
}
