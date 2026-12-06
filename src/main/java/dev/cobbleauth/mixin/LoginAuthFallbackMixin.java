package dev.cobbleauth.mixin;

import dev.cobbleauth.common.Accounts;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.Messages;
import dev.cobbleauth.mixin.accessor.ServerLoginAccessor;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Locale;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import net.minecraft.core.UUIDUtil;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.contents.TranslatableContents;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Redirect;

/**
 * When a premium probe fails hasJoined for an unknown name, schedule a non-blocking
 * randomized delay and fall back to CobbleAuth's key challenge instead of disconnecting.
 * Known premium/Floodgate accounts fail closed.
 */
@Mixin(targets = "net.minecraft.server.network.ServerLoginPacketListenerImpl$1")
public abstract class LoginAuthFallbackMixin {
    @Redirect(
            method = "run",
            at = @At(value = "INVOKE", target = "Lnet/minecraft/server/network/ServerLoginPacketListenerImpl;disconnect(Lnet/minecraft/network/chat/Component;)V"))
    private void cobbleauth$fallbackAfterFailedHasJoined(ServerLoginPacketListenerImpl instance, Component reason) {
        if (!isUnverifiedUsername(reason)) {
            instance.disconnect(reason);
            return;
        }

        ServerLoginAccessor accessor = (ServerLoginAccessor) (Object) instance;
        var server = accessor.getServer();
        var connection = accessor.getConnection();
        if (server == null
                || server.usesAuthentication()
                || (server.isSingleplayer() && (!CobbleAuth.lanAuthEnabled()
                        || (connection != null && connection.isMemoryConnection())))) {
            instance.disconnect(reason);
            return;
        }

        String requested = accessor.getRequestedUsername();
        Accounts.Account account = CobbleAuth.accounts().byCurrentName(normalize(requested)).orElse(null);
        if (account != null
                && (account.mode == Accounts.Mode.PREMIUM || account.mode == Accounts.Mode.FLOODGATE)) {
            instance.disconnect(account.mode == Accounts.Mode.PREMIUM
                    ? Messages.kick("premium_unverified")
                    : Messages.kick("floodgate_only"));
            return;
        }

        String ip = remoteIp(accessor);
        CobbleAuth.limiter().recordFailure(ip);
        CobbleAuth.stats().recordKeyFallback();
        CobbleAuth.LOGGER.log(System.Logger.Level.DEBUG,
                "Premium probe failed for " + requested + "; scheduling fallback to key challenge");

        long delayMs = CobbleAuth.premiumProbeDelayMillis() + ThreadLocalRandom.current().nextInt(600);
        if (delayMs <= 0) {
            if (connection == null || connection.isConnected()) {
                accessor.invokeStartClientVerification(UUIDUtil.createOfflineProfile(requested));
            }
            return;
        }

        if (!CobbleAuth.probeDelaySlots().tryAcquire()) {
            CobbleAuth.stats().recordRateLimited();
            CobbleAuth.stats().recordFailure("rate_limited");
            instance.disconnect(Messages.kick("rate_limited"));
            return;
        }

        try {
            CobbleAuth.scheduler().schedule(() -> {
                try {
                    if (connection != null && !connection.isConnected()) {
                        return;
                    }
                    accessor.invokeStartClientVerification(UUIDUtil.createOfflineProfile(requested));
                } catch (RuntimeException e) {
                    CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                            "Fallback verification scheduling failed for " + requested, e);
                } finally {
                    CobbleAuth.probeDelaySlots().release();
                }
            }, delayMs, TimeUnit.MILLISECONDS);
        } catch (RuntimeException e) {
            CobbleAuth.probeDelaySlots().release();
            instance.disconnect(reason);
        }
    }

    private static boolean isUnverifiedUsername(Component reason) {
        return reason != null
                && reason.getContents() instanceof TranslatableContents contents
                && "multiplayer.disconnect.unverified_username".equals(contents.getKey());
    }

    private static String remoteIp(ServerLoginAccessor accessor) {
        var connection = accessor.getConnection();
        SocketAddress remote = connection == null ? null : connection.getRemoteAddress();
        if (remote instanceof InetSocketAddress inet) {
            return inet.getAddress() != null ? inet.getAddress().getHostAddress() : inet.getHostString();
        }
        return remote == null ? "unknown" : remote.toString();
    }

    private static String normalize(String connectionInfo) {
        if (connectionInfo == null) return "";
        int index = connectionInfo.lastIndexOf(" (");
        String name = index == -1 ? connectionInfo : connectionInfo.substring(0, index);
        return name.toLowerCase(Locale.ROOT);
    }
}
