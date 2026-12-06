package dev.endoauth.mixin;

import dev.endoauth.common.Accounts;
import dev.endoauth.common.Endoauth;
import dev.endoauth.mixin.accessor.ServerLoginAccessor;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Locale;
import java.util.concurrent.ThreadLocalRandom;
import net.minecraft.core.UUIDUtil;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.contents.TranslatableContents;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Redirect;

/**
 * When a premium probe fails hasJoined for an unknown name, fall back to Endoauth's
 * Fabric key challenge instead of disconnecting. Known premium accounts fail closed.
 */
@Mixin(targets = "net.minecraft.server.network.ServerLoginPacketListenerImpl$1")
public abstract class LoginAuthFallbackMixin {
    @Redirect(
            method = "run",
            at = @At(value = "INVOKE", target = "Lnet/minecraft/server/network/ServerLoginPacketListenerImpl;disconnect(Lnet/minecraft/network/chat/Component;)V"))
    private void endoauth$fallbackAfterFailedHasJoined(ServerLoginPacketListenerImpl instance, Component reason) {
        if (!isUnverifiedUsername(reason)) {
            instance.disconnect(reason);
            return;
        }

        ServerLoginAccessor accessor = (ServerLoginAccessor) (Object) instance;
        var server = accessor.getServer();
        if (server == null || server.usesAuthentication() || server.isSingleplayer()) {
            instance.disconnect(reason);
            return;
        }

        String requested = accessor.getRequestedUsername();
        Accounts.Account account = Endoauth.accounts().byCurrentName(normalize(requested)).orElse(null);
        if (account != null
                && (account.mode == Accounts.Mode.PREMIUM || account.mode == Accounts.Mode.FLOODGATE)) {
            instance.disconnect(reason);
            return;
        }

        try {
            Thread.sleep(Endoauth.premiumProbeDelayMillis() + ThreadLocalRandom.current().nextInt(600));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        Endoauth.limiter().recordFailure(remoteIp(accessor));
        Endoauth.stats().recordKeyFallback();
        Endoauth.LOGGER.log(System.Logger.Level.DEBUG,
                "Premium probe failed for " + requested + "; falling back to key challenge");
        accessor.invokeStartClientVerification(UUIDUtil.createOfflineProfile(requested));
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
