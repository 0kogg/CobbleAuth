package dev.endoauth.mixin;

import com.mojang.authlib.GameProfile;
import dev.endoauth.common.Accounts;
import dev.endoauth.common.Endoauth;
import dev.endoauth.common.FloodgateBridge;
import dev.endoauth.common.FloodgateLoginState;
import dev.endoauth.common.FloodgatePolicy;
import dev.endoauth.common.Messages;
import dev.endoauth.common.PendingApprovals;
import dev.endoauth.mixin.accessor.ConnectionAccessor;
import io.netty.channel.Channel;
import io.netty.util.AttributeKey;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Locale;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.login.ServerboundHelloPacket;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import net.minecraft.server.players.NameAndId;
import net.minecraft.server.players.UserWhiteListEntry;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.ModifyVariable;
import org.spongepowered.asm.mixin.injection.Redirect;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/**
 * Fabric login routing:
 * - known KEY accounts skip vanilla auth and use the Ed25519 challenge;
 * - known PREMIUM accounts and unknown names are premium-probed via vanilla State.KEY;
 * - a verified Mojang profile is bound by UUID (existing account) or queued for approval;
 * - a failed probe for a non-premium name falls back to the key challenge
 *   (see LoginAuthFallbackMixin).
 */
@Mixin(ServerLoginPacketListenerImpl.class)
public abstract class PremiumLoginMixin implements FloodgateLoginState {
    @Shadow
    private MinecraftServer server;

    @Shadow
    private Connection connection;

    @Shadow
    private String requestedUsername;

    private volatile boolean endoauth$disconnected;
    private volatile boolean endoauth$floodgateVerified;

    @Override
    public boolean endoauth$isFloodgateVerified() {
        return this.endoauth$floodgateVerified;
    }

    @Inject(method = "handleHello", at = @At("HEAD"), cancellable = true)
    private void endoauth$rateLimitHello(ServerboundHelloPacket packet, CallbackInfo ci) {
        String ip = remoteIp();
        if (!Endoauth.limiter().allow(ip)) {
            Endoauth.stats().recordRateLimited();
            Endoauth.stats().recordFailure("rate_limited");
            endoauthDisconnect(Messages.kick("rate_limited"));
            ci.cancel();
            return;
        }
        if (server != null && !server.isSingleplayer() && resolveFloodgate() == null) {
            String claimed = normalize(packet.name());
            Accounts.Account existing = Endoauth.accounts().byCurrentName(claimed).orElse(null);
            if (existing != null && existing.mode == Accounts.Mode.FLOODGATE) {
                Endoauth.limiter().recordFailure(ip);
                Endoauth.stats().recordFailure("floodgate_only");
                Endoauth.audit().record("floodgate_spoof_blocked", ip, packet.name(),
                        "account=" + existing.internalId);
                endoauthDisconnect(Messages.preAuthMessage("floodgate_only",
                        "[Endoauth] This username belongs to a Bedrock (Floodgate) account"
                                + " and cannot be joined from Java."));
                ci.cancel();
                return;
            }
            PendingApprovals.PendingApproval pending = Endoauth.pendingApprovals().byName(claimed).orElse(null);
            if (pending != null && pending.mode() == Accounts.Mode.FLOODGATE) {
                Endoauth.limiter().recordFailure(ip);
                Endoauth.stats().recordFailure("floodgate_pending");
                Endoauth.audit().record("floodgate_spoof_blocked", ip, packet.name(),
                        "pending=" + pending.uuid());
                endoauthDisconnect(Messages.preAuthMessage("floodgate_pending",
                        "[Endoauth] That username is awaiting Bedrock (Floodgate) operator approval."));
                ci.cancel();
            }
        }
    }

    @Redirect(
            method = "handleHello",
            at = @At(value = "INVOKE", target = "Lnet/minecraft/server/MinecraftServer;usesAuthentication()Z"))
    private boolean endoauth$forcePremiumAuthentication(MinecraftServer server) {
        Accounts.Account account = Endoauth.accounts().byCurrentName(normalize(requestedUsername)).orElse(null);
        boolean force = server.usesAuthentication()
                || account == null
                || account.mode == Accounts.Mode.PREMIUM;
        if (!server.usesAuthentication() && force) {
            Endoauth.stats().recordPremiumProbe();
        }
        return force;
    }

    @ModifyVariable(method = "startClientVerification", at = @At("HEAD"), argsOnly = true)
    private GameProfile endoauth$applyStableIdentity(GameProfile profile) {
        if (server != null && server.isSingleplayer()) {
            return profile;
        }

        FloodgateBridge.Identity fg = resolveFloodgate();
        if (fg != null) {
            if (profile == null || profile.id() == null || !profile.id().equals(fg.uuid())) {
                Endoauth.stats().recordFailure("invalid_mode");
                endoauthDisconnect(Messages.preAuthMessage(
                        "invalid_mode", "[Endoauth] Floodgate identity mismatch."));
                return profile;
            }
            var playerList = server.getPlayerList();
            boolean whitelistActive = playerList.isUsingWhitelist();
            boolean whitelisted = playerList.getWhiteList()
                    .isWhiteListed(new NameAndId(fg.uuid(), fg.correctUsername()));
            FloodgatePolicy.Decision decision = FloodgatePolicy.evaluate(
                    fg, remoteIp(), whitelistActive, whitelisted);
            if (decision.action() == FloodgatePolicy.Action.ALLOW) {
                this.endoauth$floodgateVerified = true;
                if (decision.renamed()) {
                    try {
                        var wl = playerList.getWhiteList();
                        wl.add(new UserWhiteListEntry(new NameAndId(profile.id(), profile.name())));
                        wl.save();
                    } catch (IOException | RuntimeException e) {
                        Endoauth.LOGGER.log(System.Logger.Level.ERROR,
                                "Failed to sync vanilla whitelist after Bedrock rename for " + profile.name(), e);
                    }
                } else {
                    endoauth$ensureWhitelisted(profile);
                }
                return profile;
            }
            if (decision.action() == FloodgatePolicy.Action.DENY) {
                endoauthDisconnect(Messages.preAuthMessage(decision.reasonCode(), decision.detailedMessage()));
                return profile;
            }
            // FloodgateBridge.Mode.SHADOW or OFF falls through to normal Java authentication.
        }

        String rawName = requestedUsername;
        String name = normalize(rawName);

        if (isVerifiedMojangProfile(profile, rawName)) {
            return endoauth$handleVerifiedPremium(profile, name);
        }

        Accounts.Account account = Endoauth.accounts().byCurrentName(name).orElse(null);
        if (account == null || account.mode == Accounts.Mode.PREMIUM) {
            return profile;
        }

        // Key accounts keep one UUID for life, including across renames.
        java.util.UUID stable;
        try {
            stable = java.util.UUID.fromString(account.profileUuid);
        } catch (IllegalArgumentException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Invalid profile UUID for " + name, e);
            return profile;
        }
        GameProfile effective = stable.equals(profile.id())
                ? profile
                : new GameProfile(stable, profile.name(), profile.properties());
        if (!stable.equals(profile.id())) {
            Endoauth.LOGGER.log(System.Logger.Level.DEBUG,
                    "Using stable profile UUID " + stable + " for " + name);
        }
        endoauth$ensureWhitelisted(effective);
        return effective;
    }

    @Inject(method = "verifyLoginAndFinishConnectionSetup", at = @At("HEAD"), cancellable = true)
    private void endoauth$abortIfDisconnected(GameProfile profile, CallbackInfo ci) {
        if (this.endoauth$disconnected || (this.connection != null && !this.connection.isConnected())) {
            ci.cancel();
        }
    }

    private GameProfile endoauth$handleVerifiedPremium(GameProfile profile, String normalizedName) {
        String mojangUuid = profile.id().toString();
        Accounts.Account byUuid = Endoauth.accounts().byProfileUuid(mojangUuid).orElse(null);
        Accounts.Account byName = Endoauth.accounts().byCurrentName(normalizedName).orElse(null);

        if (byUuid != null) {
            if (byUuid.mode != Accounts.Mode.PREMIUM) {
                Endoauth.stats().recordFailure("invalid_mode");
                endoauthDisconnect(Messages.preAuthMessage(
                        "invalid_mode", "[Endoauth] Premium UUID collision for " + profile.name()));
                return profile;
            }
            if (byName != null && !byName.internalId.equals(byUuid.internalId)) {
                Endoauth.stats().recordFailure("name_taken");
                endoauthDisconnect(Messages.preAuthMessage(
                        "name_taken", "[Endoauth] Premium name collision for " + profile.name()));
                return profile;
            }
            try {
                Endoauth.reserveProbedPremiumName(profile.name());
                Endoauth.pendingApprovals().remove(mojangUuid);
                if (!byUuid.name.equals(profile.name())) {
                    String oldName = byUuid.name;
                    Endoauth.accounts().rename(byUuid, profile.name());
                    Endoauth.audit().record("premium_name_change", byUuid.internalId, profile.name(),
                            "old=" + oldName);
                }
                endoauth$ensureWhitelisted(profile);
                Endoauth.stats().recordAuthSuccess();
            } catch (IOException e) {
                Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist premium identity", e);
            }
            return profile;
        }

        if (byName != null) {
            if (byName.mode == Accounts.Mode.PREMIUM) {
                try {
                    if (byName.profileUuid == null || byName.profileUuid.isEmpty()) {
                        Endoauth.accounts().setProfileUuid(byName, mojangUuid);
                        Endoauth.audit().record("premium_uuid_pin", byName.internalId, normalizedName, mojangUuid);
                        Endoauth.LOGGER.log(System.Logger.Level.INFO,
                                "Pinned Mojang UUID " + mojangUuid + " for premium account " + normalizedName);
                    } else if (!byName.profileUuid.equalsIgnoreCase(mojangUuid)) {
                        Endoauth.stats().recordFailure("invalid_mode");
                        endoauthDisconnect(Messages.preAuthMessage(
                                "invalid_mode", "[Endoauth] Premium UUID mismatch for " + normalizedName));
                        return profile;
                    }
                    Endoauth.reserveProbedPremiumName(profile.name());
                    if (!byName.name.equals(profile.name())) {
                        String oldName = byName.name;
                        Endoauth.accounts().rename(byName, profile.name());
                        Endoauth.audit().record("premium_name_change", byName.internalId, profile.name(),
                                "old=" + oldName);
                    }
                    endoauth$ensureWhitelisted(profile);
                    Endoauth.stats().recordAuthSuccess();
                } catch (IOException e) {
                    Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist premium identity", e);
                }
                return profile;
            }
            Endoauth.stats().recordFailure("invalid_mode");
            endoauthDisconnect(Messages.preAuthMessage(
                    "invalid_mode", "[Endoauth] Premium name collides with a key account: " + profile.name()));
            return profile;
        }

        Endoauth.reserveProbedPremiumName(profile.name());

        if (!Endoauth.whitelistGateEnabled()
                || (server.getPlayerList().isUsingWhitelist()
                        && server.getPlayerList().getWhiteList().isWhiteListed(new NameAndId(profile.id(), profile.name())))) {
            try {
                Accounts.Account created = Endoauth.accounts().create(
                        profile.name(), Accounts.Mode.PREMIUM, mojangUuid);
                Endoauth.pendingApprovals().remove(mojangUuid);
                Endoauth.audit().record("premium_auto_bind", created.internalId, profile.name(), mojangUuid);
                endoauth$ensureWhitelisted(profile);
                Endoauth.stats().recordPremiumAutoBind();
                Endoauth.stats().recordAuthSuccess();
            } catch (IOException e) {
                Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to auto-bind premium identity", e);
            }
            return profile;
        }

        try {
            Endoauth.pendingApprovals().add(mojangUuid, profile.name(), remoteIp());
            Endoauth.audit().record("premium_pending", mojangUuid, profile.name(), remoteIp());
            Endoauth.stats().recordPremiumPending();
            Endoauth.stats().recordFailure("premium_pending");
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to record pending premium approval", e);
        }
        endoauthDisconnect(Messages.preAuthMessage("premium_pending",
                "[Endoauth] Premium identity verified for " + profile.name()
                        + ". Waiting for operator approval (/endoauth pending)."));
        return profile;
    }

    private boolean isVerifiedMojangProfile(GameProfile profile, String rawName) {
        if (rawName == null || rawName.isEmpty() || profile == null || profile.id() == null) {
            return false;
        }
        try {
            return !profile.id().equals(NameAndId.createOffline(rawName).id());
        } catch (RuntimeException e) {
            return false;
        }
    }

    private void endoauth$ensureWhitelisted(GameProfile profile) {
        try {
            NameAndId id = new NameAndId(profile.id(), profile.name());
            var whitelist = server.getPlayerList().getWhiteList();
            if (!whitelist.isWhiteListed(id)) {
                whitelist.add(new UserWhiteListEntry(id));
                whitelist.save();
                Endoauth.LOGGER.log(System.Logger.Level.DEBUG,
                        "Synced vanilla whitelist for " + profile.name());
            }
        } catch (IOException | RuntimeException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR,
                    "Failed to sync vanilla whitelist for " + profile.name(), e);
        }
    }

    private FloodgateBridge.Identity resolveFloodgate() {
        if (this.connection == null) {
            return null;
        }
        Channel channel = ((ConnectionAccessor) (Object) this.connection).endoauth$getChannel();
        if (channel == null || !AttributeKey.exists("floodgate-player")) {
            return null;
        }
        Object raw = channel.attr(AttributeKey.valueOf("floodgate-player")).get();
        return FloodgateBridge.verifyPlayerObject(raw);
    }

    private void endoauthDisconnect(Component reason) {
        this.endoauth$disconnected = true;
        ((ServerLoginPacketListenerImpl) (Object) this).disconnect(reason);
    }

    private String remoteIp() {
        SocketAddress remote = connection == null ? null : connection.getRemoteAddress();
        if (remote instanceof InetSocketAddress inet) {
            return inet.getAddress() != null ? inet.getAddress().getHostAddress() : inet.getHostString();
        }
        return remote == null ? "unknown" : remote.toString();
    }

    private static String normalize(String connectionInfo) {
        if (connectionInfo == null) {
            return "";
        }
        int index = connectionInfo.lastIndexOf(" (");
        String name = index == -1 ? connectionInfo : connectionInfo.substring(0, index);
        return name.toLowerCase(Locale.ROOT);
    }
}
