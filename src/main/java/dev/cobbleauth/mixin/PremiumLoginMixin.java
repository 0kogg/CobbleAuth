package dev.cobbleauth.mixin;

import com.mojang.authlib.GameProfile;
import dev.cobbleauth.api.AuthFailed;
import dev.cobbleauth.api.AuthSucceeded;
import dev.cobbleauth.api.CobbleAuthApi;
import dev.cobbleauth.api.PendingApprovalCreated;
import dev.cobbleauth.api.PremiumBound;
import dev.cobbleauth.common.Accounts;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.FloodgateBridge;
import dev.cobbleauth.common.FloodgateLoginState;
import dev.cobbleauth.common.FloodgatePolicy;
import dev.cobbleauth.common.GeoIpAdvisor;
import dev.cobbleauth.common.Messages;
import dev.cobbleauth.common.PendingApprovals;
import dev.cobbleauth.mixin.accessor.ConnectionAccessor;
import io.netty.channel.Channel;
import io.netty.util.AttributeKey;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.time.Instant;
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
 * Login routing (Fabric and NeoForge):
 * - singleplayer host always bypasses auth; LAN guests bypass unless lan_auth_enabled=true;
 * - known KEY accounts skip vanilla auth and use the Ed25519 challenge;
 * - known PREMIUM accounts and unknown names are premium-probed via vanilla State.KEY;
 * - verified Mojang profiles bind by UUID, queue for approval, or queue for name reclaim;
 * - failed probes for non-premium names fall back to the key challenge.
 */
@Mixin(ServerLoginPacketListenerImpl.class)
public abstract class PremiumLoginMixin implements FloodgateLoginState {
    @Shadow
    private MinecraftServer server;

    @Shadow
    private Connection connection;

    @Shadow
    private String requestedUsername;

    private volatile boolean cobbleauth$disconnected;
    private volatile boolean cobbleauth$floodgateVerified;

    @Override
    public boolean cobbleauth$isFloodgateVerified() {
        return this.cobbleauth$floodgateVerified;
    }

    @Inject(method = "handleHello", at = @At("HEAD"), cancellable = true)
    private void cobbleauth$rateLimitHello(ServerboundHelloPacket packet, CallbackInfo ci) {
        if (shouldBypassAuth()) {
            return;
        }
        String ip = remoteIp();
        if (!CobbleAuth.limiter().allowAndRecordAttempt(ip)) {
            CobbleAuth.stats().recordRateLimited();
            CobbleAuth.stats().recordFailure("rate_limited");
            CobbleAuthApi.fireAuthFailed(new AuthFailed(packet.name(), "rate_limited", ip, Instant.now()));
            CobbleAuth.webhooks().notifyBruteForceBurst(ip, CobbleAuth.limiter().recentFailures(ip));
            cobbleauthDisconnect(Messages.kick("rate_limited"));
            ci.cancel();
            return;
        }
        String claimed = normalize(packet.name());
        if (!CobbleAuth.limiter().allowAccount(claimed)) {
            CobbleAuth.stats().recordRateLimited();
            CobbleAuth.stats().recordFailure("rate_limited");
            CobbleAuthApi.fireAuthFailed(new AuthFailed(packet.name(), "rate_limited", ip, Instant.now()));
            cobbleauthDisconnect(Messages.kick("rate_limited"));
            ci.cancel();
            return;
        }
        CobbleAuth.limiter().recordAccountAttempt(claimed);

        if (resolveFloodgate() == null) {
            Accounts.Account existing = CobbleAuth.accounts().byCurrentName(claimed).orElse(null);
            if (existing != null && existing.mode == Accounts.Mode.FLOODGATE) {
                CobbleAuth.limiter().recordFailure(ip);
                CobbleAuth.limiter().recordAccountFailure(claimed);
                CobbleAuth.stats().recordFailure("floodgate_only");
                CobbleAuthApi.fireAuthFailed(new AuthFailed(packet.name(), "floodgate_only", ip, Instant.now()));
                CobbleAuth.audit().record("floodgate_spoof_blocked", ip, packet.name(),
                        "account=" + existing.internalId);
                cobbleauthDisconnect(Messages.preAuthMessage("floodgate_only",
                        "[CobbleAuth] This username belongs to a Bedrock (Floodgate) account"
                                + " and cannot be joined from Java."));
                ci.cancel();
                return;
            }
            PendingApprovals.PendingApproval pending = CobbleAuth.pendingApprovals().byName(claimed).orElse(null);
            if (pending != null && pending.mode() == Accounts.Mode.FLOODGATE) {
                CobbleAuth.limiter().recordFailure(ip);
                CobbleAuth.limiter().recordAccountFailure(claimed);
                CobbleAuth.stats().recordFailure("floodgate_pending");
                CobbleAuthApi.fireAuthFailed(new AuthFailed(packet.name(), "floodgate_pending", ip, Instant.now()));
                CobbleAuth.audit().record("floodgate_spoof_blocked", ip, packet.name(),
                        "pending=" + pending.uuid());
                cobbleauthDisconnect(Messages.preAuthMessage("floodgate_pending",
                        "[CobbleAuth] That username is awaiting Bedrock (Floodgate) operator approval."));
                ci.cancel();
            }
        }
    }

    @Redirect(
            method = "handleHello",
            at = @At(value = "INVOKE", target = "Lnet/minecraft/server/MinecraftServer;usesAuthentication()Z"))
    private boolean cobbleauth$forcePremiumAuthentication(MinecraftServer server) {
        if (shouldBypassAuth()) {
            return server.usesAuthentication();
        }
        Accounts.Account account = CobbleAuth.accounts().byCurrentName(normalize(requestedUsername)).orElse(null);
        boolean force = server.usesAuthentication()
                || account == null
                || account.mode == Accounts.Mode.PREMIUM;
        if (!server.usesAuthentication() && force) {
            CobbleAuth.stats().recordPremiumProbe();
        }
        return force;
    }

    @ModifyVariable(method = "startClientVerification", at = @At("HEAD"), argsOnly = true)
    private GameProfile cobbleauth$applyStableIdentity(GameProfile profile) {
        if (shouldBypassAuth()) {
            return profile;
        }

        FloodgateBridge.Identity fg = resolveFloodgate();
        if (fg != null) {
            if (profile == null || profile.id() == null || !profile.id().equals(fg.uuid())) {
                CobbleAuth.stats().recordFailure("invalid_mode");
                CobbleAuthApi.fireAuthFailed(new AuthFailed(
                        profile != null ? profile.name() : requestedUsername, "invalid_mode", remoteIp(), Instant.now()));
                cobbleauthDisconnect(Messages.preAuthMessage(
                        "invalid_mode", "[CobbleAuth] Floodgate identity mismatch."));
                return profile;
            }
            var playerList = server.getPlayerList();
            boolean whitelistActive = playerList.isUsingWhitelist();
            boolean whitelisted = playerList.getWhiteList()
                    .isWhiteListed(new NameAndId(fg.uuid(), fg.correctUsername()));
            FloodgatePolicy.Decision decision = FloodgatePolicy.evaluate(
                    fg, remoteIp(), whitelistActive, whitelisted);
            if (decision.action() == FloodgatePolicy.Action.ALLOW) {
                this.cobbleauth$floodgateVerified = true;
                if (decision.renamed()) {
                    try {
                        var wl = playerList.getWhiteList();
                        wl.add(new UserWhiteListEntry(new NameAndId(profile.id(), profile.name())));
                        wl.save();
                    } catch (IOException | RuntimeException e) {
                        CobbleAuth.LOGGER.log(System.Logger.Level.ERROR,
                                "Failed to sync vanilla whitelist after Bedrock rename for " + profile.name(), e);
                    }
                } else {
                    cobbleauth$ensureWhitelisted(profile);
                }
                if (decision.account() != null) {
                    CobbleAuthApi.fireAuthSucceeded(new AuthSucceeded(
                            decision.account().internalId,
                            decision.account().name,
                            decision.account().profileUuid,
                            Accounts.Mode.FLOODGATE.name(),
                            "",
                            remoteIp(),
                            Instant.now()));
                }
                return profile;
            }
            if (decision.action() == FloodgatePolicy.Action.DENY) {
                CobbleAuthApi.fireAuthFailed(new AuthFailed(
                        fg.correctUsername(), decision.reasonCode(), remoteIp(), Instant.now()));
                cobbleauthDisconnect(Messages.preAuthMessage(decision.reasonCode(), decision.detailedMessage()));
                return profile;
            }
            // FloodgateBridge.Mode.SHADOW or OFF falls through to normal Java authentication.
        }

        String rawName = requestedUsername;
        String name = normalize(rawName);

        if (isVerifiedMojangProfile(profile, rawName)) {
            return cobbleauth$handleVerifiedPremium(profile, name);
        }

        Accounts.Account account = CobbleAuth.accounts().byCurrentName(name).orElse(null);
        if (account == null || account.mode == Accounts.Mode.PREMIUM) {
            return profile;
        }

        // Key accounts keep one UUID for life, including across renames.
        java.util.UUID stable;
        try {
            stable = java.util.UUID.fromString(account.profileUuid);
        } catch (IllegalArgumentException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Invalid profile UUID for " + name, e);
            return profile;
        }
        GameProfile effective = stable.equals(profile.id())
                ? profile
                : new GameProfile(stable, profile.name(), profile.properties());
        if (!stable.equals(profile.id())) {
            CobbleAuth.LOGGER.log(System.Logger.Level.DEBUG,
                    "Using stable profile UUID " + stable + " for " + name);
        }
        cobbleauth$ensureWhitelisted(effective);
        return effective;
    }

    @Inject(method = "verifyLoginAndFinishConnectionSetup", at = @At("HEAD"), cancellable = true)
    private void cobbleauth$abortIfDisconnected(GameProfile profile, CallbackInfo ci) {
        if (this.cobbleauth$disconnected || (this.connection != null && !this.connection.isConnected())) {
            ci.cancel();
            return;
        }
        if (shouldBypassAuth() || profile == null || profile.id() == null) {
            return;
        }
        Accounts.Account account = CobbleAuth.accounts().byProfileUuid(profile.id().toString()).orElse(null);
        if (account != null && (account.mode == Accounts.Mode.PREMIUM || account.mode == Accounts.Mode.FLOODGATE)) {
            String block = CobbleAuth.sessions().openSession(
                    profile.id(),
                    "login-" + System.identityHashCode(this),
                    "",
                    CobbleAuth.sessionPolicy(),
                    CobbleAuth.maxSessionsPerAccount(),
                    () -> {
                        if (this.connection != null && this.connection.isConnected()) {
                            this.connection.disconnect(Messages.kick("session_replaced"));
                        }
                    });
            if (block != null) {
                CobbleAuth.stats().recordFailure(block);
                CobbleAuthApi.fireAuthFailed(new AuthFailed(profile.name(), block, remoteIp(), Instant.now()));
                cobbleauthDisconnect(Messages.kick(block));
                ci.cancel();
            }
        }
    }

    private GameProfile cobbleauth$handleVerifiedPremium(GameProfile profile, String normalizedName) {
        String mojangUuid = profile.id().toString();
        Accounts.Account byUuid = CobbleAuth.accounts().byProfileUuid(mojangUuid).orElse(null);
        Accounts.Account byName = CobbleAuth.accounts().byCurrentName(normalizedName).orElse(null);
        String ip = remoteIp();

        if (byUuid != null) {
            if (byUuid.mode != Accounts.Mode.PREMIUM) {
                CobbleAuth.stats().recordFailure("invalid_mode");
                CobbleAuthApi.fireAuthFailed(new AuthFailed(profile.name(), "invalid_mode", ip, Instant.now()));
                cobbleauthDisconnect(Messages.preAuthMessage(
                        "invalid_mode", "[CobbleAuth] Premium UUID collision for " + profile.name()));
                return profile;
            }
            if (byName != null && !byName.internalId.equals(byUuid.internalId)) {
                CobbleAuth.stats().recordFailure("name_taken");
                CobbleAuthApi.fireAuthFailed(new AuthFailed(profile.name(), "name_taken", ip, Instant.now()));
                cobbleauthDisconnect(Messages.preAuthMessage(
                        "name_taken", "[CobbleAuth] Premium name collision for " + profile.name()));
                return profile;
            }
            try {
                CobbleAuth.reserveProbedPremiumName(profile.name());
                CobbleAuth.pendingApprovals().remove(mojangUuid);
                if (!byUuid.name.equals(profile.name())) {
                    String oldName = byUuid.name;
                    CobbleAuth.accounts().rename(byUuid, profile.name());
                    CobbleAuth.audit().record("premium_name_change", byUuid.internalId, profile.name(),
                            "old=" + oldName);
                }
                checkGeoAnomaly(byUuid, ip);
                cobbleauth$ensureWhitelisted(profile);
                CobbleAuth.stats().recordAuthSuccess();
                CobbleAuthApi.fireAuthSucceeded(new AuthSucceeded(
                        byUuid.internalId, byUuid.name, mojangUuid,
                        Accounts.Mode.PREMIUM.name(), "", ip, Instant.now()));
            } catch (IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist premium identity", e);
            }
            return profile;
        }

        if (byName != null) {
            if (byName.mode == Accounts.Mode.PREMIUM) {
                try {
                    if (byName.profileUuid == null || byName.profileUuid.isEmpty()) {
                        CobbleAuth.accounts().setProfileUuid(byName, mojangUuid);
                        CobbleAuth.audit().record("premium_uuid_pin", byName.internalId, normalizedName, mojangUuid);
                        CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                                "Pinned Mojang UUID " + mojangUuid + " for premium account " + normalizedName);
                        CobbleAuthApi.firePremiumBound(new PremiumBound(
                                byName.internalId, profile.name(), mojangUuid, "Server", false, Instant.now()));
                    } else if (!byName.profileUuid.equalsIgnoreCase(mojangUuid)) {
                        CobbleAuth.stats().recordFailure("invalid_mode");
                        CobbleAuthApi.fireAuthFailed(new AuthFailed(profile.name(), "invalid_mode", ip, Instant.now()));
                        cobbleauthDisconnect(Messages.preAuthMessage(
                                "invalid_mode", "[CobbleAuth] Premium UUID mismatch for " + normalizedName));
                        return profile;
                    }
                    CobbleAuth.reserveProbedPremiumName(profile.name());
                    if (!byName.name.equals(profile.name())) {
                        String oldName = byName.name;
                        CobbleAuth.accounts().rename(byName, profile.name());
                        CobbleAuth.audit().record("premium_name_change", byName.internalId, profile.name(),
                                "old=" + oldName);
                    }
                    checkGeoAnomaly(byName, ip);
                    cobbleauth$ensureWhitelisted(profile);
                    CobbleAuth.stats().recordAuthSuccess();
                    CobbleAuthApi.fireAuthSucceeded(new AuthSucceeded(
                            byName.internalId, byName.name, mojangUuid,
                            Accounts.Mode.PREMIUM.name(), "", ip, Instant.now()));
                } catch (IOException e) {
                    CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist premium identity", e);
                }
                return profile;
            }

            if (byName.mode == Accounts.Mode.KEY) {
                // Name-squatting protection: record the verified Mojang UUID for explicit audited reclaim.
                try {
                    CobbleAuth.reserveProbedPremiumName(profile.name());
                    CobbleAuth.pendingApprovals().add(
                            mojangUuid, profile.name(), ip, Accounts.Mode.PREMIUM, "", true);
                    CobbleAuth.audit().record("reclaim_pending", mojangUuid, profile.name(),
                            "squatted_account=" + byName.internalId + " ip=" + ip);
                    CobbleAuth.stats().recordPremiumPending();
                    CobbleAuth.stats().recordFailure("reclaim_pending");
                    CobbleAuthApi.firePendingApprovalCreated(new PendingApprovalCreated(
                            mojangUuid, profile.name(), Accounts.Mode.PREMIUM.name(), ip, true, Instant.now()));
                    CobbleAuth.webhooks().notifyPending(mojangUuid, profile.name(), "PREMIUM", true, ip);
                } catch (IOException e) {
                    CobbleAuth.LOGGER.log(System.Logger.Level.ERROR,
                            "Failed to record reclaim candidate for " + profile.name(), e);
                }
                CobbleAuthApi.fireAuthFailed(new AuthFailed(profile.name(), "reclaim_pending", ip, Instant.now()));
                cobbleauthDisconnect(Messages.preAuthMessage("reclaim_pending",
                        "[CobbleAuth] Mojang identity verified for " + profile.name()
                                + ", but that name is claimed by an existing key account."
                                + " Ask an operator to run /cobbleauth reclaim " + profile.name() + "."));
                return profile;
            }

            CobbleAuth.stats().recordFailure("invalid_mode");
            CobbleAuthApi.fireAuthFailed(new AuthFailed(profile.name(), "invalid_mode", ip, Instant.now()));
            cobbleauthDisconnect(Messages.preAuthMessage(
                    "invalid_mode", "[CobbleAuth] Premium name collides with a non-premium account: " + profile.name()));
            return profile;
        }

        CobbleAuth.reserveProbedPremiumName(profile.name());

        if (!CobbleAuth.whitelistGateEnabled()
                || (server.getPlayerList().isUsingWhitelist()
                        && server.getPlayerList().getWhiteList().isWhiteListed(new NameAndId(profile.id(), profile.name())))) {
            try {
                Accounts.Account created = CobbleAuth.accounts().create(
                        profile.name(), Accounts.Mode.PREMIUM, mojangUuid);
                CobbleAuth.pendingApprovals().remove(mojangUuid);
                CobbleAuth.audit().record("premium_auto_bind", created.internalId, profile.name(), mojangUuid);
                checkGeoAnomaly(created, ip);
                cobbleauth$ensureWhitelisted(profile);
                CobbleAuth.stats().recordPremiumAutoBind();
                CobbleAuth.stats().recordAuthSuccess();
                CobbleAuthApi.firePremiumBound(new PremiumBound(
                        created.internalId, created.name, mojangUuid, "Server", false, Instant.now()));
                CobbleAuthApi.fireAuthSucceeded(new AuthSucceeded(
                        created.internalId, created.name, mojangUuid,
                        Accounts.Mode.PREMIUM.name(), "", ip, Instant.now()));
                CobbleAuth.webhooks().notifyEnrollment(created.name, "PREMIUM", "", ip);
            } catch (IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to auto-bind premium identity", e);
            }
            return profile;
        }

        try {
            CobbleAuth.pendingApprovals().add(mojangUuid, profile.name(), ip);
            CobbleAuth.audit().record("premium_pending", mojangUuid, profile.name(), ip);
            CobbleAuth.stats().recordPremiumPending();
            CobbleAuth.stats().recordFailure("premium_pending");
            CobbleAuthApi.firePendingApprovalCreated(new PendingApprovalCreated(
                    mojangUuid, profile.name(), Accounts.Mode.PREMIUM.name(), ip, false, Instant.now()));
            CobbleAuth.webhooks().notifyPending(mojangUuid, profile.name(), "PREMIUM", false, ip);
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to record pending premium approval", e);
        }
        CobbleAuthApi.fireAuthFailed(new AuthFailed(profile.name(), "premium_pending", ip, Instant.now()));
        cobbleauthDisconnect(Messages.preAuthMessage("premium_pending",
                "[CobbleAuth] Premium identity verified for " + profile.name()
                        + ". Waiting for operator approval (/cobbleauth pending)."));
        return profile;
    }

    private void checkGeoAnomaly(Accounts.Account account, String ip) {
        if (!CobbleAuth.geoipAnomalyAlerts() || account == null) {
            return;
        }
        GeoIpAdvisor.GeoTag previous = CobbleAuth.geoIp().checkAndUpdateAnomaly(account.internalId, ip);
        if (previous != null) {
            GeoIpAdvisor.GeoTag current = CobbleAuth.geoIp().lookup(ip);
            String newLabel = current == null ? "?" : current.label();
            CobbleAuth.audit().record("geoip_anomaly", account.internalId, account.name,
                    "prev=" + previous.label() + " new=" + newLabel);
            CobbleAuth.webhooks().notifyGeoAnomaly(account.name, previous.label(), newLabel);
        }
    }

    private boolean shouldBypassAuth() {
        if (server == null) {
            return false;
        }
        if (connection != null && connection.isMemoryConnection()) {
            return true;
        }
        return server.isSingleplayer() && !CobbleAuth.lanAuthEnabled();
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

    private void cobbleauth$ensureWhitelisted(GameProfile profile) {
        try {
            NameAndId id = new NameAndId(profile.id(), profile.name());
            var whitelist = server.getPlayerList().getWhiteList();
            if (!whitelist.isWhiteListed(id)) {
                whitelist.add(new UserWhiteListEntry(id));
                whitelist.save();
                CobbleAuth.LOGGER.log(System.Logger.Level.DEBUG,
                        "Synced vanilla whitelist for " + profile.name());
            }
        } catch (IOException | RuntimeException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR,
                    "Failed to sync vanilla whitelist for " + profile.name(), e);
        }
    }

    private FloodgateBridge.Identity resolveFloodgate() {
        if (this.connection == null) {
            return null;
        }
        Channel channel = ((ConnectionAccessor) (Object) this.connection).cobbleauth$getChannel();
        if (channel == null || !AttributeKey.exists("floodgate-player")) {
            return null;
        }
        Object raw = channel.attr(AttributeKey.valueOf("floodgate-player")).get();
        return FloodgateBridge.verifyPlayerObject(raw);
    }

    private void cobbleauthDisconnect(Component reason) {
        this.cobbleauth$disconnected = true;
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
