package dev.cobbleauth.fabric;

//? if fabric {
import com.mojang.authlib.GameProfile;
import dev.cobbleauth.api.AuthFailed;
import dev.cobbleauth.api.CobbleAuthApi;
import dev.cobbleauth.common.Accounts;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.CobbleAuthCommands;
import dev.cobbleauth.common.FloodgateLoginState;
import dev.cobbleauth.common.HandshakeWire;
import dev.cobbleauth.common.Messages;
import dev.cobbleauth.common.NettyTransportCipher;
import dev.cobbleauth.common.ServerHandshakeLogic;
import dev.cobbleauth.common.TransportCrypto;
import dev.cobbleauth.mixin.accessor.ConnectionAccessor;
import dev.cobbleauth.mixin.accessor.ServerLoginAccessor;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import net.fabricmc.fabric.api.networking.v1.ServerLoginConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerLoginNetworking;
import net.fabricmc.fabric.mixin.networking.accessor.ServerLoginPacketListenerImplAccessor;
import net.minecraft.network.Connection;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.resources.Identifier;
import net.minecraft.server.players.NameAndId;
import net.minecraft.server.players.UserWhiteListEntry;

/** Fabric server side of the Ed25519 challenge-response login handshake. */
public final class ServerHandshake {
    public static final Identifier CHALLENGE = Identifier.fromNamespaceAndPath(CobbleAuth.NAMESPACE, "challenge");
    public static final Identifier RESULT = Identifier.fromNamespaceAndPath(CobbleAuth.NAMESPACE, "result");

    private ServerHandshake() {
    }

    public static void register() {
        ServerLoginConnectionEvents.QUERY_START.register((handler, server, sender, synchronizer) -> {
            Connection connection = ((ServerLoginPacketListenerImplAccessor) handler).getConnection();
            if (connection == null || !connection.isConnected()) {
                return;
            }
            if (connection.isMemoryConnection() || (server.isSingleplayer() && !CobbleAuth.lanAuthEnabled())) {
                return;
            }
            if (((FloodgateLoginState) (Object) handler).cobbleauth$isFloodgateVerified()) {
                return;
            }

            String name = normalizeName(handler.getUserName());
            Accounts.Account account = CobbleAuth.accounts().byCurrentName(name).orElse(null);

            if (account != null && account.mode == Accounts.Mode.PREMIUM) {
                return;
            }
            GameProfile authenticatedProfile = ((ServerLoginAccessor) (Object) handler).getAuthenticatedProfile();
            if (authenticatedProfile != null && authenticatedProfile.id() != null) {
                Accounts.Account byUuid = CobbleAuth.accounts()
                        .byProfileUuid(authenticatedProfile.id().toString())
                        .orElse(null);
                if (byUuid != null && byUuid.mode == Accounts.Mode.PREMIUM) {
                    return;
                }
            }

            String ip = remoteIp(connection.getRemoteAddress());
            if (!CobbleAuth.limiter().allow(ip)) {
                CobbleAuth.stats().recordRateLimited();
                CobbleAuth.stats().recordFailure("rate_limited");
                CobbleAuthApi.fireAuthFailed(new AuthFailed(name, "rate_limited", ip, Instant.now()));
                deny(sender, "rate_limited");
                return;
            }

            ServerHandshakeLogic.IssuedChallenge issued;
            try {
                issued = ServerHandshakeLogic.issueChallenge();
            } catch (GeneralSecurityException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to sign login challenge", e);
                CobbleAuth.stats().recordFailure("internal_error");
                deny(sender, "internal_error");
                return;
            }

            FriendlyByteBuf challenge = new FriendlyByteBuf(Unpooled.wrappedBuffer(issued.encodedBytes()));
            CompletableFuture<Void> done = new CompletableFuture<>();
            AtomicReference<TransportCrypto.SessionKeys> pendingTransport = new AtomicReference<>();

            ScheduledFuture<?> timeoutTask = CobbleAuth.scheduler().schedule(() -> {
                if (!done.isDone()) {
                    CobbleAuth.stats().recordFailure("login_timeout");
                    CobbleAuthApi.fireAuthFailed(new AuthFailed(name, "login_timeout", ip, Instant.now()));
                    server.execute(() -> {
                        if (connection.isConnected()) {
                            deny(handler, "login_timeout");
                        }
                        done.complete(null);
                    });
                }
            }, CobbleAuth.loginTimeoutSeconds(), TimeUnit.SECONDS);

            done.whenComplete((ignored, err) -> timeoutTask.cancel(false));

            ServerLoginNetworking.registerReceiver(handler, CHALLENGE,
                    (mcServer, netHandler, understood, buf, loginSync, responseSender) -> {
                        if (!understood) {
                            CobbleAuth.stats().recordFailure("requires_mod");
                            CobbleAuthApi.fireAuthFailed(new AuthFailed(name, "requires_mod", ip, Instant.now()));
                            deny(netHandler, "requires_mod");
                            done.complete(null);
                            return;
                        }
                        byte[] proofBytes = new byte[buf.readableBytes()];
                        buf.readBytes(proofBytes);

                        mcServer.execute(() -> {
                            ServerHandshakeLogic.VerifiedProof verified =
                                    ServerHandshakeLogic.verifyProof(issued, ip, name, proofBytes);

                            if (!verified.accepted()) {
                                sendResult(netHandler, false, verified.reasonCode(), false);
                                deny(netHandler, verified.reasonCode());
                                CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                                        "Login rejected for " + name + " (" + verified.reasonCode()
                                                + ", client " + verified.clientVersion() + ")");
                                done.complete(null);
                                return;
                            }

                            String sessionBlock = applyStableProfile(netHandler, connection, verified.account(),
                                    verified.clientKey());
                            if (sessionBlock != null) {
                                CobbleAuth.stats().recordFailure(sessionBlock);
                                CobbleAuthApi.fireAuthFailed(new AuthFailed(name, sessionBlock, ip, Instant.now()));
                                sendResult(netHandler, false, sessionBlock, false);
                                deny(netHandler, sessionBlock);
                                done.complete(null);
                                return;
                            }

                            TransportCrypto.SessionKeys keys = verified.transportKeys();
                            boolean useTransport = keys != null;
                            if (useTransport) {
                                pendingTransport.set(keys);
                            }
                            sendResult(netHandler, true, verified.reasonCode(), useTransport);
                            if (useTransport) {
                                Channel channel = ((ConnectionAccessor) (Object) connection).cobbleauth$getChannel();
                                if (channel != null) {
                                    channel.eventLoop().execute(
                                            () -> NettyTransportCipher.installEncoder(channel.pipeline(), keys));
                                }
                            }
                            if (verified.newlyEnrolled()) {
                                CobbleAuthCommands.notifyEnrollment(
                                        mcServer, verified.account(), verified.clientKey(), ip);
                            }
                            CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                                    "Login approved for " + name + " (" + verified.reasonCode()
                                            + ", client " + verified.clientVersion()
                                            + (useTransport ? ", encrypted" : "") + ")");
                            if (!useTransport) {
                                done.complete(null);
                            }
                        });
                    });

            ServerLoginNetworking.registerReceiver(handler, RESULT,
                    (mcServer, netHandler, understood, buf, loginSync, responseSender) -> {
                        TransportCrypto.SessionKeys keys = pendingTransport.getAndSet(null);
                        if (keys != null) {
                            Channel channel = ((ConnectionAccessor) (Object) connection).cobbleauth$getChannel();
                            if (channel != null) {
                                NettyTransportCipher.installDecoder(channel.pipeline(), keys);
                            }
                        }
                        done.complete(null);
                    });

            sender.sendPacket(CHALLENGE, challenge);
            synchronizer.waitFor(done);
        });
        CobbleAuth.LOGGER.log(System.Logger.Level.DEBUG, "Fabric server handshake registered");
    }

    private static String applyStableProfile(
            net.minecraft.server.network.ServerLoginPacketListenerImpl handler,
            Connection connection,
            Accounts.Account account,
            String clientKey) {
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
                            connection.disconnect(kick("session_replaced"));
                        }
                    });
            if (sessionBlock != null) {
                return sessionBlock;
            }

            accessor.setAuthenticatedProfile(effective);
            var server = accessor.getServer();
            if (server != null) {
                NameAndId id = new NameAndId(effective.id(), effective.name());
                var whitelist = server.getPlayerList().getWhiteList();
                if (!whitelist.isWhiteListed(id)) {
                    whitelist.add(new UserWhiteListEntry(id));
                    whitelist.save();
                }
            }
            return null;
        } catch (IOException | RuntimeException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to apply stable profile", e);
            return null;
        }
    }

    private static void sendResult(
            net.minecraft.server.network.ServerLoginPacketListenerImpl handler,
            boolean accepted,
            String reason,
            boolean transportEncryption) {
        byte[] bytes = HandshakeWire.encodeResult(
                new HandshakeWire.AuthResult(accepted, reason, transportEncryption));
        ServerLoginNetworking.getSender(handler).sendPacket(RESULT, new FriendlyByteBuf(Unpooled.wrappedBuffer(bytes)));
    }

    private static String remoteIp(SocketAddress remote) {
        if (remote instanceof InetSocketAddress inet) {
            InetAddress addr = inet.getAddress();
            return addr != null ? addr.getHostAddress() : inet.getHostString();
        }
        return remote == null ? "unknown" : remote.toString();
    }

    private static String normalizeName(String connectionInfo) {
        int index = connectionInfo.lastIndexOf(" (");
        return index == -1 ? connectionInfo : connectionInfo.substring(0, index);
    }

    private static void deny(net.fabricmc.fabric.api.networking.v1.LoginPacketSender sender, String reason) {
        sender.disconnect(kick(reason));
    }

    private static void deny(net.minecraft.server.network.ServerLoginPacketListenerImpl handler, String reason) {
        handler.disconnect(kick(reason));
    }

    private static Component kick(String reason) {
        return Messages.kick(reason);
    }
}
//?}
