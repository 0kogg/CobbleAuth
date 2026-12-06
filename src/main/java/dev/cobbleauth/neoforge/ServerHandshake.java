package dev.cobbleauth.neoforge;

//? if neoforge {
/*import com.mojang.authlib.GameProfile;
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
import io.netty.channel.Channel;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Collections;
import java.util.Map;
import java.util.UUID;
import java.util.WeakHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.login.ClientboundCustomQueryPacket;
import net.minecraft.network.protocol.login.ServerboundCustomQueryAnswerPacket;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import net.minecraft.server.players.NameAndId;
import net.minecraft.server.players.UserWhiteListEntry;

// NeoForge login-phase server side of the Ed25519 challenge-response handshake.
public final class ServerHandshake {
    private enum Status { WAITING, COMPLETE, REJECTED }

    private static final class LoginState {
        volatile Status status;
        volatile int challengeTxId = -1;
        volatile int resultTxId = -1;
        volatile TransportCrypto.SessionKeys pendingTransportKeys;
        volatile ScheduledFuture<?> timeoutFuture;
        final String name;
        final String ip;
        final ServerHandshakeLogic.IssuedChallenge issued;

        LoginState(Status status, String name, String ip, ServerHandshakeLogic.IssuedChallenge issued) {
            this.status = status;
            this.name = name;
            this.ip = ip;
            this.issued = issued;
        }
    }

    private static final Map<ServerLoginPacketListenerImpl, LoginState> STATES =
            Collections.synchronizedMap(new WeakHashMap<>());

    private ServerHandshake() {
    }

    public static boolean readyToVerify(ServerLoginPacketListenerImpl handler) {
        ServerLoginAccessor accessor = (ServerLoginAccessor) (Object) handler;
        var server = accessor.getServer();
        Connection connection = accessor.getConnection();
        if (server == null
                || connection == null
                || connection.isMemoryConnection()
                || (server.isSingleplayer() && !CobbleAuth.lanAuthEnabled())) {
            return true;
        }
        if (!connection.isConnected()) {
            return false;
        }

        LoginState existing = STATES.get(handler);
        if (existing != null) {
            return existing.status == Status.COMPLETE;
        }
        if (((FloodgateLoginState) (Object) handler).cobbleauth$isFloodgateVerified()) {
            STATES.put(handler, new LoginState(Status.COMPLETE, "", "", null));
            return true;
        }

        String name = normalizeName(handler.getUserName());
        Accounts.Account byName = CobbleAuth.accounts().byCurrentName(name).orElse(null);
        GameProfile authenticatedProfile = accessor.getAuthenticatedProfile();
        Accounts.Account byUuid = (authenticatedProfile != null && authenticatedProfile.id() != null)
                ? CobbleAuth.accounts().byProfileUuid(authenticatedProfile.id().toString()).orElse(null)
                : null;

        if ((byUuid != null && byUuid.mode == Accounts.Mode.PREMIUM)
                || (byName != null && byName.mode == Accounts.Mode.PREMIUM)) {
            STATES.put(handler, new LoginState(Status.COMPLETE, name, "", null));
            return true;
        }

        String ip = remoteIp(connection.getRemoteAddress());
        if (!CobbleAuth.limiter().allow(ip)) {
            STATES.put(handler, new LoginState(Status.REJECTED, name, ip, null));
            CobbleAuth.stats().recordRateLimited();
            CobbleAuth.stats().recordFailure("rate_limited");
            CobbleAuthApi.fireAuthFailed(new AuthFailed(name, "rate_limited", ip, Instant.now()));
            handler.disconnect(kick("rate_limited"));
            return false;
        }

        ServerHandshakeLogic.IssuedChallenge issued;
        try {
            issued = ServerHandshakeLogic.issueChallenge();
        } catch (GeneralSecurityException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to sign login challenge", e);
            CobbleAuth.stats().recordFailure("internal_error");
            STATES.put(handler, new LoginState(Status.REJECTED, name, ip, null));
            handler.disconnect(kick("internal_error"));
            return false;
        }

        LoginState state = new LoginState(Status.WAITING, name, ip, issued);
        int txId = LoginPayloads.nextTransactionId();
        state.challengeTxId = txId;
        state.timeoutFuture = CobbleAuth.scheduler().schedule(() -> {
            if (state.status == Status.WAITING) {
                state.status = Status.REJECTED;
                CobbleAuth.stats().recordFailure("login_timeout");
                CobbleAuthApi.fireAuthFailed(new AuthFailed(name, "login_timeout", ip, Instant.now()));
                server.execute(() -> {
                    if (connection.isConnected()) {
                        handler.disconnect(kick("login_timeout"));
                    }
                });
            }
        }, CobbleAuth.loginTimeoutSeconds(), TimeUnit.SECONDS);

        STATES.put(handler, state);
        connection.send(new ClientboundCustomQueryPacket(
                txId, new LoginPayloads.RawQueryPayload(LoginPayloads.CHALLENGE, issued.encodedBytes())));
        return false;
    }

    public static boolean handleCustomQueryAnswer(
            ServerLoginPacketListenerImpl handler,
            ServerboundCustomQueryAnswerPacket packet) {
        LoginState state = STATES.get(handler);
        if (state == null) {
            return false;
        }

        ServerLoginAccessor accessor = (ServerLoginAccessor) (Object) handler;
        Connection connection = accessor.getConnection();

        if (state.resultTxId != -1 && packet.transactionId() == state.resultTxId) {
            state.resultTxId = -1;
            if (state.timeoutFuture != null) {
                state.timeoutFuture.cancel(false);
            }
            if (state.pendingTransportKeys != null && connection != null) {
                Channel channel = ((ConnectionAccessor) (Object) connection).cobbleauth$getChannel();
                if (channel != null) {
                    NettyTransportCipher.installDecoder(channel.pipeline(), state.pendingTransportKeys);
                }
                state.pendingTransportKeys = null;
            }
            if (state.status == Status.WAITING) {
                state.status = Status.COMPLETE;
            }
            return true;
        }

        if (state.challengeTxId == -1 || packet.transactionId() != state.challengeTxId) {
            return false;
        }
        state.challengeTxId = -1;

        if (!(packet.payload() instanceof LoginPayloads.RawQueryAnswerPayload raw)) {
            if (state.timeoutFuture != null) {
                state.timeoutFuture.cancel(false);
            }
            CobbleAuth.stats().recordFailure("requires_mod");
            CobbleAuthApi.fireAuthFailed(new AuthFailed(state.name, "requires_mod", state.ip, Instant.now()));
            state.status = Status.REJECTED;
            handler.disconnect(kick("requires_mod"));
            return true;
        }

        var server = accessor.getServer();
        if (server == null) {
            if (state.timeoutFuture != null) {
                state.timeoutFuture.cancel(false);
            }
            CobbleAuth.stats().recordFailure("internal_error");
            state.status = Status.REJECTED;
            handler.disconnect(kick("internal_error"));
            return true;
        }

        byte[] proofData = raw.data();
        server.execute(() -> {
            if (connection == null || !connection.isConnected()) {
                return;
            }
            ServerHandshakeLogic.VerifiedProof verified =
                    ServerHandshakeLogic.verifyProof(state.issued, state.ip, state.name, proofData);

            if (!verified.accepted()) {
                if (state.timeoutFuture != null) {
                    state.timeoutFuture.cancel(false);
                }
                sendResult(connection, state, false, verified.reasonCode(), false);
                state.status = Status.REJECTED;
                handler.disconnect(kick(verified.reasonCode()));
                CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                        "Login rejected for " + state.name + " (" + verified.reasonCode()
                                + ", client " + verified.clientVersion() + ")");
                return;
            }

            String sessionBlock = applyStableProfile(handler, connection, verified.account(), verified.clientKey());
            if (sessionBlock != null) {
                if (state.timeoutFuture != null) {
                    state.timeoutFuture.cancel(false);
                }
                CobbleAuth.stats().recordFailure(sessionBlock);
                CobbleAuthApi.fireAuthFailed(new AuthFailed(state.name, sessionBlock, state.ip, Instant.now()));
                sendResult(connection, state, false, sessionBlock, false);
                state.status = Status.REJECTED;
                handler.disconnect(kick(sessionBlock));
                return;
            }

            TransportCrypto.SessionKeys keys = verified.transportKeys();
            boolean useTransport = keys != null;
            state.pendingTransportKeys = keys;
            sendResult(connection, state, true, verified.reasonCode(), useTransport);
            if (useTransport) {
                Channel channel = ((ConnectionAccessor) (Object) connection).cobbleauth$getChannel();
                if (channel != null) {
                    channel.eventLoop().execute(
                            () -> NettyTransportCipher.installEncoder(channel.pipeline(), keys));
                }
            } else {
                if (state.timeoutFuture != null) {
                    state.timeoutFuture.cancel(false);
                }
                state.status = Status.COMPLETE;
            }
            if (verified.newlyEnrolled()) {
                CobbleAuthCommands.notifyEnrollment(server, verified.account(), verified.clientKey(), state.ip);
            }
            CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                    "Login approved for " + state.name + " (" + verified.reasonCode()
                            + ", client " + verified.clientVersion()
                            + (useTransport ? ", encrypted" : "") + ")");
        });
        return true;
    }

    private static String applyStableProfile(
            ServerLoginPacketListenerImpl handler,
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
            Connection connection,
            LoginState state,
            boolean accepted,
            String reason,
            boolean transportEncryption) {
        byte[] bytes = HandshakeWire.encodeResult(
                new HandshakeWire.AuthResult(accepted, reason, transportEncryption));
        int txId = LoginPayloads.nextTransactionId();
        state.resultTxId = txId;
        connection.send(new ClientboundCustomQueryPacket(
                txId, new LoginPayloads.RawQueryPayload(LoginPayloads.RESULT, bytes)));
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

    private static Component kick(String reason) {
        return Messages.kick(reason);
    }
}
*///?}
