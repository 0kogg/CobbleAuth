package dev.endoauth.neoforge;

//? if neoforge {
/*import com.mojang.authlib.GameProfile;
import dev.endoauth.common.Accounts;
import dev.endoauth.common.Crypto;
import dev.endoauth.common.Endoauth;
import dev.endoauth.common.EndoauthCommands;
import dev.endoauth.common.FloodgateLoginState;
import dev.endoauth.common.Messages;
import dev.endoauth.common.Verifier;
import dev.endoauth.mixin.accessor.ServerLoginAccessor;
import io.netty.buffer.Unpooled;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.Collections;
import java.util.Map;
import java.util.UUID;
import java.util.WeakHashMap;
import net.minecraft.network.Connection;
import net.minecraft.network.FriendlyByteBuf;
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
        final String name;
        final String ip;
        final String nonce;
        final long timestamp;

        LoginState(Status status, String name, String ip, String nonce, long timestamp) {
            this.status = status;
            this.name = name;
            this.ip = ip;
            this.nonce = nonce;
            this.timestamp = timestamp;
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
        if (server == null || server.isSingleplayer() || connection == null || connection.isMemoryConnection()) {
            return true;
        }
        if (!connection.isConnected()) {
            return false;
        }

        LoginState existing = STATES.get(handler);
        if (existing != null) {
            return existing.status == Status.COMPLETE;
        }
        if (((FloodgateLoginState) (Object) handler).endoauth$isFloodgateVerified()) {
            STATES.put(handler, new LoginState(Status.COMPLETE, "", "", "", 0L));
            return true;
        }

        String name = normalizeName(handler.getUserName());
        Accounts.Account byName = Endoauth.accounts().byCurrentName(name).orElse(null);
        GameProfile authenticatedProfile = accessor.getAuthenticatedProfile();
        Accounts.Account byUuid = (authenticatedProfile != null && authenticatedProfile.id() != null)
                ? Endoauth.accounts().byProfileUuid(authenticatedProfile.id().toString()).orElse(null)
                : null;

        // Verified premium accounts use vanilla encryption + hasJoined (PremiumLoginMixin).
        // No custom query is sent, so modless premium clients can join.
        if ((byUuid != null && byUuid.mode == Accounts.Mode.PREMIUM)
                || (byName != null && byName.mode == Accounts.Mode.PREMIUM)) {
            STATES.put(handler, new LoginState(Status.COMPLETE, name, "", "", 0L));
            return true;
        }

        String ip = remoteIp(connection.getRemoteAddress());
        if (!Endoauth.limiter().allow(ip)) {
            STATES.put(handler, new LoginState(Status.REJECTED, name, ip, "", 0L));
            Endoauth.stats().recordRateLimited();
            Endoauth.stats().recordFailure("rate_limited");
            handler.disconnect(kick("rate_limited"));
            return false;
        }

        String nonce = Base64.getEncoder().encodeToString(Crypto.randomBytes(24));
        long timestamp = System.currentTimeMillis() / 1000L;
        String encodedServerKey = Crypto.encode(Endoauth.serverPublicKey());
        byte[] signature;
        try {
            signature = Crypto.sign(Endoauth.serverPrivateKey(),
                    Crypto.challengeTranscript(Endoauth.SERVER_ID, Endoauth.serverFingerprint(), nonce, timestamp));
        } catch (GeneralSecurityException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to sign login challenge", e);
            Endoauth.stats().recordFailure("internal_error");
            STATES.put(handler, new LoginState(Status.REJECTED, name, ip, nonce, timestamp));
            handler.disconnect(kick("internal_error"));
            return false;
        }

        byte[] challengeBytes;
        FriendlyByteBuf challengeBuf = new FriendlyByteBuf(Unpooled.buffer());
        try {
            challengeBuf.writeUtf(nonce);
            challengeBuf.writeUtf(Endoauth.SERVER_ID);
            challengeBuf.writeUtf(encodedServerKey);
            challengeBuf.writeLong(timestamp);
            challengeBuf.writeByteArray(signature);
            challengeBytes = new byte[challengeBuf.readableBytes()];
            challengeBuf.readBytes(challengeBytes);
        } finally {
            challengeBuf.release();
        }

        LoginState state = new LoginState(Status.WAITING, name, ip, nonce, timestamp);
        int txId = LoginPayloads.nextTransactionId();
        state.challengeTxId = txId;
        STATES.put(handler, state);
        connection.send(new ClientboundCustomQueryPacket(
                txId, new LoginPayloads.RawQueryPayload(LoginPayloads.CHALLENGE, challengeBytes)));
        return false;
    }

    public static boolean handleCustomQueryAnswer(
            ServerLoginPacketListenerImpl handler,
            ServerboundCustomQueryAnswerPacket packet) {
        LoginState state = STATES.get(handler);
        if (state == null) {
            return false;
        }

        if (state.resultTxId != -1 && packet.transactionId() == state.resultTxId) {
            state.resultTxId = -1;
            return true;
        }

        if (state.challengeTxId == -1 || packet.transactionId() != state.challengeTxId) {
            return false;
        }
        state.challengeTxId = -1;

        if (!(packet.payload() instanceof LoginPayloads.RawQueryAnswerPayload raw)) {
            Endoauth.stats().recordFailure("requires_mod");
            state.status = Status.REJECTED;
            handler.disconnect(kick("requires_mod"));
            return true;
        }

        String clientKey;
        byte[] proof;
        String proofNonce;
        long proofTimestamp;
        String version;
        FriendlyByteBuf buf = new FriendlyByteBuf(Unpooled.wrappedBuffer(raw.data()));
        try {
            clientKey = buf.readUtf(2048);
            proof = buf.readByteArray();
            proofNonce = buf.readUtf(64);
            proofTimestamp = buf.readLong();
            version = buf.isReadable() ? buf.readUtf(64) : "0.0.0";
        } catch (RuntimeException e) {
            Endoauth.limiter().recordFailure(state.ip);
            Endoauth.stats().recordFailure("malformed_proof");
            state.status = Status.REJECTED;
            handler.disconnect(kick("malformed_proof"));
            return true;
        } finally {
            buf.release();
        }

        ServerLoginAccessor accessor = (ServerLoginAccessor) (Object) handler;
        var server = accessor.getServer();
        Connection connection = accessor.getConnection();
        if (server == null) {
            Endoauth.stats().recordFailure("internal_error");
            state.status = Status.REJECTED;
            handler.disconnect(kick("internal_error"));
            return true;
        }

        server.execute(() -> {
            if (connection == null || !connection.isConnected()) {
                return;
            }
            if (!state.nonce.equals(proofNonce) || proofTimestamp != state.timestamp) {
                Endoauth.limiter().recordFailure(state.ip);
                Endoauth.stats().recordFailure("challenge_mismatch");
                sendResult(connection, state, false, "challenge_mismatch");
                state.status = Status.REJECTED;
                handler.disconnect(kick("challenge_mismatch"));
                Endoauth.LOGGER.log(System.Logger.Level.WARNING,
                        "Login rejected for " + state.name + " (challenge_mismatch, client " + version + ")");
                return;
            }

            byte[] transcript = Verifier.transcript(proofNonce, clientKey, proofTimestamp);
            Verifier.Result result = Verifier.verify(state.ip, state.name, clientKey, proof, transcript, proofNonce);

            sendResult(connection, state, result.accepted(), result.reason());

            if (!result.accepted()) {
                state.status = Status.REJECTED;
                handler.disconnect(kick(result.reason()));
            } else {
                applyStableProfile(handler, result.account(), clientKey);
                state.status = Status.COMPLETE;
                if (result.newlyEnrolled()) {
                    EndoauthCommands.notifyEnrollment(server, result.account(), clientKey, state.ip);
                }
            }
            Endoauth.LOGGER.log(System.Logger.Level.INFO,
                    "Login " + (result.accepted() ? "approved" : "rejected") + " for " + state.name
                            + " (" + result.reason() + ", client " + version + ")");
        });
        return true;
    }

    private static void applyStableProfile(
            ServerLoginPacketListenerImpl handler,
            Accounts.Account account,
            String clientKey) {
        if (account == null || account.profileUuid == null || account.profileUuid.isEmpty()) {
            return;
        }
        try {
            UUID stable = UUID.fromString(account.profileUuid);
            ServerLoginAccessor accessor = (ServerLoginAccessor) (Object) handler;
            GameProfile current = accessor.getAuthenticatedProfile();
            if (current == null) {
                return;
            }
            GameProfile effective = (stable.equals(current.id()) && account.name.equals(current.name()))
                    ? current
                    : new GameProfile(stable, account.name, current.properties());
            accessor.setAuthenticatedProfile(effective);
            Endoauth.sessions().record(effective.id(), clientKey);

            var server = accessor.getServer();
            if (server != null) {
                NameAndId id = new NameAndId(effective.id(), effective.name());
                var whitelist = server.getPlayerList().getWhiteList();
                if (!whitelist.isWhiteListed(id)) {
                    whitelist.add(new UserWhiteListEntry(id));
                    whitelist.save();
                }
            }
        } catch (IOException | RuntimeException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to apply stable profile", e);
        }
    }

    private static void sendResult(Connection connection, LoginState state, boolean accepted, String reason) {
        byte[] bytes;
        FriendlyByteBuf buf = new FriendlyByteBuf(Unpooled.buffer());
        try {
            buf.writeBoolean(accepted);
            buf.writeUtf(reason);
            bytes = new byte[buf.readableBytes()];
            buf.readBytes(bytes);
        } finally {
            buf.release();
        }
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
