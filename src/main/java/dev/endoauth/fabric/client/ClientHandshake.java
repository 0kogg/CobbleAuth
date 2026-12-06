package dev.endoauth.fabric.client;

//? if fabric {
import dev.endoauth.common.ClientKeystore;
import dev.endoauth.common.Crypto;
import dev.endoauth.common.Endoauth;
import dev.endoauth.fabric.ServerHandshake;
import io.netty.buffer.Unpooled;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.concurrent.CompletableFuture;
import net.fabricmc.fabric.api.client.networking.v1.ClientLoginNetworking;
import net.fabricmc.fabric.mixin.networking.client.accessor.ClientHandshakePacketListenerImplAccessor;
import net.minecraft.network.FriendlyByteBuf;

/** Fabric client side of the Ed25519 challenge-response login handshake. */
public final class ClientHandshake {
    private ClientHandshake() {
    }

    public static void register() {
        ClientLoginNetworking.registerGlobalReceiver(ServerHandshake.CHALLENGE,
                (client, handler, buf, callbacks) -> CompletableFuture.supplyAsync(() -> {
                    String nonce;
                    String serverId;
                    String encodedServerKey;
                    long timestamp;
                    byte[] serverSignature;
                    try {
                        nonce = buf.readUtf(64);
                        serverId = buf.readUtf(64);
                        encodedServerKey = buf.readUtf(2048);
                        timestamp = buf.readLong();
                        serverSignature = buf.readByteArray();
                    } catch (RuntimeException e) {
                        Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Server sent a malformed login challenge");
                        return null;
                    }

                    PublicKey serverKey;
                    try {
                        serverKey = Crypto.decodePublicKey(encodedServerKey);
                    } catch (GeneralSecurityException | IllegalArgumentException e) {
                        Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Server sent an invalid identity key");
                        return null;
                    }

                    String fingerprint = Crypto.fingerprint(serverKey);
                    String pinKey = remoteHost(handler);
                    if (pinKey == null) {
                        var currentServer = client.getCurrentServer();
                        pinKey = currentServer != null && currentServer.ip != null && !currentServer.ip.isEmpty()
                                ? currentServer.ip
                                : serverId;
                    }
                    if (!ClientKeystore.checkPin(pinKey, fingerprint)) {
                        Endoauth.LOGGER.log(System.Logger.Level.ERROR,
                                "Aborting login: server fingerprint mismatch for " + pinKey);
                        return null;
                    }

                    byte[] expected = Crypto.challengeTranscript(serverId, fingerprint, nonce, timestamp);
                    if (!Crypto.verify(serverKey, expected, serverSignature)) {
                        Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Server failed to prove its identity");
                        return null;
                    }

                    String clientKey = ClientKeystore.publicKey();
                    byte[] transcript = Crypto.transcript(serverId, fingerprint, nonce, clientKey, timestamp);
                    byte[] proof;
                    try {
                        proof = Crypto.sign(ClientKeystore.privateKey(), transcript);
                    } catch (GeneralSecurityException e) {
                        Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to sign login proof", e);
                        return null;
                    }

                    FriendlyByteBuf out = new FriendlyByteBuf(Unpooled.buffer());
                    out.writeUtf(clientKey);
                    out.writeByteArray(proof);
                    out.writeUtf(nonce);
                    out.writeLong(timestamp);
                    out.writeUtf(Endoauth.VERSION);
                    return out;
                }, client));

        ClientLoginNetworking.registerGlobalReceiver(ServerHandshake.RESULT,
                (client, handler, buf, callbacks) -> {
                    boolean accepted = buf.readBoolean();
                    String reason = buf.readUtf(128);
                    Endoauth.LOGGER.log(accepted ? System.Logger.Level.INFO : System.Logger.Level.WARNING,
                            "Authentication result: " + (accepted ? "accepted" : "rejected (" + reason + ")"));
                    return CompletableFuture.completedFuture(new FriendlyByteBuf(Unpooled.buffer()));
                });

        Endoauth.LOGGER.log(System.Logger.Level.DEBUG, "Fabric client handshake registered");
    }

    private static String remoteHost(net.minecraft.client.multiplayer.ClientHandshakePacketListenerImpl handler) {
        var connection = ((ClientHandshakePacketListenerImplAccessor) handler).getConnection();
        SocketAddress remoteAddress = connection == null ? null : connection.getRemoteAddress();
        if (remoteAddress instanceof InetSocketAddress inet) {
            return inet.getAddress() != null ? inet.getAddress().getHostAddress() : inet.getHostString();
        }
        return null;
    }
}
//?}
