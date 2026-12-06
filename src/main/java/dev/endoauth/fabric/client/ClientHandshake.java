package dev.endoauth.fabric.client;

//? if fabric {
import dev.endoauth.client.EndoauthPinMismatchScreen;
import dev.endoauth.common.ClientKeystore;
import dev.endoauth.common.Crypto;
import dev.endoauth.common.Endoauth;
import dev.endoauth.common.InvitePin;
import dev.endoauth.fabric.ServerHandshake;
import io.netty.buffer.Unpooled;
import java.net.SocketAddress;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.concurrent.CompletableFuture;
import net.fabricmc.fabric.api.client.networking.v1.ClientLoginNetworking;
import net.fabricmc.fabric.mixin.networking.client.accessor.ClientHandshakePacketListenerImplAccessor;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.client.gui.screens.multiplayer.JoinMultiplayerScreen;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.multiplayer.resolver.ServerAddress;
import net.minecraft.network.Connection;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;

/** Fabric client side of the Ed25519 challenge-response login handshake. */
public final class ClientHandshake {
    private ClientHandshake() {
    }

    public static void register() {
        ClientLoginNetworking.registerGlobalReceiver(ServerHandshake.CHALLENGE,
                (client, handler, buf, callbacks) -> CompletableFuture.supplyAsync(() -> {
                    Connection connection = ((ClientHandshakePacketListenerImplAccessor) handler).getConnection();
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
                        disconnect(connection, "[Endoauth] Server sent a malformed login challenge");
                        return null;
                    }

                    PublicKey serverKey;
                    try {
                        serverKey = Crypto.decodePublicKey(encodedServerKey);
                    } catch (GeneralSecurityException | IllegalArgumentException e) {
                        Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Server sent an invalid identity key");
                        disconnect(connection, "[Endoauth] Server sent an invalid identity key");
                        return null;
                    }

                    String fingerprint = Crypto.fingerprint(serverKey);
                    ServerData currentServer = client.getCurrentServer();
                    SocketAddress remoteAddr = connection == null ? null : connection.getRemoteAddress();
                    String pinKey = InvitePin.normalizePinKey(
                            currentServer != null ? currentServer.ip : null, remoteAddr, serverId);
                    String legacyKey = InvitePin.legacyHostKey(remoteAddr);

                    if (!ClientKeystore.checkPin(pinKey, legacyKey, fingerprint)) {
                        Endoauth.LOGGER.log(System.Logger.Level.ERROR,
                                "Aborting login: server fingerprint mismatch for " + pinKey);
                        String expected = ClientKeystore.getPin(pinKey, legacyKey);
                        disconnect(connection, "[Endoauth] Server fingerprint mismatch for " + pinKey);
                        showMismatchScreen(client, currentServer, pinKey, expected, fingerprint);
                        return null;
                    }

                    byte[] expectedSig = Crypto.challengeTranscript(serverId, fingerprint, nonce, timestamp);
                    if (!Crypto.verify(serverKey, expectedSig, serverSignature)) {
                        Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Server failed to prove its identity");
                        disconnect(connection, "[Endoauth] Server failed to prove its identity");
                        return null;
                    }

                    if (ClientKeystore.isLocked() || ClientKeystore.privateKey() == null) {
                        Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Client keystore is locked");
                        disconnect(connection, "[Endoauth] Client keystore is locked; unlock before connecting");
                        return null;
                    }

                    String clientKey = ClientKeystore.publicKey();
                    byte[] transcript = Crypto.transcript(serverId, fingerprint, nonce, clientKey, timestamp);
                    byte[] proof;
                    try {
                        proof = Crypto.sign(ClientKeystore.privateKey(), transcript);
                    } catch (GeneralSecurityException e) {
                        Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to sign login proof", e);
                        disconnect(connection, "[Endoauth] Failed to sign login proof");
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

    private static void disconnect(Connection connection, String message) {
        if (connection != null) {
            connection.disconnect(Component.literal(message));
        }
    }

    private static void showMismatchScreen(
            Minecraft client,
            ServerData currentServer,
            String pinKey,
            String expected,
            String received) {
        if (client == null) {
            return;
        }
        client.execute(() -> {
            Screen fallbackParent = new JoinMultiplayerScreen(new TitleScreen());
            Runnable reconnect = currentServer == null
                    ? null
                    : () -> ConnectScreen.startConnecting(
                            fallbackParent,
                            client,
                            ServerAddress.parseString(currentServer.ip),
                            currentServer,
                            false,
                            null);
            client.gui.setScreen(new EndoauthPinMismatchScreen(
                    fallbackParent, pinKey, expected, received, reconnect));
        });
    }
}
//?}
