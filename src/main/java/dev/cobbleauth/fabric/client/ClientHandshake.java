package dev.cobbleauth.fabric.client;

//? if fabric {
import dev.cobbleauth.client.CobbleAuthDeviceLinkScreen;
import dev.cobbleauth.client.CobbleAuthPinMismatchScreen;
import dev.cobbleauth.client.CobbleAuthVersionMismatchScreen;
import dev.cobbleauth.client.ScreenCompat;
import dev.cobbleauth.common.ClientHandshakeLogic;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.HandshakeWire;
import dev.cobbleauth.common.NettyTransportCipher;
import dev.cobbleauth.common.TransportCrypto;
import dev.cobbleauth.fabric.ServerHandshake;
import dev.cobbleauth.mixin.accessor.ConnectionAccessor;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import java.net.SocketAddress;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.CompletableFuture;
import net.fabricmc.fabric.api.client.networking.v1.ClientLoginNetworking;
import net.fabricmc.fabric.mixin.networking.client.accessor.ClientHandshakePacketListenerImplAccessor;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.network.Connection;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;

/** Fabric client side of the Ed25519 challenge-response login handshake. */
public final class ClientHandshake {
    private static final Map<Connection, TransportCrypto.SessionKeys> PENDING_TRANSPORT =
            Collections.synchronizedMap(new WeakHashMap<>());

    private ClientHandshake() {
    }

    public static void register() {
        ClientLoginNetworking.registerGlobalReceiver(ServerHandshake.CHALLENGE,
                (client, handler, buf, callbacks) -> CompletableFuture.supplyAsync(() -> {
                    Connection connection = ((ClientHandshakePacketListenerImplAccessor) handler).getConnection();
                    ServerData currentServer = client.getCurrentServer();
                    SocketAddress remoteAddr = connection == null ? null : connection.getRemoteAddress();

                    byte[] data = new byte[buf.readableBytes()];
                    buf.readBytes(data);
                    ClientHandshakeLogic.ChallengeOutcome outcome = ClientHandshakeLogic.processChallenge(
                            data, currentServer != null ? currentServer.ip : null, remoteAddr);
                    if (!outcome.ok()) {
                        if (outcome.versionMismatch()) {
                            CobbleAuthVersionMismatchScreen.showOnDisconnect(
                                    client,
                                    connection,
                                    currentServer,
                                    outcome.serverHeader(),
                                    outcome.clientTooOld(),
                                    false);
                        } else if (outcome.pinMismatch()) {
                            CobbleAuthPinMismatchScreen.showOnDisconnect(
                                    client,
                                    connection,
                                    currentServer,
                                    outcome.pinKey(),
                                    outcome.expectedPin(),
                                    outcome.receivedPin());
                        }
                        disconnect(connection, outcome.errorMessage());
                        return null;
                    }
                    if (connection != null && outcome.pendingTransportKeys() != null) {
                        PENDING_TRANSPORT.put(connection, outcome.pendingTransportKeys());
                    }
                    return new FriendlyByteBuf(Unpooled.wrappedBuffer(outcome.proofBytes()));
                }, client));

        ClientLoginNetworking.registerGlobalReceiver(ServerHandshake.RESULT,
                (client, handler, buf, callbacks) -> {
                    Connection connection = ((ClientHandshakePacketListenerImplAccessor) handler).getConnection();
                    try {
                        HandshakeWire.AuthResult result = HandshakeWire.readResult(buf);
                        CobbleAuth.LOGGER.log(result.accepted() ? System.Logger.Level.INFO : System.Logger.Level.WARNING,
                                "Authentication result: " + (result.accepted()
                                        ? "accepted"
                                        : "rejected (" + result.reason() + ")"));
                        if (!result.accepted()
                                && ("upgrade_required".equals(result.reason())
                                        || "client_outdated".equals(result.reason()))) {
                            CobbleAuthVersionMismatchScreen.showOnDisconnect(
                                    client,
                                    connection,
                                    client.getCurrentServer(),
                                    result.header(),
                                    true,
                                    "client_outdated".equals(result.reason()));
                            disconnect(connection, "[CobbleAuth] Client update required");
                            return CompletableFuture.completedFuture(new FriendlyByteBuf(Unpooled.buffer()));
                        }
                        if (!result.accepted()
                                && ("unknown_key".equals(result.reason())
                                        || "link_invalid".equals(result.reason())
                                        || "link_expired".equals(result.reason()))) {
                            CobbleAuthDeviceLinkScreen.showOnDisconnect(
                                    client,
                                    connection,
                                    client.getCurrentServer(),
                                    result.reason());
                            disconnect(connection, "[CobbleAuth] Device link required");
                            return CompletableFuture.completedFuture(new FriendlyByteBuf(Unpooled.buffer()));
                        }
                        TransportCrypto.SessionKeys keys = connection != null ? PENDING_TRANSPORT.remove(connection) : null;
                        if (result.accepted() && result.transportEncryption() && keys != null) {
                            Channel channel = ((ConnectionAccessor) (Object) connection).cobbleauth$getChannel();
                            if (channel != null) {
                                NettyTransportCipher.installDecoder(channel.pipeline(), keys);
                                channel.eventLoop().execute(
                                        () -> NettyTransportCipher.installEncoder(channel.pipeline(), keys));
                            }
                        }
                    } catch (RuntimeException e) {
                        CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Server sent a malformed authentication result");
                    }
                    return CompletableFuture.completedFuture(new FriendlyByteBuf(Unpooled.buffer()));
                });

        CobbleAuth.LOGGER.log(System.Logger.Level.DEBUG, "Fabric client handshake registered");
    }

    private static void disconnect(Connection connection, String message) {
        if (connection != null) {
            connection.disconnect(Component.literal(message));
        }
    }
}
//?}
