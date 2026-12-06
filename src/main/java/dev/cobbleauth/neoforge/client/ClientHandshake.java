package dev.cobbleauth.neoforge.client;

//? if neoforge {
/*import dev.cobbleauth.client.CobbleAuthConfigScreens;
import dev.cobbleauth.client.CobbleAuthPinMismatchScreen;
import dev.cobbleauth.client.ScreenCompat;
import dev.cobbleauth.common.ClientConfig;
import dev.cobbleauth.common.ClientHandshakeLogic;
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.HandshakeWire;
import dev.cobbleauth.common.NettyTransportCipher;
import dev.cobbleauth.common.TransportCrypto;
import dev.cobbleauth.mixin.accessor.ConnectionAccessor;
import dev.cobbleauth.neoforge.LoginPayloads;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import java.net.SocketAddress;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.client.gui.screens.multiplayer.JoinMultiplayerScreen;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.multiplayer.resolver.ServerAddress;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.login.ClientboundCustomQueryPacket;
import net.minecraft.network.protocol.login.ServerboundCustomQueryAnswerPacket;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.ModContainer;
import net.neoforged.fml.event.lifecycle.FMLClientSetupEvent;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.client.event.ClientPlayerNetworkEvent;
import net.neoforged.neoforge.client.gui.IConfigScreenFactory;
import net.neoforged.neoforge.common.NeoForge;

// NeoForge login-phase client side of the Ed25519 challenge-response handshake.
public final class ClientHandshake {
    private static final Map<Connection, TransportCrypto.SessionKeys> PENDING_TRANSPORT =
            Collections.synchronizedMap(new WeakHashMap<>());

    private ClientHandshake() {
    }

    public static void init(IEventBus modEventBus, ModContainer modContainer) {
        modEventBus.addListener(ClientHandshake::onClientSetup);
        if (modContainer != null) {
            modContainer.registerExtensionPoint(
                    IConfigScreenFactory.class,
                    (container, modListScreen) -> CobbleAuthConfigScreens.create(modListScreen));
        }
        NeoForge.EVENT_BUS.addListener((ClientPlayerNetworkEvent.LoggingOut event) -> {
            if (ClientConfig.values().lockKeystoreOnDisconnect() && ClientKeystore.lock()) {
                CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                        "Auto-locked encrypted client keystore on disconnect");
            }
        });
    }

    private static void onClientSetup(FMLClientSetupEvent event) {
        var configDir = FMLPaths.CONFIGDIR.get();
        ClientConfig.init(configDir);
        ClientKeystore.init(configDir);
        CobbleAuth.scheduleClientUpdateCheck();
        CobbleAuth.LOGGER.log(System.Logger.Level.INFO, "NeoForge client adapter initialized");
    }

    public static boolean handleCustomQuery(
            Minecraft minecraft,
            Connection connection,
            ServerData serverData,
            ClientboundCustomQueryPacket packet) {
        if (!(packet.payload() instanceof LoginPayloads.RawQueryPayload raw)) {
            return false;
        }

        if (LoginPayloads.RESULT.equals(raw.id())) {
            try {
                HandshakeWire.AuthResult result = HandshakeWire.readResult(Unpooled.wrappedBuffer(raw.data()));
                CobbleAuth.LOGGER.log(result.accepted() ? System.Logger.Level.INFO : System.Logger.Level.WARNING,
                        "Authentication result: " + (result.accepted()
                                ? "accepted"
                                : "rejected (" + result.reason() + ")"));
                TransportCrypto.SessionKeys keys = connection != null ? PENDING_TRANSPORT.remove(connection) : null;
                if (result.accepted() && result.transportEncryption() && keys != null) {
                    Channel channel = ((ConnectionAccessor) (Object) connection).cobbleauth$getChannel();
                    if (channel != null) {
                        NettyTransportCipher.installDecoder(channel.pipeline(), keys);
                        connection.send(new ServerboundCustomQueryAnswerPacket(
                                packet.transactionId(), new LoginPayloads.RawQueryAnswerPayload(new byte[0])));
                        channel.eventLoop().execute(
                                () -> NettyTransportCipher.installEncoder(channel.pipeline(), keys));
                        return true;
                    }
                }
            } catch (RuntimeException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Server sent a malformed authentication result");
            }
            connection.send(new ServerboundCustomQueryAnswerPacket(
                    packet.transactionId(), new LoginPayloads.RawQueryAnswerPayload(new byte[0])));
            return true;
        }

        if (LoginPayloads.CHALLENGE.equals(raw.id())) {
            minecraft.execute(() -> respondToChallenge(minecraft, connection, serverData, packet.transactionId(), raw.data()));
            return true;
        }

        return false;
    }

    private static void respondToChallenge(
            Minecraft minecraft,
            Connection connection,
            ServerData serverData,
            int transactionId,
            byte[] data) {
        ServerData effectiveData = serverData != null ? serverData : (minecraft != null ? minecraft.getCurrentServer() : null);
        SocketAddress remoteAddr = connection == null ? null : connection.getRemoteAddress();
        ClientHandshakeLogic.ChallengeOutcome outcome = ClientHandshakeLogic.processChallenge(
                data, effectiveData != null ? effectiveData.ip : null, remoteAddr);
        if (!outcome.ok()) {
            connection.disconnect(Component.literal(outcome.errorMessage()));
            if (outcome.pinMismatch() && minecraft != null) {
                Screen fallbackParent = new JoinMultiplayerScreen(new TitleScreen());
                Runnable reconnect = effectiveData == null
                        ? null
                        : () -> ConnectScreen.startConnecting(
                                fallbackParent,
                                minecraft,
                                ServerAddress.parseString(effectiveData.ip),
                                effectiveData,
                                false,
                                null);
                ScreenCompat.setScreen(minecraft, new CobbleAuthPinMismatchScreen(
                        fallbackParent, outcome.pinKey(), outcome.expectedPin(), outcome.receivedPin(), reconnect));
            }
            return;
        }

        if (connection != null && outcome.pendingTransportKeys() != null) {
            PENDING_TRANSPORT.put(connection, outcome.pendingTransportKeys());
        }
        connection.send(new ServerboundCustomQueryAnswerPacket(
                transactionId, new LoginPayloads.RawQueryAnswerPayload(outcome.proofBytes())));
    }
}
*///?}
