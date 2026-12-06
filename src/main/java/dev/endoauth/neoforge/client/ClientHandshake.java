package dev.endoauth.neoforge.client;

//? if neoforge {
/*import dev.endoauth.client.EndoauthPinMismatchScreen;
import dev.endoauth.common.ClientKeystore;
import dev.endoauth.common.Crypto;
import dev.endoauth.common.Endoauth;
import dev.endoauth.common.InvitePin;
import dev.endoauth.neoforge.LoginPayloads;
import io.netty.buffer.Unpooled;
import java.net.SocketAddress;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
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
import net.minecraft.network.protocol.login.ClientboundCustomQueryPacket;
import net.minecraft.network.protocol.login.ServerboundCustomQueryAnswerPacket;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.event.lifecycle.FMLClientSetupEvent;
import net.neoforged.fml.loading.FMLPaths;

// NeoForge login-phase client side of the Ed25519 challenge-response handshake.
public final class ClientHandshake {
    private ClientHandshake() {
    }

    public static void init(IEventBus modEventBus) {
        modEventBus.addListener(ClientHandshake::onClientSetup);
    }

    private static void onClientSetup(FMLClientSetupEvent event) {
        ClientKeystore.init(FMLPaths.CONFIGDIR.get());
        Endoauth.LOGGER.log(System.Logger.Level.INFO, "NeoForge client adapter initialized");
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
            FriendlyByteBuf buf = new FriendlyByteBuf(Unpooled.wrappedBuffer(raw.data()));
            try {
                boolean accepted = buf.readBoolean();
                String reason = buf.readUtf(128);
                Endoauth.LOGGER.log(accepted ? System.Logger.Level.INFO : System.Logger.Level.WARNING,
                        "Authentication result: " + (accepted ? "accepted" : "rejected (" + reason + ")"));
            } catch (RuntimeException e) {
                Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Server sent a malformed authentication result");
            } finally {
                buf.release();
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
        String nonce;
        String serverId;
        String encodedServerKey;
        long timestamp;
        byte[] serverSignature;
        FriendlyByteBuf buf = new FriendlyByteBuf(Unpooled.wrappedBuffer(data));
        try {
            nonce = buf.readUtf(64);
            serverId = buf.readUtf(64);
            encodedServerKey = buf.readUtf(2048);
            timestamp = buf.readLong();
            serverSignature = buf.readByteArray();
        } catch (RuntimeException e) {
            Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Server sent a malformed login challenge");
            connection.disconnect(Component.literal("[Endoauth] Server sent a malformed login challenge"));
            return;
        } finally {
            buf.release();
        }

        PublicKey serverKey;
        try {
            serverKey = Crypto.decodePublicKey(encodedServerKey);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Server sent an invalid identity key");
            connection.disconnect(Component.literal("[Endoauth] Server sent an invalid identity key"));
            return;
        }

        String fingerprint = Crypto.fingerprint(serverKey);
        ServerData effectiveData = serverData != null ? serverData : (minecraft != null ? minecraft.getCurrentServer() : null);
        SocketAddress remoteAddr = connection == null ? null : connection.getRemoteAddress();
        String pinKey = InvitePin.normalizePinKey(
                effectiveData != null ? effectiveData.ip : null, remoteAddr, serverId);
        String legacyKey = InvitePin.legacyHostKey(remoteAddr);

        if (!ClientKeystore.checkPin(pinKey, legacyKey, fingerprint)) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR,
                    "Aborting login: server fingerprint mismatch for " + pinKey);
            String expected = ClientKeystore.getPin(pinKey, legacyKey);
            connection.disconnect(Component.literal("[Endoauth] Server fingerprint mismatch for " + pinKey));
            if (minecraft != null) {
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
                minecraft.gui.setScreen(new EndoauthPinMismatchScreen(
                        fallbackParent, pinKey, expected, fingerprint, reconnect));
            }
            return;
        }

        byte[] expectedSig = Crypto.challengeTranscript(serverId, fingerprint, nonce, timestamp);
        if (!Crypto.verify(serverKey, expectedSig, serverSignature)) {
            Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Server failed to prove its identity");
            connection.disconnect(Component.literal("[Endoauth] Server failed to prove its identity"));
            return;
        }

        if (ClientKeystore.isLocked() || ClientKeystore.privateKey() == null) {
            Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Client keystore is locked");
            connection.disconnect(Component.literal("[Endoauth] Client keystore is locked; unlock before connecting"));
            return;
        }

        String clientKey = ClientKeystore.publicKey();
        byte[] transcript = Crypto.transcript(serverId, fingerprint, nonce, clientKey, timestamp);
        byte[] proof;
        try {
            proof = Crypto.sign(ClientKeystore.privateKey(), transcript);
        } catch (GeneralSecurityException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to sign login proof", e);
            connection.disconnect(Component.literal("[Endoauth] Failed to sign login proof"));
            return;
        }

        byte[] proofBytes;
        FriendlyByteBuf out = new FriendlyByteBuf(Unpooled.buffer());
        try {
            out.writeUtf(clientKey);
            out.writeByteArray(proof);
            out.writeUtf(nonce);
            out.writeLong(timestamp);
            out.writeUtf(Endoauth.VERSION);
            proofBytes = new byte[out.readableBytes()];
            out.readBytes(proofBytes);
        } finally {
            out.release();
        }

        connection.send(new ServerboundCustomQueryAnswerPacket(
                transactionId, new LoginPayloads.RawQueryAnswerPayload(proofBytes)));
    }
}
*///?}
