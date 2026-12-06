package dev.endoauth.neoforge.client;

//? if neoforge {
/*import dev.endoauth.common.Crypto;
import dev.endoauth.common.Endoauth;
import dev.endoauth.neoforge.HandshakePayloads.ChallengePayload;
import dev.endoauth.neoforge.HandshakePayloads.ProofPayload;
import dev.endoauth.neoforge.HandshakePayloads.ResultPayload;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import net.minecraft.client.Minecraft;
import net.minecraft.network.chat.Component;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.event.lifecycle.FMLClientSetupEvent;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.client.network.event.RegisterClientPayloadHandlersEvent;
import net.neoforged.neoforge.network.handling.IPayloadContext;

// NeoForge client side of the Ed25519 challenge-response configuration handshake.
public final class ClientHandshake {
    private ClientHandshake() {
    }

    public static void init(IEventBus modEventBus) {
        modEventBus.addListener(ClientHandshake::onClientSetup);
        modEventBus.addListener(ClientHandshake::registerHandlers);
    }

    private static void onClientSetup(FMLClientSetupEvent event) {
        ClientKeystore.init(FMLPaths.CONFIGDIR.get());
        Endoauth.LOGGER.log(System.Logger.Level.INFO, "NeoForge client adapter initialized");
    }

    private static void registerHandlers(RegisterClientPayloadHandlersEvent event) {
        event.register(ChallengePayload.TYPE, ClientHandshake::handleChallenge);
        event.register(ResultPayload.TYPE, ClientHandshake::handleResult);
        Endoauth.LOGGER.log(System.Logger.Level.DEBUG, "NeoForge client handshake registered");
    }

    private static void handleChallenge(ChallengePayload payload, IPayloadContext context) {
        PublicKey serverKey;
        try {
            serverKey = Crypto.decodePublicKey(payload.serverKey());
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Server sent an invalid identity key");
            context.disconnect(Component.literal("[Endoauth] Server sent an invalid identity key"));
            return;
        }

        String fingerprint = Crypto.fingerprint(serverKey);
        var currentServer = Minecraft.getInstance().getCurrentServer();
        String pinKey = currentServer != null && currentServer.ip != null && !currentServer.ip.isEmpty()
                ? currentServer.ip
                : payload.serverId();
        if (!ClientKeystore.checkPin(pinKey, fingerprint)) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR,
                    "Aborting login: server fingerprint mismatch for " + pinKey);
            context.disconnect(Component.literal("[Endoauth] Server fingerprint mismatch for " + pinKey));
            return;
        }

        byte[] expected = Crypto.challengeTranscript(
                payload.serverId(), fingerprint, payload.nonce(), payload.timestamp());
        if (!Crypto.verify(serverKey, expected, payload.signature())) {
            Endoauth.LOGGER.log(System.Logger.Level.WARNING, "Server failed to prove its identity");
            context.disconnect(Component.literal("[Endoauth] Server failed to prove its identity"));
            return;
        }

        String clientKey = ClientKeystore.publicKey();
        byte[] transcript = Crypto.transcript(
                payload.serverId(), fingerprint, payload.nonce(), clientKey, payload.timestamp());
        byte[] proof;
        try {
            proof = Crypto.sign(ClientKeystore.privateKey(), transcript);
        } catch (GeneralSecurityException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to sign login proof", e);
            context.disconnect(Component.literal("[Endoauth] Failed to sign login proof"));
            return;
        }

        context.reply(new ProofPayload(clientKey, proof, payload.nonce(), payload.timestamp(), Endoauth.VERSION));
    }

    private static void handleResult(ResultPayload payload, IPayloadContext context) {
        Endoauth.LOGGER.log(payload.accepted() ? System.Logger.Level.INFO : System.Logger.Level.WARNING,
                "Authentication result: " + (payload.accepted() ? "accepted" : "rejected (" + payload.reason() + ")"));
    }
}
*///?}
