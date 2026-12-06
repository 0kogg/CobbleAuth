package dev.endoauth.neoforge;

//? if neoforge {
/*import dev.endoauth.common.Accounts;
import dev.endoauth.common.Crypto;
import dev.endoauth.common.Endoauth;
import dev.endoauth.common.Verifier;
import dev.endoauth.neoforge.HandshakePayloads.ChallengePayload;
import dev.endoauth.neoforge.HandshakePayloads.ProofPayload;
import dev.endoauth.neoforge.HandshakePayloads.ResultPayload;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.Collections;
import java.util.Locale;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.function.Consumer;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.network.protocol.configuration.ServerConfigurationPacketListener;
import net.minecraft.resources.Identifier;
import net.minecraft.server.network.ConfigurationTask;
import net.minecraft.server.network.ServerCommonPacketListenerImpl;
import net.neoforged.neoforge.network.configuration.ICustomConfigurationTask;
import net.neoforged.neoforge.network.event.RegisterConfigurationTasksEvent;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlersEvent;
import net.neoforged.neoforge.network.handling.IPayloadContext;
import net.neoforged.neoforge.network.registration.PayloadRegistrar;

// NeoForge server side of the Ed25519 challenge-response configuration handshake.
public final class ServerHandshake {
    public static final ConfigurationTask.Type TASK_TYPE =
            new ConfigurationTask.Type(Identifier.fromNamespaceAndPath(Endoauth.NAMESPACE, "auth"));

    private static final Map<Connection, PendingChallenge> PENDING =
            Collections.synchronizedMap(new WeakHashMap<>());

    private record PendingChallenge(String name, String ip, String nonce, long timestamp) {
    }

    private ServerHandshake() {
    }

    public static void registerPayloads(RegisterPayloadHandlersEvent event) {
        // Optional at the NeoForge negotiation layer so vanilla/unmodded clients reach
        // our configuration task and receive the explicit Endoauth kick reason.
        PayloadRegistrar registrar = event.registrar("1").optional();
        registrar.configurationToClient(ChallengePayload.TYPE, ChallengePayload.STREAM_CODEC);
        registrar.configurationToClient(ResultPayload.TYPE, ResultPayload.STREAM_CODEC);
        registrar.configurationToServer(ProofPayload.TYPE, ProofPayload.STREAM_CODEC, ServerHandshake::handleProof);
    }

    public static void registerConfigurationTasks(RegisterConfigurationTasksEvent event) {
        event.register(new AuthConfigurationTask(event.getListener()));
    }

    private record AuthConfigurationTask(ServerConfigurationPacketListener listener)
            implements ICustomConfigurationTask {
        @Override
        public Type type() {
            return TASK_TYPE;
        }

        @Override
        public void run(Consumer<CustomPacketPayload> sender) {
            if (!listener.hasChannel(ChallengePayload.TYPE)
                    || !listener.hasChannel(ProofPayload.TYPE)
                    || !listener.hasChannel(ResultPayload.TYPE)) {
                listener.disconnect(kick("requires_mod"));
                return;
            }

            if (!(listener instanceof ServerCommonPacketListenerImpl impl)) {
                listener.disconnect(kick("internal_error"));
                return;
            }

            String name = normalizeName(impl.getOwner().name());
            Accounts.Account account = Endoauth.accounts().byName(name).orElse(null);

            // Premium entries use vanilla's own encryption + hasJoined (PremiumLoginMixin).
            // No custom payload is required, so modless premium clients can join.
            if (account != null && account.mode == Accounts.Mode.PREMIUM) {
                return;
            }

            String ip = remoteIp(listener.getConnection().getRemoteAddress());
            if (!Endoauth.limiter().allow(ip)) {
                listener.disconnect(kick("rate_limited"));
                return;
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
                listener.disconnect(kick("internal_error"));
                return;
            }

            PENDING.put(listener.getConnection(), new PendingChallenge(name, ip, nonce, timestamp));
            sender.accept(new ChallengePayload(nonce, Endoauth.SERVER_ID, encodedServerKey, timestamp, signature));
        }
    }

    private static void handleProof(ProofPayload payload, IPayloadContext context) {
        PendingChallenge pending = PENDING.remove(context.connection());
        if (pending == null) {
            context.disconnect(kick("unexpected_proof"));
            return;
        }

        if (!pending.nonce().equals(payload.nonce()) || payload.timestamp() != pending.timestamp()) {
            Endoauth.limiter().recordFailure(pending.ip());
            context.reply(new ResultPayload(false, "challenge_mismatch"));
            context.disconnect(kick("challenge_mismatch"));
            Endoauth.LOGGER.log(System.Logger.Level.WARNING,
                    "Login rejected for " + pending.name()
                            + " (challenge_mismatch, client " + payload.version() + ")");
            return;
        }

        byte[] transcript = Verifier.transcript(payload.nonce(), payload.clientKey(), payload.timestamp());
        Verifier.Result result = Verifier.verify(
                pending.ip(), pending.name(), payload.clientKey(), payload.proof(), transcript, payload.nonce());

        context.reply(new ResultPayload(result.accepted(), result.reason()));

        if (!result.accepted()) {
            context.disconnect(kick(result.reason()));
        }

        Endoauth.LOGGER.log(System.Logger.Level.INFO,
                "Login " + (result.accepted() ? "approved" : "rejected") + " for " + pending.name()
                        + " (" + result.reason() + ", client " + payload.version() + ")");

        if (result.accepted()) {
            context.finishCurrentTask(TASK_TYPE);
        }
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
        return Component.literal("[Endoauth] Authentication failed: " + reason.toLowerCase(Locale.ROOT));
    }
}
*///?}
