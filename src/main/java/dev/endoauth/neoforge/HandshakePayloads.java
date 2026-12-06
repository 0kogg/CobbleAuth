package dev.endoauth.neoforge;

//? if neoforge {
/*import dev.endoauth.common.Endoauth;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

// Custom configuration payloads for the NeoForge Ed25519 login handshake.
public final class HandshakePayloads {
    private HandshakePayloads() {
    }

    public record ChallengePayload(
            String nonce,
            String serverId,
            String serverKey,
            long timestamp,
            byte[] signature) implements CustomPacketPayload {
        public static final Type<ChallengePayload> TYPE =
                new Type<>(Identifier.fromNamespaceAndPath(Endoauth.NAMESPACE, "challenge"));

        public static final StreamCodec<FriendlyByteBuf, ChallengePayload> STREAM_CODEC = StreamCodec.of(
                (buf, payload) -> {
                    buf.writeUtf(payload.nonce());
                    buf.writeUtf(payload.serverId());
                    buf.writeUtf(payload.serverKey());
                    buf.writeLong(payload.timestamp());
                    buf.writeByteArray(payload.signature());
                },
                buf -> new ChallengePayload(
                        buf.readUtf(64),
                        buf.readUtf(64),
                        buf.readUtf(2048),
                        buf.readLong(),
                        buf.readByteArray()));

        @Override
        public Type<ChallengePayload> type() {
            return TYPE;
        }
    }

    public record ProofPayload(
            String clientKey,
            byte[] proof,
            String nonce,
            long timestamp,
            String version) implements CustomPacketPayload {
        public static final Type<ProofPayload> TYPE =
                new Type<>(Identifier.fromNamespaceAndPath(Endoauth.NAMESPACE, "proof"));

        public static final StreamCodec<FriendlyByteBuf, ProofPayload> STREAM_CODEC = StreamCodec.of(
                (buf, payload) -> {
                    buf.writeUtf(payload.clientKey());
                    buf.writeByteArray(payload.proof());
                    buf.writeUtf(payload.nonce());
                    buf.writeLong(payload.timestamp());
                    buf.writeUtf(payload.version());
                },
                buf -> new ProofPayload(
                        buf.readUtf(2048),
                        buf.readByteArray(),
                        buf.readUtf(64),
                        buf.readLong(),
                        buf.isReadable() ? buf.readUtf(64) : "0.0.0"));

        @Override
        public Type<ProofPayload> type() {
            return TYPE;
        }
    }

    public record ResultPayload(boolean accepted, String reason) implements CustomPacketPayload {
        public static final Type<ResultPayload> TYPE =
                new Type<>(Identifier.fromNamespaceAndPath(Endoauth.NAMESPACE, "result"));

        public static final StreamCodec<FriendlyByteBuf, ResultPayload> STREAM_CODEC = StreamCodec.of(
                (buf, payload) -> {
                    buf.writeBoolean(payload.accepted());
                    buf.writeUtf(payload.reason());
                },
                buf -> new ResultPayload(buf.readBoolean(), buf.readUtf(128)));

        @Override
        public Type<ResultPayload> type() {
            return TYPE;
        }
    }
}
*///?}
