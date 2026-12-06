package dev.cobbleauth.common;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Signed proxy-forwarding envelope ({@code cobbleauth-proxy-v1}) for backend Fabric/NeoForge servers
 * receiving edge-authenticated identities from a companion Velocity or BungeeCord proxy.
 */
public final class ProxyForwarding {
    private static final String DOMAIN = "cobbleauth-proxy-v1";
    private static final int MAX_NAME_CHARS = 64;
    private static final int MAX_UUID_CHARS = 64;
    private static final int MAX_IP_CHARS = 128;
    private static final int MAX_NONCE_CHARS = 128;
    private static final int MAX_SIG_BYTES = 512;

    public record Envelope(
            String playerName,
            Accounts.Mode mode,
            String profileUuid,
            String internalId,
            String clientIp,
            String xuid,
            long timestampSeconds,
            String nonce,
            byte[] signature) {
    }

    public record VerifyResult(boolean accepted, String reason, Envelope envelope) {
        static VerifyResult ok(Envelope envelope) {
            return new VerifyResult(true, "ok", envelope);
        }

        static VerifyResult denied(String reason) {
            return new VerifyResult(false, reason, null);
        }
    }

    private ProxyForwarding() {
    }

    public static byte[] transcript(
            String playerName,
            Accounts.Mode mode,
            String profileUuid,
            String internalId,
            String clientIp,
            String xuid,
            long timestampSeconds,
            String nonce) {
        String joined = String.join("|",
                DOMAIN,
                nonNull(playerName),
                mode == null ? "" : mode.name(),
                nonNull(profileUuid),
                nonNull(internalId),
                nonNull(clientIp),
                nonNull(xuid),
                Long.toString(timestampSeconds),
                nonNull(nonce));
        return joined.getBytes(StandardCharsets.UTF_8);
    }

    public static Envelope signEnvelope(
            PrivateKey proxyPrivateKey,
            String playerName,
            Accounts.Mode mode,
            String profileUuid,
            String internalId,
            String clientIp,
            String xuid,
            long timestampSeconds,
            String nonce) throws GeneralSecurityException {
        byte[] bytes = transcript(playerName, mode, profileUuid, internalId, clientIp, xuid, timestampSeconds, nonce);
        byte[] sig = Crypto.sign(proxyPrivateKey, bytes);
        return new Envelope(
                nonNull(playerName),
                mode == null ? Accounts.Mode.KEY : mode,
                nonNull(profileUuid),
                nonNull(internalId),
                nonNull(clientIp),
                nonNull(xuid),
                timestampSeconds,
                nonNull(nonce),
                sig);
    }

    public static byte[] encodeEnvelope(Envelope env) {
        ByteBuf buf = Unpooled.buffer();
        try {
            writeUtf(buf, env.playerName(), MAX_NAME_CHARS);
            writeUtf(buf, env.mode().name(), 32);
            writeUtf(buf, env.profileUuid(), MAX_UUID_CHARS);
            writeUtf(buf, env.internalId(), MAX_UUID_CHARS);
            writeUtf(buf, env.clientIp(), MAX_IP_CHARS);
            writeUtf(buf, env.xuid(), MAX_UUID_CHARS);
            buf.writeLong(env.timestampSeconds());
            writeUtf(buf, env.nonce(), MAX_NONCE_CHARS);
            writeBytes(buf, env.signature(), MAX_SIG_BYTES);
            byte[] out = new byte[buf.readableBytes()];
            buf.readBytes(out);
            return out;
        } finally {
            buf.release();
        }
    }

    public static Envelope decodeEnvelope(byte[] raw) {
        if (raw == null || raw.length == 0) {
            throw new IllegalArgumentException("Empty forwarding envelope");
        }
        ByteBuf buf = Unpooled.wrappedBuffer(raw);
        try {
            String playerName = readUtf(buf, MAX_NAME_CHARS);
            Accounts.Mode mode = Accounts.Mode.valueOf(readUtf(buf, 32));
            String profileUuid = readUtf(buf, MAX_UUID_CHARS);
            String internalId = readUtf(buf, MAX_UUID_CHARS);
            String clientIp = readUtf(buf, MAX_IP_CHARS);
            String xuid = readUtf(buf, MAX_UUID_CHARS);
            long ts = buf.readLong();
            String nonce = readUtf(buf, MAX_NONCE_CHARS);
            byte[] sig = readBytes(buf, MAX_SIG_BYTES);
            return new Envelope(playerName, mode, profileUuid, internalId, clientIp, xuid, ts, nonce, sig);
        } finally {
            buf.release();
        }
    }

    public static VerifyResult verifyEnvelope(
            byte[] rawEnvelope,
            PublicKey trustedProxyKey,
            int maxSkewSeconds,
            ReplayCache replays,
            long nowEpochSeconds) {
        if (trustedProxyKey == null) {
            return VerifyResult.denied("proxy_key_missing");
        }
        Envelope env;
        try {
            env = decodeEnvelope(rawEnvelope);
        } catch (RuntimeException e) {
            return VerifyResult.denied("malformed_proxy_envelope");
        }
        if (env.playerName().isEmpty() || env.nonce().isEmpty()) {
            return VerifyResult.denied("malformed_proxy_envelope");
        }
        long skew = Math.abs(nowEpochSeconds - env.timestampSeconds());
        if (skew > Math.max(1, maxSkewSeconds)) {
            return VerifyResult.denied("proxy_timestamp_skew");
        }
        byte[] data = transcript(
                env.playerName(), env.mode(), env.profileUuid(), env.internalId(),
                env.clientIp(), env.xuid(), env.timestampSeconds(), env.nonce());
        if (!Crypto.verify(trustedProxyKey, data, env.signature())) {
            return VerifyResult.denied("bad_proxy_signature");
        }
        if (replays != null && !replays.consume("proxy:" + env.nonce())) {
            return VerifyResult.denied("proxy_replay");
        }
        return VerifyResult.ok(env);
    }

    private static String nonNull(String value) {
        return value == null ? "" : value;
    }

    private static void writeUtf(ByteBuf out, String value, int maxChars) {
        String s = nonNull(value);
        byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > maxChars * 4) {
            throw new IllegalArgumentException("String exceeds protocol bound");
        }
        writeVarInt(out, bytes.length);
        out.writeBytes(bytes);
    }

    private static String readUtf(ByteBuf in, int maxChars) {
        int len = readVarInt(in);
        int maxBytes = maxChars * 4;
        if (len < 0 || len > maxBytes || len > in.readableBytes()) {
            throw new IllegalArgumentException("Invalid UTF-8 field length");
        }
        byte[] bytes = new byte[len];
        in.readBytes(bytes);
        String s = new String(bytes, StandardCharsets.UTF_8);
        if (s.length() > maxChars) {
            throw new IllegalArgumentException("String exceeds max chars");
        }
        return s;
    }

    private static void writeBytes(ByteBuf out, byte[] value, int maxBytes) {
        byte[] bytes = value == null ? new byte[0] : value;
        if (bytes.length > maxBytes) {
            throw new IllegalArgumentException("Byte array exceeds max bytes");
        }
        writeVarInt(out, bytes.length);
        out.writeBytes(bytes);
    }

    private static byte[] readBytes(ByteBuf in, int maxBytes) {
        int len = readVarInt(in);
        if (len < 0 || len > maxBytes || len > in.readableBytes()) {
            throw new IllegalArgumentException("Invalid byte array length");
        }
        byte[] bytes = new byte[len];
        in.readBytes(bytes);
        return bytes;
    }

    private static void writeVarInt(ByteBuf out, int value) {
        int v = value;
        while ((v & ~0x7F) != 0) {
            out.writeByte((v & 0x7F) | 0x80);
            v >>>= 7;
        }
        out.writeByte(v);
    }

    private static int readVarInt(ByteBuf in) {
        int result = 0;
        int shift = 0;
        while (shift < 32) {
            if (!in.isReadable()) {
                throw new IllegalArgumentException("Truncated varint");
            }
            byte b = in.readByte();
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                return result;
            }
            shift += 7;
        }
        throw new IllegalArgumentException("Varint too long");
    }
}
