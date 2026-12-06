package dev.cobbleauth.common;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.handler.codec.DecoderException;
import java.nio.charset.StandardCharsets;

/**
 * Shared wire codec for CobbleAuth login-channel messages ({@code challenge}, {@code proof}, {@code result}).
 * Uses Minecraft's exact VarInt / UTF-8 / byte-array framing over Netty {@link ByteBuf} with strict
 * pre-allocation bounds so malformed, truncated, or oversized fuzz payloads fail cleanly.
 */
public final class HandshakeWire {
    public static final int MAX_NONCE_CHARS = 64;
    public static final int MAX_SERVER_ID_CHARS = 64;
    public static final int MAX_PUBLIC_KEY_CHARS = 2048;
    public static final int MAX_X25519_KEY_CHARS = 256;
    public static final int MAX_SIGNATURE_BYTES = 512;
    public static final int MAX_VERSION_CHARS = 64;
    public static final int MAX_REASON_CHARS = 128;

    public record Challenge(
            String nonce,
            String serverId,
            String encodedServerKey,
            long timestamp,
            byte[] serverSignature,
            String serverX25519Public) {
    }

    public record Proof(
            String clientKey,
            byte[] signature,
            String nonce,
            long timestamp,
            String version,
            String clientX25519Public) {
    }

    public record AuthResult(
            boolean accepted,
            String reason,
            boolean transportEncryption) {
    }

    private HandshakeWire() {
    }

    public static void writeChallenge(ByteBuf out, Challenge challenge) {
        writeUtf(out, challenge.nonce(), MAX_NONCE_CHARS);
        writeUtf(out, challenge.serverId(), MAX_SERVER_ID_CHARS);
        writeUtf(out, challenge.encodedServerKey(), MAX_PUBLIC_KEY_CHARS);
        out.writeLong(challenge.timestamp());
        writeByteArray(out, challenge.serverSignature(), MAX_SIGNATURE_BYTES);
        if (challenge.serverX25519Public() != null && !challenge.serverX25519Public().isEmpty()) {
            out.writeBoolean(true);
            writeUtf(out, challenge.serverX25519Public(), MAX_X25519_KEY_CHARS);
        }
    }

    public static byte[] encodeChallenge(Challenge challenge) {
        ByteBuf buf = Unpooled.buffer();
        try {
            writeChallenge(buf, challenge);
            return toByteArray(buf);
        } finally {
            buf.release();
        }
    }

    public static Challenge readChallenge(ByteBuf in) {
        String nonce = readUtf(in, MAX_NONCE_CHARS);
        String serverId = readUtf(in, MAX_SERVER_ID_CHARS);
        String encodedServerKey = readUtf(in, MAX_PUBLIC_KEY_CHARS);
        if (in.readableBytes() < Long.BYTES) {
            throw new DecoderException("Truncated challenge timestamp");
        }
        long timestamp = in.readLong();
        byte[] serverSig = readByteArray(in, MAX_SIGNATURE_BYTES);
        String x25519 = "";
        if (in.isReadable()) {
            boolean hasTransport = in.readBoolean();
            if (hasTransport) {
                x25519 = readUtf(in, MAX_X25519_KEY_CHARS);
            }
        }
        return new Challenge(nonce, serverId, encodedServerKey, timestamp, serverSig, x25519);
    }

    public static void writeProof(ByteBuf out, Proof proof) {
        writeUtf(out, proof.clientKey(), MAX_PUBLIC_KEY_CHARS);
        writeByteArray(out, proof.signature(), MAX_SIGNATURE_BYTES);
        writeUtf(out, proof.nonce(), MAX_NONCE_CHARS);
        out.writeLong(proof.timestamp());
        writeUtf(out, proof.version() == null ? "0.0.0" : proof.version(), MAX_VERSION_CHARS);
        if (proof.clientX25519Public() != null && !proof.clientX25519Public().isEmpty()) {
            writeUtf(out, proof.clientX25519Public(), MAX_X25519_KEY_CHARS);
        }
    }

    public static byte[] encodeProof(Proof proof) {
        ByteBuf buf = Unpooled.buffer();
        try {
            writeProof(buf, proof);
            return toByteArray(buf);
        } finally {
            buf.release();
        }
    }

    public static Proof readProof(ByteBuf in) {
        String clientKey = readUtf(in, MAX_PUBLIC_KEY_CHARS);
        byte[] sig = readByteArray(in, MAX_SIGNATURE_BYTES);
        String nonce = readUtf(in, MAX_NONCE_CHARS);
        if (in.readableBytes() < Long.BYTES) {
            throw new DecoderException("Truncated proof timestamp");
        }
        long timestamp = in.readLong();
        String version = in.isReadable() ? readUtf(in, MAX_VERSION_CHARS) : "0.0.0";
        String x25519 = in.isReadable() ? readUtf(in, MAX_X25519_KEY_CHARS) : "";
        return new Proof(clientKey, sig, nonce, timestamp, version, x25519);
    }

    public static void writeResult(ByteBuf out, AuthResult result) {
        out.writeBoolean(result.accepted());
        writeUtf(out, result.reason() == null ? "unknown" : result.reason(), MAX_REASON_CHARS);
        if (result.transportEncryption()) {
            out.writeBoolean(true);
        }
    }

    public static byte[] encodeResult(AuthResult result) {
        ByteBuf buf = Unpooled.buffer();
        try {
            writeResult(buf, result);
            return toByteArray(buf);
        } finally {
            buf.release();
        }
    }

    public static AuthResult readResult(ByteBuf in) {
        if (!in.isReadable()) {
            throw new DecoderException("Truncated auth result");
        }
        boolean accepted = in.readBoolean();
        String reason = readUtf(in, MAX_REASON_CHARS);
        boolean transport = in.isReadable() && in.readBoolean();
        return new AuthResult(accepted, reason, transport);
    }

    private static byte[] toByteArray(ByteBuf buf) {
        byte[] bytes = new byte[buf.readableBytes()];
        buf.readBytes(bytes);
        return bytes;
    }

    private static void writeVarInt(ByteBuf out, int value) {
        while ((value & ~0x7F) != 0) {
            out.writeByte((value & 0x7F) | 0x80);
            value >>>= 7;
        }
        out.writeByte(value);
    }

    private static int readVarInt(ByteBuf in) {
        int result = 0;
        int shift = 0;
        byte b;
        do {
            if (!in.isReadable()) {
                throw new DecoderException("Truncated VarInt");
            }
            b = in.readByte();
            result |= (b & 0x7F) << shift;
            shift += 7;
            if (shift > 35) {
                throw new DecoderException("VarInt too big");
            }
        } while ((b & 0x80) != 0);
        return result;
    }

    private static void writeUtf(ByteBuf out, String s, int maxChars) {
        if (s == null) {
            s = "";
        }
        if (s.length() > maxChars) {
            throw new IllegalArgumentException("String exceeds max chars: " + maxChars);
        }
        byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > maxChars * 3) {
            throw new IllegalArgumentException("Encoded UTF-8 exceeds max bytes");
        }
        writeVarInt(out, bytes.length);
        out.writeBytes(bytes);
    }

    private static String readUtf(ByteBuf in, int maxChars) {
        int maxBytes = maxChars * 3;
        int len = readVarInt(in);
        if (len < 0 || len > maxBytes) {
            throw new DecoderException("Invalid UTF-8 length: " + len);
        }
        if (in.readableBytes() < len) {
            throw new DecoderException("Truncated UTF-8 string");
        }
        byte[] bytes = new byte[len];
        in.readBytes(bytes);
        String decoded = new String(bytes, StandardCharsets.UTF_8);
        if (decoded.length() > maxChars) {
            throw new DecoderException("Decoded UTF-8 exceeds max chars: " + maxChars);
        }
        return decoded;
    }

    private static void writeByteArray(ByteBuf out, byte[] data, int maxLen) {
        if (data == null) {
            data = new byte[0];
        }
        if (data.length > maxLen) {
            throw new IllegalArgumentException("Byte array exceeds max length: " + maxLen);
        }
        writeVarInt(out, data.length);
        out.writeBytes(data);
    }

    private static byte[] readByteArray(ByteBuf in, int maxLen) {
        int len = readVarInt(in);
        if (len < 0 || len > maxLen) {
            throw new DecoderException("Invalid byte array length: " + len);
        }
        if (in.readableBytes() < len) {
            throw new DecoderException("Truncated byte array");
        }
        byte[] bytes = new byte[len];
        in.readBytes(bytes);
        return bytes;
    }
}
