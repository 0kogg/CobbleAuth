package dev.cobbleauth.common;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.handler.codec.DecoderException;
import java.nio.charset.StandardCharsets;

/**
 * Shared wire codec for CobbleAuth login-channel messages ({@code challenge}, {@code proof}, {@code result}).
 * Prefixes every message with a frozen {@link ProtocolHeader} so incompatible major versions fail
 * negotiation cleanly without hitting decoder or signature errors.
 */
public final class HandshakeWire {
    public static final int PROTOCOL_V1 = 1;
    public static final int CURRENT_PROTOCOL_VERSION = PROTOCOL_V1;
    public static final int MIN_SUPPORTED_PROTOCOL = PROTOCOL_V1;
    public static final int PROTOCOL_MAGIC = 0x43415631; // "CAV1"
    public static final int MAX_PROTOCOL_VERSION = 1000;

    public static final int MAX_NONCE_CHARS = 64;
    public static final int MAX_SERVER_ID_CHARS = 64;
    public static final int MAX_PUBLIC_KEY_CHARS = 2048;
    public static final int MAX_X25519_KEY_CHARS = 256;
    public static final int MAX_SIGNATURE_BYTES = 512;
    public static final int MAX_VERSION_CHARS = 64;
    public static final int MAX_URL_CHARS = 512;
    public static final int MAX_REASON_CHARS = 128;
    public static final int MAX_INVITE_TOKEN_CHARS = 512;
    public static final int MAX_LINK_CODE_CHARS = 32;

    public static final int CAP_INVITE_TOKEN = 1 << 0;
    public static final int CAP_LINK_CODE = 1 << 1;

    public record ProtocolHeader(
            int minProtocol,
            int maxProtocol,
            String modVersion,
            String downloadUrl,
            int capabilities) {

        public ProtocolHeader {
            modVersion = modVersion == null ? "" : modVersion;
            downloadUrl = downloadUrl == null ? "" : downloadUrl;
        }

        public static ProtocolHeader serverDefault(
                int minProtocol, int maxProtocol, String modVersion, String downloadUrl) {
            return new ProtocolHeader(minProtocol, maxProtocol, modVersion, downloadUrl, 0);
        }

        public static ProtocolHeader clientDefault(int minProtocol, int maxProtocol, String modVersion) {
            return new ProtocolHeader(minProtocol, maxProtocol, modVersion, "", 0);
        }

        public boolean isCompatibleWithLocal() {
            return minProtocol <= CURRENT_PROTOCOL_VERSION && maxProtocol >= MIN_SUPPORTED_PROTOCOL;
        }
    }

    public record Challenge(
            ProtocolHeader header,
            String nonce,
            String serverId,
            String encodedServerKey,
            long timestamp,
            byte[] serverSignature,
            String serverX25519Public) {

        public Challenge(
                String nonce,
                String serverId,
                String encodedServerKey,
                long timestamp,
                byte[] serverSignature,
                String serverX25519Public) {
            this(
                    ProtocolHeader.serverDefault(
                            PROTOCOL_V1, CURRENT_PROTOCOL_VERSION, CobbleAuth.VERSION, UpdateChecker.RELEASES_PAGE_URL),
                    nonce,
                    serverId,
                    encodedServerKey,
                    timestamp,
                    serverSignature,
                    serverX25519Public);
        }
    }

    public record Proof(
            ProtocolHeader header,
            String clientKey,
            byte[] signature,
            String nonce,
            long timestamp,
            String version,
            String clientX25519Public,
            String inviteToken,
            String linkCode) {

        public Proof {
            inviteToken = inviteToken == null ? "" : inviteToken.trim();
            linkCode = linkCode == null ? "" : linkCode.trim();
        }

        public Proof(
                ProtocolHeader header,
                String clientKey,
                byte[] signature,
                String nonce,
                long timestamp,
                String version,
                String clientX25519Public) {
            this(header, clientKey, signature, nonce, timestamp, version, clientX25519Public, "", "");
        }

        public Proof(
                String clientKey,
                byte[] signature,
                String nonce,
                long timestamp,
                String version,
                String clientX25519Public) {
            this(
                    ProtocolHeader.clientDefault(MIN_SUPPORTED_PROTOCOL, CURRENT_PROTOCOL_VERSION, version),
                    clientKey,
                    signature,
                    nonce,
                    timestamp,
                    version,
                    clientX25519Public,
                    "",
                    "");
        }
    }

    public record AuthResult(
            ProtocolHeader header,
            boolean accepted,
            String reason,
            boolean transportEncryption) {

        public AuthResult(boolean accepted, String reason, boolean transportEncryption) {
            this(
                    ProtocolHeader.serverDefault(
                            PROTOCOL_V1, CURRENT_PROTOCOL_VERSION, CobbleAuth.VERSION, UpdateChecker.RELEASES_PAGE_URL),
                    accepted,
                    reason,
                    transportEncryption);
        }
    }

    private HandshakeWire() {
    }

    public static void writeChallenge(ByteBuf out, Challenge challenge) {
        writeHeader(out, challenge.header());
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
        ProtocolHeader header = readHeader(in);
        if (!header.isCompatibleWithLocal()) {
            return new Challenge(header, "", "", "", 0L, new byte[0], "");
        }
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
        return new Challenge(header, nonce, serverId, encodedServerKey, timestamp, serverSig, x25519);
    }

    public static void writeProof(ByteBuf out, Proof proof) {
        ProtocolHeader baseHeader = proof.header() != null
                ? proof.header()
                : ProtocolHeader.clientDefault(MIN_SUPPORTED_PROTOCOL, CURRENT_PROTOCOL_VERSION, proof.version());
        boolean hasInvite = !proof.inviteToken().isEmpty();
        boolean hasLink = !proof.linkCode().isEmpty();
        int caps = baseHeader.capabilities()
                | (hasInvite ? CAP_INVITE_TOKEN : 0)
                | (hasLink ? CAP_LINK_CODE : 0);
        ProtocolHeader effectiveHeader = caps == baseHeader.capabilities()
                ? baseHeader
                : new ProtocolHeader(
                        baseHeader.minProtocol(),
                        baseHeader.maxProtocol(),
                        baseHeader.modVersion(),
                        baseHeader.downloadUrl(),
                        caps);

        writeHeader(out, effectiveHeader);
        writeUtf(out, proof.clientKey(), MAX_PUBLIC_KEY_CHARS);
        writeByteArray(out, proof.signature(), MAX_SIGNATURE_BYTES);
        writeUtf(out, proof.nonce(), MAX_NONCE_CHARS);
        out.writeLong(proof.timestamp());
        writeUtf(out, proof.version() == null ? "0.0.0" : proof.version(), MAX_VERSION_CHARS);
        String x25519 = proof.clientX25519Public() == null ? "" : proof.clientX25519Public();
        if (!x25519.isEmpty() || hasInvite || hasLink) {
            writeUtf(out, x25519, MAX_X25519_KEY_CHARS);
        }
        if (hasInvite) {
            writeUtf(out, proof.inviteToken(), MAX_INVITE_TOKEN_CHARS);
        }
        if (hasLink) {
            writeUtf(out, proof.linkCode(), MAX_LINK_CODE_CHARS);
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
        ProtocolHeader header = readHeader(in);
        if (!header.isCompatibleWithLocal()) {
            return new Proof(header, "", new byte[0], "", 0L, header.modVersion(), "", "", "");
        }
        String clientKey = readUtf(in, MAX_PUBLIC_KEY_CHARS);
        byte[] sig = readByteArray(in, MAX_SIGNATURE_BYTES);
        String nonce = readUtf(in, MAX_NONCE_CHARS);
        if (in.readableBytes() < Long.BYTES) {
            throw new DecoderException("Truncated proof timestamp");
        }
        long timestamp = in.readLong();
        String version = in.isReadable() ? readUtf(in, MAX_VERSION_CHARS) : "0.0.0";
        String x25519 = in.isReadable() ? readUtf(in, MAX_X25519_KEY_CHARS) : "";
        String inviteToken = ((header.capabilities() & CAP_INVITE_TOKEN) != 0 && in.isReadable())
                ? readUtf(in, MAX_INVITE_TOKEN_CHARS)
                : "";
        String linkCode = ((header.capabilities() & CAP_LINK_CODE) != 0 && in.isReadable())
                ? readUtf(in, MAX_LINK_CODE_CHARS)
                : "";
        return new Proof(header, clientKey, sig, nonce, timestamp, version, x25519, inviteToken, linkCode);
    }

    public static void writeResult(ByteBuf out, AuthResult result) {
        writeHeader(out, result.header());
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
        ProtocolHeader header = readHeader(in);
        if (!header.isCompatibleWithLocal()) {
            return new AuthResult(header, false, "upgrade_required", false);
        }
        if (!in.isReadable()) {
            throw new DecoderException("Truncated auth result");
        }
        boolean accepted = in.readBoolean();
        String reason = readUtf(in, MAX_REASON_CHARS);
        boolean transport = in.isReadable() && in.readBoolean();
        return new AuthResult(header, accepted, reason, transport);
    }

    private static void writeHeader(ByteBuf out, ProtocolHeader header) {
        ProtocolHeader h = header != null
                ? header
                : ProtocolHeader.serverDefault(PROTOCOL_V1, CURRENT_PROTOCOL_VERSION, "", "");
        out.writeInt(PROTOCOL_MAGIC);
        writeVarInt(out, h.minProtocol());
        writeVarInt(out, h.maxProtocol());
        writeUtf(out, h.modVersion(), MAX_VERSION_CHARS);
        writeUtf(out, h.downloadUrl(), MAX_URL_CHARS);
        writeVarInt(out, h.capabilities());
    }

    private static ProtocolHeader readHeader(ByteBuf in) {
        if (in.readableBytes() < Integer.BYTES) {
            throw new DecoderException("Truncated CobbleAuth packet header");
        }
        int magic = in.readInt();
        if (magic != PROTOCOL_MAGIC) {
            throw new DecoderException("Unsupported CobbleAuth packet header");
        }
        int minProtocol = readVarInt(in);
        int maxProtocol = readVarInt(in);
        if (minProtocol < 1 || maxProtocol < minProtocol || maxProtocol > MAX_PROTOCOL_VERSION) {
            throw new DecoderException("Invalid protocol version bounds: " + minProtocol + ".." + maxProtocol);
        }
        String modVersion = readUtf(in, MAX_VERSION_CHARS);
        String downloadUrl = readUtf(in, MAX_URL_CHARS);
        int capabilities = readVarInt(in);
        return new ProtocolHeader(minProtocol, maxProtocol, modVersion, downloadUrl, capabilities);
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
