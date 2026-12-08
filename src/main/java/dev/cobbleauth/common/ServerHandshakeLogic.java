package dev.cobbleauth.common;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;

/**
 * Shared server-side login challenge generation and proof verification logic used by both
 * Fabric and NeoForge adapters (plus the headless protocol test client/harness).
 */
public final class ServerHandshakeLogic {
    public record IssuedChallenge(
            String nonce,
            long timestamp,
            PrivateKey serverEphemeralX25519Private,
            int serverMinProtocol,
            byte[] encodedBytes) {
    }

    public record VerifiedProof(
            boolean accepted,
            String reasonCode,
            Accounts.Account account,
            boolean newlyEnrolled,
            boolean inviteRedeemed,
            String inviteToken,
            String clientKey,
            String clientVersion,
            int negotiatedProtocol,
            TransportCrypto.SessionKeys transportKeys) {

        static VerifiedProof fail(String reasonCode, String clientKey, String clientVersion) {
            return new VerifiedProof(false, reasonCode, null, false, false, "", clientKey, clientVersion, 0, null);
        }
    }

    private ServerHandshakeLogic() {
    }

    public static HandshakeWire.ProtocolHeader serverProtocolHeader() {
        int minProtocol = CobbleAuth.minProtocol();
        int maxProtocol = Math.max(minProtocol, HandshakeWire.CURRENT_PROTOCOL_VERSION);
        return HandshakeWire.ProtocolHeader.serverDefault(
                minProtocol, maxProtocol, CobbleAuth.VERSION, CobbleAuth.downloadUrl());
    }

    public static IssuedChallenge issueChallenge() throws GeneralSecurityException {
        String nonce = Base64.getEncoder().encodeToString(Crypto.randomBytes(24));
        long timestamp = System.currentTimeMillis() / 1000L;
        String encodedServerKey = Crypto.encode(CobbleAuth.serverPublicKey());

        String serverX25519Pub = "";
        PrivateKey serverX25519Priv = null;
        if (CobbleAuth.transportEncryptionEnabled()) {
            KeyPair eph = TransportCrypto.generateEphemeralKeyPair();
            serverX25519Priv = eph.getPrivate();
            serverX25519Pub = TransportCrypto.encodePublicKey(eph.getPublic());
        }

        byte[] signature = Crypto.sign(
                CobbleAuth.serverPrivateKey(),
                Crypto.challengeTranscript(
                        CobbleAuth.SERVER_ID,
                        CobbleAuth.serverFingerprint(),
                        nonce,
                        timestamp,
                        serverX25519Pub));

        HandshakeWire.ProtocolHeader header = serverProtocolHeader();
        byte[] encodedBytes = HandshakeWire.encodeChallenge(new HandshakeWire.Challenge(
                header, nonce, CobbleAuth.SERVER_ID, encodedServerKey, timestamp, signature, serverX25519Pub));
        return new IssuedChallenge(nonce, timestamp, serverX25519Priv, header.minProtocol(), encodedBytes);
    }

    public static VerifiedProof verifyProof(
            IssuedChallenge issued,
            String ip,
            String playerName,
            byte[] proofData) {
        if (proofData == null || proofData.length == 0) {
            CobbleAuth.limiter().recordFailure(ip);
            CobbleAuth.stats().recordFailure("malformed_proof");
            return VerifiedProof.fail("malformed_proof", "", "0.0.0");
        }
        ByteBuf in = Unpooled.wrappedBuffer(proofData);
        try {
            return verifyProof(issued, ip, playerName, in);
        } finally {
            in.release();
        }
    }

    public static VerifiedProof verifyProof(
            IssuedChallenge issued,
            String ip,
            String playerName,
            ByteBuf buf) {
        HandshakeWire.Proof proof;
        try {
            proof = HandshakeWire.readProof(buf);
        } catch (RuntimeException e) {
            CobbleAuth.limiter().recordFailure(ip);
            CobbleAuth.stats().recordFailure("malformed_proof");
            return VerifiedProof.fail("malformed_proof", "", "0.0.0");
        }

        if (proof.header().maxProtocol() < issued.serverMinProtocol()
                || proof.header().minProtocol() > HandshakeWire.CURRENT_PROTOCOL_VERSION) {
            CobbleAuth.stats().recordFailure("upgrade_required");
            return VerifiedProof.fail("upgrade_required", proof.clientKey(), proof.version());
        }

        if (!issued.nonce().equals(proof.nonce()) || proof.timestamp() != issued.timestamp()) {
            CobbleAuth.limiter().recordFailure(ip);
            CobbleAuth.stats().recordFailure("challenge_mismatch");
            return VerifiedProof.fail("challenge_mismatch", proof.clientKey(), proof.version());
        }

        String minVersion = CobbleAuth.minClientVersion();
        if (minVersion != null && !minVersion.isEmpty()) {
            String offeredVersion = proof.version() == null ? "" : proof.version().trim();
            boolean outdated = offeredVersion.isEmpty()
                    || "hidden".equalsIgnoreCase(offeredVersion)
                    || "0.0.0".equals(offeredVersion)
                    || UpdateChecker.compareVersions(minVersion, offeredVersion) > 0;
            if (outdated) {
                CobbleAuth.limiter().recordFailure(ip);
                CobbleAuth.stats().recordFailure("client_outdated");
                return VerifiedProof.fail("client_outdated", proof.clientKey(), proof.version());
            }
        }

        byte[] transcript = Crypto.transcript(
                CobbleAuth.SERVER_ID,
                CobbleAuth.serverFingerprint(),
                proof.nonce(),
                proof.clientKey(),
                proof.timestamp(),
                proof.clientX25519Public());
        Verifier.Result result = Verifier.verify(
                ip,
                playerName,
                proof.clientKey(),
                proof.signature(),
                transcript,
                proof.nonce(),
                proof.inviteToken(),
                proof.linkCode());
        if (!result.accepted()) {
            return VerifiedProof.fail(result.reason(), proof.clientKey(), proof.version());
        }

        TransportCrypto.SessionKeys sessionKeys = null;
        if (issued.serverEphemeralX25519Private() != null
                && proof.clientX25519Public() != null
                && !proof.clientX25519Public().isEmpty()) {
            try {
                PublicKey clientX25519 = TransportCrypto.decodePublicKey(proof.clientX25519Public());
                sessionKeys = TransportCrypto.deriveSessionKeys(
                        issued.serverEphemeralX25519Private(),
                        clientX25519,
                        CobbleAuth.serverFingerprint(),
                        issued.nonce(),
                        true);
            } catch (GeneralSecurityException | IllegalArgumentException e) {
                CobbleAuth.limiter().recordFailure(ip);
                CobbleAuth.stats().recordFailure("malformed_proof");
                return VerifiedProof.fail("malformed_proof", proof.clientKey(), proof.version());
            }
        }

        int negotiated = Math.min(HandshakeWire.CURRENT_PROTOCOL_VERSION, proof.header().maxProtocol());
        return new VerifiedProof(
                true,
                result.reason(),
                result.account(),
                result.newlyEnrolled(),
                result.inviteRedeemed(),
                proof.inviteToken(),
                proof.clientKey(),
                proof.version(),
                negotiated,
                sessionKeys);
    }

    public static String remoteIp(SocketAddress remote) {
        if (remote instanceof InetSocketAddress inet) {
            InetAddress addr = inet.getAddress();
            return addr != null ? addr.getHostAddress() : inet.getHostString();
        }
        return remote == null ? "unknown" : remote.toString();
    }

    public static String normalizeName(String connectionInfo) {
        int index = connectionInfo.lastIndexOf(" (");
        return index == -1 ? connectionInfo : connectionInfo.substring(0, index);
    }
}
