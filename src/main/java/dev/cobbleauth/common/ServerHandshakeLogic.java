package dev.cobbleauth.common;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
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
            byte[] encodedBytes) {
    }

    public record VerifiedProof(
            boolean accepted,
            String reasonCode,
            Accounts.Account account,
            boolean newlyEnrolled,
            String clientKey,
            String clientVersion,
            TransportCrypto.SessionKeys transportKeys) {
    }

    private ServerHandshakeLogic() {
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

        byte[] encodedBytes = HandshakeWire.encodeChallenge(new HandshakeWire.Challenge(
                nonce, CobbleAuth.SERVER_ID, encodedServerKey, timestamp, signature, serverX25519Pub));
        return new IssuedChallenge(nonce, timestamp, serverX25519Priv, encodedBytes);
    }

    public static VerifiedProof verifyProof(
            IssuedChallenge issued,
            String ip,
            String playerName,
            byte[] proofData) {
        if (proofData == null || proofData.length == 0) {
            CobbleAuth.limiter().recordFailure(ip);
            CobbleAuth.stats().recordFailure("malformed_proof");
            return new VerifiedProof(false, "malformed_proof", null, false, "", "0.0.0", null);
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
            return new VerifiedProof(false, "malformed_proof", null, false, "", "0.0.0", null);
        }

        if (!issued.nonce().equals(proof.nonce()) || proof.timestamp() != issued.timestamp()) {
            CobbleAuth.limiter().recordFailure(ip);
            CobbleAuth.stats().recordFailure("challenge_mismatch");
            return new VerifiedProof(
                    false, "challenge_mismatch", null, false, proof.clientKey(), proof.version(), null);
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
                return new VerifiedProof(
                        false, "client_outdated", null, false, proof.clientKey(), proof.version(), null);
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
                ip, playerName, proof.clientKey(), proof.signature(), transcript, proof.nonce());
        if (!result.accepted()) {
            return new VerifiedProof(
                    false, result.reason(), null, false, proof.clientKey(), proof.version(), null);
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
                return new VerifiedProof(
                        false, "malformed_proof", null, false, proof.clientKey(), proof.version(), null);
            }
        }

        return new VerifiedProof(
                true,
                result.reason(),
                result.account(),
                result.newlyEnrolled(),
                proof.clientKey(),
                proof.version(),
                sessionKeys);
    }
}
