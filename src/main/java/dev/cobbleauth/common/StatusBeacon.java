package dev.cobbleauth.common;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;

/**
 * Signed Ed25519 CAKE status beacon embedded into vanilla Minecraft server list ping responses
 * (port 25565) so multiplayer clients can display an HTTPS-style authenticity padlock before joining.
 */
public final class StatusBeacon {
    public enum Badge {
        NONE,
        VERIFIED,
        DETECTED,
        UPDATE_REQUIRED,
        KEY_MISMATCH
    }

    public record Payload(
            int minProtocol,
            int maxProtocol,
            String modVersion,
            String serverKey,
            long timestamp,
            byte[] signature) {

        public Payload {
            modVersion = modVersion == null ? "" : modVersion.trim();
            serverKey = serverKey == null ? "" : serverKey.trim();
            signature = signature == null ? new byte[0] : signature.clone();
        }
    }

    public record VerificationResult(
            Badge badge,
            String fingerprint,
            String serverVersion,
            int minProtocol,
            int maxProtocol,
            String detail) {
        public static final VerificationResult NONE_RESULT =
                new VerificationResult(Badge.NONE, "", "", 0, 0, "");
    }

    private StatusBeacon() {
    }

    public static byte[] signingTranscript(
            String fingerprint, int minProtocol, int maxProtocol, String modVersion, long timestampSec) {
        String ver = modVersion == null ? "" : modVersion.trim();
        return ("cobbleauth-status:"
                        + fingerprint
                        + ":"
                        + minProtocol
                        + ":"
                        + maxProtocol
                        + ":"
                        + ver
                        + ":"
                        + timestampSec)
                .getBytes(StandardCharsets.UTF_8);
    }

    public static Payload createSigned(
            PrivateKey serverPrivateKey,
            PublicKey serverPublicKey,
            int minProtocol,
            int maxProtocol,
            String modVersion,
            long timestampSec)
            throws GeneralSecurityException {
        if (serverPrivateKey == null || serverPublicKey == null) {
            throw new IllegalStateException("Server signing keys unavailable");
        }
        String fingerprint = Crypto.fingerprint(serverPublicKey);
        String ver = modVersion == null ? "" : modVersion.trim();
        byte[] sig = Crypto.sign(
                serverPrivateKey,
                signingTranscript(fingerprint, minProtocol, maxProtocol, ver, timestampSec));
        return new Payload(minProtocol, maxProtocol, ver, Crypto.encode(serverPublicKey), timestampSec, sig);
    }

    /** Verifies a status beacon against the player's saved pin for that server host. */
    public static VerificationResult verify(Payload payload, String expectedPinFingerprint) {
        if (payload == null) {
            return VerificationResult.NONE_RESULT;
        }
        if (payload.serverKey().isEmpty() || payload.signature().length == 0) {
            return new VerificationResult(
                    Badge.KEY_MISMATCH,
                    "",
                    payload.modVersion(),
                    payload.minProtocol(),
                    payload.maxProtocol(),
                    "Incomplete server beacon");
        }

        PublicKey serverPub;
        String actualFp;
        try {
            serverPub = Crypto.decodePublicKey(payload.serverKey());
            actualFp = Crypto.fingerprint(serverPub);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return new VerificationResult(
                    Badge.KEY_MISMATCH,
                    "",
                    payload.modVersion(),
                    payload.minProtocol(),
                    payload.maxProtocol(),
                    "Malformed server identity key");
        }

        byte[] transcript = signingTranscript(
                actualFp,
                payload.minProtocol(),
                payload.maxProtocol(),
                payload.modVersion(),
                payload.timestamp());
        if (!Crypto.verify(serverPub, transcript, payload.signature())) {
            return new VerificationResult(
                    Badge.KEY_MISMATCH,
                    actualFp,
                    payload.modVersion(),
                    payload.minProtocol(),
                    payload.maxProtocol(),
                    "Invalid Ed25519 status signature");
        }

        String pinned = expectedPinFingerprint == null ? "" : expectedPinFingerprint.trim();
        if (!pinned.isEmpty() && !pinned.equalsIgnoreCase(actualFp)) {
            return new VerificationResult(
                    Badge.KEY_MISMATCH,
                    actualFp,
                    payload.modVersion(),
                    payload.minProtocol(),
                    payload.maxProtocol(),
                    "Server fingerprint differs from saved pin (" + pinned + ")");
        }

        HandshakeWire.ProtocolHeader header = new HandshakeWire.ProtocolHeader(
                payload.minProtocol(),
                payload.maxProtocol(),
                payload.modVersion(),
                "",
                0);
        if (!header.isCompatibleWithLocal()) {
            return new VerificationResult(
                    Badge.UPDATE_REQUIRED,
                    actualFp,
                    payload.modVersion(),
                    payload.minProtocol(),
                    payload.maxProtocol(),
                    "Protocol v" + payload.minProtocol() + ".." + payload.maxProtocol() + " incompatible");
        }

        if (!pinned.isEmpty()) {
            return new VerificationResult(
                    Badge.VERIFIED,
                    actualFp,
                    payload.modVersion(),
                    payload.minProtocol(),
                    payload.maxProtocol(),
                    "Verified against saved pin");
        }
        return new VerificationResult(
                Badge.DETECTED,
                actualFp,
                payload.modVersion(),
                payload.minProtocol(),
                payload.maxProtocol(),
                "Signed CobbleAuth server (unpinned)");
    }

    public static String encodeSignature(byte[] sig) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(sig == null ? new byte[0] : sig);
    }

    public static byte[] decodeSignature(String raw) {
        if (raw == null || raw.isBlank()) {
            return new byte[0];
        }
        try {
            return Base64.getUrlDecoder().decode(raw.trim());
        } catch (IllegalArgumentException e) {
            return new byte[0];
        }
    }
}
