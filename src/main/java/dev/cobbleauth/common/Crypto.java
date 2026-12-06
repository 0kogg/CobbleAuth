package dev.cobbleauth.common;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/** Loader-agnostic Ed25519 helpers. No secret is ever serialized for transport. */
public final class Crypto {
    private static final String ALGORITHM = "Ed25519";
    private static final SecureRandom RANDOM = new SecureRandom();

    private Crypto() {
    }

    public static KeyPair generateKeyPair() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
    }

    public static byte[] sign(PrivateKey privateKey, byte[] message) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(ALGORITHM);
        signature.initSign(privateKey);
        signature.update(message);
        return signature.sign();
    }

    public static boolean verify(PublicKey publicKey, byte[] message, byte[] signatureBytes) {
        try {
            Signature signature = Signature.getInstance(ALGORITHM);
            signature.initVerify(publicKey);
            signature.update(message);
            return signature.verify(signatureBytes);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    public static String encode(PublicKey key) {
        return Base64.getEncoder().encodeToString(key.getEncoded());
    }

    public static String encode(PrivateKey key) {
        return Base64.getEncoder().encodeToString(key.getEncoded());
    }

    public static PublicKey decodePublicKey(String encoded) throws GeneralSecurityException {
        return KeyFactory.getInstance(ALGORITHM)
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(encoded)));
    }

    public static PrivateKey decodePrivateKey(String encoded) throws GeneralSecurityException {
        return KeyFactory.getInstance(ALGORITHM)
                .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(encoded)));
    }

    public static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    /** 128-bit lowercase hex identifier for out-of-band verification and server pins. */
    public static String fingerprint(PublicKey key) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(key.getEncoded());
            StringBuilder result = new StringBuilder(32);
            for (int i = 0; i < 16; i++) {
                result.append(String.format("%02x", digest[i]));
            }
            return result.toString();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** Deterministic bytes signed by the client. Domain-separated by server id and fingerprint. */
    public static byte[] transcript(
            String serverId, String serverFingerprint, String nonce,
            String clientPublicKey, long timestamp) {
        return transcript(serverId, serverFingerprint, nonce, clientPublicKey, timestamp, "");
    }

    /** Deterministic bytes signed by the client, optionally binding the client's ephemeral X25519 key. */
    public static byte[] transcript(
            String serverId, String serverFingerprint, String nonce,
            String clientPublicKey, long timestamp, String clientX25519Public) {
        String joined = (clientX25519Public == null || clientX25519Public.isEmpty())
                ? String.join("|",
                        "cobbleauth-v1", serverId, serverFingerprint, nonce, clientPublicKey, Long.toString(timestamp))
                : String.join("|",
                        "cobbleauth-v1", serverId, serverFingerprint, nonce, clientPublicKey,
                        Long.toString(timestamp), clientX25519Public);
        return joined.getBytes(StandardCharsets.UTF_8);
    }

    /** Bytes signed by the server to prove it owns the pinned identity key. */
    public static byte[] challengeTranscript(
            String serverId, String serverFingerprint, String nonce, long timestamp) {
        return challengeTranscript(serverId, serverFingerprint, nonce, timestamp, "");
    }

    /** Bytes signed by the server, optionally binding the server's ephemeral X25519 key. */
    public static byte[] challengeTranscript(
            String serverId, String serverFingerprint, String nonce, long timestamp, String serverX25519Public) {
        String joined = (serverX25519Public == null || serverX25519Public.isEmpty())
                ? String.join("|",
                        "cobbleauth-challenge-v1", serverId, serverFingerprint, nonce, Long.toString(timestamp))
                : String.join("|",
                        "cobbleauth-challenge-v1", serverId, serverFingerprint, nonce,
                        Long.toString(timestamp), serverX25519Public);
        return joined.getBytes(StandardCharsets.UTF_8);
    }
}
