package dev.cobbleauth.common;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Optional link-layer transport encryption primitives: ephemeral X25519 + HKDF-SHA256 -> AES-256-GCM.
 *
 * <p>Threat-model note: this protects gameplay bytes on the wire against passive network observers;
 * it is link encryption terminated at the Minecraft server, NOT player-to-player E2E encryption and
 * NOT protection from the server operator.
 */
public final class TransportCrypto {
    public static final int GCM_TAG_BITS = 128;
    public static final int NONCE_BYTES = 12;
    private static final String KEY_AGREEMENT_ALG = "X25519";
    private static final String HMAC_ALG = "HmacSHA256";

    public record SessionKeys(
            SecretKey txKey,
            byte[] txIvPrefix,
            SecretKey rxKey,
            byte[] rxIvPrefix) {
    }

    private TransportCrypto() {
    }

    public static KeyPair generateEphemeralKeyPair() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance(KEY_AGREEMENT_ALG).generateKeyPair();
    }

    public static String encodePublicKey(PublicKey publicKey) {
        return Base64.getEncoder().encodeToString(publicKey.getEncoded());
    }

    public static PublicKey decodePublicKey(String encoded) throws GeneralSecurityException {
        byte[] raw = Base64.getDecoder().decode(encoded);
        return KeyFactory.getInstance(KEY_AGREEMENT_ALG).generatePublic(new X509EncodedKeySpec(raw));
    }

    public static SessionKeys deriveSessionKeys(
            PrivateKey localPrivate,
            PublicKey remotePublic,
            String serverFingerprint,
            String nonce,
            boolean isServer) throws GeneralSecurityException {
        KeyAgreement ka = KeyAgreement.getInstance(KEY_AGREEMENT_ALG);
        ka.init(localPrivate);
        ka.doPhase(remotePublic, true);
        byte[] sharedSecret = ka.generateSecret();
        try {
            byte[] salt = ("cobbleauth-transport-v1|" + serverFingerprint + "|" + nonce)
                    .getBytes(StandardCharsets.UTF_8);
            byte[] prk = hkdfExtract(salt, sharedSecret);
            try {
                byte[] c2sKeyBytes = hkdfExpand(prk, "c2s-key".getBytes(StandardCharsets.UTF_8), 32);
                byte[] s2cKeyBytes = hkdfExpand(prk, "s2c-key".getBytes(StandardCharsets.UTF_8), 32);
                byte[] c2sIv = hkdfExpand(prk, "c2s-iv".getBytes(StandardCharsets.UTF_8), 4);
                byte[] s2cIv = hkdfExpand(prk, "s2c-iv".getBytes(StandardCharsets.UTF_8), 4);

                SecretKey c2sKey = new SecretKeySpec(c2sKeyBytes, "AES");
                SecretKey s2cKey = new SecretKeySpec(s2cKeyBytes, "AES");
                Arrays.fill(c2sKeyBytes, (byte) 0);
                Arrays.fill(s2cKeyBytes, (byte) 0);

                return isServer
                        ? new SessionKeys(s2cKey, s2cIv, c2sKey, c2sIv)
                        : new SessionKeys(c2sKey, c2sIv, s2cKey, s2cIv);
            } finally {
                Arrays.fill(prk, (byte) 0);
            }
        } finally {
            Arrays.fill(sharedSecret, (byte) 0);
        }
    }

    /** Creates a reusable {@code AES/GCM/NoPadding} {@link Cipher} instance for single-threaded Netty handlers. */
    public static Cipher newAesGcmCipher() throws GeneralSecurityException {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    public static byte[] sealFrame(SecretKey key, byte[] ivPrefix, long sequence, byte[] plaintext)
            throws GeneralSecurityException {
        return sealFrame(newAesGcmCipher(), key, ivPrefix, sequence, plaintext);
    }

    public static byte[] sealFrame(Cipher cipher, SecretKey key, byte[] ivPrefix, long sequence, byte[] plaintext)
            throws GeneralSecurityException {
        return processFrame(cipher, Cipher.ENCRYPT_MODE, key, ivPrefix, sequence, plaintext);
    }

    public static byte[] openFrame(SecretKey key, byte[] ivPrefix, long sequence, byte[] ciphertext)
            throws GeneralSecurityException {
        return openFrame(newAesGcmCipher(), key, ivPrefix, sequence, ciphertext);
    }

    public static byte[] openFrame(Cipher cipher, SecretKey key, byte[] ivPrefix, long sequence, byte[] ciphertext)
            throws GeneralSecurityException {
        return processFrame(cipher, Cipher.DECRYPT_MODE, key, ivPrefix, sequence, ciphertext);
    }

    private static byte[] processFrame(
            Cipher cipher, int opMode, SecretKey key, byte[] ivPrefix, long sequence, byte[] input)
            throws GeneralSecurityException {
        byte[] iv = buildNonce(ivPrefix, sequence);
        cipher.init(opMode, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        cipher.updateAAD(longToBytes(sequence));
        return cipher.doFinal(input);
    }

    static byte[] hkdfExtract(byte[] salt, byte[] ikm) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(HMAC_ALG);
        mac.init(new SecretKeySpec(salt, HMAC_ALG));
        return mac.doFinal(ikm);
    }

    static byte[] hkdfExpand(byte[] prk, byte[] info, int length) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(HMAC_ALG);
        SecretKeySpec keySpec = new SecretKeySpec(prk, HMAC_ALG);
        byte[] okm = new byte[length];
        byte[] t = new byte[0];
        int offset = 0;
        int counter = 1;
        while (offset < length) {
            mac.init(keySpec);
            mac.update(t);
            mac.update(info);
            mac.update((byte) counter++);
            t = mac.doFinal();
            int copy = Math.min(t.length, length - offset);
            System.arraycopy(t, 0, okm, offset, copy);
            offset += copy;
        }
        return okm;
    }

    private static byte[] buildNonce(byte[] prefix4, long seq) {
        ByteBuffer buf = ByteBuffer.allocate(NONCE_BYTES);
        buf.put(prefix4, 0, 4);
        buf.putLong(seq);
        return buf.array();
    }

    private static byte[] longToBytes(long value) {
        return ByteBuffer.allocate(Long.BYTES).putLong(value).array();
    }
}
