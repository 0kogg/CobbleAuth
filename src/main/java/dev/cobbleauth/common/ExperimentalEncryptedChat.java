package dev.cobbleauth.common;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Experimental player-to-player encrypted chat module (off by default via
 * {@code experimental_e2e_chat=false}). Kept strictly separate from core authentication because
 * E2E chat prevents server-side chat moderation/logging by design.
 */
public final class ExperimentalEncryptedChat {
    private static final String ENVELOPE_PREFIX = "CBCHAT1:";
    private static final String HKDF_SALT = "cobbleauth-e2e-chat-v1";

    public record EncryptedEnvelope(
            String senderFingerprint,
            String ephemeralX25519Public,
            String ivBase64,
            String ciphertextBase64,
            String ed25519SignatureBase64) {

        public String serialize() {
            return ENVELOPE_PREFIX + senderFingerprint + ":" + ephemeralX25519Public
                    + ":" + ivBase64 + ":" + ciphertextBase64 + ":" + ed25519SignatureBase64;
        }

        public static EncryptedEnvelope parse(String raw) {
            if (raw == null || !raw.startsWith(ENVELOPE_PREFIX)) {
                throw new IllegalArgumentException("Not a CobbleAuth encrypted chat envelope");
            }
            String[] parts = raw.substring(ENVELOPE_PREFIX.length()).split(":", -1);
            if (parts.length != 5) {
                throw new IllegalArgumentException("Malformed encrypted chat envelope");
            }
            return new EncryptedEnvelope(parts[0], parts[1], parts[2], parts[3], parts[4]);
        }
    }

    private final Map<String, String> registeredChatKeysByPlayer = new ConcurrentHashMap<>();

    public void registerVerifiedChatKey(
            String playerName,
            PublicKey senderEd25519Key,
            String x25519PublicBase64,
            byte[] signature) throws GeneralSecurityException {
        byte[] msg = (HKDF_SALT + "|key|" + x25519PublicBase64).getBytes(StandardCharsets.UTF_8);
        if (!Crypto.verify(senderEd25519Key, msg, signature)) {
            throw new GeneralSecurityException("Invalid Ed25519 signature on X25519 chat key");
        }
        TransportCrypto.decodePublicKey(x25519PublicBase64);
        registeredChatKeysByPlayer.put(playerName.toLowerCase(), x25519PublicBase64);
    }

    public String getChatKey(String playerName) {
        return playerName == null ? null : registeredChatKeysByPlayer.get(playerName.toLowerCase());
    }

    public void clear() {
        registeredChatKeysByPlayer.clear();
    }

    public static EncryptedEnvelope encryptForRecipient(
            PrivateKey senderEd25519Private,
            PublicKey senderEd25519Public,
            PublicKey recipientX25519Public,
            String plaintext) throws GeneralSecurityException {
        KeyPair eph = TransportCrypto.generateEphemeralKeyPair();
        String ephEncoded = TransportCrypto.encodePublicKey(eph.getPublic());
        String senderFp = Crypto.fingerprint(senderEd25519Public);

        byte[] iv = Crypto.randomBytes(TransportCrypto.NONCE_BYTES);
        SecretKey aesKey = deriveChatKey(eph.getPrivate(), recipientX25519Public, senderFp, ephEncoded);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(TransportCrypto.GCM_TAG_BITS, iv));
        cipher.updateAAD((senderFp + "|" + ephEncoded).getBytes(StandardCharsets.UTF_8));
        byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

        String ivB64 = Base64.getEncoder().encodeToString(iv);
        String ctB64 = Base64.getEncoder().encodeToString(ct);
        byte[] sig = Crypto.sign(senderEd25519Private, signingPayload(senderFp, ephEncoded, ivB64, ctB64));
        return new EncryptedEnvelope(senderFp, ephEncoded, ivB64, ctB64, Base64.getEncoder().encodeToString(sig));
    }

    public static String decryptFromSender(
            PrivateKey recipientX25519Private,
            PublicKey expectedSenderEd25519Public,
            EncryptedEnvelope envelope) throws GeneralSecurityException {
        String expectedFp = Crypto.fingerprint(expectedSenderEd25519Public);
        if (!expectedFp.equals(envelope.senderFingerprint())) {
            throw new GeneralSecurityException("Sender fingerprint mismatch");
        }
        byte[] sig = Base64.getDecoder().decode(envelope.ed25519SignatureBase64());
        byte[] signedBytes = signingPayload(
                envelope.senderFingerprint(),
                envelope.ephemeralX25519Public(),
                envelope.ivBase64(),
                envelope.ciphertextBase64());
        if (!Crypto.verify(expectedSenderEd25519Public, signedBytes, sig)) {
            throw new GeneralSecurityException("Invalid Ed25519 signature on encrypted chat envelope");
        }

        PublicKey ephPub = TransportCrypto.decodePublicKey(envelope.ephemeralX25519Public());
        SecretKey aesKey = deriveChatKey(
                recipientX25519Private, ephPub, envelope.senderFingerprint(), envelope.ephemeralX25519Public());
        byte[] iv = Base64.getDecoder().decode(envelope.ivBase64());
        byte[] ct = Base64.getDecoder().decode(envelope.ciphertextBase64());

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(TransportCrypto.GCM_TAG_BITS, iv));
        cipher.updateAAD((envelope.senderFingerprint() + "|" + envelope.ephemeralX25519Public())
                .getBytes(StandardCharsets.UTF_8));
        byte[] pt = cipher.doFinal(ct);
        return new String(pt, StandardCharsets.UTF_8);
    }

    private static SecretKey deriveChatKey(
            PrivateKey priv, PublicKey pub, String senderFp, String ephPubB64) throws GeneralSecurityException {
        javax.crypto.KeyAgreement ka = javax.crypto.KeyAgreement.getInstance("X25519");
        ka.init(priv);
        ka.doPhase(pub, true);
        byte[] secret = ka.generateSecret();
        byte[] prk = TransportCrypto.hkdfExtract(HKDF_SALT.getBytes(StandardCharsets.UTF_8), secret);
        byte[] keyBytes = TransportCrypto.hkdfExpand(
                prk, ("msg|" + senderFp + "|" + ephPubB64).getBytes(StandardCharsets.UTF_8), 32);
        return new SecretKeySpec(keyBytes, "AES");
    }

    private static byte[] signingPayload(String senderFp, String ephPub, String ivB64, String ctB64) {
        return (HKDF_SALT + "|" + senderFp + "|" + ephPub + "|" + ivB64 + "|" + ctB64)
                .getBytes(StandardCharsets.UTF_8);
    }
}
