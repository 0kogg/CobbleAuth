package dev.cobbleauth.common;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Optional passphrase protection for client keystore files. */
public final class KeystoreCrypto {
    private static final String PREFIX = "ENCAES1:";
    private static final int SALT_LENGTH = 16;
    private static final int IV_LENGTH = 12;
    private static final int ITERATIONS = 120_000;

    private KeystoreCrypto() {
    }

    public static boolean isEncrypted(String stored) {
        return stored != null && stored.startsWith(PREFIX);
    }

    public static String encrypt(String plaintext, char[] passphrase) throws GeneralSecurityException {
        byte[] salt = Crypto.randomBytes(SALT_LENGTH);
        byte[] iv = Crypto.randomBytes(IV_LENGTH);
        SecretKeySpec key = derive(passphrase, salt);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        return PREFIX + encode(salt) + ":" + encode(iv) + ":" + encode(ciphertext);
    }

    public static String decrypt(String stored, char[] passphrase) throws GeneralSecurityException {
        String[] parts = stored.split(":", 4);
        if (parts.length != 4 || !PREFIX.equals(parts[0] + ":")) {
            throw new GeneralSecurityException("Malformed encrypted keystore entry");
        }
        byte[] salt = decode(parts[1]);
        byte[] iv = decode(parts[2]);
        byte[] ciphertext = decode(parts[3]);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, derive(passphrase, salt), new GCMParameterSpec(128, iv));
        return new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);
    }

    private static SecretKeySpec derive(char[] passphrase, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, ITERATIONS, 256);
        try {
            byte[] key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
            return new SecretKeySpec(key, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    private static String encode(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static byte[] decode(String text) throws GeneralSecurityException {
        try {
            return Base64.getDecoder().decode(text);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("Invalid Base64 in keystore", e);
        }
    }
}
