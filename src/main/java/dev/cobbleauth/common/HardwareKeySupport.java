package dev.cobbleauth.common;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.Certificate;

/**
 * Optional PKCS#11 hardware security token (smartcard / FIDO2 PIV / HSM) probe and keystore loader
 * backed by Java's standard {@code SunPKCS11} provider.
 */
public final class HardwareKeySupport {
    public record Detection(boolean available, String detail) {
    }

    private HardwareKeySupport() {
    }

    public static Detection detect(String pkcs11ConfigPath) {
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) {
            return new Detection(false, "SunPKCS11 security provider unavailable in this JVM");
        }
        if (pkcs11ConfigPath == null || pkcs11ConfigPath.isBlank()) {
            return new Detection(false, "No PKCS#11 module config path specified");
        }
        Path cfg = Path.of(pkcs11ConfigPath.trim());
        if (!Files.isRegularFile(cfg)) {
            return new Detection(false, "PKCS#11 config file not found: " + cfg);
        }
        return new Detection(true, "SunPKCS11 ready (" + cfg.getFileName() + ")");
    }

    public static Provider configureProvider(Path pkcs11Config) throws IOException {
        if (pkcs11Config == null || !Files.isRegularFile(pkcs11Config)) {
            throw new IOException("PKCS#11 config file does not exist: " + pkcs11Config);
        }
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) {
            throw new IOException("SunPKCS11 provider unavailable in this JVM");
        }
        Provider configured = base.configure(pkcs11Config.toAbsolutePath().normalize().toString());
        Security.addProvider(configured);
        return configured;
    }

    public static KeyPairHandle loadHardwareKey(Provider provider, char[] pin, String alias)
            throws GeneralSecurityException, IOException {
        KeyStore ks = KeyStore.getInstance("PKCS11", provider);
        ks.load(null, pin);
        String effectiveAlias = alias;
        if (effectiveAlias == null || effectiveAlias.isBlank()) {
            var aliases = ks.aliases();
            if (!aliases.hasMoreElements()) {
                throw new GeneralSecurityException("PKCS#11 token has no key aliases");
            }
            effectiveAlias = aliases.nextElement();
        }
        var key = ks.getKey(effectiveAlias, pin);
        if (!(key instanceof PrivateKey privKey)) {
            throw new GeneralSecurityException("PKCS#11 alias '" + effectiveAlias + "' is not a private key");
        }
        Certificate cert = ks.getCertificate(effectiveAlias);
        PublicKey pubKey = cert != null ? cert.getPublicKey() : null;
        return new KeyPairHandle(effectiveAlias, privKey, pubKey);
    }

    public record KeyPairHandle(String alias, PrivateKey privateKey, PublicKey publicKey) {
    }
}
