package dev.endoauth.common;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Properties;
import java.util.function.Predicate;

/** Loader-agnostic initializer and shared services. */
public final class Endoauth {
    public static final System.Logger LOGGER = System.getLogger("Endoauth");
    public static final String NAMESPACE = "endoauth";
    public static final String SERVER_ID = "endoauth-server";
    public static final String VERSION = "0.1.0";

    private static Accounts accounts;
    private static PendingApprovals pendingApprovals;
    private static AuditLog audit;
    private static ReplayCache replays;
    private static RateLimiter limiter;
    private static boolean autoEnroll = true;
    private static boolean whitelistGate = false;
    private static int premiumProbeDelayMillis = 900;
    private static Predicate<String> autoEnrollGate;
    private static CompatScan.Report compatReport;
    private static PublicKey serverPublicKey;
    private static PrivateKey serverPrivateKey;
    private static String serverFingerprint;

    private Endoauth() {
    }

    public static void init(Path configDirectory) {
        try {
            Files.createDirectories(configDirectory);
            loadConfig(configDirectory);
            accounts = Accounts.load(configDirectory);
            pendingApprovals = PendingApprovals.load(configDirectory);
            audit = new AuditLog(configDirectory);
            replays = new ReplayCache();
            limiter = new RateLimiter();
            loadOrCreateServerIdentity(configDirectory);
            LOGGER.log(System.Logger.Level.INFO, "Endoauth core initialized; server fingerprint " + serverFingerprint);
        } catch (IOException | GeneralSecurityException e) {
            LOGGER.log(System.Logger.Level.ERROR, "Endoauth failed to initialize", e);
            throw new IllegalStateException("Endoauth failed to initialize", e);
        }
    }

    private static void loadConfig(Path directory) throws IOException {
        autoEnroll = true;
        whitelistGate = false;
        premiumProbeDelayMillis = 900;
        autoEnrollGate = null;
        compatReport = null;

        Path file = directory.resolve("endoauth.properties");
        if (!Files.exists(file)) {
            Properties defaults = new Properties();
            defaults.setProperty("auto_enroll", "true");
            defaults.setProperty("whitelist_gate", "false");
            defaults.setProperty("premium_probe_delay_ms", "900");
            try (OutputStream out = Files.newOutputStream(file)) {
                defaults.store(out, "Endoauth configuration");
            }
            return;
        }

        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            properties.load(in);
        }
        autoEnroll = Boolean.parseBoolean(properties.getProperty("auto_enroll", "true"));
        whitelistGate = Boolean.parseBoolean(properties.getProperty("whitelist_gate", "false"));
        try {
            int delay = Integer.parseInt(properties.getProperty("premium_probe_delay_ms", "900"));
            premiumProbeDelayMillis = Math.max(0, Math.min(5000, delay));
        } catch (NumberFormatException ignored) {
            premiumProbeDelayMillis = 900;
        }
    }

    public static boolean autoEnroll() {
        return autoEnroll;
    }

    public static boolean whitelistGateEnabled() {
        return whitelistGate;
    }

    public static int premiumProbeDelayMillis() {
        return premiumProbeDelayMillis;
    }

    public static void setAutoEnrollGate(Predicate<String> gate) {
        autoEnrollGate = gate;
    }

    /** Returns null when auto-enrollment is allowed, otherwise the kick reason code. */
    public static String autoEnrollBlockReason(String name) {
        if (!autoEnroll) {
            return "unknown_key";
        }
        if (autoEnrollGate != null && !autoEnrollGate.test(name)) {
            return "not_whitelisted";
        }
        return null;
    }

    public static boolean autoEnrollAllowed(String name) {
        return autoEnrollBlockReason(name) == null;
    }

    public static CompatScan.Report compatReport() {
        return compatReport;
    }

    public static void setCompatReport(CompatScan.Report report) {
        compatReport = report;
    }

    private static void loadOrCreateServerIdentity(Path directory)
            throws IOException, GeneralSecurityException {
        Path keyFile = directory.resolve("server.key");
        if (Files.exists(keyFile)) {
            String encoded = Files.readString(keyFile, StandardCharsets.UTF_8).trim();
            // Both halves are stored: the private key for signing challenges, the public key
            // for embedding the fingerprint in enrollment links.
            String[] parts = encoded.split(":");
            if (parts.length == 2) {
                serverPrivateKey = Crypto.decodePrivateKey(parts[0]);
                serverPublicKey = Crypto.decodePublicKey(parts[1]);
            } else {
                throw new IOException("Malformed server.key - regenerate it after backup");
            }
        } else {
            KeyPair pair = Crypto.generateKeyPair();
            serverPrivateKey = pair.getPrivate();
            serverPublicKey = pair.getPublic();
            Files.writeString(keyFile,
                    Crypto.encode(serverPrivateKey) + ":" + Crypto.encode(serverPublicKey),
                    StandardCharsets.UTF_8);
        }
        serverFingerprint = Crypto.fingerprint(serverPublicKey);
    }

    public static Accounts accounts() {
        return accounts;
    }

    public static PendingApprovals pendingApprovals() {
        return pendingApprovals;
    }

    public static AuditLog audit() {
        return audit;
    }

    public static ReplayCache replays() {
        return replays;
    }

    public static RateLimiter limiter() {
        return limiter;
    }

    public static PrivateKey serverPrivateKey() {
        return serverPrivateKey;
    }

    public static PublicKey serverPublicKey() {
        return serverPublicKey;
    }

    public static String serverFingerprint() {
        return serverFingerprint;
    }
}
