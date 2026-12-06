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
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;

/** Loader-agnostic initializer and shared services. */
public final class Endoauth {
    public static final System.Logger LOGGER = System.getLogger("Endoauth");
    public static final String NAMESPACE = "endoauth";
    public static final String SERVER_ID = "endoauth-server";
    public static final String VERSION = "0.1.0";

    private static final Duration ENROLLMENT_RATE_WINDOW = Duration.ofHours(1);

    private static Path configDirectory;
    private static Accounts accounts;
    private static PendingApprovals pendingApprovals;
    private static AuditLog audit;
    private static ReplayCache replays;
    private static RateLimiter limiter;
    private static Stats stats = new Stats();
    private static SessionTracker sessions = new SessionTracker();
    private static final Set<String> probedPremiumNames = ConcurrentHashMap.newKeySet();
    private static final ConcurrentHashMap<String, Deque<Instant>> enrollmentsByIp = new ConcurrentHashMap<>();

    private static boolean autoEnroll = true;
    private static boolean whitelistGate = false;
    private static int premiumProbeDelayMillis = 900;
    private static int maxDevicesPerAccount = 0;
    private static volatile Set<String> reservedNames = Set.of();
    private static boolean reserveProbedPremiumNames = true;
    private static int maxEnrollmentsPerIpPerHour = 0;
    private static boolean redactKickReasons = false;
    private static String serverHost = "";
    private static CompatScan.Mode compatMode = CompatScan.Mode.WARN;
    private static FloodgateBridge.Mode floodgateMode = FloodgateBridge.Mode.ENFORCE;

    private static Predicate<String> autoEnrollGate;
    private static CompatScan.Report compatReport;
    private static PublicKey serverPublicKey;
    private static PrivateKey serverPrivateKey;
    private static String serverFingerprint;

    private Endoauth() {
    }

    public static void init(Path configDir) {
        try {
            configDirectory = configDir;
            Files.createDirectories(configDir);
            autoEnrollGate = null;
            compatReport = null;
            stats = new Stats();
            sessions = new SessionTracker();
            probedPremiumNames.clear();
            enrollmentsByIp.clear();

            loadConfig(configDir);
            accounts = Accounts.load(configDir);
            pendingApprovals = PendingApprovals.load(configDir);
            audit = new AuditLog(configDir);
            replays = new ReplayCache();
            limiter = new RateLimiter();
            loadOrCreateServerIdentity(configDir);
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
        maxDevicesPerAccount = 0;
        reservedNames = Set.of();
        reserveProbedPremiumNames = true;
        maxEnrollmentsPerIpPerHour = 0;
        redactKickReasons = false;
        serverHost = "";
        compatMode = CompatScan.Mode.WARN;
        floodgateMode = FloodgateBridge.Mode.ENFORCE;

        Path file = directory.resolve("endoauth.properties");
        if (!Files.exists(file)) {
            Properties defaults = new Properties();
            defaults.setProperty("auto_enroll", "true");
            defaults.setProperty("whitelist_gate", "false");
            defaults.setProperty("premium_probe_delay_ms", "900");
            defaults.setProperty("max_devices_per_account", "0");
            defaults.setProperty("reserved_names", "");
            defaults.setProperty("reserve_probed_premium_names", "true");
            defaults.setProperty("max_enrollments_per_ip_per_hour", "0");
            defaults.setProperty("redact_kick_reasons", "false");
            defaults.setProperty("server_host", "");
            defaults.setProperty("compat_mode", "warn");
            defaults.setProperty("floodgate_mode", "enforce");
            try (OutputStream out = Files.newOutputStream(file)) {
                defaults.store(out, "Endoauth configuration");
            }
            return;
        }

        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            properties.load(in);
        }
        autoEnroll = Boolean.parseBoolean(properties.getProperty("auto_enroll", "true").trim());
        whitelistGate = Boolean.parseBoolean(properties.getProperty("whitelist_gate", "false").trim());
        premiumProbeDelayMillis = parseClampedInt(properties.getProperty("premium_probe_delay_ms"), 900, 0, 5000);
        maxDevicesPerAccount = parseClampedInt(properties.getProperty("max_devices_per_account"), 0, 0, 100);
        reservedNames = parseNameSet(properties.getProperty("reserved_names", ""));
        reserveProbedPremiumNames = Boolean.parseBoolean(
                properties.getProperty("reserve_probed_premium_names", "true").trim());
        maxEnrollmentsPerIpPerHour = parseClampedInt(
                properties.getProperty("max_enrollments_per_ip_per_hour"), 0, 0, 10000);
        redactKickReasons = Boolean.parseBoolean(properties.getProperty("redact_kick_reasons", "false").trim());
        serverHost = properties.getProperty("server_host", "").trim();
        compatMode = CompatScan.Mode.parse(
                properties.getProperty("compat_mode", "warn"),
                msg -> LOGGER.log(System.Logger.Level.WARNING, msg));
        floodgateMode = FloodgateBridge.Mode.parse(
                properties.getProperty("floodgate_mode", "enforce"),
                msg -> LOGGER.log(System.Logger.Level.WARNING, msg));
    }

    public static synchronized String reloadConfig() throws IOException {
        if (configDirectory == null) {
            throw new IllegalStateException("Endoauth config directory not initialized");
        }
        loadConfig(configDirectory);
        stats.recordReload();
        return "[Endoauth] Reloaded configuration:"
                + "\n  auto_enroll=" + autoEnroll
                + "\n  whitelist_gate=" + whitelistGate
                + "\n  premium_probe_delay_ms=" + premiumProbeDelayMillis
                + "\n  max_devices_per_account=" + maxDevicesPerAccount
                + "\n  reserved_names=" + reservedNames.size()
                + "\n  reserve_probed_premium_names=" + reserveProbedPremiumNames
                + "\n  max_enrollments_per_ip_per_hour=" + maxEnrollmentsPerIpPerHour
                + "\n  redact_kick_reasons=" + redactKickReasons
                + "\n  server_host=" + (serverHost.isEmpty() ? "<unset>" : serverHost)
                + "\n  compat_mode=" + compatMode.configValue()
                + "\n  floodgate_mode=" + floodgateMode.configValue();
    }

    private static int parseClampedInt(String raw, int defaultValue, int min, int max) {
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            int value = Integer.parseInt(raw.trim());
            return Math.max(min, Math.min(max, value));
        } catch (NumberFormatException ignored) {
            return defaultValue;
        }
    }

    private static Set<String> parseNameSet(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        Set<String> names = new HashSet<>();
        for (String entry : raw.split(",")) {
            String trimmed = entry.trim().toLowerCase(Locale.ROOT);
            if (!trimmed.isEmpty()) {
                names.add(trimmed);
            }
        }
        return Collections.unmodifiableSet(names);
    }

    public static Path configDirectory() {
        return configDirectory;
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

    public static int maxDevicesPerAccount() {
        return maxDevicesPerAccount;
    }

    public static Set<String> reservedNames() {
        return reservedNames;
    }

    public static boolean isReservedName(String name) {
        if (name == null || name.isBlank()) {
            return false;
        }
        return reservedNames.contains(name.trim().toLowerCase(Locale.ROOT));
    }

    public static boolean reserveProbedPremiumNames() {
        return reserveProbedPremiumNames;
    }

    public static void reserveProbedPremiumName(String name) {
        if (reserveProbedPremiumNames && name != null && !name.isBlank()) {
            probedPremiumNames.add(name.trim().toLowerCase(Locale.ROOT));
        }
    }

    public static boolean isProbedPremiumNameReserved(String name) {
        if (!reserveProbedPremiumNames || name == null || name.isBlank()) {
            return false;
        }
        return probedPremiumNames.contains(name.trim().toLowerCase(Locale.ROOT));
    }

    public static int maxEnrollmentsPerIpPerHour() {
        return maxEnrollmentsPerIpPerHour;
    }

    public static boolean allowEnrollmentForIp(String ip) {
        if (maxEnrollmentsPerIpPerHour <= 0) {
            return true;
        }
        String key = (ip == null || ip.isBlank()) ? "unknown" : ip;
        Deque<Instant> timestamps = enrollmentsByIp.get(key);
        if (timestamps == null) {
            return true;
        }
        Instant now = Instant.now();
        synchronized (timestamps) {
            timestamps.removeIf(t -> Duration.between(t, now).compareTo(ENROLLMENT_RATE_WINDOW) > 0);
            return timestamps.size() < maxEnrollmentsPerIpPerHour;
        }
    }

    public static void recordEnrollmentForIp(String ip) {
        if (maxEnrollmentsPerIpPerHour <= 0) {
            return;
        }
        String key = (ip == null || ip.isBlank()) ? "unknown" : ip;
        Deque<Instant> timestamps = enrollmentsByIp.computeIfAbsent(key, ignored -> new ArrayDeque<>());
        Instant now = Instant.now();
        synchronized (timestamps) {
            timestamps.removeIf(t -> Duration.between(t, now).compareTo(ENROLLMENT_RATE_WINDOW) > 0);
            timestamps.addLast(now);
        }
    }

    public static boolean redactKickReasons() {
        return redactKickReasons;
    }

    public static String serverHost() {
        return serverHost;
    }

    public static CompatScan.Mode compatMode() {
        return compatMode;
    }

    public static FloodgateBridge.Mode floodgateMode() {
        return floodgateMode;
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

    /** Evaluates startup compatibility, stores/logs the report, and aborts in strict mode on errors. */
    public static void runStartupPreflight(
            String loader,
            boolean onlineMode,
            boolean enforceSecureProfile,
            boolean isSingleplayer,
            java.util.List<CompatScan.ModInfo> mods,
            java.util.List<CompatScan.MixinFinding> mixinFindings) {
        CompatScan.Mode mode = compatMode;
        CompatScan.Report report = CompatScan.evaluate(
                loader,
                mode,
                onlineMode,
                enforceSecureProfile,
                mods,
                mixinFindings,
                CompatScan.isClassPresent("org.geysermc.floodgate.api.FloodgateApi"),
                floodgateMode);
        compatReport = report;

        System.Logger.Level logLevel = report.hasErrors()
                ? System.Logger.Level.ERROR
                : ("WARN".equals(report.verdict())
                        ? System.Logger.Level.WARNING
                        : System.Logger.Level.INFO);
        LOGGER.log(logLevel, report.format());

        if (mode == CompatScan.Mode.STRICT && report.hasErrors() && !isSingleplayer) {
            if (audit != null) {
                audit.record("compat_abort", "server", loader, "errors=" + report.errorCount());
            }
            LOGGER.log(System.Logger.Level.ERROR,
                    "[Endoauth] Aborting server startup due to compat_mode=strict ("
                            + report.errorCount()
                            + " compatibility error(s)). Set compat_mode=warn or compat_mode=off"
                            + " in config/endoauth.properties to override.");
            throw new IllegalStateException(
                    "Endoauth compatibility preflight failed in strict mode ("
                            + report.errorCount() + " error(s)); see compatibility report above");
        }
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

    public static Stats stats() {
        return stats;
    }

    public static SessionTracker sessions() {
        return sessions;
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
