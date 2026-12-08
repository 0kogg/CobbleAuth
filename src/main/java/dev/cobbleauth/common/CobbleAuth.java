package dev.cobbleauth.common;

import java.io.IOException;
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
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.function.BiConsumer;
import java.util.function.Predicate;

/** Loader-agnostic initializer and shared services for CobbleAuth. */
public final class CobbleAuth {
    public static final System.Logger LOGGER = System.getLogger("CobbleAuth");
    public static final String NAMESPACE = "cobbleauth";
    public static final String SERVER_ID = "cobbleauth-server";
    public static final String VERSION = "1.1.0";

    private static final Duration ENROLLMENT_RATE_WINDOW = Duration.ofHours(1);
    private static final int MAX_PROBED_PREMIUM_NAMES = 10_000;
    private static final int MAX_ENROLLMENT_IP_BUCKETS = 10_000;
    private static final int MAX_CONCURRENT_PROBE_DELAYS = 64;

    private static Path configDirectory;
    private static CobbleAuthConfig.Values config = CobbleAuthConfig.Values.defaults();
    private static Accounts accounts;
    private static PendingApprovals pendingApprovals;
    private static InviteTokens inviteTokens;
    private static final DeviceLinkCodes deviceLinkCodes = new DeviceLinkCodes();
    private static AuditLog audit;
    private static ReplayCache replays;
    private static RateLimiter limiter;
    private static Stats stats = new Stats();
    private static SessionTracker sessions = new SessionTracker();
    private static final GeoIpAdvisor geoIp = new GeoIpAdvisor();
    private static final WebhookNotifier webhooks = new WebhookNotifier();
    private static final MetricsServer metricsServer = new MetricsServer();
    private static final UpdateChecker updateChecker = new UpdateChecker();

    private static final Set<String> probedPremiumNames = Collections.newSetFromMap(
            Collections.synchronizedMap(new LinkedHashMap<>(256, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
                    return size() > MAX_PROBED_PREMIUM_NAMES;
                }
            }));
    private static final Map<String, Deque<Instant>> enrollmentsByIp = Collections.synchronizedMap(
            new LinkedHashMap<>(256, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Deque<Instant>> eldest) {
                    return size() > MAX_ENROLLMENT_IP_BUCKETS;
                }
            });

    private static final ScheduledExecutorService SCHEDULER = Executors.newScheduledThreadPool(2, r -> {
        Thread t = new Thread(r, "CobbleAuth-Async");
        t.setDaemon(true);
        return t;
    });
    private static final Semaphore PROBE_DELAY_SLOTS = new Semaphore(MAX_CONCURRENT_PROBE_DELAYS);

    private static Predicate<String> autoEnrollGate;
    private static volatile BiConsumer<String, String> unknownKeyNotifier;
    private static CompatScan.Report compatReport;
    private static PublicKey serverPublicKey;
    private static PrivateKey serverPrivateKey;
    private static String serverFingerprint;

    private CobbleAuth() {
    }

    public static void init(Path configDir) {
        try {
            configDirectory = configDir;
            Files.createDirectories(configDir);
            autoEnrollGate = null;
            unknownKeyNotifier = null;
            compatReport = null;
            stats = new Stats();
            sessions = new SessionTracker();
            probedPremiumNames.clear();
            enrollmentsByIp.clear();

            loadConfig(configDir);
            audit = new AuditLog(configDir);
            audit.configure(config.auditRedactIps(), config.auditMaxBytes(), config.auditRetentionDays());
            accounts = Accounts.load(configDir);
            pendingApprovals = PendingApprovals.load(configDir);
            pendingApprovals.pruneExpired(config.pendingTtlHours());
            inviteTokens = InviteTokens.load(configDir);
            replays = new ReplayCache();
            limiter = new RateLimiter();
            updateChecker.resetNotifications();
            loadOrCreateServerIdentity(configDir);
            LOGGER.log(System.Logger.Level.INFO,
                    "CobbleAuth core initialized; server fingerprint " + serverFingerprint);
        } catch (IOException | GeneralSecurityException e) {
            LOGGER.log(System.Logger.Level.ERROR, "CobbleAuth failed to initialize", e);
            throw new IllegalStateException("CobbleAuth failed to initialize", e);
        }
    }

    private static void loadConfig(Path directory) throws IOException {
        config = CobbleAuthConfig.loadOrCreate(
                directory, msg -> LOGGER.log(System.Logger.Level.ERROR, msg));
        Localization.load(directory, config.locale());
        if (audit != null) {
            audit.configure(config.auditRedactIps(), config.auditMaxBytes(), config.auditRetentionDays());
        }
        if (config.geoipAnomalyAlerts()) {
            geoIp.load(directory);
        }
        webhooks.configure(
                config.webhookUrl(), config.webhookEvents(), config.webhookIncludeIp(), config.webhookFormat());
        metricsServer.reconfigure(config.metricsEnabled(), config.metricsPrometheusPort(), stats);
        if (pendingApprovals != null) {
            pendingApprovals.pruneExpired(config.pendingTtlHours());
        }
    }

    public static synchronized String reloadConfig() throws IOException {
        if (configDirectory == null) {
            throw new IllegalStateException("CobbleAuth config directory not initialized");
        }
        loadConfig(configDirectory);
        stats.recordReload();
        return "[CobbleAuth] Reloaded configuration:"
                + "\n  auto_enroll=" + config.autoEnroll()
                + "\n  whitelist_gate=" + config.whitelistGate()
                + "\n  premium_probe_delay_ms=" + config.premiumProbeDelayMillis()
                + "\n  max_devices_per_account=" + config.maxDevicesPerAccount()
                + "\n  reserved_names=" + config.reservedNames().size()
                + "\n  reserve_probed_premium_names=" + config.reserveProbedPremiumNames()
                + "\n  max_enrollments_per_ip_per_hour=" + config.maxEnrollmentsPerIpPerHour()
                + "\n  redact_kick_reasons=" + config.redactKickReasons()
                + "\n  server_host=" + (config.serverHost().isEmpty() ? "<unset>" : config.serverHost())
                + "\n  compat_mode=" + config.compatMode().configValue()
                + "\n  floodgate_mode=" + config.floodgateMode().configValue()
                + "\n  session_policy=" + config.sessionPolicy().configValue()
                + "\n  max_sessions_per_account=" + config.maxSessionsPerAccount()
                + "\n  lan_auth_enabled=" + config.lanAuthEnabled()
                + "\n  locale=" + config.locale()
                + "\n  login_timeout_seconds=" + config.loginTimeoutSeconds()
                + "\n  transport_encryption=" + config.transportEncryption()
                + "\n  metrics_enabled=" + config.metricsEnabled()
                + "\n  geoip_anomaly_alerts=" + config.geoipAnomalyAlerts()
                + "\n  update_checker=" + config.updateChecker()
                + "\n  pending_ttl_hours=" + config.pendingTtlHours()
                + "\n  min_client_version=" + (config.minClientVersion().isEmpty() ? "<unset>" : config.minClientVersion())
                + "\n  webhook_format=" + config.webhookFormat()
                + "\n  proxy_forwarding=" + config.proxyForwarding()
                + "\n  notify_enrollments_in_chat=" + config.notifyEnrollmentsInChat()
                + "\n  min_protocol=" + config.minProtocol()
                + "\n  download_url=" + config.downloadUrl()
                + "\n  status_beacon=" + config.statusBeacon();
    }

    public static void shutdown() {
        metricsServer.stop();
        sessions.clearAll();
    }

    public static ScheduledExecutorService scheduler() {
        return SCHEDULER;
    }

    public static Semaphore probeDelaySlots() {
        return PROBE_DELAY_SLOTS;
    }

    public static Path configDirectory() {
        return configDirectory;
    }

    public static CobbleAuthConfig.Values config() {
        return config;
    }

    public static boolean autoEnroll() {
        return config.autoEnroll();
    }

    public static boolean whitelistGateEnabled() {
        return config.whitelistGate();
    }

    public static synchronized void setWhitelistGate(boolean enabled) throws IOException {
        if (configDirectory == null) {
            throw new IllegalStateException("CobbleAuth config directory not initialized");
        }
        CobbleAuthConfig.setWhitelistGate(configDirectory, enabled);
        loadConfig(configDirectory);
    }

    public static boolean notifyEnrollmentsInChat() {
        return config.notifyEnrollmentsInChat();
    }

    public static synchronized void setNotifyEnrollmentsInChat(boolean enabled) throws IOException {
        if (configDirectory == null) {
            throw new IllegalStateException("CobbleAuth config directory not initialized");
        }
        CobbleAuthConfig.setNotifyEnrollmentsInChat(configDirectory, enabled);
        loadConfig(configDirectory);
    }

    public static int premiumProbeDelayMillis() {
        return config.premiumProbeDelayMillis();
    }

    public static int maxDevicesPerAccount() {
        return config.maxDevicesPerAccount();
    }

    public static Set<String> reservedNames() {
        return config.reservedNames();
    }

    public static boolean isReservedName(String name) {
        if (name == null || name.isBlank()) {
            return false;
        }
        return config.reservedNames().contains(name.trim().toLowerCase(Locale.ROOT));
    }

    public static boolean reserveProbedPremiumNames() {
        return config.reserveProbedPremiumNames();
    }

    public static void reserveProbedPremiumName(String name) {
        if (config.reserveProbedPremiumNames() && name != null && !name.isBlank()) {
            probedPremiumNames.add(name.trim().toLowerCase(Locale.ROOT));
        }
    }

    public static boolean isProbedPremiumNameReserved(String name) {
        if (!config.reserveProbedPremiumNames() || name == null || name.isBlank()) {
            return false;
        }
        return probedPremiumNames.contains(name.trim().toLowerCase(Locale.ROOT));
    }

    public static int maxEnrollmentsPerIpPerHour() {
        return config.maxEnrollmentsPerIpPerHour();
    }

    public static boolean allowEnrollmentForIp(String ip) {
        int limit = config.maxEnrollmentsPerIpPerHour();
        if (limit <= 0) {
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
            return timestamps.size() < limit;
        }
    }

    public static void recordEnrollmentForIp(String ip) {
        if (config.maxEnrollmentsPerIpPerHour() <= 0) {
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
        return config.redactKickReasons();
    }

    public static String serverHost() {
        return config.serverHost();
    }

    public static CompatScan.Mode compatMode() {
        return config.compatMode();
    }

    public static FloodgateBridge.Mode floodgateMode() {
        return config.floodgateMode();
    }

    public static int maxConfigBackups() {
        return config.maxConfigBackups();
    }

    public static SessionTracker.SessionPolicy sessionPolicy() {
        return config.sessionPolicy();
    }

    public static int maxSessionsPerAccount() {
        return config.maxSessionsPerAccount();
    }

    public static boolean lanAuthEnabled() {
        return config.lanAuthEnabled();
    }

    public static int loginTimeoutSeconds() {
        return config.loginTimeoutSeconds();
    }

    public static boolean geoipAnomalyAlerts() {
        return config.geoipAnomalyAlerts();
    }

    public static boolean transportEncryptionEnabled() {
        return config.transportEncryption();
    }

    public static void setAutoEnrollGate(Predicate<String> gate) {
        autoEnrollGate = gate;
    }

    /** Returns null when auto-enrollment is allowed, otherwise the kick reason code. */
    public static String autoEnrollBlockReason(String name) {
        if (!config.autoEnroll()) {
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
        CompatScan.Mode mode = config.compatMode();
        CompatScan.Report report = CompatScan.evaluate(
                loader,
                mode,
                onlineMode,
                enforceSecureProfile,
                mods,
                mixinFindings,
                CompatScan.isClassPresent("org.geysermc.floodgate.api.FloodgateApi"),
                config.floodgateMode());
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
                    "[CobbleAuth] Aborting server startup due to compat_mode=strict ("
                            + report.errorCount()
                            + " compatibility error(s)). Set compat_mode=warn or compat_mode=off"
                            + " in config/cobbleauth.properties to override.");
            throw new IllegalStateException(
                    "CobbleAuth compatibility preflight failed in strict mode ("
                            + report.errorCount() + " error(s)); see compatibility report above");
        }
    }

    private static void loadOrCreateServerIdentity(Path directory)
            throws IOException, GeneralSecurityException {
        Path keyFile = directory.resolve("server.key");
        if (Files.exists(keyFile)) {
            StorageFiles.setOwnerOnlyPermissions(keyFile);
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
            String payload = Crypto.encode(serverPrivateKey) + ":" + Crypto.encode(serverPublicKey);
            StorageFiles.snapshotBackup(directory, keyFile, config.maxConfigBackups(), true);
            StorageFiles.writeAtomic(keyFile, payload.getBytes(StandardCharsets.UTF_8), true);
        }
        serverFingerprint = Crypto.fingerprint(serverPublicKey);
    }

    public static Accounts accounts() {
        return accounts;
    }

    public static PendingApprovals pendingApprovals() {
        return pendingApprovals;
    }

    public static InviteTokens inviteTokens() {
        return inviteTokens;
    }

    public static DeviceLinkCodes deviceLinkCodes() {
        return deviceLinkCodes;
    }

    public static void setUnknownKeyNotifier(BiConsumer<String, String> notifier) {
        unknownKeyNotifier = notifier;
    }

    public static void notifyUnknownKeyAttempt(String playerName, String ip) {
        BiConsumer<String, String> notifier = unknownKeyNotifier;
        if (notifier != null) {
            notifier.accept(playerName, ip);
        }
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

    public static GeoIpAdvisor geoIp() {
        return geoIp;
    }

    public static WebhookNotifier webhooks() {
        return webhooks;
    }

    public static MetricsServer metricsServer() {
        return metricsServer;
    }

    public static UpdateChecker updateChecker() {
        return updateChecker;
    }

    public static boolean updateCheckerEnabled() {
        return config.updateChecker();
    }

    public static int pendingTtlHours() {
        return config.pendingTtlHours();
    }

    public static String minClientVersion() {
        return config.minClientVersion();
    }

    public static int minProtocol() {
        return Math.max(HandshakeWire.PROTOCOL_V1, config.minProtocol());
    }

    public static String downloadUrl() {
        String configured = config.downloadUrl();
        return (configured == null || configured.isBlank()) ? UpdateChecker.RELEASES_PAGE_URL : configured;
    }

    public static boolean statusBeaconEnabled() {
        return config.statusBeacon();
    }

    public static String webhookFormat() {
        return config.webhookFormat();
    }

    public static boolean proxyForwardingEnabled() {
        return "verify".equalsIgnoreCase(config.proxyForwarding());
    }

    public static String proxyPublicKey() {
        return config.proxyPublicKey();
    }

    public static int proxyMaxSkewSeconds() {
        return config.proxyMaxSkewSeconds();
    }

    /** Schedules an asynchronous update check shortly after startup if {@code update_checker=true}. */
    public static void scheduleStartupUpdateCheck() {
        scheduleUpdateCheckIf(config.updateChecker());
    }

    /** Schedules an asynchronous client update check if {@code cobbleauth-client.properties} enables it. */
    public static void scheduleClientUpdateCheck() {
        scheduleUpdateCheckIf(ClientConfig.values().updateChecker());
    }

    private static void scheduleUpdateCheckIf(boolean enabled) {
        if (!enabled) {
            return;
        }
        try {
            SCHEDULER.schedule(() -> updateChecker.checkAsync(), 3, java.util.concurrent.TimeUnit.SECONDS);
        } catch (RuntimeException ignored) {
            // Best-effort non-blocking check
        }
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
