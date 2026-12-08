package dev.cobbleauth.common;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Loads, migrates, and validates {@code config/cobbleauth.properties}.
 * Invalid or out-of-range values emit one clear ERROR naming the key/value and fall back to defaults.
 */
public final class CobbleAuthConfig {
    private static final Set<String> KNOWN_KEYS = Set.of(
            "auto_enroll",
            "whitelist_gate",
            "premium_probe_delay_ms",
            "max_devices_per_account",
            "reserved_names",
            "reserve_probed_premium_names",
            "max_enrollments_per_ip_per_hour",
            "redact_kick_reasons",
            "server_host",
            "compat_mode",
            "floodgate_mode",
            "max_config_backups",
            "audit_redact_ips",
            "audit_max_bytes",
            "audit_retention_days",
            "session_policy",
            "max_sessions_per_account",
            "lan_auth_enabled",
            "locale",
            "login_timeout_seconds",
            "geoip_anomaly_alerts",
            "transport_encryption",
            "metrics_enabled",
            "metrics_prometheus_port",
            "webhook_url",
            "webhook_events",
            "webhook_include_ip",
            "webhook_format",
            "update_checker",
            "pending_ttl_hours",
            "min_client_version",
            "proxy_forwarding",
            "proxy_public_key",
            "proxy_max_skew_seconds",
            "notify_enrollments_in_chat",
            "min_protocol",
            "download_url",
            "status_beacon");

    private static final Set<String> LEGACY_IGNORED_KEYS = Set.of("experimental_e2e_chat");

    public record Values(
            boolean autoEnroll,
            boolean whitelistGate,
            int premiumProbeDelayMillis,
            int maxDevicesPerAccount,
            Set<String> reservedNames,
            boolean reserveProbedPremiumNames,
            int maxEnrollmentsPerIpPerHour,
            boolean redactKickReasons,
            String serverHost,
            CompatScan.Mode compatMode,
            FloodgateBridge.Mode floodgateMode,
            int maxConfigBackups,
            boolean auditRedactIps,
            long auditMaxBytes,
            int auditRetentionDays,
            SessionTracker.SessionPolicy sessionPolicy,
            int maxSessionsPerAccount,
            boolean lanAuthEnabled,
            String locale,
            int loginTimeoutSeconds,
            boolean geoipAnomalyAlerts,
            boolean transportEncryption,
            boolean metricsEnabled,
            int metricsPrometheusPort,
            String webhookUrl,
            String webhookEvents,
            boolean webhookIncludeIp,
            String webhookFormat,
            boolean updateChecker,
            int pendingTtlHours,
            String minClientVersion,
            String proxyForwarding,
            String proxyPublicKey,
            int proxyMaxSkewSeconds,
            boolean notifyEnrollmentsInChat,
            int minProtocol,
            String downloadUrl,
            boolean statusBeacon) {

        public Values(
                boolean autoEnroll,
                boolean whitelistGate,
                int premiumProbeDelayMillis,
                int maxDevicesPerAccount,
                Set<String> reservedNames,
                boolean reserveProbedPremiumNames,
                int maxEnrollmentsPerIpPerHour,
                boolean redactKickReasons,
                String serverHost,
                CompatScan.Mode compatMode,
                FloodgateBridge.Mode floodgateMode,
                int maxConfigBackups,
                boolean auditRedactIps,
                long auditMaxBytes,
                int auditRetentionDays,
                SessionTracker.SessionPolicy sessionPolicy,
                int maxSessionsPerAccount,
                boolean lanAuthEnabled,
                String locale,
                int loginTimeoutSeconds,
                boolean geoipAnomalyAlerts,
                boolean transportEncryption,
                boolean metricsEnabled,
                int metricsPrometheusPort,
                String webhookUrl,
                String webhookEvents,
                boolean webhookIncludeIp,
                String webhookFormat,
                boolean updateChecker,
                int pendingTtlHours,
                String minClientVersion,
                String proxyForwarding,
                String proxyPublicKey,
                int proxyMaxSkewSeconds,
                boolean notifyEnrollmentsInChat,
                int minProtocol,
                String downloadUrl) {
            this(
                    autoEnroll,
                    whitelistGate,
                    premiumProbeDelayMillis,
                    maxDevicesPerAccount,
                    reservedNames,
                    reserveProbedPremiumNames,
                    maxEnrollmentsPerIpPerHour,
                    redactKickReasons,
                    serverHost,
                    compatMode,
                    floodgateMode,
                    maxConfigBackups,
                    auditRedactIps,
                    auditMaxBytes,
                    auditRetentionDays,
                    sessionPolicy,
                    maxSessionsPerAccount,
                    lanAuthEnabled,
                    locale,
                    loginTimeoutSeconds,
                    geoipAnomalyAlerts,
                    transportEncryption,
                    metricsEnabled,
                    metricsPrometheusPort,
                    webhookUrl,
                    webhookEvents,
                    webhookIncludeIp,
                    webhookFormat,
                    updateChecker,
                    pendingTtlHours,
                    minClientVersion,
                    proxyForwarding,
                    proxyPublicKey,
                    proxyMaxSkewSeconds,
                    notifyEnrollmentsInChat,
                    minProtocol,
                    downloadUrl,
                    true);
        }

        public static Values defaults() {
            return new Values(
                    true,
                    false,
                    900,
                    0,
                    Set.of(),
                    true,
                    5,
                    false,
                    "",
                    CompatScan.Mode.WARN,
                    FloodgateBridge.Mode.ENFORCE,
                    5,
                    false,
                    5L * 1024L * 1024L,
                    0,
                    SessionTracker.SessionPolicy.ALLOW_CONCURRENT,
                    0,
                    false,
                    "en_us",
                    30,
                    false,
                    false,
                    false,
                    0,
                    "",
                    "bruteforce,pending,enroll",
                    false,
                    "text",
                    true,
                    168,
                    "",
                    "off",
                    "",
                    30,
                    false,
                    HandshakeWire.PROTOCOL_V1,
                    UpdateChecker.RELEASES_PAGE_URL,
                    true);
        }
    }

    private CobbleAuthConfig() {
    }

    public static Values loadOrCreate(Path directory, Consumer<String> errorLogger) throws IOException {
        Path file = directory.resolve("cobbleauth.properties");
        Path legacyFile = directory.resolve("endoauth.properties");
        if (!Files.exists(file) && Files.exists(legacyFile)) {
            Properties legacy = new Properties();
            try (InputStream in = Files.newInputStream(legacyFile)) {
                legacy.load(in);
            }
            StorageFiles.storePropertiesAtomic(file, legacy, "CobbleAuth configuration (migrated from endoauth.properties)");
            CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                    "[CobbleAuth] Migrated legacy config/endoauth.properties -> config/cobbleauth.properties");
        }

        if (!Files.exists(file)) {
            Properties defaults = defaultProperties();
            StorageFiles.storePropertiesAtomic(file, defaults, "CobbleAuth configuration");
            return Values.defaults();
        }

        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            props.load(in);
        }
        return parse(props, errorLogger);
    }

    /** Persists {@code whitelist_gate} in {@code cobbleauth.properties} while keeping existing settings. */
    public static void setWhitelistGate(Path directory, boolean enabled) throws IOException {
        setProperty(directory, "whitelist_gate", Boolean.toString(enabled));
    }

    /** Persists {@code notify_enrollments_in_chat} in {@code cobbleauth.properties} while keeping existing settings. */
    public static void setNotifyEnrollmentsInChat(Path directory, boolean enabled) throws IOException {
        setProperty(directory, "notify_enrollments_in_chat", Boolean.toString(enabled));
    }

    private static void setProperty(Path directory, String key, String value) throws IOException {
        if (directory == null) {
            return;
        }
        Files.createDirectories(directory);
        Path file = directory.resolve("cobbleauth.properties");
        Properties props = Files.exists(file) ? new Properties() : defaultProperties();
        if (Files.exists(file)) {
            try (InputStream in = Files.newInputStream(file)) {
                props.load(in);
            }
        }
        props.setProperty(key, value);
        StorageFiles.storePropertiesAtomic(file, props, "CobbleAuth configuration");
    }

    public static Values parse(Properties props, Consumer<String> errorLogger) {
        Consumer<String> log = errorLogger != null
                ? errorLogger
                : msg -> CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, msg);
        Values def = Values.defaults();

        for (String key : props.stringPropertyNames()) {
            if (!KNOWN_KEYS.contains(key) && !LEGACY_IGNORED_KEYS.contains(key)) {
                log.accept("[CobbleAuth] Unknown config key '" + key + "' in cobbleauth.properties; ignoring.");
            }
        }

        return new Values(
                parseBoolean(props, "auto_enroll", def.autoEnroll(), log),
                parseBoolean(props, "whitelist_gate", def.whitelistGate(), log),
                parseIntInRange(props, "premium_probe_delay_ms", def.premiumProbeDelayMillis(), 0, 5000, log),
                parseIntInRange(props, "max_devices_per_account", def.maxDevicesPerAccount(), 0, 100, log),
                parseNameSet(props.getProperty("reserved_names", "")),
                parseBoolean(props, "reserve_probed_premium_names", def.reserveProbedPremiumNames(), log),
                parseIntInRange(props, "max_enrollments_per_ip_per_hour", def.maxEnrollmentsPerIpPerHour(), 0, 10000, log),
                parseBoolean(props, "redact_kick_reasons", def.redactKickReasons(), log),
                props.getProperty("server_host", def.serverHost()).trim(),
                CompatScan.Mode.parse(props.getProperty("compat_mode", "warn"), log),
                FloodgateBridge.Mode.parse(props.getProperty("floodgate_mode", "enforce"), log),
                parseIntInRange(props, "max_config_backups", def.maxConfigBackups(), 0, 50, log),
                parseBoolean(props, "audit_redact_ips", def.auditRedactIps(), log),
                parseLongInRange(props, "audit_max_bytes", def.auditMaxBytes(), 0L, 104_857_600L, log),
                parseIntInRange(props, "audit_retention_days", def.auditRetentionDays(), 0, 3650, log),
                SessionTracker.SessionPolicy.parse(props.getProperty("session_policy", "allow_concurrent"), log),
                parseIntInRange(props, "max_sessions_per_account", def.maxSessionsPerAccount(), 0, 100, log),
                parseBoolean(props, "lan_auth_enabled", def.lanAuthEnabled(), log),
                props.getProperty("locale", def.locale()).trim(),
                parseIntInRange(props, "login_timeout_seconds", def.loginTimeoutSeconds(), 5, 120, log),
                parseBoolean(props, "geoip_anomaly_alerts", def.geoipAnomalyAlerts(), log),
                parseBoolean(props, "transport_encryption", def.transportEncryption(), log),
                parseBoolean(props, "metrics_enabled", def.metricsEnabled(), log),
                parseIntInRange(props, "metrics_prometheus_port", def.metricsPrometheusPort(), 0, 65535, log),
                props.getProperty("webhook_url", def.webhookUrl()).trim(),
                props.getProperty("webhook_events", def.webhookEvents()).trim(),
                parseBoolean(props, "webhook_include_ip", def.webhookIncludeIp(), log),
                parseEnumString(props, "webhook_format", def.webhookFormat(), Set.of("text", "discord", "auto"), log),
                parseBoolean(props, "update_checker", def.updateChecker(), log),
                parseIntInRange(props, "pending_ttl_hours", def.pendingTtlHours(), 0, 87600, log),
                props.getProperty("min_client_version", def.minClientVersion()).trim(),
                parseEnumString(props, "proxy_forwarding", def.proxyForwarding(), Set.of("off", "verify"), log),
                props.getProperty("proxy_public_key", def.proxyPublicKey()).trim(),
                parseIntInRange(props, "proxy_max_skew_seconds", def.proxyMaxSkewSeconds(), 5, 300, log),
                parseBoolean(props, "notify_enrollments_in_chat", def.notifyEnrollmentsInChat(), log),
                parseIntInRange(props, "min_protocol", def.minProtocol(), 1, HandshakeWire.MAX_PROTOCOL_VERSION, log),
                props.getProperty("download_url", def.downloadUrl()).trim(),
                parseBoolean(props, "status_beacon", def.statusBeacon(), log));
    }

    private static Properties defaultProperties() {
        Values d = Values.defaults();
        Properties defaults = new Properties();
        defaults.setProperty("auto_enroll", Boolean.toString(d.autoEnroll()));
        defaults.setProperty("whitelist_gate", Boolean.toString(d.whitelistGate()));
        defaults.setProperty("premium_probe_delay_ms", Integer.toString(d.premiumProbeDelayMillis()));
        defaults.setProperty("max_devices_per_account", Integer.toString(d.maxDevicesPerAccount()));
        defaults.setProperty("reserved_names", "");
        defaults.setProperty("reserve_probed_premium_names", Boolean.toString(d.reserveProbedPremiumNames()));
        defaults.setProperty("max_enrollments_per_ip_per_hour", Integer.toString(d.maxEnrollmentsPerIpPerHour()));
        defaults.setProperty("redact_kick_reasons", Boolean.toString(d.redactKickReasons()));
        defaults.setProperty("server_host", d.serverHost());
        defaults.setProperty("compat_mode", d.compatMode().configValue());
        defaults.setProperty("floodgate_mode", d.floodgateMode().configValue());
        defaults.setProperty("max_config_backups", Integer.toString(d.maxConfigBackups()));
        defaults.setProperty("audit_redact_ips", Boolean.toString(d.auditRedactIps()));
        defaults.setProperty("audit_max_bytes", Long.toString(d.auditMaxBytes()));
        defaults.setProperty("audit_retention_days", Integer.toString(d.auditRetentionDays()));
        defaults.setProperty("session_policy", d.sessionPolicy().configValue());
        defaults.setProperty("max_sessions_per_account", Integer.toString(d.maxSessionsPerAccount()));
        defaults.setProperty("lan_auth_enabled", Boolean.toString(d.lanAuthEnabled()));
        defaults.setProperty("locale", d.locale());
        defaults.setProperty("login_timeout_seconds", Integer.toString(d.loginTimeoutSeconds()));
        defaults.setProperty("geoip_anomaly_alerts", Boolean.toString(d.geoipAnomalyAlerts()));
        defaults.setProperty("transport_encryption", Boolean.toString(d.transportEncryption()));
        defaults.setProperty("metrics_enabled", Boolean.toString(d.metricsEnabled()));
        defaults.setProperty("metrics_prometheus_port", Integer.toString(d.metricsPrometheusPort()));
        defaults.setProperty("webhook_url", d.webhookUrl());
        defaults.setProperty("webhook_events", d.webhookEvents());
        defaults.setProperty("webhook_include_ip", Boolean.toString(d.webhookIncludeIp()));
        defaults.setProperty("webhook_format", d.webhookFormat());
        defaults.setProperty("update_checker", Boolean.toString(d.updateChecker()));
        defaults.setProperty("pending_ttl_hours", Integer.toString(d.pendingTtlHours()));
        defaults.setProperty("min_client_version", d.minClientVersion());
        defaults.setProperty("proxy_forwarding", d.proxyForwarding());
        defaults.setProperty("proxy_public_key", d.proxyPublicKey());
        defaults.setProperty("proxy_max_skew_seconds", Integer.toString(d.proxyMaxSkewSeconds()));
        defaults.setProperty("notify_enrollments_in_chat", Boolean.toString(d.notifyEnrollmentsInChat()));
        defaults.setProperty("min_protocol", Integer.toString(d.minProtocol()));
        defaults.setProperty("download_url", d.downloadUrl());
        defaults.setProperty("status_beacon", Boolean.toString(d.statusBeacon()));
        return defaults;
    }

    private static String parseEnumString(
            Properties props, String key, String defaultValue, Set<String> allowed, Consumer<String> log) {
        String raw = props.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        if (allowed.contains(norm)) {
            return norm;
        }
        log.accept("[CobbleAuth] Invalid value for '" + key + "': '" + raw.trim()
                + "' (expected " + String.join("|", allowed) + "); using default " + defaultValue + ".");
        return defaultValue;
    }

    private static boolean parseBoolean(Properties props, String key, boolean defaultValue, Consumer<String> log) {
        String raw = props.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        String trimmed = raw.trim().toLowerCase(Locale.ROOT);
        if ("true".equals(trimmed)) {
            return true;
        }
        if ("false".equals(trimmed)) {
            return false;
        }
        log.accept("[CobbleAuth] Invalid boolean for '" + key + "': '" + raw.trim()
                + "' (expected true|false); using default " + defaultValue + ".");
        return defaultValue;
    }

    private static int parseIntInRange(
            Properties props, String key, int defaultValue, int min, int max, Consumer<String> log) {
        String raw = props.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            int parsed = Integer.parseInt(raw.trim());
            if (parsed < min || parsed > max) {
                log.accept("[CobbleAuth] Out-of-range integer for '" + key + "': '" + raw.trim()
                        + "' (expected " + min + ".." + max + "); using default " + defaultValue + ".");
                return defaultValue;
            }
            return parsed;
        } catch (NumberFormatException e) {
            log.accept("[CobbleAuth] Invalid integer for '" + key + "': '" + raw.trim()
                    + "' (expected " + min + ".." + max + "); using default " + defaultValue + ".");
            return defaultValue;
        }
    }

    private static long parseLongInRange(
            Properties props, String key, long defaultValue, long min, long max, Consumer<String> log) {
        String raw = props.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            long parsed = Long.parseLong(raw.trim());
            if (parsed < min || parsed > max) {
                log.accept("[CobbleAuth] Out-of-range integer for '" + key + "': '" + raw.trim()
                        + "' (expected " + min + ".." + max + "); using default " + defaultValue + ".");
                return defaultValue;
            }
            return parsed;
        } catch (NumberFormatException e) {
            log.accept("[CobbleAuth] Invalid integer for '" + key + "': '" + raw.trim()
                    + "' (expected " + min + ".." + max + "); using default " + defaultValue + ".");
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
}
