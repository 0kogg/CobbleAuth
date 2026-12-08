package dev.cobbleauth.common;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Loads, validates, and saves client-only preferences in {@code config/cobbleauth-client.properties}.
 */
public final class ClientConfig {
    public static final String FILE_NAME = "cobbleauth-client.properties";

    public enum KeystoreMode {
        AUTO("auto", "Auto"),
        OS_KEYRING("os_keyring", "OS Keyring"),
        PASSPHRASE("passphrase", "Passphrase"),
        GAME_FOLDER("game_folder", "Game Folder"),
        MANUAL("manual", "Manual Path");

        private final String configValue;
        private final String displayName;

        KeystoreMode(String configValue, String displayName) {
            this.configValue = configValue;
            this.displayName = displayName;
        }

        public String configValue() {
            return this.configValue;
        }

        public String displayName() {
            return this.displayName;
        }

        public KeystoreMode next() {
            KeystoreMode[] all = values();
            return all[(this.ordinal() + 1) % all.length];
        }

        public static KeystoreMode parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return null;
            }
            String norm = raw.trim().toLowerCase(Locale.ROOT);
            for (KeystoreMode mode : values()) {
                if (mode.configValue.equals(norm) || mode.name().equalsIgnoreCase(norm)) {
                    return mode;
                }
            }
            return null;
        }
    }

    public enum VaultScope {
        SHARED("shared", "Shared PC Vault"),
        INSTANCE("instance", "This Instance Only");

        private final String configValue;
        private final String displayName;

        VaultScope(String configValue, String displayName) {
            this.configValue = configValue;
            this.displayName = displayName;
        }

        public String configValue() {
            return this.configValue;
        }

        public String displayName() {
            return this.displayName;
        }

        public VaultScope next() {
            VaultScope[] all = values();
            return all[(this.ordinal() + 1) % all.length];
        }

        public static VaultScope parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return null;
            }
            String norm = raw.trim().toLowerCase(Locale.ROOT);
            for (VaultScope scope : values()) {
                if (scope.configValue.equals(norm) || scope.name().equalsIgnoreCase(norm)) {
                    return scope;
                }
            }
            return null;
        }
    }

    private static final Set<String> KNOWN_KEYS = Set.of(
            "vault_scope",
            "keystore_mode",
            "manual_keystore_path",
            "strict_pinning",
            "require_transport_encryption",
            "auto_accept_invite_pins",
            "lock_keystore_on_disconnect",
            "send_client_version",
            "show_multiplayer_button",
            "update_checker",
            "show_update_badge");

    public record Values(
            VaultScope vaultScope,
            KeystoreMode keystoreMode,
            String manualKeystorePath,
            boolean strictPinning,
            boolean requireTransportEncryption,
            boolean autoAcceptInvitePins,
            boolean lockKeystoreOnDisconnect,
            boolean sendClientVersion,
            boolean showMultiplayerButton,
            boolean updateChecker,
            boolean showUpdateBadge) {

        public Values(
                KeystoreMode keystoreMode,
                String manualKeystorePath,
                boolean strictPinning,
                boolean requireTransportEncryption,
                boolean autoAcceptInvitePins,
                boolean lockKeystoreOnDisconnect,
                boolean sendClientVersion,
                boolean showMultiplayerButton,
                boolean updateChecker,
                boolean showUpdateBadge) {
            this(
                    VaultScope.SHARED,
                    keystoreMode,
                    manualKeystorePath,
                    strictPinning,
                    requireTransportEncryption,
                    autoAcceptInvitePins,
                    lockKeystoreOnDisconnect,
                    sendClientVersion,
                    showMultiplayerButton,
                    updateChecker,
                    showUpdateBadge);
        }

        public static Values defaults() {
            return new Values(
                    VaultScope.SHARED,
                    KeystoreMode.AUTO,
                    "",
                    false,
                    false,
                    true,
                    false,
                    true,
                    true,
                    true,
                    true);
        }

        public Values withVaultScope(VaultScope value) {
            return new Values(
                    value == null ? VaultScope.SHARED : value,
                    this.keystoreMode,
                    this.manualKeystorePath,
                    this.strictPinning,
                    this.requireTransportEncryption,
                    this.autoAcceptInvitePins,
                    this.lockKeystoreOnDisconnect,
                    this.sendClientVersion,
                    this.showMultiplayerButton,
                    this.updateChecker,
                    this.showUpdateBadge);
        }

        public Values withKeystoreMode(KeystoreMode value) {
            return new Values(
                    this.vaultScope,
                    value == null ? KeystoreMode.AUTO : value,
                    this.manualKeystorePath,
                    this.strictPinning,
                    this.requireTransportEncryption,
                    this.autoAcceptInvitePins,
                    this.lockKeystoreOnDisconnect,
                    this.sendClientVersion,
                    this.showMultiplayerButton,
                    this.updateChecker,
                    this.showUpdateBadge);
        }

        public Values withManualKeystorePath(String value) {
            return new Values(
                    this.vaultScope,
                    this.keystoreMode,
                    value == null ? "" : value.trim(),
                    this.strictPinning,
                    this.requireTransportEncryption,
                    this.autoAcceptInvitePins,
                    this.lockKeystoreOnDisconnect,
                    this.sendClientVersion,
                    this.showMultiplayerButton,
                    this.updateChecker,
                    this.showUpdateBadge);
        }

        public Values withStrictPinning(boolean value) {
            return new Values(
                    this.vaultScope,
                    this.keystoreMode,
                    this.manualKeystorePath,
                    value,
                    this.requireTransportEncryption,
                    this.autoAcceptInvitePins,
                    this.lockKeystoreOnDisconnect,
                    this.sendClientVersion,
                    this.showMultiplayerButton,
                    this.updateChecker,
                    this.showUpdateBadge);
        }

        public Values withRequireTransportEncryption(boolean value) {
            return new Values(
                    this.vaultScope,
                    this.keystoreMode,
                    this.manualKeystorePath,
                    this.strictPinning,
                    value,
                    this.autoAcceptInvitePins,
                    this.lockKeystoreOnDisconnect,
                    this.sendClientVersion,
                    this.showMultiplayerButton,
                    this.updateChecker,
                    this.showUpdateBadge);
        }

        public Values withAutoAcceptInvitePins(boolean value) {
            return new Values(
                    this.vaultScope,
                    this.keystoreMode,
                    this.manualKeystorePath,
                    this.strictPinning,
                    this.requireTransportEncryption,
                    value,
                    this.lockKeystoreOnDisconnect,
                    this.sendClientVersion,
                    this.showMultiplayerButton,
                    this.updateChecker,
                    this.showUpdateBadge);
        }

        public Values withLockKeystoreOnDisconnect(boolean value) {
            return new Values(
                    this.vaultScope,
                    this.keystoreMode,
                    this.manualKeystorePath,
                    this.strictPinning,
                    this.requireTransportEncryption,
                    this.autoAcceptInvitePins,
                    value,
                    this.sendClientVersion,
                    this.showMultiplayerButton,
                    this.updateChecker,
                    this.showUpdateBadge);
        }

        public Values withSendClientVersion(boolean value) {
            return new Values(
                    this.vaultScope,
                    this.keystoreMode,
                    this.manualKeystorePath,
                    this.strictPinning,
                    this.requireTransportEncryption,
                    this.autoAcceptInvitePins,
                    this.lockKeystoreOnDisconnect,
                    value,
                    this.showMultiplayerButton,
                    this.updateChecker,
                    this.showUpdateBadge);
        }

        public Values withShowMultiplayerButton(boolean value) {
            return new Values(
                    this.vaultScope,
                    this.keystoreMode,
                    this.manualKeystorePath,
                    this.strictPinning,
                    this.requireTransportEncryption,
                    this.autoAcceptInvitePins,
                    this.lockKeystoreOnDisconnect,
                    this.sendClientVersion,
                    value,
                    this.updateChecker,
                    this.showUpdateBadge);
        }

        public Values withUpdateChecker(boolean value) {
            return new Values(
                    this.vaultScope,
                    this.keystoreMode,
                    this.manualKeystorePath,
                    this.strictPinning,
                    this.requireTransportEncryption,
                    this.autoAcceptInvitePins,
                    this.lockKeystoreOnDisconnect,
                    this.sendClientVersion,
                    this.showMultiplayerButton,
                    value,
                    this.showUpdateBadge);
        }

        public Values withShowUpdateBadge(boolean value) {
            return new Values(
                    this.vaultScope,
                    this.keystoreMode,
                    this.manualKeystorePath,
                    this.strictPinning,
                    this.requireTransportEncryption,
                    this.autoAcceptInvitePins,
                    this.lockKeystoreOnDisconnect,
                    this.sendClientVersion,
                    this.showMultiplayerButton,
                    this.updateChecker,
                    value);
        }
    }

    private static Path configFile;
    private static volatile Values current = Values.defaults();

    private ClientConfig() {
    }

    public static synchronized void init(Path configDirectory) {
        init(configDirectory, msg -> CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, msg));
    }

    static synchronized void init(Path configDirectory, Consumer<String> errorLogger) {
        Consumer<String> log = errorLogger != null ? errorLogger : msg -> {};
        if (configDirectory == null) {
            current = Values.defaults();
            configFile = null;
            return;
        }
        try {
            Files.createDirectories(configDirectory);
            configFile = configDirectory.resolve(FILE_NAME);
            Values defaults = Values.defaults();
            if (!Files.exists(configFile)) {
                current = defaults;
                StorageFiles.storePropertiesAtomic(
                        configFile, toProperties(defaults), "CobbleAuth client preferences");
                return;
            }
            Properties props = new Properties();
            try (InputStream in = Files.newInputStream(configFile)) {
                props.load(in);
            }
            for (String key : props.stringPropertyNames()) {
                if (!KNOWN_KEYS.contains(key)) {
                    log.accept("[CobbleAuth] Unknown client config key '" + key + "' in "
                            + FILE_NAME + " (ignored)");
                }
            }
            current = new Values(
                    parseEnum(props, "vault_scope", defaults.vaultScope(), VaultScope::parse, log),
                    parseEnum(props, "keystore_mode", defaults.keystoreMode(), KeystoreMode::parse, log),
                    props.getProperty("manual_keystore_path", defaults.manualKeystorePath()).trim(),
                    parseBoolean(props, "strict_pinning", defaults.strictPinning(), log),
                    parseBoolean(props, "require_transport_encryption", defaults.requireTransportEncryption(), log),
                    parseBoolean(props, "auto_accept_invite_pins", defaults.autoAcceptInvitePins(), log),
                    parseBoolean(props, "lock_keystore_on_disconnect", defaults.lockKeystoreOnDisconnect(), log),
                    parseBoolean(props, "send_client_version", defaults.sendClientVersion(), log),
                    parseBoolean(props, "show_multiplayer_button", defaults.showMultiplayerButton(), log),
                    parseBoolean(props, "update_checker", defaults.updateChecker(), log),
                    parseBoolean(props, "show_update_badge", defaults.showUpdateBadge(), log));
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                    "Failed to load " + FILE_NAME + ", using defaults: " + e.getMessage());
            current = Values.defaults();
        }
    }

    public static Values values() {
        return current;
    }

    public static synchronized Values save(Values updated) throws IOException {
        Values next = updated == null ? Values.defaults() : updated;
        current = next;
        if (configFile != null) {
            StorageFiles.storePropertiesAtomic(configFile, toProperties(next), "CobbleAuth client preferences");
        }
        return next;
    }

    public static synchronized Values resetDefaults() throws IOException {
        return save(Values.defaults());
    }

    private static Properties toProperties(Values v) {
        Properties props = new Properties();
        props.setProperty("vault_scope", v.vaultScope().configValue());
        props.setProperty("keystore_mode", v.keystoreMode().configValue());
        props.setProperty("manual_keystore_path", v.manualKeystorePath());
        props.setProperty("strict_pinning", Boolean.toString(v.strictPinning()));
        props.setProperty("require_transport_encryption", Boolean.toString(v.requireTransportEncryption()));
        props.setProperty("auto_accept_invite_pins", Boolean.toString(v.autoAcceptInvitePins()));
        props.setProperty("lock_keystore_on_disconnect", Boolean.toString(v.lockKeystoreOnDisconnect()));
        props.setProperty("send_client_version", Boolean.toString(v.sendClientVersion()));
        props.setProperty("show_multiplayer_button", Boolean.toString(v.showMultiplayerButton()));
        props.setProperty("update_checker", Boolean.toString(v.updateChecker()));
        props.setProperty("show_update_badge", Boolean.toString(v.showUpdateBadge()));
        return props;
    }

    private static <E> E parseEnum(
            Properties props,
            String key,
            E fallback,
            java.util.function.Function<String, E> parser,
            Consumer<String> errorLogger) {
        String raw = props.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        E parsed = parser.apply(raw);
        if (parsed == null) {
            errorLogger.accept("[CobbleAuth] Invalid " + key + " '" + raw
                    + "' (using default: " + fallback + ")");
            return fallback;
        }
        return parsed;
    }

    private static boolean parseBoolean(
            Properties props, String key, boolean fallback, Consumer<String> errorLogger) {
        String raw = props.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        if ("true".equals(normalized) || "yes".equals(normalized) || "1".equals(normalized)) {
            return true;
        }
        if ("false".equals(normalized) || "no".equals(normalized) || "0".equals(normalized)) {
            return false;
        }
        errorLogger.accept("[CobbleAuth] Invalid boolean for client config '" + key + "': '" + raw
                + "' (using default: " + fallback + ")");
        return fallback;
    }
}
