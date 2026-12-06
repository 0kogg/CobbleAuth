package dev.cobbleauth.common;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * Cross-platform OS keyring detection and secret storage for wrapping {@code client.key}
 * without prompting the player on launch.
 *
 * <p>Supported backends:
 * <ul>
 *   <li>Linux: Secret Service ({@code secret-tool} for GNOME Keyring / KeePassXC / KWallet Secret Service)
 *       or KDE Wallet ({@code kwallet-query})</li>
 *   <li>macOS: Apple Keychain ({@code /usr/bin/security})</li>
 *   <li>Windows: DPAPI current-user encryption ({@code ProtectedData} via PowerShell)</li>
 * </ul>
 */
public final class OsKeyring {
    public enum Kind {
        NONE("None (Local file)"),
        LINUX_SECRET_SERVICE("Linux Secret Service"),
        LINUX_KWALLET("KDE Wallet (kwallet)"),
        MACOS_KEYCHAIN("macOS Keychain"),
        WINDOWS_DPAPI("Windows DPAPI");

        private final String displayName;

        Kind(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return this.displayName;
        }
    }

    public record Detection(Kind kind, String detail) {
        public boolean available() {
            return this.kind != Kind.NONE;
        }
    }

    interface Backend {
        Detection detect();

        Optional<String> loadSecret(Path configDir, String account);

        boolean storeSecret(Path configDir, String account, String secret);

        void deleteSecret(Path configDir, String account);
    }

    private static final String SERVICE_NAME = "cobbleauth";
    private static final String DPAPI_FILE_NAME = "client.keyring.dpapi";
    private static final long COMMAND_TIMEOUT_SECONDS = 4L;

    private static final Backend SYSTEM_BACKEND = new SystemBackend();
    private static volatile Backend backendOverride;

    private OsKeyring() {
    }

    static void setBackendForTest(Backend override) {
        backendOverride = override;
    }

    private static Backend activeBackend() {
        Backend override = backendOverride;
        return override != null ? override : SYSTEM_BACKEND;
    }

    public static Detection detect() {
        return activeBackend().detect();
    }

    public static String accountId(Path configDir) {
        if (configDir == null) {
            return "default";
        }
        String normalized = configDir.toAbsolutePath().normalize().toString();
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(normalized.getBytes(StandardCharsets.UTF_8));
            return "client-" + HexFormat.of().formatHex(digest, 0, 8);
        } catch (NoSuchAlgorithmException e) {
            return "client-default";
        }
    }

    public static Optional<String> loadSecret(Path configDir) {
        return activeBackend().loadSecret(configDir, accountId(configDir));
    }

    public static boolean storeSecret(Path configDir, String secret) {
        if (secret == null || secret.isEmpty()) {
            return false;
        }
        return activeBackend().storeSecret(configDir, accountId(configDir), secret);
    }

    public static void deleteSecret(Path configDir) {
        activeBackend().deleteSecret(configDir, accountId(configDir));
    }

    static Detection detectFromEnvironment(
            String osName,
            String desktopEnv,
            String dbusSessionAddress,
            boolean hasSecretTool,
            boolean secretServiceBusOwned,
            boolean hasKwalletQuery,
            boolean hasMacSecurity,
            boolean hasPowershell) {
        String os = osName == null ? "" : osName.toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            if (hasPowershell) {
                return new Detection(Kind.WINDOWS_DPAPI, "Windows CurrentUser DPAPI");
            }
            return new Detection(Kind.NONE, "PowerShell unavailable for DPAPI");
        }
        if (os.contains("mac") || os.contains("darwin")) {
            if (hasMacSecurity) {
                return new Detection(Kind.MACOS_KEYCHAIN, "/usr/bin/security");
            }
            return new Detection(Kind.NONE, "/usr/bin/security unavailable");
        }
        if (os.contains("linux") || os.contains("nix") || os.contains("bsd")) {
            boolean hasDbus = dbusSessionAddress != null && !dbusSessionAddress.isBlank();
            String desktop = desktopEnv == null ? "" : desktopEnv.trim();
            if (hasSecretTool && hasDbus && secretServiceBusOwned) {
                String label = desktop.isEmpty() ? "org.freedesktop.secrets" : desktop + " / Secret Service";
                return new Detection(Kind.LINUX_SECRET_SERVICE, label);
            }
            if (hasKwalletQuery && hasDbus) {
                return new Detection(Kind.LINUX_KWALLET, desktop.isEmpty() ? "kwallet-query" : desktop);
            }
            if (!hasDbus) {
                return new Detection(Kind.NONE, "No D-Bus desktop session");
            }
            if (!hasSecretTool && !hasKwalletQuery) {
                return new Detection(Kind.NONE, "secret-tool / kwallet-query not installed");
            }
            return new Detection(Kind.NONE, "No active org.freedesktop.secrets provider");
        }
        return new Detection(Kind.NONE, "Unsupported OS (" + osName + ")");
    }

    private static final class SystemBackend implements Backend {
        @Override
        public Detection detect() {
            String osName = System.getProperty("os.name", "");
            String lowerOs = osName.toLowerCase(Locale.ROOT);
            String desktop = System.getenv("XDG_CURRENT_DESKTOP");
            String dbus = System.getenv("DBUS_SESSION_BUS_ADDRESS");

            if (lowerOs.contains("win")) {
                boolean ps = findExecutable("powershell.exe") || findExecutable("pwsh");
                return detectFromEnvironment(osName, desktop, dbus, false, false, false, false, ps);
            }
            if (lowerOs.contains("mac") || lowerOs.contains("darwin")) {
                boolean sec = Files.isExecutable(Path.of("/usr/bin/security"));
                return detectFromEnvironment(osName, desktop, dbus, false, false, false, sec, false);
            }

            boolean hasSecretTool = findExecutable("secret-tool");
            boolean hasDbus = dbus != null && !dbus.isBlank();
            boolean secretBusOwned = hasSecretTool && hasDbus && checkSecretServiceOwner();
            boolean hasKwallet = !secretBusOwned && findExecutable("kwallet-query");
            return detectFromEnvironment(
                    osName, desktop, dbus, hasSecretTool, secretBusOwned, hasKwallet, false, false);
        }

        @Override
        public Optional<String> loadSecret(Path configDir, String account) {
            Detection detected = detect();
            return switch (detected.kind()) {
                case LINUX_SECRET_SERVICE -> runRead(
                        List.of("secret-tool", "lookup", "service", SERVICE_NAME, "account", account));
                case LINUX_KWALLET -> runRead(
                        List.of("kwallet-query", "-r", SERVICE_NAME + ":" + account, "kdewallet"));
                case MACOS_KEYCHAIN -> runRead(
                        List.of("/usr/bin/security", "find-generic-password",
                                "-s", SERVICE_NAME, "-a", account, "-w"));
                case WINDOWS_DPAPI -> loadWindowsDpapi(configDir);
                case NONE -> Optional.empty();
            };
        }

        @Override
        public boolean storeSecret(Path configDir, String account, String secret) {
            Detection detected = detect();
            return switch (detected.kind()) {
                case LINUX_SECRET_SERVICE -> runWrite(
                        List.of("secret-tool", "store", "--label=CobbleAuth Keystore",
                                "service", SERVICE_NAME, "account", account),
                        secret);
                case LINUX_KWALLET -> runWrite(
                        List.of("kwallet-query", "-w", SERVICE_NAME + ":" + account, "kdewallet"),
                        secret);
                case MACOS_KEYCHAIN -> runStatus(List.of(
                        "/usr/bin/security", "add-generic-password", "-U",
                        "-s", SERVICE_NAME, "-a", account, "-w", secret));
                case WINDOWS_DPAPI -> storeWindowsDpapi(configDir, secret);
                case NONE -> false;
            };
        }

        @Override
        public void deleteSecret(Path configDir, String account) {
            Detection detected = detect();
            switch (detected.kind()) {
                case LINUX_SECRET_SERVICE -> runStatus(
                        List.of("secret-tool", "clear", "service", SERVICE_NAME, "account", account));
                case MACOS_KEYCHAIN -> runStatus(List.of(
                        "/usr/bin/security", "delete-generic-password",
                        "-s", SERVICE_NAME, "-a", account));
                case WINDOWS_DPAPI -> {
                    if (configDir != null) {
                        try {
                            Files.deleteIfExists(configDir.resolve(DPAPI_FILE_NAME));
                        } catch (IOException ignored) {
                        }
                    }
                }
                case LINUX_KWALLET, NONE -> {
                    // Best-effort cleanup
                }
            }
        }

        private Optional<String> loadWindowsDpapi(Path configDir) {
            if (configDir == null) {
                return Optional.empty();
            }
            Path dpapiFile = configDir.resolve(DPAPI_FILE_NAME);
            if (!Files.isRegularFile(dpapiFile)) {
                return Optional.empty();
            }
            try {
                String encoded = Files.readString(dpapiFile, StandardCharsets.UTF_8).trim();
                if (encoded.isEmpty()) {
                    return Optional.empty();
                }
                String ps = findExecutable("powershell.exe") ? "powershell.exe" : "pwsh";
                String script = "Add-Type -AssemblyName System.Security; "
                        + "$b = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); "
                        + "$p = [System.Security.Cryptography.ProtectedData]::Unprotect("
                        + "$b, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); "
                        + "[Console]::Out.Write([Text.Encoding]::UTF8.GetString($p))";
                return runPipe(List.of(ps, "-NoProfile", "-NonInteractive", "-Command", script), encoded);
            } catch (IOException e) {
                return Optional.empty();
            }
        }

        private boolean storeWindowsDpapi(Path configDir, String secret) {
            if (configDir == null) {
                return false;
            }
            String ps = findExecutable("powershell.exe") ? "powershell.exe" : "pwsh";
            String script = "Add-Type -AssemblyName System.Security; "
                    + "$plain = [Text.Encoding]::UTF8.GetBytes([Console]::In.ReadToEnd()); "
                    + "$enc = [System.Security.Cryptography.ProtectedData]::Protect("
                    + "$plain, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); "
                    + "[Console]::Out.Write([Convert]::ToBase64String($enc))";
            Optional<String> encrypted = runPipe(
                    List.of(ps, "-NoProfile", "-NonInteractive", "-Command", script), secret);
            if (encrypted.isEmpty() || encrypted.get().isBlank()) {
                return false;
            }
            try {
                StorageFiles.writeAtomic(
                        configDir.resolve(DPAPI_FILE_NAME),
                        encrypted.get().trim().getBytes(StandardCharsets.UTF_8),
                        true);
                return true;
            } catch (IOException e) {
                return false;
            }
        }
    }

    private static boolean checkSecretServiceOwner() {
        if (findExecutable("gdbus")) {
            Optional<String> out = runRead(List.of(
                    "gdbus", "call", "--session",
                    "--dest", "org.freedesktop.DBus",
                    "--object-path", "/org/freedesktop/DBus",
                    "--method", "org.freedesktop.DBus.NameHasOwner",
                    "org.freedesktop.secrets"));
            if (out.isPresent()) {
                return out.get().contains("true");
            }
        }
        if (findExecutable("busctl")) {
            Optional<String> out = runRead(List.of(
                    "busctl", "--user", "status", "org.freedesktop.secrets"));
            if (out.isPresent()) {
                return !out.get().isBlank();
            }
        }
        // Fallback: probe secret-tool directly (exit 0 or 1 without connection error)
        return runNonErrorProbe(List.of("secret-tool", "lookup", "service", SERVICE_NAME, "account", "__probe__"));
    }

    private static boolean runNonErrorProbe(List<String> command) {
        try {
            Process p = new ProcessBuilder(command).start();
            if (!p.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return false;
            }
            int code = p.exitValue();
            if (code == 0 || code == 1) {
                String err = readAll(p.getErrorStream()).toLowerCase(Locale.ROOT);
                return !err.contains("cannot autolaunch") && !err.contains("could not connect");
            }
            return false;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        }
    }

    private static boolean findExecutable(String name) {
        String path = System.getenv("PATH");
        if (path == null || path.isBlank()) {
            return false;
        }
        String separator = System.getProperty("path.separator", ":");
        for (String dir : path.split(java.util.regex.Pattern.quote(separator))) {
            if (dir.isBlank()) {
                continue;
            }
            try {
                Path candidate = Path.of(dir, name);
                if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                    return true;
                }
            } catch (RuntimeException ignored) {
            }
        }
        return false;
    }

    private static Optional<String> runRead(List<String> command) {
        return runPipe(command, null);
    }

    private static Optional<String> runPipe(List<String> command, String stdinText) {
        try {
            Process p = new ProcessBuilder(command).start();
            if (stdinText != null) {
                try (OutputStream out = p.getOutputStream()) {
                    out.write(stdinText.getBytes(StandardCharsets.UTF_8));
                    out.flush();
                }
            } else {
                p.getOutputStream().close();
            }
            if (!p.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return Optional.empty();
            }
            if (p.exitValue() != 0) {
                return Optional.empty();
            }
            String result = readAll(p.getInputStream()).trim();
            return result.isEmpty() ? Optional.empty() : Optional.of(result);
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return Optional.empty();
        }
    }

    private static boolean runWrite(List<String> command, String stdinText) {
        try {
            Process p = new ProcessBuilder(command).start();
            try (OutputStream out = p.getOutputStream()) {
                out.write(stdinText.getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
            if (!p.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return false;
            }
            return p.exitValue() == 0;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        }
    }

    private static boolean runStatus(List<String> command) {
        try {
            Process p = new ProcessBuilder(command).start();
            p.getOutputStream().close();
            if (!p.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return false;
            }
            return p.exitValue() == 0;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        }
    }

    private static String readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        in.transferTo(out);
        return out.toString(StandardCharsets.UTF_8);
    }
}
