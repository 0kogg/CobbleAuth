package dev.cobbleauth.common;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Lightweight message localization table backed by bundled {@code assets/cobbleauth/lang/<locale>.json}
 * and optional {@code config/lang/<locale>.json} overrides. Machine-readable reason codes stay fixed.
 */
public final class Localization {
    private static final String DEFAULT_LOCALE = "en_us";
    private static volatile Map<String, String> messages = loadBundled(DEFAULT_LOCALE);

    private Localization() {
    }

    public static void load(Path configDir, String locale) {
        String normalized = normalizeLocale(locale);
        Map<String, String> merged = new LinkedHashMap<>(loadBundled(DEFAULT_LOCALE));
        if (!DEFAULT_LOCALE.equals(normalized)) {
            merged.putAll(loadBundled(normalized));
        }
        if (configDir != null) {
            Path override = configDir.resolve("lang").resolve(normalized + ".json");
            if (Files.isRegularFile(override)) {
                try {
                    String json = Files.readString(override, StandardCharsets.UTF_8);
                    merged.putAll(parseFlatStringMap(json));
                } catch (IOException | IllegalArgumentException e) {
                    CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                            "Failed loading custom language override " + override + ": " + e.getMessage());
                }
            }
        }
        messages = Collections.unmodifiableMap(merged);
    }

    public static String get(String key, String fallback) {
        if (key == null) {
            return fallback;
        }
        return messages.getOrDefault(key, fallback);
    }

    public static String format(String key, String fallback, Object... args) {
        String template = get(key, fallback);
        if (args == null || args.length == 0) {
            return template;
        }
        try {
            return String.format(Locale.ROOT, template, args);
        } catch (IllegalArgumentException e) {
            return template;
        }
    }

    private static Map<String, String> loadBundled(String locale) {
        String resourcePath = "/assets/cobbleauth/lang/" + locale + ".json";
        try (InputStream in = Localization.class.getResourceAsStream(resourcePath)) {
            if (in == null) {
                return Map.of();
            }
            String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return parseFlatStringMap(json);
        } catch (IOException | IllegalArgumentException e) {
            return Map.of();
        }
    }

    private static Map<String, String> parseFlatStringMap(String json) {
        Object parsed = MiniJson.parse(json);
        if (!(parsed instanceof Map<?, ?> rawMap)) {
            return Map.of();
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
            if (entry.getKey() != null && entry.getValue() != null) {
                out.put(entry.getKey().toString(), entry.getValue().toString());
            }
        }
        return out;
    }

    private static String normalizeLocale(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_LOCALE;
        }
        String clean = raw.trim().toLowerCase(Locale.ROOT).replace('-', '_');
        for (int i = 0; i < clean.length(); i++) {
            char c = clean.charAt(i);
            boolean valid = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
            if (!valid) {
                return DEFAULT_LOCALE;
            }
        }
        return clean;
    }
}
