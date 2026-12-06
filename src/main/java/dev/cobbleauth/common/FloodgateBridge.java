package dev.cobbleauth.common;

import java.lang.reflect.Method;
import java.util.Locale;
import java.util.UUID;
import java.util.function.Consumer;

/** Reflection-only verification bridge to Geyser Floodgate without compile-time coupling. */
public final class FloodgateBridge {
    public enum Mode {
        ENFORCE,
        SHADOW,
        OFF;

        public String configValue() {
            return name().toLowerCase(Locale.ROOT);
        }

        public static Mode parse(String raw, Consumer<String> onInvalid) {
            if (raw == null || raw.isBlank()) {
                return ENFORCE;
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT)) {
                case "enforce" -> ENFORCE;
                case "shadow" -> SHADOW;
                case "off" -> OFF;
                default -> {
                    if (onInvalid != null) {
                        onInvalid.accept(
                                "[CobbleAuth] Invalid floodgate_mode '" + raw.trim() + "'; falling back to 'enforce'.");
                    }
                    yield ENFORCE;
                }
            };
        }
    }

    public record Identity(
            UUID uuid,
            String correctUsername,
            String gamertag,
            String xuid,
            boolean linked,
            UUID javaUniqueId) {
    }

    private record ReflectionCache(
            ClassLoader loader,
            Class<?> apiClass,
            Method getInstance,
            Method getPlayer,
            Class<?> playerClass,
            Method getCorrectUniqueId,
            Method getJavaUniqueId,
            Method getCorrectUsername,
            Method getUsername,
            Method getXuid,
            Method isLinked) {
    }

    private static volatile ReflectionCache reflectionCache;

    private FloodgateBridge() {
    }

    public static boolean isApiAvailable() {
        try {
            Class<?> apiClass = Class.forName(
                    "org.geysermc.floodgate.api.FloodgateApi",
                    false,
                    FloodgateBridge.class.getClassLoader());
            Method getInstance = apiClass.getMethod("getInstance");
            return getInstance.invoke(null) != null;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * Extracts and cross-verifies a {@code FloodgatePlayer} obtained from a connection channel
     * attribute against {@code FloodgateApi.getInstance().getPlayer(UUID)}. Returns {@code null}
     * unless the object is a live Floodgate-verified player with valid UUID, username, and XUID.
     */
    public static Identity verifyPlayerObject(Object rawAttr) {
        if (rawAttr == null) {
            return null;
        }
        try {
            ReflectionCache cache = resolveCache(rawAttr.getClass().getClassLoader());
            if (cache == null || !cache.playerClass().isInstance(rawAttr)) {
                return null;
            }
            UUID correctUuid = asUuid(cache.getCorrectUniqueId().invoke(rawAttr));
            UUID javaUuid = asUuid(cache.getJavaUniqueId().invoke(rawAttr));
            String correctUsername = asString(cache.getCorrectUsername().invoke(rawAttr));
            String gamertag = asString(cache.getUsername().invoke(rawAttr));
            String xuid = asString(cache.getXuid().invoke(rawAttr));
            boolean linked = Boolean.TRUE.equals(cache.isLinked().invoke(rawAttr));

            if (correctUuid == null || correctUsername == null || correctUsername.isBlank()
                    || xuid == null || xuid.isBlank()) {
                return null;
            }

            Object api = cache.getInstance().invoke(null);
            if (api == null) {
                return null;
            }
            UUID lookupKey = javaUuid != null ? javaUuid : correctUuid;
            Object registered = cache.getPlayer().invoke(api, lookupKey);
            if (registered == null || (registered != rawAttr && !registered.equals(rawAttr))) {
                return null;
            }

            String effectiveGamertag = (gamertag == null || gamertag.isBlank()) ? correctUsername : gamertag;
            return new Identity(correctUuid, correctUsername, effectiveGamertag, xuid, linked, javaUuid);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static ReflectionCache resolveCache(ClassLoader loader) {
        ReflectionCache current = reflectionCache;
        if (current != null && current.loader() == loader) {
            return current;
        }
        try {
            Class<?> apiClass = Class.forName("org.geysermc.floodgate.api.FloodgateApi", false, loader);
            Class<?> playerClass = Class.forName(
                    "org.geysermc.floodgate.api.player.FloodgatePlayer", false, loader);
            ReflectionCache built = new ReflectionCache(
                    loader,
                    apiClass,
                    apiClass.getMethod("getInstance"),
                    apiClass.getMethod("getPlayer", UUID.class),
                    playerClass,
                    playerClass.getMethod("getCorrectUniqueId"),
                    playerClass.getMethod("getJavaUniqueId"),
                    playerClass.getMethod("getCorrectUsername"),
                    playerClass.getMethod("getUsername"),
                    playerClass.getMethod("getXuid"),
                    playerClass.getMethod("isLinked"));
            reflectionCache = built;
            return built;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static UUID asUuid(Object value) {
        return value instanceof UUID u ? u : null;
    }

    private static String asString(Object value) {
        return value instanceof String s ? s : null;
    }
}
