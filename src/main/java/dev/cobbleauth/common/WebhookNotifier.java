package dev.cobbleauth.common;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Opt-in async webhook / Discord notifier for security events (brute-force bursts,
 * pending approvals, enrollments, and GeoIP anomalies). Raw IPs are redacted by default.
 */
public final class WebhookNotifier {
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration BURST_COOLDOWN = Duration.ofMinutes(2);

    private volatile String webhookUrl = "";
    private volatile Set<String> enabledEvents = Set.of("bruteforce", "pending", "enroll");
    private volatile boolean includeIp = false;
    private volatile String format = "text";
    private volatile Transport sender = new HttpTransport();

    private final Map<String, Instant> lastBurstAlertByKey = new ConcurrentHashMap<>();
    private final ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "CobbleAuth-Webhook");
        t.setDaemon(true);
        return t;
    });

    @FunctionalInterface
    public interface Transport {
        void postJson(URI uri, String jsonBody) throws Exception;
    }

    private static final class HttpTransport implements Transport {
        private final HttpClient client = HttpClient.newBuilder()
                .connectTimeout(HTTP_TIMEOUT)
                .build();

        @Override
        public void postJson(URI uri, String jsonBody) throws Exception {
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(HTTP_TIMEOUT)
                    .header("Content-Type", "application/json; charset=utf-8")
                    .header("User-Agent", "CobbleAuth/" + CobbleAuth.VERSION)
                    .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<Void> resp = client.send(request, HttpResponse.BodyHandlers.discarding());
            if (resp.statusCode() >= 400) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                        "Webhook returned HTTP " + resp.statusCode());
            }
        }
    }

    public void configure(String url, String rawEvents, boolean includeIp) {
        configure(url, rawEvents, includeIp, "text");
    }

    public void configure(String url, String rawEvents, boolean includeIp, String format) {
        this.webhookUrl = url == null ? "" : url.trim();
        this.includeIp = includeIp;
        String cleanFmt = format == null ? "text" : format.trim().toLowerCase(Locale.ROOT);
        this.format = ("discord".equals(cleanFmt) || "auto".equals(cleanFmt)) ? cleanFmt : "text";
        if (rawEvents == null || rawEvents.isBlank()) {
            this.enabledEvents = Set.of();
        } else {
            Set<String> set = new HashSet<>();
            for (String part : rawEvents.split(",")) {
                String clean = part.trim().toLowerCase(Locale.ROOT);
                if (!clean.isEmpty()) {
                    set.add(clean);
                }
            }
            this.enabledEvents = Collections.unmodifiableSet(set);
        }
    }

    void setTransportForTest(Transport transport) {
        this.sender = transport != null ? transport : new HttpTransport();
    }

    public boolean isEnabledFor(String eventType) {
        return !webhookUrl.isEmpty()
                && eventType != null
                && enabledEvents.contains(eventType.toLowerCase(Locale.ROOT));
    }

    public void notifyEnrollment(String accountName, String mode, String fingerprint, String ip) {
        if (!isEnabledFor("enroll")) {
            return;
        }
        String msg = "[CobbleAuth] Enrollment: player=" + safe(accountName)
                + " mode=" + safe(mode)
                + (fingerprint != null && !fingerprint.isEmpty() ? " fp=" + fingerprint : "")
                + formatIpSuffix(ip);
        dispatchAsync("enroll", msg);
    }

    public void notifyPending(String uuid, String name, String mode, boolean reclaim, String ip) {
        if (!isEnabledFor("pending")) {
            return;
        }
        String msg = "[CobbleAuth] Pending " + (reclaim ? "reclaim" : "approval")
                + ": player=" + safe(name)
                + " mode=" + safe(mode)
                + " uuid=" + safe(uuid)
                + formatIpSuffix(ip);
        dispatchAsync("pending", msg);
    }

    public void notifyBruteForceBurst(String ip, int recentFailures) {
        if (!isEnabledFor("bruteforce")) {
            return;
        }
        String key = ip == null ? "unknown" : ip;
        Instant now = Instant.now();
        Instant last = lastBurstAlertByKey.get(key);
        if (last != null && Duration.between(last, now).compareTo(BURST_COOLDOWN) < 0) {
            return;
        }
        if (lastBurstAlertByKey.size() > 1000) {
            lastBurstAlertByKey.clear();
        }
        lastBurstAlertByKey.put(key, now);
        String msg = "[CobbleAuth] Brute-force / rate-limit burst: failures=" + recentFailures
                + formatIpSuffix(ip);
        dispatchAsync("bruteforce", msg);
    }

    public void notifyGeoAnomaly(String accountName, String oldTag, String newTag) {
        if (!isEnabledFor("geoip")) {
            return;
        }
        String msg = "[CobbleAuth] GeoIP/ASN change for " + safe(accountName)
                + ": " + safe(oldTag) + " -> " + safe(newTag);
        dispatchAsync("geoip", msg);
    }

    private String formatIpSuffix(String ip) {
        if (!includeIp || ip == null || ip.isBlank()) {
            return "";
        }
        return " ip=" + ip;
    }

    private void dispatchAsync(String eventType, String content) {
        URI uri;
        try {
            uri = URI.create(webhookUrl);
            String scheme = uri.getScheme();
            if (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme)) {
                return;
            }
        } catch (IllegalArgumentException e) {
            return;
        }
        String payload = buildPayload(eventType, content, useDiscordEmbed(uri));
        executor.execute(() -> {
            try {
                sender.postJson(uri, payload);
            } catch (Exception e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                        "Failed sending webhook notification: " + e.getMessage());
            }
        });
    }

    private boolean useDiscordEmbed(URI uri) {
        if ("discord".equals(format)) {
            return true;
        }
        if ("auto".equals(format) && uri.getHost() != null) {
            String host = uri.getHost().toLowerCase(Locale.ROOT);
            return host.endsWith("discord.com") || host.endsWith("discordapp.com");
        }
        return false;
    }

    static String buildPayload(String eventType, String content) {
        return buildPayload(eventType, content, false);
    }

    static String buildPayload(String eventType, String content, boolean discordEmbed) {
        if (!discordEmbed) {
            return "{\"content\":" + jsonString(content)
                    + ",\"event\":" + jsonString(eventType)
                    + ",\"source\":\"cobbleauth\"}";
        }
        int color = switch (eventType == null ? "" : eventType.toLowerCase(Locale.ROOT)) {
            case "bruteforce" -> 15548997; // red
            case "pending" -> 16761035;    // amber
            case "geoip" -> 15105570;      // orange
            default -> 3853816;            // cyan
        };
        String title = "CobbleAuth · " + (eventType == null ? "event" : eventType.toUpperCase(Locale.ROOT));
        return "{\"embeds\":[{\"title\":" + jsonString(title)
                + ",\"description\":" + jsonString(content)
                + ",\"color\":" + color
                + ",\"timestamp\":" + jsonString(Instant.now().toString())
                + "}]}";
    }

    private static String safe(String v) {
        return v == null ? "" : v.replace('\n', ' ').replace('\r', ' ');
    }

    private static String jsonString(String value) {
        if (value == null) {
            return "\"\"";
        }
        StringBuilder sb = new StringBuilder(value.length() + 2);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }
}
