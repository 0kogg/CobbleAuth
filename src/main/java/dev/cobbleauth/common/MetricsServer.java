package dev.cobbleauth.common;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Optional Prometheus text-format exporter bound strictly to loopback ({@code 127.0.0.1})
 * when {@code metrics_enabled=true} and {@code metrics_prometheus_port > 0}.
 */
public final class MetricsServer {
    private HttpServer server;
    private int boundPort;

    public synchronized void reconfigure(boolean enabled, int port, Stats stats) {
        if (!enabled || port <= 0) {
            stop();
            return;
        }
        if (server != null && boundPort == port) {
            return;
        }
        stop();
        try {
            HttpServer http = HttpServer.create(
                    new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 8);
            http.createContext("/metrics", exchange -> {
                byte[] body = formatPrometheus(stats).getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
                exchange.sendResponseHeaders(200, body.length);
                try (var out = exchange.getResponseBody()) {
                    out.write(body);
                }
            });
            http.setExecutor(null);
            http.start();
            server = http;
            boundPort = http.getAddress().getPort();
            CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                    "Prometheus metrics endpoint listening on http://127.0.0.1:" + boundPort + "/metrics");
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR,
                    "Failed starting metrics HTTP server on port " + port, e);
        }
    }

    public synchronized void stop() {
        if (server != null) {
            server.stop(0);
            server = null;
            boundPort = 0;
        }
    }

    public synchronized int port() {
        return boundPort;
    }

    public static String formatPrometheus(Stats stats) {
        if (stats == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        counter(sb, "cobbleauth_auth_success_total", "Total successful logins", stats.authSuccess());
        counter(sb, "cobbleauth_premium_probes_total", "Total Mojang premium probes initiated", stats.premiumProbes());
        counter(sb, "cobbleauth_key_fallbacks_total", "Total key challenge fallbacks", stats.keyFallbacks());
        counter(sb, "cobbleauth_rate_limited_total", "Total rate-limited connection attempts", stats.rateLimited());
        counter(sb, "cobbleauth_enrollments_total", "Total key enrollments", stats.enrollments());
        counter(sb, "cobbleauth_premium_autobinds_total", "Total premium auto-binds", stats.premiumAutoBinds());
        counter(sb, "cobbleauth_premium_pending_total", "Total premium pending entries created", stats.premiumPending());
        counter(sb, "cobbleauth_floodgate_logins_total", "Total verified Floodgate logins", stats.floodgateLogins());
        counter(sb, "cobbleauth_floodgate_autobinds_total", "Total Floodgate auto-binds", stats.floodgateAutoBinds());
        counter(sb, "cobbleauth_floodgate_pending_total", "Total Floodgate pending entries created", stats.floodgatePending());
        counter(sb, "cobbleauth_config_reloads_total", "Total configuration reloads", stats.reloads());
        Map<String, Long> failures = stats.failuresByReason();
        if (!failures.isEmpty()) {
            sb.append("# HELP cobbleauth_auth_failures_total Failed authentication attempts by reason\n");
            sb.append("# TYPE cobbleauth_auth_failures_total counter\n");
            for (Map.Entry<String, Long> entry : failures.entrySet()) {
                sb.append("cobbleauth_auth_failures_total{reason=\"")
                        .append(entry.getKey().replace("\"", ""))
                        .append("\"} ")
                        .append(entry.getValue())
                        .append('\n');
            }
        }
        return sb.toString();
    }

    private static void counter(StringBuilder sb, String name, String help, long value) {
        sb.append("# HELP ").append(name).append(' ').append(help).append('\n');
        sb.append("# TYPE ").append(name).append(" counter\n");
        sb.append(name).append(' ').append(value).append('\n');
    }
}
