package dev.cobbleauth.common;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Non-blocking GitHub Releases update checker for CobbleAuth.
 * Queries {@code /repos/0kogg/CobbleAuth/releases/latest} asynchronously when
 * {@code update_checker=true} and notifies server operators at most once per player session.
 */
public final class UpdateChecker {
    public static final String RELEASES_API_URL =
            "https://api.github.com/repos/0kogg/CobbleAuth/releases/latest";
    public static final String RELEASES_PAGE_URL =
            "https://github.com/0kogg/CobbleAuth/releases";
    private static final Duration TIMEOUT = Duration.ofSeconds(6);

    public enum State {
        NOT_CHECKED,
        CHECKING,
        UP_TO_DATE,
        UPDATE_AVAILABLE,
        FAILED
    }

    public record UpdateInfo(
            State state,
            String currentVersion,
            String latestVersion,
            String releaseUrl,
            String detail,
            Instant checkedAt) {
    }

    @FunctionalInterface
    public interface Transport {
        Response get(URI uri) throws Exception;
    }

    public record Response(int statusCode, String body) {
    }

    private static final class HttpTransport implements Transport {
        private final HttpClient client = HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();

        @Override
        public Response get(URI uri) throws Exception {
            HttpRequest req = HttpRequest.newBuilder(uri)
                    .timeout(TIMEOUT)
                    .header("Accept", "application/vnd.github+json")
                    .header("User-Agent", "CobbleAuth/" + CobbleAuth.VERSION)
                    .GET()
                    .build();
            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
            return new Response(resp.statusCode(), resp.body());
        }
    }

    private volatile Transport transport = new HttpTransport();
    private volatile UpdateInfo latest = new UpdateInfo(
            State.NOT_CHECKED, CobbleAuth.VERSION, "", RELEASES_PAGE_URL, "Not checked yet", null);
    private final AtomicBoolean checking = new AtomicBoolean(false);
    private final Set<UUID> notifiedOperators = ConcurrentHashMap.newKeySet();

    void setTransportForTest(Transport transport) {
        this.transport = transport != null ? transport : new HttpTransport();
    }

    public UpdateInfo latestInfo() {
        return latest;
    }

    public void resetNotifications() {
        notifiedOperators.clear();
    }

    public boolean markNotified(UUID playerUuid) {
        return playerUuid != null && notifiedOperators.add(playerUuid);
    }

    public CompletableFuture<UpdateInfo> checkAsync() {
        if (!checking.compareAndSet(false, true)) {
            return CompletableFuture.completedFuture(latest);
        }
        if (latest.state() == State.NOT_CHECKED) {
            latest = new UpdateInfo(
                    State.CHECKING, CobbleAuth.VERSION, "", RELEASES_PAGE_URL, "Checking...", null);
        }
        return CompletableFuture.supplyAsync(() -> {
            try {
                UpdateInfo result = checkBlocking();
                latest = result;
                if (result.state() == State.UPDATE_AVAILABLE) {
                    CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                            "[CobbleAuth] Update available: " + result.latestVersion()
                                    + " (current: " + result.currentVersion() + ") -> " + result.releaseUrl());
                } else if (result.state() == State.UP_TO_DATE) {
                    CobbleAuth.LOGGER.log(System.Logger.Level.DEBUG,
                            "[CobbleAuth] Update check: " + result.detail());
                }
                return result;
            } finally {
                checking.set(false);
            }
        }, CobbleAuth.scheduler());
    }

    public UpdateInfo checkBlocking() {
        Instant now = Instant.now();
        try {
            Response resp = transport.get(URI.create(RELEASES_API_URL));
            if (resp.statusCode() == 404) {
                return new UpdateInfo(
                        State.UP_TO_DATE,
                        CobbleAuth.VERSION,
                        CobbleAuth.VERSION,
                        RELEASES_PAGE_URL,
                        "No published GitHub release found yet (running " + CobbleAuth.VERSION + ")",
                        now);
            }
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                return new UpdateInfo(
                        State.FAILED,
                        CobbleAuth.VERSION,
                        "",
                        RELEASES_PAGE_URL,
                        "HTTP " + resp.statusCode() + " from GitHub Releases API",
                        now);
            }
            return parseReleaseJson(resp.body(), CobbleAuth.VERSION, now);
        } catch (Exception e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.DEBUG,
                    "[CobbleAuth] Update check failed: " + e.getMessage());
            return new UpdateInfo(
                    State.FAILED,
                    CobbleAuth.VERSION,
                    "",
                    RELEASES_PAGE_URL,
                    "Update check failed: " + e.getMessage(),
                    now);
        }
    }

    static UpdateInfo parseReleaseJson(String json, String currentVersion, Instant now) {
        Object parsed = MiniJson.parse(json);
        if (!(parsed instanceof Map<?, ?> map)) {
            return new UpdateInfo(
                    State.FAILED, currentVersion, "", RELEASES_PAGE_URL, "Malformed release JSON", now);
        }
        Object tagRaw = map.get("tag_name");
        if (tagRaw == null || tagRaw.toString().isBlank()) {
            return new UpdateInfo(
                    State.FAILED, currentVersion, "", RELEASES_PAGE_URL, "Missing tag_name in release JSON", now);
        }
        String latestTag = tagRaw.toString().trim();
        Object urlRaw = map.get("html_url");
        String url = (urlRaw == null || urlRaw.toString().isBlank())
                ? RELEASES_PAGE_URL
                : urlRaw.toString().trim();

        boolean newer = compareVersions(latestTag, currentVersion) > 0;
        if (newer) {
            return new UpdateInfo(
                    State.UPDATE_AVAILABLE,
                    currentVersion,
                    latestTag,
                    url,
                    "Update available: " + latestTag + " (current: " + currentVersion + ")",
                    now);
        }
        return new UpdateInfo(
                State.UP_TO_DATE,
                currentVersion,
                latestTag,
                url,
                "Up to date (" + currentVersion + ")",
                now);
    }

    /** Compares semantic versions (ignoring leading 'v', '+mc' metadata, and honoring '-pre' tags). */
    public static int compareVersions(String left, String right) {
        ParsedVersion a = ParsedVersion.parse(left);
        ParsedVersion b = ParsedVersion.parse(right);
        int max = Math.max(a.parts().length, b.parts().length);
        for (int i = 0; i < max; i++) {
            int av = i < a.parts().length ? a.parts()[i] : 0;
            int bv = i < b.parts().length ? b.parts()[i] : 0;
            if (av != bv) {
                return Integer.compare(av, bv);
            }
        }
        if (a.preRelease().isEmpty() && !b.preRelease().isEmpty()) {
            return 1;
        }
        if (!a.preRelease().isEmpty() && b.preRelease().isEmpty()) {
            return -1;
        }
        return a.preRelease().compareToIgnoreCase(b.preRelease());
    }

    private record ParsedVersion(int[] parts, String preRelease) {
        static ParsedVersion parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return new ParsedVersion(new int[] {0}, "");
            }
            String s = raw.trim();
            if (s.startsWith("v") || s.startsWith("V")) {
                s = s.substring(1);
            }
            int plus = s.indexOf('+');
            if (plus >= 0) {
                s = s.substring(0, plus);
            }
            String pre = "";
            int dash = s.indexOf('-');
            if (dash >= 0) {
                pre = s.substring(dash + 1);
                s = s.substring(0, dash);
            }
            String[] segments = s.split("\\.");
            int[] nums = new int[segments.length];
            for (int i = 0; i < segments.length; i++) {
                try {
                    nums[i] = Integer.parseInt(segments[i].trim());
                } catch (NumberFormatException ignored) {
                    nums[i] = 0;
                }
            }
            return new ParsedVersion(nums, pre);
        }
    }
}
