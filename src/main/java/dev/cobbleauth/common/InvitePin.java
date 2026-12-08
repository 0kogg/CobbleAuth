package dev.cobbleauth.common;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Optional;

/** Invite link / address fragment parser and normalized host:port server pin key utilities. */
public final class InvitePin {
    private static final int DEFAULT_PORT = 25565;

    public record ParsedInvite(
            String host, int port, String normalizedPinKey, String fingerprint, String inviteToken) {
        public ParsedInvite {
            inviteToken = inviteToken == null ? "" : inviteToken.trim();
        }

        public ParsedInvite(String host, int port, String normalizedPinKey, String fingerprint) {
            this(host, port, normalizedPinKey, fingerprint, "");
        }
    }

    private record HostPort(String host, int port) {
    }

    private InvitePin() {
    }

    public static boolean isValidFingerprint(String fp) {
        if (fp == null || fp.length() != 32) {
            return false;
        }
        for (int i = 0; i < fp.length(); i++) {
            char c = fp.charAt(i);
            boolean hex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    public static Optional<ParsedInvite> parse(String input) {
        if (input == null) {
            return Optional.empty();
        }
        String trimmed = input.trim();
        if (trimmed.isEmpty()) {
            return Optional.empty();
        }

        String prefix = null;
        if (trimmed.regionMatches(true, 0, "cobbleauth://pin?", 0, "cobbleauth://pin?".length())) {
            prefix = "cobbleauth://pin?";
        } else if (trimmed.regionMatches(true, 0, "endoauth://pin?", 0, "endoauth://pin?".length())) {
            prefix = "endoauth://pin?";
        }
        if (prefix != null) {
            String query = trimmed.substring(prefix.length());
            String rawHost = null;
            String rawFp = null;
            String rawInvite = "";
            for (String param : query.split("&")) {
                int eq = param.indexOf('=');
                if (eq <= 0) {
                    continue;
                }
                String key = decode(param.substring(0, eq));
                String val = decode(param.substring(eq + 1));
                if ("host".equals(key)) {
                    rawHost = val;
                } else if ("fp".equals(key)) {
                    rawFp = val;
                } else if ("invite".equals(key)) {
                    rawInvite = val;
                }
            }
            return buildInvite(rawHost, rawFp, rawInvite);
        }

        int fragIndex = trimmed.indexOf("#cobbleauth=");
        int fragLen = "#cobbleauth=".length();
        if (fragIndex <= 0) {
            fragIndex = trimmed.indexOf("#endoauth=");
            fragLen = "#endoauth=".length();
        }
        if (fragIndex > 0) {
            String rawHost = trimmed.substring(0, fragIndex);
            String rest = trimmed.substring(fragIndex + fragLen);
            String[] parts = rest.split("&");
            String rawFp = parts.length > 0 ? parts[0] : "";
            String rawInvite = "";
            for (int i = 1; i < parts.length; i++) {
                int eq = parts[i].indexOf('=');
                if (eq > 0 && "invite".equals(decode(parts[i].substring(0, eq)))) {
                    rawInvite = decode(parts[i].substring(eq + 1));
                }
            }
            return buildInvite(rawHost, rawFp, rawInvite);
        }

        return Optional.empty();
    }

    private static Optional<ParsedInvite> buildInvite(String rawHost, String rawFp, String rawInvite) {
        if (rawHost == null || rawFp == null) {
            return Optional.empty();
        }
        String fp = rawFp.trim().toLowerCase(Locale.ROOT);
        if (!isValidFingerprint(fp)) {
            return Optional.empty();
        }
        HostPort hp = parseHostPort(rawHost);
        if (hp == null) {
            return Optional.empty();
        }
        String token = rawInvite == null ? "" : rawInvite.trim();
        return Optional.of(new ParsedInvite(hp.host(), hp.port(), formatNormalizedKey(hp.host(), hp.port()), fp, token));
    }

    public static String extractHost(String input) {
        if (input == null) {
            return null;
        }
        Optional<ParsedInvite> parsed = parse(input);
        if (parsed.isEmpty()) {
            return input;
        }
        ParsedInvite invite = parsed.get();
        String hostPart = invite.host().contains(":") ? "[" + invite.host() + "]" : invite.host();
        return invite.port() == DEFAULT_PORT ? hostPart : hostPart + ":" + invite.port();
    }

    public static String normalizePinKey(String hostOrHostPort) {
        if (hostOrHostPort == null) {
            return "";
        }
        Optional<ParsedInvite> parsed = parse(hostOrHostPort);
        if (parsed.isPresent()) {
            return parsed.get().normalizedPinKey();
        }
        HostPort hp = parseHostPort(hostOrHostPort);
        if (hp != null) {
            return formatNormalizedKey(hp.host(), hp.port());
        }
        return hostOrHostPort.trim().toLowerCase(Locale.ROOT);
    }

    public static String normalizePinKey(String serverDataIp, SocketAddress remoteAddress, String serverId) {
        if (serverDataIp != null && !serverDataIp.isBlank()) {
            String host = extractHost(serverDataIp);
            if (host != null && !host.isBlank()) {
                return normalizePinKey(host);
            }
        }
        if (remoteAddress instanceof InetSocketAddress inet) {
            String host = inet.getHostString();
            if (host == null || host.isBlank()) {
                host = inet.getAddress() != null ? inet.getAddress().getHostAddress() : "";
            }
            int port = inet.getPort() > 0 ? inet.getPort() : DEFAULT_PORT;
            if (!host.isBlank()) {
                return formatNormalizedKey(host.toLowerCase(Locale.ROOT), port);
            }
        }
        return "";
    }

    public static String legacyHostKey(SocketAddress remoteAddress) {
        if (remoteAddress instanceof InetSocketAddress inet) {
            return inet.getAddress() != null ? inet.getAddress().getHostAddress() : inet.getHostString();
        }
        return null;
    }

    public static String formatUri(String host, String fingerprint) {
        return formatUri(host, fingerprint, "");
    }

    public static String formatUri(String host, String fingerprint, String inviteToken) {
        String base = "cobbleauth://pin?host=" + normalizePinKey(host) + "&fp=" + fingerprint.toLowerCase(Locale.ROOT);
        if (inviteToken != null && !inviteToken.isBlank()) {
            return base + "&invite=" + URLEncoder.encode(inviteToken.trim(), StandardCharsets.UTF_8);
        }
        return base;
    }

    public static String formatAddressFragment(String host, String fingerprint) {
        return formatAddressFragment(host, fingerprint, "");
    }

    public static String formatAddressFragment(String host, String fingerprint, String inviteToken) {
        String base = normalizePinKey(host) + "#cobbleauth=" + fingerprint.toLowerCase(Locale.ROOT);
        if (inviteToken != null && !inviteToken.isBlank()) {
            return base + "&invite=" + inviteToken.trim();
        }
        return base;
    }

    private static String formatNormalizedKey(String lowerHost, int port) {
        if (lowerHost.contains(":")) {
            return "[" + lowerHost + "]:" + port;
        }
        return lowerHost + ":" + port;
    }

    private static HostPort parseHostPort(String raw) {
        if (raw == null) {
            return null;
        }
        String s = raw.trim();
        if (s.isEmpty() || s.indexOf('/') >= 0 || s.indexOf('?') >= 0 || s.indexOf('#') >= 0) {
            return null;
        }
        for (int i = 0; i < s.length(); i++) {
            if (Character.isWhitespace(s.charAt(i))) {
                return null;
            }
        }

        String host;
        int port = DEFAULT_PORT;
        if (s.startsWith("[")) {
            int close = s.indexOf(']');
            if (close <= 1) {
                return null;
            }
            host = s.substring(1, close).toLowerCase(Locale.ROOT);
            String rest = s.substring(close + 1);
            if (!rest.isEmpty()) {
                if (!rest.startsWith(":")) {
                    return null;
                }
                port = parsePort(rest.substring(1));
                if (port <= 0) {
                    return null;
                }
            }
        } else {
            int firstColon = s.indexOf(':');
            int lastColon = s.lastIndexOf(':');
            if (firstColon >= 0 && firstColon == lastColon) {
                host = s.substring(0, firstColon).toLowerCase(Locale.ROOT);
                port = parsePort(s.substring(firstColon + 1));
                if (port <= 0) {
                    return null;
                }
            } else {
                // Bare host or unbracketed IPv6 literal
                host = s.toLowerCase(Locale.ROOT);
            }
        }
        if (host.isEmpty()) {
            return null;
        }
        return new HostPort(host, port);
    }

    private static int parsePort(String raw) {
        if (raw == null || raw.isEmpty()) {
            return -1;
        }
        try {
            int port = Integer.parseInt(raw);
            return (port >= 1 && port <= 65535) ? port : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static String decode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }
}
