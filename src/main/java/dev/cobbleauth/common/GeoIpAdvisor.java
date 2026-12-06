package dev.cobbleauth.common;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Opt-in, local-only GeoIP / ASN anomaly detector (disabled by default).
 *
 * <p>Privacy note: IP addresses are checked locally against {@code config/geoip.tsv} (format:
 * {@code <cidr>\t<country>\t<asn>}) and only the coarse country/ASN label is tracked per account
 * in memory — raw IPs are never sent to external GeoIP services.
 */
public final class GeoIpAdvisor {
    public record GeoTag(String country, String asn) {
        public String label() {
            String c = country == null || country.isBlank() ? "?" : country;
            String a = asn == null || asn.isBlank() ? "?" : asn;
            return c + "/" + a;
        }
    }

    private record CidrRule(byte[] network, int prefixBits, GeoTag tag) {
        boolean matches(byte[] addr) {
            if (addr == null || addr.length != network.length) {
                return false;
            }
            int fullBytes = prefixBits / 8;
            for (int i = 0; i < fullBytes; i++) {
                if (addr[i] != network[i]) {
                    return false;
                }
            }
            int remBits = prefixBits % 8;
            if (remBits > 0) {
                int mask = (0xFF << (8 - remBits)) & 0xFF;
                return (addr[fullBytes] & mask) == (network[fullBytes] & mask);
            }
            return true;
        }
    }

    private static final int MAX_TRACKED_ACCOUNTS = 10_000;

    private volatile List<CidrRule> rules = List.of();
    private final Map<String, GeoTag> lastTagByAccount = Collections.synchronizedMap(
            new LinkedHashMap<>(128, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, GeoTag> eldest) {
                    return size() > MAX_TRACKED_ACCOUNTS;
                }
            });

    public void load(Path configDir) {
        lastTagByAccount.clear();
        if (configDir == null) {
            rules = List.of();
            return;
        }
        Path file = configDir.resolve("geoip.tsv");
        if (!Files.isRegularFile(file)) {
            rules = List.of();
            return;
        }
        try {
            List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            List<CidrRule> parsed = new ArrayList<>();
            for (String line : lines) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                String[] parts = trimmed.split("\t");
                if (parts.length < 2) {
                    continue;
                }
                CidrRule rule = parseCidr(parts[0].trim(),
                        parts[1].trim(),
                        parts.length >= 3 ? parts[2].trim() : "");
                if (rule != null) {
                    parsed.add(rule);
                }
            }
            rules = List.copyOf(parsed);
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                    "Failed loading geoip.tsv: " + e.getMessage());
            rules = List.of();
        }
    }

    public GeoTag lookup(String ip) {
        if (ip == null || ip.isBlank() || "unknown".equals(ip) || rules.isEmpty()) {
            return null;
        }
        byte[] addr;
        try {
            addr = InetAddress.getByName(ip.trim()).getAddress();
        } catch (UnknownHostException e) {
            return null;
        }
        CidrRule best = null;
        for (CidrRule rule : rules) {
            if (rule.matches(addr) && (best == null || rule.prefixBits() > best.prefixBits())) {
                best = rule;
            }
        }
        return best == null ? null : best.tag();
    }

    /**
     * Records the coarse GeoTag for {@code accountId} and returns the previous differing tag if
     * an anomaly (new country or ASN) occurred.
     */
    public GeoTag checkAndUpdateAnomaly(String accountId, String ip) {
        if (accountId == null || accountId.isEmpty()) {
            return null;
        }
        GeoTag current = lookup(ip);
        if (current == null) {
            return null;
        }
        GeoTag previous = lastTagByAccount.put(accountId, current);
        if (previous != null && !previous.equals(current)) {
            return previous;
        }
        return null;
    }

    private static CidrRule parseCidr(String cidr, String country, String asn) {
        int slash = cidr.indexOf('/');
        String host = slash >= 0 ? cidr.substring(0, slash) : cidr;
        try {
            byte[] addr = InetAddress.getByName(host).getAddress();
            int maxBits = addr.length * 8;
            int prefix = slash >= 0 ? Integer.parseInt(cidr.substring(slash + 1)) : maxBits;
            if (prefix < 0 || prefix > maxBits) {
                return null;
            }
            return new CidrRule(addr, prefix, new GeoTag(country, asn));
        } catch (UnknownHostException | NumberFormatException e) {
            return null;
        }
    }
}
