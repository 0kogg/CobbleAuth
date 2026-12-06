package dev.endoauth.common;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Startup compatibility report model. Detection is metadata-only and heuristic. */
public final class CompatScan {
    public record ModInfo(String id, String version) {
    }

    public record Report(
            String loader,
            boolean onlineMode,
            boolean enforceSecureProfile,
            boolean ncrPresent,
            String ncrVersion,
            boolean floodgatePresent,
            List<String> conflicts,
            String verdict) {
        public String format() {
            StringBuilder out = new StringBuilder();
            out.append("[Endoauth] Compatibility report (verdict=").append(verdict).append("):");
            out.append("\n  online-mode: ").append(onlineMode)
                    .append(onlineMode ? "  [!] premium-only; cracked/key login cannot fall back" : "  [OK]");
            out.append("\n  enforce-secure-profile: ").append(enforceSecureProfile)
                    .append(enforceSecureProfile
                            ? "  [!] set false for mixed/key servers"
                            : "  [OK]");
            out.append("\n  nochatreports: ")
                    .append(ncrPresent ? "present " + nullToDash(ncrVersion) + "  [OK]" : "absent  [optional companion]");
            out.append("\n  floodgate: ").append(floodgatePresent ? "present" : "absent");
            if (conflicts.isEmpty()) {
                out.append("\n  mod conflicts: none (heuristic)");
            } else {
                for (String conflict : conflicts) {
                    out.append("\n  mod conflict: ").append(conflict);
                }
            }
            return out.toString();
        }
    }

    private static final Set<String> CONFLICT_IDS = Set.of(
            "shauth",
            "authcore",
            "authme",
            "easyauth",
            "alternative-authentication",
            "fabricproxy",
            "velocityproxy");

    private CompatScan() {
    }

    public static Report evaluate(
            String loader,
            boolean onlineMode,
            boolean enforceSecureProfile,
            List<ModInfo> mods) {
        String ncrVersion = null;
        boolean floodgate = false;
        java.util.ArrayList<String> conflicts = new java.util.ArrayList<>();
        for (ModInfo mod : mods) {
            String id = mod.id().toLowerCase(Locale.ROOT);
            if (id.equals("nochatreports")) {
                ncrVersion = mod.version();
            } else if (id.equals("floodgate")) {
                floodgate = true;
            }
            if (CONFLICT_IDS.contains(id)) {
                conflicts.add(mod.id() + " " + nullToDash(mod.version()));
            }
        }

        String verdict = "OK";
        if (enforceSecureProfile && ncrVersion == null) {
            verdict = "WARN";
        } else if (!conflicts.isEmpty()) {
            verdict = "WARN";
        }

        return new Report(
                loader,
                onlineMode,
                enforceSecureProfile,
                ncrVersion != null,
                ncrVersion,
                floodgate,
                List.copyOf(conflicts),
                verdict);
    }

    private static String nullToDash(String value) {
        return value == null || value.isBlank() ? "-" : value;
    }
}
