package dev.cobbleauth.common;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;

/** Startup compatibility preflight model and report formatter. */
public final class CompatScan {
    public enum Mode {
        WARN,
        STRICT,
        OFF;

        public String configValue() {
            return name().toLowerCase(Locale.ROOT);
        }

        public static Mode parse(String raw, Consumer<String> onInvalid) {
            if (raw == null || raw.isBlank()) {
                return WARN;
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT)) {
                case "warn" -> WARN;
                case "strict" -> STRICT;
                case "off" -> OFF;
                default -> {
                    if (onInvalid != null) {
                        onInvalid.accept(
                                "[CobbleAuth] Invalid compat_mode '" + raw.trim() + "'; falling back to 'warn'.");
                    }
                    yield WARN;
                }
            };
        }
    }

    public enum Severity {
        OK,
        WARN,
        ERROR,
        OFF
    }

    public record ModInfo(String id, String version) {
    }

    public record MixinFinding(
            String modId,
            String modVersion,
            String mixinConfig,
            String mixinClass,
            String target,
            String reason,
            Severity severity,
            boolean nestedJar) {
    }

    public record Finding(String code, Severity severity, String subject, String detail) {
    }

    public record Report(
            String loader,
            Mode mode,
            boolean onlineMode,
            boolean enforceSecureProfile,
            boolean ncrPresent,
            String ncrVersion,
            boolean floodgatePresent,
            String floodgateVersion,
            FloodgateBridge.Mode floodgateMode,
            boolean skinRestorerPresent,
            String skinRestorerVersion,
            List<String> conflicts,
            List<MixinFinding> mixinFindings,
            List<Finding> findings,
            List<String> notes,
            String verdict) {

        public boolean hasErrors() {
            return errorCount() > 0;
        }

        public int errorCount() {
            int count = 0;
            for (Finding f : findings) {
                if (f.severity() == Severity.ERROR) {
                    count++;
                }
            }
            return count;
        }

        public int warningCount() {
            int count = 0;
            for (Finding f : findings) {
                if (f.severity() == Severity.WARN) {
                    count++;
                }
            }
            return count;
        }

        public String format() {
            StringBuilder out = new StringBuilder();
            out.append("[CobbleAuth] Compatibility report (loader=")
                    .append(loader)
                    .append(", mode=")
                    .append(mode.configValue())
                    .append(", verdict=")
                    .append(verdict)
                    .append("):");
            if (mode == Mode.OFF) {
                out.append("\n  preflight checks skipped (compat_mode=off in config/cobbleauth.properties)");
                return out.toString();
            }

            out.append("\n  online-mode: ").append(onlineMode)
                    .append(onlineMode ? " [WARN] premium-only; key fallback disabled" : " [OK]");

            out.append("\n  enforce-secure-profile: ").append(enforceSecureProfile);
            if (!enforceSecureProfile) {
                out.append(" [OK]");
            } else if ((!onlineMode || floodgatePresent) && !ncrPresent) {
                out.append(" [ERROR] ")
                        .append(floodgatePresent
                                ? "set false for mixed/key/Bedrock (Floodgate) servers (nochatreports absent)"
                                : "set false for mixed/key servers (nochatreports absent)");
            } else if (!onlineMode || floodgatePresent) {
                out.append(" [WARN] nochatreports present, but enforce-secure-profile=false is still recommended for mixed/key/Bedrock servers");
            } else {
                out.append(" [WARN] blocks key/cracked clients if online-mode is disabled");
            }

            out.append("\n  nochatreports: ")
                    .append(ncrPresent ? "present " + nullToDash(ncrVersion) + " [OK]" : "absent [optional companion]");

            out.append("\n  floodgate: ");
            if (!floodgatePresent) {
                out.append("absent");
            } else {
                if (floodgateVersion != null && !floodgateVersion.isBlank()) {
                    out.append("present ").append(floodgateVersion);
                } else {
                    out.append("present (detected via API)");
                }
                out.append(" [mode=").append(floodgateMode.configValue()).append("]");
            }

            out.append("\n  skinrestorer: ");
            if (!skinRestorerPresent) {
                out.append("absent");
            } else {
                out.append("present ").append(nullToDash(skinRestorerVersion)).append(" [known-safe companion]");
            }

            if (conflicts.isEmpty()) {
                out.append("\n  mod conflicts: none");
            } else {
                out.append("\n  mod conflicts (").append(conflicts.size()).append("):");
                for (Finding f : findings) {
                    if ("auth_conflict".equals(f.code()) || "proxy_conflict".equals(f.code())) {
                        out.append("\n    - [").append(f.severity()).append("] ")
                                .append(f.subject()).append(": ").append(f.detail());
                    }
                }
            }

            if (mixinFindings.isEmpty()) {
                out.append("\n  mixin scan: 0 issues");
            } else {
                out.append("\n  mixin scan (").append(mixinFindings.size()).append(" issue(s)):");
                for (MixinFinding mf : mixinFindings) {
                    out.append("\n    - [").append(mf.severity()).append("]")
                            .append(" mod=").append(mf.modId())
                            .append(" ").append(nullToDash(mf.modVersion()))
                            .append(" mixin=").append(mf.mixinClass())
                            .append(" config=").append(mf.mixinConfig())
                            .append(" target=").append(mf.target())
                            .append(" reason=").append(mf.reason());
                    if (mf.nestedJar()) {
                        out.append(" nested=true");
                    }
                }
            }

            if (!notes.isEmpty()) {
                out.append("\n  notes:");
                for (String note : notes) {
                    out.append("\n    - ").append(note);
                }
            }
            return out.toString();
        }
    }

    private static final Set<String> SUBSTRATE_IDS = Set.of(
            "cobbleauth",
            "minecraft",
            "java",
            "fabricloader",
            "neoforge",
            "forge",
            "fml",
            "mixinextras",
            "mixinextras_neoforge",
            "mixinextras.neoforge",
            "fabric-api",
            "fabric",
            "fabric-networking-api-v1",
            "fabric-api-base",
            "fabric-lifecycle-events-v1",
            "fabric-command-api-v2");

    private static final Set<String> SAFE_COMPANION_IDS = Set.of(
            "nochatreports",
            "skinrestorer",
            "skinsrestorer",
            "floodgate",
            "floodgate-fabric",
            "floodgate-neoforge",
            "floodgate_fabric",
            "floodgate_neoforge",
            "geyser-fabric",
            "geyser-neoforge",
            "geyser_fabric",
            "geyser_neoforge");

    private static final Set<String> AUTH_CONFLICT_IDS = Set.of(
            "endoauth",
            "shauth",
            "authcore",
            "authme",
            "easyauth",
            "alternative-authentication",
            "loginmod",
            "simpleauth");

    private static final Set<String> PROXY_CONFLICT_IDS = Set.of(
            "fabricproxy",
            "fabricproxy-lite",
            "velocityproxy",
            "bungeeguard");

    private CompatScan() {
    }

    public static boolean isExcludedSubstrate(String modId) {
        if (modId == null) {
            return false;
        }
        return SUBSTRATE_IDS.contains(modId.toLowerCase(Locale.ROOT));
    }

    public static boolean isKnownSafeCompanion(String modId) {
        if (modId == null) {
            return false;
        }
        return SAFE_COMPANION_IDS.contains(modId.toLowerCase(Locale.ROOT));
    }

    public static boolean isExcludedFromMixinScan(String modId) {
        return isExcludedSubstrate(modId) || isKnownSafeCompanion(modId);
    }

    /** Reflection-only class probe for optional companion detection without hard-linking. */
    public static boolean isClassPresent(String className) {
        try {
            Class.forName(className, false, CompatScan.class.getClassLoader());
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static Report evaluate(
            String loader,
            boolean onlineMode,
            boolean enforceSecureProfile,
            List<ModInfo> mods) {
        return evaluate(loader, Mode.WARN, onlineMode, enforceSecureProfile, mods, List.of(), false);
    }

    public static Report evaluate(
            String loader,
            Mode mode,
            boolean onlineMode,
            boolean enforceSecureProfile,
            List<ModInfo> mods,
            List<MixinFinding> rawMixinFindings,
            boolean floodgateClassPresent) {
        return evaluate(loader, mode, onlineMode, enforceSecureProfile, mods, rawMixinFindings,
                floodgateClassPresent, FloodgateBridge.Mode.ENFORCE);
    }

    public static Report evaluate(
            String loader,
            Mode mode,
            boolean onlineMode,
            boolean enforceSecureProfile,
            List<ModInfo> mods,
            List<MixinFinding> rawMixinFindings,
            boolean floodgateClassPresent,
            FloodgateBridge.Mode floodgateMode) {
        Mode effectiveMode = mode == null ? Mode.WARN : mode;
        FloodgateBridge.Mode effectiveFloodgateMode =
                floodgateMode == null ? FloodgateBridge.Mode.ENFORCE : floodgateMode;
        String normalizedLoader = loader == null ? "unknown" : loader;
        if (effectiveMode == Mode.OFF) {
            return new Report(
                    normalizedLoader,
                    Mode.OFF,
                    onlineMode,
                    enforceSecureProfile,
                    false,
                    null,
                    false,
                    null,
                    effectiveFloodgateMode,
                    false,
                    null,
                    List.of(),
                    List.of(),
                    List.of(),
                    List.of(),
                    "OFF");
        }

        String ncrVersion = null;
        boolean floodgatePresent = floodgateClassPresent;
        String floodgateVersion = null;
        boolean skinRestorerPresent = false;
        String skinRestorerVersion = null;

        List<String> conflicts = new ArrayList<>();
        List<Finding> findings = new ArrayList<>();
        Set<String> notes = new LinkedHashSet<>();

        for (ModInfo mod : mods) {
            String id = mod.id().toLowerCase(Locale.ROOT);
            if (id.equals("nochatreports")) {
                ncrVersion = mod.version();
            } else if (id.equals("floodgate") || id.startsWith("floodgate-") || id.startsWith("floodgate_")) {
                floodgatePresent = true;
                floodgateVersion = mod.version();
                notes.add(mod.id() + " " + nullToDash(mod.version())
                        + ": Bedrock verification enabled via Floodgate channel identity (mode="
                        + effectiveFloodgateMode.configValue() + ")");
            } else if (id.equals("geyser-fabric") || id.equals("geyser-neoforge")
                    || id.equals("geyser_fabric") || id.equals("geyser_neoforge")) {
                notes.add(mod.id() + " " + nullToDash(mod.version())
                        + ": companion Bedrock proxy mixins excluded as known-safe companion");
            } else if (id.equals("skinrestorer") || id.equals("skinsrestorer")) {
                skinRestorerPresent = true;
                skinRestorerVersion = mod.version();
                notes.add(mod.id() + " " + nullToDash(mod.version())
                        + ": login/profile mixins excluded as known-safe companion");
            }

            if (AUTH_CONFLICT_IDS.contains(id)) {
                conflicts.add(mod.id() + " " + nullToDash(mod.version()));
                findings.add(new Finding(
                        "auth_conflict",
                        Severity.ERROR,
                        mod.id() + " " + nullToDash(mod.version()),
                        "competing authentication mod conflicts with CobbleAuth login routing"));
            } else if (PROXY_CONFLICT_IDS.contains(id)) {
                conflicts.add(mod.id() + " " + nullToDash(mod.version()));
                findings.add(new Finding(
                        "proxy_conflict",
                        Severity.ERROR,
                        mod.id() + " " + nullToDash(mod.version()),
                        "proxy forwarding mod conflicts with direct-connection CobbleAuth verification"));
            }
        }

        if (onlineMode) {
            findings.add(new Finding(
                    "online_mode",
                    Severity.WARN,
                    "online-mode=true",
                    "premium-only; key fallback disabled"));
        }

        if (enforceSecureProfile) {
            if ((!onlineMode || floodgatePresent) && ncrVersion == null) {
                findings.add(new Finding(
                        "enforce_secure_profile",
                        Severity.ERROR,
                        "enforce-secure-profile=true",
                        floodgatePresent
                                ? "set false for mixed/key/Bedrock (Floodgate) servers (nochatreports absent)"
                                : "set false for mixed/key servers (nochatreports absent)"));
            } else if (!onlineMode || floodgatePresent) {
                findings.add(new Finding(
                        "enforce_secure_profile",
                        Severity.WARN,
                        "enforce-secure-profile=true",
                        "nochatreports present, but enforce-secure-profile=false is still recommended for mixed/key/Bedrock servers"));
            } else {
                findings.add(new Finding(
                        "enforce_secure_profile",
                        Severity.WARN,
                        "enforce-secure-profile=true",
                        "blocks key/cracked clients if online-mode is disabled"));
            }
        }

        List<MixinFinding> filteredMixins = new ArrayList<>();
        for (MixinFinding mf : rawMixinFindings) {
            String id = mf.modId() == null ? "" : mf.modId().toLowerCase(Locale.ROOT);
            if (id.equals("skinrestorer") || id.equals("skinsrestorer")) {
                skinRestorerPresent = true;
                if (skinRestorerVersion == null) {
                    skinRestorerVersion = mf.modVersion();
                }
                notes.add(mf.modId() + " " + nullToDash(mf.modVersion())
                        + ": login/profile mixins excluded as known-safe companion");
                continue;
            }
            if (isExcludedFromMixinScan(id)) {
                continue;
            }
            filteredMixins.add(mf);
            findings.add(new Finding(
                    "mixin_target",
                    mf.severity(),
                    mf.modId() + ":" + mf.mixinClass(),
                    mf.reason()));
        }

        String verdict = "OK";
        for (Finding f : findings) {
            if (f.severity() == Severity.ERROR) {
                verdict = "ERROR";
                break;
            } else if (f.severity() == Severity.WARN) {
                verdict = "WARN";
            }
        }

        return new Report(
                normalizedLoader,
                effectiveMode,
                onlineMode,
                enforceSecureProfile,
                ncrVersion != null,
                ncrVersion,
                floodgatePresent,
                floodgateVersion,
                effectiveFloodgateMode,
                skinRestorerPresent,
                skinRestorerVersion,
                List.copyOf(conflicts),
                List.copyOf(filteredMixins),
                List.copyOf(findings),
                List.copyOf(notes),
                verdict);
    }

    private static String nullToDash(String value) {
        return value == null || value.isBlank() ? "-" : value;
    }
}
