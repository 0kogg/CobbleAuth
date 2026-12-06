package dev.cobbleauth.common;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.classfile.Annotation;
import java.lang.classfile.AnnotationElement;
import java.lang.classfile.AnnotationValue;
import java.lang.classfile.AttributedElement;
import java.lang.classfile.Attributes;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeModel;
import java.lang.classfile.FieldModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.Opcode;
import java.lang.classfile.attribute.RuntimeInvisibleAnnotationsAttribute;
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute;
import java.lang.classfile.instruction.FieldInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.NewObjectInstruction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.jar.Manifest;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Inspects mod mixin configs and mixin bytecode via {@code java.lang.classfile} to surface
 * incompatibilities touching login, profile identity, whitelist checks, or Mojang authlib.
 */
public final class MixinScanner {
    @FunctionalInterface
    public interface ResourceLoader {
        byte[] read(String path) throws IOException;
    }

    private static final int MAX_NESTED_DEPTH = 2;
    private static final int MAX_ZIP_ENTRIES = 10_000;
    private static final long MAX_ZIP_ENTRY_BYTES = 16L * 1024L * 1024L;

    private static final String MIXIN_ANNOTATION = "Lorg/spongepowered/asm/mixin/Mixin;";
    private static final String SHADOW_ANNOTATION = "Lorg/spongepowered/asm/mixin/Shadow;";
    private static final String OVERWRITE_ANNOTATION = "Lorg/spongepowered/asm/mixin/Overwrite;";
    private static final String ACCESSOR_ANNOTATION = "Lorg/spongepowered/asm/mixin/gen/Accessor;";
    private static final String INVOKER_ANNOTATION = "Lorg/spongepowered/asm/mixin/gen/Invoker;";

    private static final Set<String> STANDARD_INJECTOR_ANNOTATIONS = Set.of(
            "Lorg/spongepowered/asm/mixin/injection/Inject;",
            "Lorg/spongepowered/asm/mixin/injection/Redirect;",
            "Lorg/spongepowered/asm/mixin/injection/ModifyVariable;",
            "Lorg/spongepowered/asm/mixin/injection/ModifyArg;",
            "Lorg/spongepowered/asm/mixin/injection/ModifyArgs;",
            "Lorg/spongepowered/asm/mixin/injection/ModifyConstant;");

    private static final Set<String> MIXINEXTRAS_SIMPLE_NAMES = Set.of(
            "ModifyExpressionValue",
            "ModifyReturnValue",
            "ModifyReceiver",
            "WrapOperation",
            "WrapMethod",
            "WrapWithCondition");

    private static final Set<String> LOGIN_CRITICAL_METHODS = Set.of(
            "handleHello",
            "handleKey",
            "verifyLoginAndFinishConnectionSetup",
            "startClientVerification",
            "finishLoginAndWaitForClient");

    private static final Set<String> AUTH_CRITICAL_METHODS = Set.of(
            "createOfflineProfile",
            "hasJoinedServer");

    private static final Pattern TOML_KEY_VALUE = Pattern.compile(
            "^([A-Za-z0-9_.-]+)\\s*=\\s*[\"']([^\"']*)[\"']\\s*$");

    private MixinScanner() {
    }

    /** Extracts server/common mixin config filenames from a {@code fabric.mod.json} document. */
    public static List<String> parseFabricMixinConfigs(String fabricModJson) {
        if (fabricModJson == null || fabricModJson.isBlank()) {
            return List.of();
        }
        try {
            Map<String, Object> root = MiniJson.asObject(MiniJson.parse(fabricModJson));
            if (root == null) {
                return List.of();
            }
            List<Object> mixins = MiniJson.asArray(root.get("mixins"));
            if (mixins == null) {
                return List.of();
            }
            List<String> configs = new ArrayList<>();
            for (Object entry : mixins) {
                if (entry instanceof String s) {
                    String trimmed = normalizePath(s);
                    if (!trimmed.isEmpty()) {
                        configs.add(trimmed);
                    }
                } else {
                    Map<String, Object> obj = MiniJson.asObject(entry);
                    if (obj == null) {
                        continue;
                    }
                    String env = MiniJson.asString(obj.get("environment"));
                    if (env != null && "client".equalsIgnoreCase(env.trim())) {
                        continue;
                    }
                    String cfg = MiniJson.asString(obj.get("config"));
                    if (cfg != null) {
                        String trimmed = normalizePath(cfg);
                        if (!trimmed.isEmpty()) {
                            configs.add(trimmed);
                        }
                    }
                }
            }
            return List.copyOf(configs);
        } catch (RuntimeException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                    "Failed to parse fabric.mod.json mixins: " + e.getMessage());
            return List.of();
        }
    }

    /** Parses comma-separated {@code MixinConfigs} values from a jar manifest attribute. */
    public static List<String> parseNeoForgeManifestMixinConfigs(String manifestValue) {
        if (manifestValue == null || manifestValue.isBlank()) {
            return List.of();
        }
        List<String> configs = new ArrayList<>();
        for (String part : manifestValue.split(",")) {
            String trimmed = normalizePath(part);
            if (!trimmed.isEmpty()) {
                configs.add(trimmed);
            }
        }
        return List.copyOf(configs);
    }

    /** Parses {@code [[mixins]] config = "..."} entries from {@code neoforge.mods.toml}. */
    public static List<String> parseNeoForgeTomlMixinConfigs(String modsToml) {
        if (modsToml == null || modsToml.isBlank()) {
            return List.of();
        }
        List<String> configs = new ArrayList<>();
        boolean inMixins = false;
        for (String rawLine : modsToml.split("\\R")) {
            String line = stripTomlComment(rawLine).trim();
            if (line.isEmpty()) {
                continue;
            }
            if (line.startsWith("[")) {
                inMixins = line.equals("[[mixins]]");
                continue;
            }
            if (inMixins) {
                Matcher matcher = TOML_KEY_VALUE.matcher(line);
                if (matcher.matches() && "config".equals(matcher.group(1))) {
                    String cfg = normalizePath(matcher.group(2));
                    if (!cfg.isEmpty()) {
                        configs.add(cfg);
                    }
                }
            }
        }
        return List.copyOf(configs);
    }

    /** Scans a mod's common/server mixin configs using the supplied {@link ResourceLoader}. */
    public static List<CompatScan.MixinFinding> scanMod(
            String modId,
            String version,
            List<String> mixinConfigs,
            ResourceLoader loader,
            boolean nestedJar) {
        if (mixinConfigs == null || mixinConfigs.isEmpty() || loader == null) {
            return List.of();
        }
        List<CompatScan.MixinFinding> findings = new ArrayList<>();
        Set<String> seenConfigs = new LinkedHashSet<>();
        for (String rawConfig : mixinConfigs) {
            String configPath = normalizePath(rawConfig);
            if (configPath.isEmpty() || !seenConfigs.add(configPath)) {
                continue;
            }
            try {
                byte[] cfgBytes = loader.read(configPath);
                if (cfgBytes == null) {
                    continue;
                }
                String cfgJson = new String(cfgBytes, StandardCharsets.UTF_8);
                Map<String, Object> root = MiniJson.asObject(MiniJson.parse(cfgJson));
                if (root == null) {
                    continue;
                }
                String pkg = MiniJson.asString(root.get("package"));
                pkg = pkg == null ? "" : pkg.trim();

                List<String> classes = new ArrayList<>();
                collectClassEntries(root.get("mixins"), classes);
                collectClassEntries(root.get("server"), classes);
                // Client-only mixins ("client") are intentionally skipped for dedicated server scans.

                for (String cls : classes) {
                    String fullClass = pkg.isEmpty() ? cls : pkg + "." + cls;
                    String classPath = fullClass.replace('.', '/') + ".class";
                    try {
                        byte[] classBytes = loader.read(classPath);
                        if (classBytes == null) {
                            continue;
                        }
                        findings.addAll(scanMixinClassBytes(
                                modId, version, configPath, fullClass, classBytes, nestedJar));
                    } catch (RuntimeException | IOException e) {
                        CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                                "Failed to scan mixin class " + fullClass + " from " + modId + ": " + e.getMessage());
                    }
                }
            } catch (RuntimeException | IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                        "Failed to scan mixin config " + configPath + " from " + modId + ": " + e.getMessage());
            }
        }
        return findings;
    }

    /** Inspects raw compiled bytecode of a single mixin class via {@code java.lang.classfile}. */
    public static List<CompatScan.MixinFinding> scanMixinClassBytes(
            String modId,
            String version,
            String mixinConfig,
            String mixinClassName,
            byte[] classBytes,
            boolean nestedJar) {
        if (classBytes == null || classBytes.length == 0) {
            return List.of();
        }
        ClassModel cm = ClassFile.of().parse(classBytes);
        List<Annotation> classAnnotations = readAnnotations(cm);

        List<String> targets = new ArrayList<>();
        for (Annotation ann : classAnnotations) {
            if (MIXIN_ANNOTATION.equals(ann.className().stringValue())) {
                extractMixinTargets(ann, targets);
            }
        }
        if (targets.isEmpty()) {
            return List.of();
        }

        boolean shadowAuthenticatedProfile = false;
        for (FieldModel field : cm.fields()) {
            if ("authenticatedProfile".equals(field.fieldName().stringValue())
                    && hasAnnotation(readAnnotations(field), SHADOW_ANNOTATION)) {
                shadowAuthenticatedProfile = true;
            }
        }

        List<MethodAnalysis> methodAnalyses = new ArrayList<>();
        boolean writesAuthenticatedProfile = false;
        boolean createsGameProfile = false;
        List<String> atTargets = new ArrayList<>();

        for (MethodModel mm : cm.methods()) {
            MethodAnalysis ma = analyzeMethod(mm);
            if (ma.hasMixinMemberAnnotation) {
                methodAnalyses.add(ma);
            }
            atTargets.addAll(ma.atTargets);
            if (ma.writesAuthenticatedProfile) {
                writesAuthenticatedProfile = true;
            }
            if (ma.createsGameProfile) {
                createsGameProfile = true;
            }
        }

        List<CompatScan.MixinFinding> findings = new ArrayList<>();
        Set<String> seenTargets = new LinkedHashSet<>();
        for (String rawTarget : targets) {
            String target = normalizeInternalName(rawTarget);
            if (target.isEmpty() || !seenTargets.add(target)) {
                continue;
            }
            CompatScan.MixinFinding finding = classifyTarget(
                    modId,
                    version,
                    mixinConfig,
                    mixinClassName,
                    target,
                    nestedJar,
                    shadowAuthenticatedProfile,
                    writesAuthenticatedProfile,
                    createsGameProfile,
                    atTargets,
                    methodAnalyses);
            if (finding != null) {
                findings.add(finding);
            }
        }
        return findings;
    }

    /** Scans a Fabric mod jar and nested {@code META-INF/jars/*.jar} entries directly from bytes. */
    public static List<CompatScan.MixinFinding> scanFabricJar(
            byte[] jarBytes,
            String fallbackModId,
            String fallbackVersion,
            Set<String> skipModIds,
            boolean nestedJar) {
        return scanFabricJarDepth(jarBytes, fallbackModId, fallbackVersion, skipModIds, nestedJar, 0);
    }

    /** Scans a NeoForge mod jar and nested {@code META-INF/jarjar/*.jar} entries directly from bytes. */
    public static List<CompatScan.MixinFinding> scanNeoForgeJar(
            byte[] jarBytes,
            String fallbackModId,
            String fallbackVersion,
            Set<String> skipModIds,
            boolean nestedJar) {
        return scanNeoForgeJarDepth(jarBytes, fallbackModId, fallbackVersion, skipModIds, nestedJar, 0);
    }

    private static List<CompatScan.MixinFinding> scanFabricJarDepth(
            byte[] jarBytes,
            String fallbackModId,
            String fallbackVersion,
            Set<String> skipModIds,
            boolean nestedJar,
            int depth) {
        if (jarBytes == null || depth > MAX_NESTED_DEPTH) {
            return List.of();
        }
        Map<String, byte[]> entries = readZipEntries(jarBytes);
        if (entries.isEmpty()) {
            return List.of();
        }

        String modId = fallbackModId;
        String version = fallbackVersion;
        List<String> configs = List.of();
        byte[] fmjBytes = entries.get("fabric.mod.json");
        if (fmjBytes != null) {
            String fmjText = new String(fmjBytes, StandardCharsets.UTF_8);
            try {
                Map<String, Object> root = MiniJson.asObject(MiniJson.parse(fmjText));
                if (root != null) {
                    String parsedId = MiniJson.asString(root.get("id"));
                    String parsedVer = MiniJson.asString(root.get("version"));
                    if (parsedId != null && !parsedId.isBlank()) {
                        modId = parsedId.trim();
                    }
                    if (parsedVer != null && !parsedVer.isBlank()) {
                        version = parsedVer.trim();
                    }
                }
            } catch (RuntimeException ignored) {
                // fall back to container metadata
            }
            configs = parseFabricMixinConfigs(fmjText);
        }

        List<CompatScan.MixinFinding> findings = new ArrayList<>();
        if (!shouldSkipModId(modId, skipModIds) && !configs.isEmpty()) {
            findings.addAll(scanMod(modId, version, configs, entries::get, nestedJar));
        }

        if (depth < MAX_NESTED_DEPTH) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                String path = entry.getKey();
                if (path.startsWith("META-INF/jars/") && path.endsWith(".jar")) {
                    findings.addAll(scanFabricJarDepth(
                            entry.getValue(), modId, version, skipModIds, true, depth + 1));
                }
            }
        }
        return findings;
    }

    private static List<CompatScan.MixinFinding> scanNeoForgeJarDepth(
            byte[] jarBytes,
            String fallbackModId,
            String fallbackVersion,
            Set<String> skipModIds,
            boolean nestedJar,
            int depth) {
        if (jarBytes == null || depth > MAX_NESTED_DEPTH) {
            return List.of();
        }
        Map<String, byte[]> entries = readZipEntries(jarBytes);
        if (entries.isEmpty()) {
            return List.of();
        }

        String modId = fallbackModId;
        String version = fallbackVersion;
        Set<String> configs = new LinkedHashSet<>();

        byte[] manifestBytes = entries.get("META-INF/MANIFEST.MF");
        if (manifestBytes != null) {
            try {
                Manifest manifest = new Manifest(new ByteArrayInputStream(manifestBytes));
                String attr = manifest.getMainAttributes().getValue("MixinConfigs");
                configs.addAll(parseNeoForgeManifestMixinConfigs(attr));
            } catch (IOException ignored) {
                // malformed manifest
            }
        }

        byte[] tomlBytes = entries.get("META-INF/neoforge.mods.toml");
        if (tomlBytes == null) {
            tomlBytes = entries.get("META-INF/mods.toml");
        }
        if (tomlBytes != null) {
            String tomlText = new String(tomlBytes, StandardCharsets.UTF_8);
            String parsedModId = parseFirstNeoForgeModId(tomlText);
            String parsedVersion = parseFirstNeoForgeVersion(tomlText);
            if (parsedModId != null && !parsedModId.isBlank()) {
                modId = parsedModId;
            }
            if (parsedVersion != null && !parsedVersion.isBlank() && !parsedVersion.contains("${")) {
                version = parsedVersion;
            }
            configs.addAll(parseNeoForgeTomlMixinConfigs(tomlText));
        }

        List<CompatScan.MixinFinding> findings = new ArrayList<>();
        if (!shouldSkipModId(modId, skipModIds) && !configs.isEmpty()) {
            findings.addAll(scanMod(modId, version, List.copyOf(configs), entries::get, nestedJar));
        }

        if (depth < MAX_NESTED_DEPTH) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                String path = entry.getKey();
                if (path.startsWith("META-INF/jarjar/") && path.endsWith(".jar")) {
                    findings.addAll(scanNeoForgeJarDepth(
                            entry.getValue(), modId, version, skipModIds, true, depth + 1));
                }
            }
        }
        return findings;
    }

    private static boolean shouldSkipModId(String modId, Set<String> skipModIds) {
        if (modId == null || modId.isBlank()) {
            return false;
        }
        if (CompatScan.isExcludedFromMixinScan(modId)) {
            return true;
        }
        return skipModIds != null && skipModIds.contains(modId.toLowerCase(Locale.ROOT));
    }

    private static CompatScan.MixinFinding classifyTarget(
            String modId,
            String version,
            String mixinConfig,
            String mixinClassName,
            String target,
            boolean nestedJar,
            boolean shadowAuthenticatedProfile,
            boolean writesAuthenticatedProfile,
            boolean createsGameProfile,
            List<String> atTargets,
            List<MethodAnalysis> methodAnalyses) {
        Set<String> reasons = new LinkedHashSet<>();
        CompatScan.Severity severity = CompatScan.Severity.OK;

        if (isServerLoginTarget(target)) {
            boolean hasInjectorOrOverwrite = false;
            boolean hasMember = shadowAuthenticatedProfile;
            for (MethodAnalysis ma : methodAnalyses) {
                hasMember = true;
                if (ma.isInjector || ma.isOverwrite || ma.isInvoker) {
                    hasInjectorOrOverwrite = true;
                    for (String m : ma.targetMethodNames) {
                        if (LOGIN_CRITICAL_METHODS.contains(m)) {
                            reasons.add("ServerLoginPacketListenerImpl." + m);
                            severity = maxSeverity(severity, CompatScan.Severity.ERROR);
                        } else if (target.contains("$") && "run".equals(m)) {
                            reasons.add("ServerLoginPacketListenerImpl$run");
                            severity = maxSeverity(severity, CompatScan.Severity.ERROR);
                        }
                    }
                }
                if (ma.isAccessor && isAuthenticatedProfileAccessor(ma)) {
                    if (ma.isMutatingAccessor) {
                        reasons.add("mutates ServerLoginPacketListenerImpl.authenticatedProfile");
                        severity = maxSeverity(severity, CompatScan.Severity.ERROR);
                    } else {
                        reasons.add("reads ServerLoginPacketListenerImpl.authenticatedProfile");
                        severity = maxSeverity(severity, CompatScan.Severity.WARN);
                    }
                }
            }
            for (String at : atTargets) {
                if (mentionsLoginCriticalTarget(at)) {
                    reasons.add("@At(" + at + ")");
                    severity = maxSeverity(severity, CompatScan.Severity.ERROR);
                }
            }
            if (writesAuthenticatedProfile) {
                reasons.add("writes ServerLoginPacketListenerImpl.authenticatedProfile");
                severity = maxSeverity(severity, CompatScan.Severity.ERROR);
            } else if (shadowAuthenticatedProfile && reasons.isEmpty()) {
                reasons.add("@Shadow ServerLoginPacketListenerImpl.authenticatedProfile");
                severity = maxSeverity(severity, CompatScan.Severity.WARN);
            }
            if (createsGameProfile) {
                reasons.add("GameProfile creation in ServerLoginPacketListenerImpl");
                severity = maxSeverity(severity, CompatScan.Severity.ERROR);
            }
            if (reasons.isEmpty()) {
                if (hasInjectorOrOverwrite) {
                    reasons.add("targets ServerLoginPacketListenerImpl");
                    severity = CompatScan.Severity.ERROR;
                } else if (hasMember) {
                    reasons.add("accesses ServerLoginPacketListenerImpl");
                    severity = CompatScan.Severity.WARN;
                }
            }
        } else if (isPlayerListTarget(target)) {
            for (MethodAnalysis ma : methodAnalyses) {
                if ((ma.isInjector || ma.isOverwrite || ma.isInvoker)
                        && ma.targetMethodNames.contains("canPlayerLogin")) {
                    reasons.add("PlayerList.canPlayerLogin");
                    severity = maxSeverity(severity, CompatScan.Severity.ERROR);
                }
            }
            for (String at : atTargets) {
                if (at.contains("canPlayerLogin")) {
                    reasons.add("PlayerList.canPlayerLogin");
                    severity = maxSeverity(severity, CompatScan.Severity.ERROR);
                }
            }
            if (createsGameProfile) {
                reasons.add("GameProfile creation in PlayerList");
                severity = maxSeverity(severity, CompatScan.Severity.ERROR);
            }
        } else if (isAuthOrUuidTarget(target)) {
            String simple = simpleInternalName(target);
            for (MethodAnalysis ma : methodAnalyses) {
                if (ma.isInjector || ma.isOverwrite || ma.isInvoker) {
                    for (String m : ma.targetMethodNames) {
                        if (AUTH_CRITICAL_METHODS.contains(m)) {
                            reasons.add(simple + "." + m);
                            severity = maxSeverity(severity, CompatScan.Severity.ERROR);
                        }
                    }
                }
            }
            for (String at : atTargets) {
                for (String critical : AUTH_CRITICAL_METHODS) {
                    if (at.contains(critical)) {
                        reasons.add(simple + "." + critical);
                        severity = maxSeverity(severity, CompatScan.Severity.ERROR);
                    }
                }
            }
            if (createsGameProfile) {
                reasons.add("GameProfile creation in " + simple);
                severity = maxSeverity(severity, CompatScan.Severity.ERROR);
            }
        } else {
            String simple = simpleInternalName(target);
            for (String at : atTargets) {
                if (at.contains("ServerLoginPacketListenerImpl")
                        || at.contains("authenticatedProfile")
                        || at.contains("canPlayerLogin")) {
                    reasons.add("targets " + at + " from " + simple);
                    severity = maxSeverity(severity, CompatScan.Severity.ERROR);
                } else if (at.contains("GameProfile;<init>") || at.contains("createOfflineProfile")) {
                    reasons.add("GameProfile creation in mixin targeting " + simple);
                    severity = maxSeverity(severity, CompatScan.Severity.WARN);
                }
            }
            if (createsGameProfile) {
                reasons.add("GameProfile creation in mixin targeting " + simple);
                severity = maxSeverity(severity, CompatScan.Severity.WARN);
            }
        }

        if (reasons.isEmpty() || severity == CompatScan.Severity.OK) {
            return null;
        }
        return new CompatScan.MixinFinding(
                modId,
                version,
                mixinConfig,
                mixinClassName,
                target.replace('/', '.'),
                String.join("; ", reasons),
                severity,
                nestedJar);
    }

    private static MethodAnalysis analyzeMethod(MethodModel mm) {
        boolean isInjector = false;
        boolean isOverwrite = false;
        boolean isAccessor = false;
        boolean isInvoker = false;
        Set<String> targetMethodNames = new LinkedHashSet<>();
        List<String> accessorValues = new ArrayList<>();
        List<String> atTargets = new ArrayList<>();

        for (Annotation ann : readAnnotations(mm)) {
            String desc = ann.className().stringValue();
            if (isStandardOrExtraInjector(desc)) {
                isInjector = true;
                extractMethodSelectors(ann, targetMethodNames);
                extractAtTargets(ann, atTargets);
            } else if (OVERWRITE_ANNOTATION.equals(desc)) {
                isOverwrite = true;
                targetMethodNames.add(mm.methodName().stringValue());
            } else if (ACCESSOR_ANNOTATION.equals(desc)) {
                isAccessor = true;
                extractStringElement(ann, "value", accessorValues);
            } else if (INVOKER_ANNOTATION.equals(desc)) {
                isInvoker = true;
                List<String> inv = new ArrayList<>();
                extractStringElement(ann, "value", inv);
                if (inv.isEmpty()) {
                    targetMethodNames.add(stripInvokerPrefix(mm.methodName().stringValue()));
                } else {
                    for (String name : inv) {
                        targetMethodNames.add(cleanSelectorName(name));
                    }
                }
            }
        }

        boolean isMutatingAccessor = false;
        if (isAccessor) {
            String javaName = mm.methodName().stringValue();
            if (accessorValues.isEmpty()) {
                accessorValues.add(stripAccessorPrefix(javaName));
            }
            var sym = mm.methodTypeSymbol();
            isMutatingAccessor = javaName.startsWith("set")
                    || ("V".equals(sym.returnType().descriptorString()) && sym.parameterCount() == 1);
        }

        boolean writesAuthenticatedProfile = false;
        boolean createsGameProfile = false;
        CodeModel code = mm.code().orElse(null);
        if (code != null) {
            for (CodeElement el : code) {
                if (el instanceof FieldInstruction fi) {
                    if (fi.opcode() == Opcode.PUTFIELD
                            && "authenticatedProfile".equals(fi.name().stringValue())) {
                        writesAuthenticatedProfile = true;
                    }
                } else if (el instanceof NewObjectInstruction noi) {
                    if ("com/mojang/authlib/GameProfile".equals(noi.className().asInternalName())) {
                        createsGameProfile = true;
                    }
                } else if (el instanceof InvokeInstruction ii) {
                    if ("createOfflineProfile".equals(ii.name().stringValue())) {
                        createsGameProfile = true;
                    }
                }
            }
        }

        boolean hasMemberAnnotation = isInjector || isOverwrite || isAccessor || isInvoker;
        return new MethodAnalysis(
                hasMemberAnnotation,
                isInjector,
                isOverwrite,
                isAccessor,
                isInvoker,
                isMutatingAccessor,
                writesAuthenticatedProfile,
                createsGameProfile,
                mm.methodName().stringValue(),
                targetMethodNames,
                accessorValues,
                atTargets);
    }

    private static boolean isStandardOrExtraInjector(String desc) {
        if (STANDARD_INJECTOR_ANNOTATIONS.contains(desc)) {
            return true;
        }
        if (desc.startsWith("Lcom/llamalad7/mixinextras/injector/") && desc.endsWith(";")) {
            int lastSlash = desc.lastIndexOf('/');
            String simple = desc.substring(lastSlash + 1, desc.length() - 1);
            return MIXINEXTRAS_SIMPLE_NAMES.contains(simple);
        }
        return false;
    }

    private static boolean isAuthenticatedProfileAccessor(MethodAnalysis ma) {
        for (String val : ma.accessorValues) {
            if ("authenticatedProfile".equals(val)) {
                return true;
            }
        }
        String n = ma.javaName.toLowerCase(Locale.ROOT);
        return n.contains("authenticatedprofile");
    }

    private static boolean isServerLoginTarget(String t) {
        return "net/minecraft/server/network/ServerLoginPacketListenerImpl".equals(t)
                || t.startsWith("net/minecraft/server/network/ServerLoginPacketListenerImpl$")
                || "ServerLoginPacketListenerImpl".equals(t)
                || t.endsWith("/ServerLoginPacketListenerImpl")
                || t.contains("/ServerLoginPacketListenerImpl$");
    }

    private static boolean isPlayerListTarget(String t) {
        return "net/minecraft/server/players/PlayerList".equals(t)
                || t.startsWith("net/minecraft/server/players/PlayerList$")
                || "PlayerList".equals(t)
                || t.endsWith("/PlayerList");
    }

    private static boolean isAuthOrUuidTarget(String t) {
        return "net/minecraft/core/UUIDUtil".equals(t)
                || t.endsWith("/UUIDUtil")
                || t.startsWith("com/mojang/authlib/");
    }

    private static boolean mentionsLoginCriticalTarget(String at) {
        if (at.contains("authenticatedProfile")
                || at.contains("GameProfile;<init>")
                || at.contains("createOfflineProfile")) {
            return true;
        }
        for (String m : LOGIN_CRITICAL_METHODS) {
            if (at.contains(m)) {
                return true;
            }
        }
        return false;
    }

    private static void extractMixinTargets(Annotation mixinAnn, List<String> out) {
        for (AnnotationElement el : mixinAnn.elements()) {
            String key = el.name().stringValue();
            if ("value".equals(key)) {
                collectClassValues(el.value(), out);
            } else if ("targets".equals(key)) {
                collectTargetStrings(el.value(), out);
            }
        }
    }

    private static void collectClassValues(AnnotationValue val, List<String> out) {
        if (val instanceof AnnotationValue.OfClass ofClass) {
            out.add(normalizeInternalName(ofClass.className().stringValue()));
        } else if (val instanceof AnnotationValue.OfArray array) {
            for (AnnotationValue item : array.values()) {
                collectClassValues(item, out);
            }
        }
    }

    private static void collectTargetStrings(AnnotationValue val, List<String> out) {
        if (val instanceof AnnotationValue.OfString ofStr) {
            out.add(normalizeInternalName(ofStr.stringValue()));
        } else if (val instanceof AnnotationValue.OfArray array) {
            for (AnnotationValue item : array.values()) {
                collectTargetStrings(item, out);
            }
        }
    }

    private static void extractMethodSelectors(Annotation ann, Set<String> out) {
        for (AnnotationElement el : ann.elements()) {
            if ("method".equals(el.name().stringValue())) {
                collectSelectors(el.value(), out);
            }
        }
    }

    private static void collectSelectors(AnnotationValue val, Set<String> out) {
        if (val instanceof AnnotationValue.OfString ofStr) {
            String cleaned = cleanSelectorName(ofStr.stringValue());
            if (!cleaned.isEmpty()) {
                out.add(cleaned);
            }
        } else if (val instanceof AnnotationValue.OfArray array) {
            for (AnnotationValue item : array.values()) {
                collectSelectors(item, out);
            }
        }
    }

    private static void extractAtTargets(Annotation ann, List<String> out) {
        for (AnnotationElement el : ann.elements()) {
            if ("at".equals(el.name().stringValue())) {
                collectAtAnnotations(el.value(), out);
            }
        }
    }

    private static void collectAtAnnotations(AnnotationValue val, List<String> out) {
        if (val instanceof AnnotationValue.OfAnnotation ofAnn) {
            extractStringElement(ofAnn.annotation(), "target", out);
        } else if (val instanceof AnnotationValue.OfArray array) {
            for (AnnotationValue item : array.values()) {
                collectAtAnnotations(item, out);
            }
        }
    }

    private static void extractStringElement(Annotation ann, String key, List<String> out) {
        for (AnnotationElement el : ann.elements()) {
            if (key.equals(el.name().stringValue()) && el.value() instanceof AnnotationValue.OfString s) {
                String v = s.stringValue();
                if (!v.isBlank()) {
                    out.add(v);
                }
            }
        }
    }

    private static List<Annotation> readAnnotations(AttributedElement element) {
        List<Annotation> all = new ArrayList<>();
        element.findAttribute(Attributes.runtimeInvisibleAnnotations())
                .map(RuntimeInvisibleAnnotationsAttribute::annotations)
                .ifPresent(all::addAll);
        element.findAttribute(Attributes.runtimeVisibleAnnotations())
                .map(RuntimeVisibleAnnotationsAttribute::annotations)
                .ifPresent(all::addAll);
        return all;
    }

    private static boolean hasAnnotation(List<Annotation> annotations, String descriptor) {
        for (Annotation ann : annotations) {
            if (descriptor.equals(ann.className().stringValue())) {
                return true;
            }
        }
        return false;
    }

    private static void collectClassEntries(Object arrayObj, List<String> out) {
        List<Object> items = MiniJson.asArray(arrayObj);
        if (items == null) {
            return;
        }
        for (Object item : items) {
            String s = MiniJson.asString(item);
            if (s != null && !s.isBlank()) {
                out.add(s.trim());
            }
        }
    }

    private static Map<String, byte[]> readZipEntries(byte[] jarBytes) {
        Map<String, byte[]> entries = new HashMap<>();
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(jarBytes))) {
            ZipEntry entry;
            int count = 0;
            while ((entry = zis.getNextEntry()) != null) {
                count++;
                if (count > MAX_ZIP_ENTRIES) {
                    break;
                }
                if (entry.isDirectory()) {
                    continue;
                }
                long size = entry.getSize();
                if (size > MAX_ZIP_ENTRY_BYTES) {
                    continue;
                }
                byte[] data = zis.readNBytes((int) MAX_ZIP_ENTRY_BYTES + 1);
                if (data.length <= MAX_ZIP_ENTRY_BYTES) {
                    entries.put(normalizePath(entry.getName()), data);
                }
            }
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                    "Failed to inspect zip entries during mixin scan: " + e.getMessage());
        }
        return entries;
    }

    private static String parseFirstNeoForgeModId(String modsToml) {
        return parseFirstModsSectionKey(modsToml, "modId");
    }

    private static String parseFirstNeoForgeVersion(String modsToml) {
        return parseFirstModsSectionKey(modsToml, "version");
    }

    private static String parseFirstModsSectionKey(String modsToml, String targetKey) {
        boolean inMods = false;
        for (String rawLine : modsToml.split("\\R")) {
            String line = stripTomlComment(rawLine).trim();
            if (line.isEmpty()) {
                continue;
            }
            if (line.startsWith("[")) {
                inMods = line.equals("[[mods]]");
                continue;
            }
            if (inMods) {
                Matcher matcher = TOML_KEY_VALUE.matcher(line);
                if (matcher.matches() && targetKey.equals(matcher.group(1))) {
                    return matcher.group(2).trim();
                }
            }
        }
        return null;
    }

    private static String stripTomlComment(String line) {
        boolean inDouble = false;
        boolean inSingle = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"' && !inSingle) {
                inDouble = !inDouble;
            } else if (c == '\'' && !inDouble) {
                inSingle = !inSingle;
            } else if (c == '#' && !inDouble && !inSingle) {
                return line.substring(0, i);
            }
        }
        return line;
    }

    private static String normalizePath(String path) {
        String s = path == null ? "" : path.trim();
        while (s.startsWith("/")) {
            s = s.substring(1);
        }
        return s;
    }

    private static String normalizeInternalName(String raw) {
        String s = raw == null ? "" : raw.trim();
        if (s.startsWith("L") && s.endsWith(";") && s.length() > 2) {
            s = s.substring(1, s.length() - 1);
        }
        return s.replace('.', '/');
    }

    private static String cleanSelectorName(String selector) {
        if (selector == null) {
            return "";
        }
        String s = selector.trim();
        int paren = s.indexOf('(');
        if (paren >= 0) {
            s = s.substring(0, paren);
        }
        int semi = s.lastIndexOf(';');
        if (semi >= 0) {
            s = s.substring(semi + 1);
        }
        int slash = s.lastIndexOf('/');
        if (slash >= 0) {
            s = s.substring(slash + 1);
        }
        return s.replace("*", "").trim();
    }

    private static String stripAccessorPrefix(String name) {
        if (name.startsWith("get") && name.length() > 3) {
            return Character.toLowerCase(name.charAt(3)) + name.substring(4);
        }
        if (name.startsWith("set") && name.length() > 3) {
            return Character.toLowerCase(name.charAt(3)) + name.substring(4);
        }
        if (name.startsWith("is") && name.length() > 2) {
            return Character.toLowerCase(name.charAt(2)) + name.substring(3);
        }
        return name;
    }

    private static String stripInvokerPrefix(String name) {
        if (name.startsWith("invoke") && name.length() > 6) {
            return Character.toLowerCase(name.charAt(6)) + name.substring(7);
        }
        if (name.startsWith("call") && name.length() > 4) {
            return Character.toLowerCase(name.charAt(4)) + name.substring(5);
        }
        return name;
    }

    private static String simpleInternalName(String internalName) {
        int slash = internalName.lastIndexOf('/');
        return slash >= 0 ? internalName.substring(slash + 1) : internalName;
    }

    private static CompatScan.Severity maxSeverity(CompatScan.Severity a, CompatScan.Severity b) {
        return a.ordinal() >= b.ordinal() ? a : b;
    }

    private record MethodAnalysis(
            boolean hasMixinMemberAnnotation,
            boolean isInjector,
            boolean isOverwrite,
            boolean isAccessor,
            boolean isInvoker,
            boolean isMutatingAccessor,
            boolean writesAuthenticatedProfile,
            boolean createsGameProfile,
            String javaName,
            Set<String> targetMethodNames,
            List<String> accessorValues,
            List<String> atTargets) {
    }
}
