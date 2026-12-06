package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.classfile.Annotation;
import java.lang.classfile.AnnotationElement;
import java.lang.classfile.AnnotationValue;
import java.lang.classfile.ClassFile;
import java.lang.classfile.Opcode;
import java.lang.classfile.attribute.RuntimeInvisibleAnnotationsAttribute;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;

class CompatScanTest {
    private static final ClassDesc CD_MIXIN = ClassDesc.ofDescriptor("Lorg/spongepowered/asm/mixin/Mixin;");
    private static final ClassDesc CD_SHADOW = ClassDesc.ofDescriptor("Lorg/spongepowered/asm/mixin/Shadow;");
    private static final ClassDesc CD_INJECT = ClassDesc.ofDescriptor("Lorg/spongepowered/asm/mixin/injection/Inject;");
    private static final ClassDesc CD_AT = ClassDesc.ofDescriptor("Lorg/spongepowered/asm/mixin/injection/At;");
    private static final ClassDesc CD_ACCESSOR = ClassDesc.ofDescriptor("Lorg/spongepowered/asm/mixin/gen/Accessor;");
    private static final ClassDesc CD_SERVER_LOGIN =
            ClassDesc.ofDescriptor("Lnet/minecraft/server/network/ServerLoginPacketListenerImpl;");
    private static final ClassDesc CD_PLAYER_LIST =
            ClassDesc.ofDescriptor("Lnet/minecraft/server/players/PlayerList;");
    private static final ClassDesc CD_GAME_PROFILE =
            ClassDesc.ofDescriptor("Lcom/mojang/authlib/GameProfile;");
    private static final ClassDesc CD_OBJECT = ClassDesc.ofDescriptor("Ljava/lang/Object;");

    @Test
    void errorsWhenSecureProfileEnforcedWithoutNcrOnMixedServer() {
        CompatScan.Report report = CompatScan.evaluate(
                "fabric", false, true, List.of());
        assertEquals("ERROR", report.verdict());
        assertTrue(report.hasErrors());
        assertFalse(report.ncrPresent());
        assertTrue(report.format().contains("enforce-secure-profile: true [ERROR]"));
    }

    @Test
    void warnsWhenSecureProfileEnforcedWithNcrOnMixedServer() {
        CompatScan.Report report = CompatScan.evaluate(
                "fabric",
                false,
                true,
                List.of(new CompatScan.ModInfo("nochatreports", "2.21.3")));
        assertEquals("WARN", report.verdict());
        assertFalse(report.hasErrors());
        assertTrue(report.ncrPresent());
        assertTrue(report.format().contains("enforce-secure-profile: true [WARN]"));
    }

    @Test
    void warnsWhenOnlineModeEnabled() {
        CompatScan.Report report = CompatScan.evaluate(
                "neoforge", true, false, List.of());
        assertEquals("WARN", report.verdict());
        assertFalse(report.hasErrors());
        assertTrue(report.format().contains("premium-only; key fallback disabled"));
    }

    @Test
    void detectsNcrAndFloodgateWithoutConflicts() {
        CompatScan.Report report = CompatScan.evaluate(
                "neoforge",
                CompatScan.Mode.STRICT,
                false,
                false,
                List.of(new CompatScan.ModInfo("nochatreports", "2.21.3")),
                List.of(),
                true);
        assertEquals("OK", report.verdict());
        assertTrue(report.ncrPresent());
        assertTrue(report.floodgatePresent());
        assertTrue(report.conflicts().isEmpty());
        assertTrue(report.format().contains("floodgate: present"));
    }

    @Test
    void flagsAuthAndProxyModConflictsAsErrors() {
        CompatScan.Report authReport = CompatScan.evaluate(
                "fabric",
                true,
                false,
                List.of(new CompatScan.ModInfo("easyauth", "3.0")));
        assertEquals("ERROR", authReport.verdict());
        assertTrue(authReport.hasErrors());
        assertEquals(1, authReport.conflicts().size());
        assertTrue(authReport.conflicts().get(0).contains("easyauth"));

        CompatScan.Report proxyReport = CompatScan.evaluate(
                "fabric",
                false,
                false,
                List.of(new CompatScan.ModInfo("fabricproxy-lite", "2.8.0")));
        assertEquals("ERROR", proxyReport.verdict());
        assertTrue(proxyReport.conflicts().get(0).contains("fabricproxy-lite"));
    }

    @Test
    void parsesCompatModeWithFallback() {
        List<String> warnings = new ArrayList<>();
        assertEquals(CompatScan.Mode.WARN, CompatScan.Mode.parse(null, warnings::add));
        assertEquals(CompatScan.Mode.STRICT, CompatScan.Mode.parse("STRICT", warnings::add));
        assertEquals(CompatScan.Mode.OFF, CompatScan.Mode.parse("off", warnings::add));
        assertTrue(warnings.isEmpty());

        assertEquals(CompatScan.Mode.WARN, CompatScan.Mode.parse("bogus", warnings::add));
        assertEquals(1, warnings.size());
    }

    @Test
    void compatModeOffSkipsEvaluation() {
        CompatScan.Report report = CompatScan.evaluate(
                "fabric",
                CompatScan.Mode.OFF,
                true,
                true,
                List.of(new CompatScan.ModInfo("easyauth", "3.0")),
                List.of(new CompatScan.MixinFinding(
                        "badmod", "1.0", "bad.mixins.json", "com.bad.LoginMixin",
                        "net.minecraft.server.network.ServerLoginPacketListenerImpl",
                        "ServerLoginPacketListenerImpl.handleHello", CompatScan.Severity.ERROR, false)),
                false);
        assertEquals("OFF", report.verdict());
        assertFalse(report.hasErrors());
        assertTrue(report.format().contains("mode=off, verdict=OFF"));
    }

    @Test
    void scansLoginCriticalMethodsInMixinBytecode() {
        byte[] helloBytes = buildInjectMixin(CD_SERVER_LOGIN, "handleHello", null);
        List<CompatScan.MixinFinding> helloFindings = MixinScanner.scanMixinClassBytes(
                "dummyconflict", "1.0.0", "dummy.mixins.json",
                "com.example.dummy.DummyLoginMixin", helloBytes, false);
        assertEquals(1, helloFindings.size());
        assertEquals(CompatScan.Severity.ERROR, helloFindings.get(0).severity());
        assertEquals("ServerLoginPacketListenerImpl.handleHello", helloFindings.get(0).reason());

        byte[] keyBytes = buildInjectMixin(CD_SERVER_LOGIN, "handleKey", null);
        assertEquals("ServerLoginPacketListenerImpl.handleKey",
                MixinScanner.scanMixinClassBytes("m", "1.0", "m.json", "m.Mixin", keyBytes, false)
                        .get(0).reason());

        byte[] verifyBytes = buildInjectMixin(CD_SERVER_LOGIN, "verifyLoginAndFinishConnectionSetup", null);
        assertEquals("ServerLoginPacketListenerImpl.verifyLoginAndFinishConnectionSetup",
                MixinScanner.scanMixinClassBytes("m", "1.0", "m.json", "m.Mixin", verifyBytes, false)
                        .get(0).reason());

        CompatScan.Report report = CompatScan.evaluate(
                "fabric", CompatScan.Mode.STRICT, false, false,
                List.of(new CompatScan.ModInfo("dummyconflict", "1.0.0")),
                helloFindings,
                false);
        assertEquals("ERROR", report.verdict());
        String formatted = report.format();
        assertTrue(formatted.contains("mod=dummyconflict 1.0.0"));
        assertTrue(formatted.contains("mixin=com.example.dummy.DummyLoginMixin"));
        assertTrue(formatted.contains("config=dummy.mixins.json"));
        assertTrue(formatted.contains("reason=ServerLoginPacketListenerImpl.handleHello"));
    }

    @Test
    void distinguishesAuthenticatedProfileReadVsWrite() {
        byte[] getterBytes = buildAccessorMixin(CD_SERVER_LOGIN, "getAuthenticatedProfile",
                "authenticatedProfile", MethodTypeDesc.of(CD_GAME_PROFILE));
        List<CompatScan.MixinFinding> getterFindings = MixinScanner.scanMixinClassBytes(
                "reader", "1.0", "reader.mixins.json", "com.example.ReaderMixin", getterBytes, false);
        assertEquals(1, getterFindings.size());
        assertEquals(CompatScan.Severity.WARN, getterFindings.get(0).severity());

        byte[] writerBytes = ClassFile.of().build(
                ClassDesc.ofDescriptor("Lcom/example/WriterMixin;"),
                cb -> cb.withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_ABSTRACT)
                        .withSuperclass(CD_OBJECT)
                        .with(RuntimeInvisibleAnnotationsAttribute.of(Annotation.of(
                                CD_MIXIN,
                                AnnotationElement.ofArray("value", AnnotationValue.ofClass(CD_SERVER_LOGIN)))))
                        .withField("authenticatedProfile", CD_GAME_PROFILE, fb -> fb
                                .withFlags(ClassFile.ACC_PRIVATE)
                                .with(RuntimeInvisibleAnnotationsAttribute.of(Annotation.of(CD_SHADOW))))
                        .withMethod("overwriteProfile", MethodTypeDesc.of(ConstantDescs.CD_void),
                                ClassFile.ACC_PUBLIC, mb -> mb.withCode(code -> code
                                        .aload(0)
                                        .aconst_null()
                                        .fieldAccess(Opcode.PUTFIELD, CD_SERVER_LOGIN,
                                                "authenticatedProfile", CD_GAME_PROFILE)
                                        .return_())));
        List<CompatScan.MixinFinding> writerFindings = MixinScanner.scanMixinClassBytes(
                "writer", "1.0", "writer.mixins.json", "com.example.WriterMixin", writerBytes, false);
        assertEquals(1, writerFindings.size());
        assertEquals(CompatScan.Severity.ERROR, writerFindings.get(0).severity());
        assertTrue(writerFindings.get(0).reason().contains("writes ServerLoginPacketListenerImpl.authenticatedProfile"));
    }

    @Test
    void flagsCanPlayerLoginAndIgnoresBenignPlayerListMixin() {
        byte[] canJoinBytes = buildInjectMixin(CD_PLAYER_LIST, "canPlayerLogin", null);
        List<CompatScan.MixinFinding> canJoinFindings = MixinScanner.scanMixinClassBytes(
                "gate", "1.0", "gate.mixins.json", "com.example.GateMixin", canJoinBytes, false);
        assertEquals(1, canJoinFindings.size());
        assertEquals(CompatScan.Severity.ERROR, canJoinFindings.get(0).severity());
        assertEquals("PlayerList.canPlayerLogin", canJoinFindings.get(0).reason());

        byte[] benignBytes = buildInjectMixin(CD_PLAYER_LIST, "placeNewPlayer", null);
        assertTrue(MixinScanner.scanMixinClassBytes(
                "benign", "1.0", "benign.mixins.json", "com.example.BenignMixin", benignBytes, false)
                .isEmpty());
    }

    @Test
    void detectsGameProfileCreationSeverityByTarget() {
        byte[] loginCreate = buildGameProfileNewMixin(CD_SERVER_LOGIN, "com/example/LoginNewMixin");
        List<CompatScan.MixinFinding> loginFindings = MixinScanner.scanMixinClassBytes(
                "gp", "1.0", "gp.mixins.json", "com.example.LoginNewMixin", loginCreate, false);
        assertEquals(1, loginFindings.size());
        assertEquals(CompatScan.Severity.ERROR, loginFindings.get(0).severity());

        byte[] otherTarget = buildGameProfileNewMixin(
                ClassDesc.ofDescriptor("Lnet/minecraft/server/MinecraftServer;"),
                "com/example/OtherNewMixin");
        List<CompatScan.MixinFinding> otherFindings = MixinScanner.scanMixinClassBytes(
                "gp", "1.0", "gp.mixins.json", "com.example.OtherNewMixin", otherTarget, false);
        assertEquals(1, otherFindings.size());
        assertEquals(CompatScan.Severity.WARN, otherFindings.get(0).severity());
    }

    @Test
    void scansNestedFabricAndNeoForgeJars() throws IOException {
        byte[] conflictClass = buildInjectMixin(CD_SERVER_LOGIN, "handleHello", null);
        String mixinJson = "{\"package\":\"com.example.nested\",\"mixins\":[\"NestedLoginMixin\"]}";

        byte[] fabricInner = zip(Map.of(
                "fabric.mod.json",
                ("{\"schemaVersion\":1,\"id\":\"nestedmod\",\"version\":\"0.5.0\","
                        + "\"mixins\":[{\"config\":\"nested.mixins.json\",\"environment\":\"*\"},"
                        + "{\"config\":\"nested-client.mixins.json\",\"environment\":\"client\"}]}")
                        .getBytes(StandardCharsets.UTF_8),
                "nested.mixins.json", mixinJson.getBytes(StandardCharsets.UTF_8),
                "com/example/nested/NestedLoginMixin.class", conflictClass));
        byte[] fabricOuter = zip(Map.of(
                "fabric.mod.json",
                "{\"schemaVersion\":1,\"id\":\"outer\",\"version\":\"1.0.0\"}"
                        .getBytes(StandardCharsets.UTF_8),
                "META-INF/jars/nestedmod-0.5.0.jar", fabricInner));

        List<CompatScan.MixinFinding> fabricFindings = MixinScanner.scanFabricJar(
                fabricOuter, "outer", "1.0.0", Set.of(), false);
        assertEquals(1, fabricFindings.size());
        assertTrue(fabricFindings.get(0).nestedJar());
        assertEquals("nestedmod", fabricFindings.get(0).modId());

        byte[] neoInner = zip(Map.of(
                "META-INF/neoforge.mods.toml",
                ("[[mods]]\nmodId=\"neonested\"\nversion=\"0.9.0\"\n"
                        + "[[mixins]]\nconfig=\"nested.mixins.json\"\n")
                        .getBytes(StandardCharsets.UTF_8),
                "nested.mixins.json", mixinJson.getBytes(StandardCharsets.UTF_8),
                "com/example/nested/NestedLoginMixin.class", conflictClass));
        byte[] neoOuter = zip(Map.of(
                "META-INF/neoforge.mods.toml",
                "[[mods]]\nmodId=\"neoouter\"\nversion=\"1.0.0\"\n".getBytes(StandardCharsets.UTF_8),
                "META-INF/jarjar/neonested-0.9.0.jar", neoInner));

        List<CompatScan.MixinFinding> neoFindings = MixinScanner.scanNeoForgeJar(
                neoOuter, "neoouter", "1.0.0", Set.of(), false);
        assertEquals(1, neoFindings.size());
        assertTrue(neoFindings.get(0).nestedJar());
        assertEquals("neonested", neoFindings.get(0).modId());
    }

    @Test
    void excludesSafeSubstratesAndCompanionsIncludingSkinRestorer() {
        byte[] loginMixin = buildInjectMixin(CD_SERVER_LOGIN, "handleHello", null);
        List<CompatScan.MixinFinding> raw = new ArrayList<>();
        raw.addAll(MixinScanner.scanMixinClassBytes(
                "cobbleauth", "0.1.0", "cobbleauth.mixins.json", "dev.cobbleauth.mixin.PremiumLoginMixin",
                loginMixin, false));
        raw.addAll(MixinScanner.scanMixinClassBytes(
                "fabric-networking-api-v1", "6.4.1", "fabric-networking.mixins.json",
                "net.fabricmc.fabric.mixin.networking.ServerLoginPacketListenerImplMixin",
                loginMixin, true));
        raw.addAll(MixinScanner.scanMixinClassBytes(
                "nochatreports", "2.21.3", "ncr.mixins.json", "com.aizistral.ncr.LoginMixin",
                loginMixin, false));
        raw.addAll(MixinScanner.scanMixinClassBytes(
                "skinrestorer", "2.4.0", "skinrestorer.mixins.json",
                "net.lionarius.skinrestorer.mixin.ServerLoginPacketListenerImplMixin",
                loginMixin, false));

        CompatScan.Report report = CompatScan.evaluate(
                "fabric",
                CompatScan.Mode.STRICT,
                false,
                false,
                List.of(
                        new CompatScan.ModInfo("cobbleauth", "0.1.0"),
                        new CompatScan.ModInfo("fabric-networking-api-v1", "6.4.1"),
                        new CompatScan.ModInfo("nochatreports", "2.21.3"),
                        new CompatScan.ModInfo("skinrestorer", "2.4.0")),
                raw,
                false);
        assertEquals("OK", report.verdict());
        assertFalse(report.hasErrors());
        assertTrue(report.mixinFindings().isEmpty());
        String formatted = report.format();
        assertTrue(formatted.contains("skinrestorer: present 2.4.0 [known-safe companion]"));
        assertTrue(formatted.contains("mixin scan: 0 issues"));
        assertTrue(formatted.contains("excluded as known-safe companion"));
    }

    @Test
    void escalatesSecureProfileErrorForFloodgateAndExcludesGeyserFloodgateMixins() {
        byte[] loginMixin = buildInjectMixin(CD_SERVER_LOGIN, "handleHello", null);
        List<CompatScan.MixinFinding> raw = List.of(
                MixinScanner.scanMixinClassBytes(
                        "floodgate", "2.2.7", "floodgate.mixins.json",
                        "org.geysermc.floodgate.mod.mixin.ConnectionMixin", loginMixin, false).get(0),
                MixinScanner.scanMixinClassBytes(
                        "geyser-fabric", "2.12.1", "geyser.mixins.json",
                        "org.geysermc.geyser.platform.mod.mixin.server.ServerConnectionListenerMixin",
                        loginMixin, false).get(0));

        CompatScan.Report okReport = CompatScan.evaluate(
                "fabric",
                CompatScan.Mode.STRICT,
                false,
                false,
                List.of(
                        new CompatScan.ModInfo("floodgate", "2.2.7"),
                        new CompatScan.ModInfo("geyser-fabric", "2.12.1")),
                raw,
                true,
                FloodgateBridge.Mode.ENFORCE);
        assertEquals("OK", okReport.verdict());
        assertFalse(okReport.hasErrors());
        assertTrue(okReport.mixinFindings().isEmpty());
        assertTrue(okReport.format().contains("floodgate: present 2.2.7 [mode=enforce]"));

        CompatScan.Report errReport = CompatScan.evaluate(
                "fabric",
                CompatScan.Mode.STRICT,
                true,
                true,
                List.of(new CompatScan.ModInfo("floodgate", "2.2.7")),
                List.of(),
                true,
                FloodgateBridge.Mode.ENFORCE);
        assertEquals("ERROR", errReport.verdict());
        assertTrue(errReport.hasErrors());
        assertTrue(errReport.format().contains("enforce-secure-profile: true [ERROR]"));

        assertTrue(CompatScan.isExcludedFromMixinScan("geyser_neoforge"));
        assertTrue(CompatScan.isExcludedFromMixinScan("floodgate_neoforge"));
        CompatScan.Report neoReport = CompatScan.evaluate(
                "neoforge",
                CompatScan.Mode.STRICT,
                false,
                false,
                List.of(
                        new CompatScan.ModInfo("floodgate", "2.2.7-SNAPSHOT"),
                        new CompatScan.ModInfo("geyser_neoforge", "2.12.1-SNAPSHOT")),
                List.of(MixinScanner.scanMixinClassBytes(
                        "geyser_neoforge", "2.12.1-SNAPSHOT", "geyser.mixins.json",
                        "org.geysermc.geyser.platform.mod.mixin.server.ServerConnectionListenerMixin",
                        loginMixin, false).get(0)),
                true,
                FloodgateBridge.Mode.ENFORCE);
        assertEquals("OK", neoReport.verdict());
        assertTrue(neoReport.mixinFindings().isEmpty());
        assertTrue(neoReport.format().contains("geyser_neoforge 2.12.1-SNAPSHOT: companion Bedrock proxy mixins excluded"));
    }

    private static byte[] buildInjectMixin(ClassDesc targetClass, String targetMethod, String atTarget) {
        Annotation atAnnotation = atTarget == null
                ? Annotation.of(CD_AT, AnnotationElement.ofString("value", "HEAD"))
                : Annotation.of(
                        CD_AT,
                        AnnotationElement.ofString("value", "INVOKE"),
                        AnnotationElement.ofString("target", atTarget));
        return ClassFile.of().build(
                ClassDesc.ofDescriptor("Lcom/example/SyntheticMixin;"),
                cb -> cb.withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_ABSTRACT)
                        .withSuperclass(CD_OBJECT)
                        .with(RuntimeInvisibleAnnotationsAttribute.of(Annotation.of(
                                CD_MIXIN,
                                AnnotationElement.ofArray("value", AnnotationValue.ofClass(targetClass)))))
                        .withMethod("hook", MethodTypeDesc.of(ConstantDescs.CD_void),
                                ClassFile.ACC_PRIVATE, mb -> mb
                                        .with(RuntimeInvisibleAnnotationsAttribute.of(Annotation.of(
                                                CD_INJECT,
                                                AnnotationElement.ofArray("method", AnnotationValue.ofString(targetMethod)),
                                                AnnotationElement.ofArray("at", AnnotationValue.ofAnnotation(atAnnotation)))))
                                        .withCode(code -> code.return_())));
    }

    private static byte[] buildAccessorMixin(
            ClassDesc targetClass,
            String javaMethodName,
            String accessorTarget,
            MethodTypeDesc methodDesc) {
        return ClassFile.of().build(
                ClassDesc.ofDescriptor("Lcom/example/SyntheticAccessor;"),
                cb -> cb.withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_INTERFACE | ClassFile.ACC_ABSTRACT)
                        .with(RuntimeInvisibleAnnotationsAttribute.of(Annotation.of(
                                CD_MIXIN,
                                AnnotationElement.ofArray("value", AnnotationValue.ofClass(targetClass)))))
                        .withMethod(javaMethodName, methodDesc,
                                ClassFile.ACC_PUBLIC | ClassFile.ACC_ABSTRACT,
                                mb -> mb.with(RuntimeInvisibleAnnotationsAttribute.of(Annotation.of(
                                        CD_ACCESSOR,
                                        AnnotationElement.ofString("value", accessorTarget))))));
    }

    private static byte[] buildGameProfileNewMixin(ClassDesc targetClass, String internalName) {
        return ClassFile.of().build(
                ClassDesc.ofDescriptor("L" + internalName + ";"),
                cb -> cb.withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_ABSTRACT)
                        .withSuperclass(CD_OBJECT)
                        .with(RuntimeInvisibleAnnotationsAttribute.of(Annotation.of(
                                CD_MIXIN,
                                AnnotationElement.ofArray("value", AnnotationValue.ofClass(targetClass)))))
                        .withMethod("helper", MethodTypeDesc.of(ConstantDescs.CD_void),
                                ClassFile.ACC_PRIVATE, mb -> mb.withCode(code -> code
                                        .new_(CD_GAME_PROFILE)
                                        .pop()
                                        .return_())));
    }

    private static byte[] zip(Map<String, byte[]> files) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            for (Map.Entry<String, byte[]> entry : files.entrySet()) {
                zos.putNextEntry(new ZipEntry(entry.getKey()));
                zos.write(entry.getValue());
                zos.closeEntry();
            }
        }
        return baos.toByteArray();
    }
}
