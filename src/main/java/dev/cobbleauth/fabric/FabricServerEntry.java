package dev.cobbleauth.fabric;

//? if fabric {
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.CobbleAuthCommands;
import dev.cobbleauth.common.CompatScan;
import dev.cobbleauth.common.MixinScanner;
import dev.cobbleauth.common.WhitelistSupport;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import net.fabricmc.api.DedicatedServerModInitializer;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerLifecycleEvents;
import net.fabricmc.fabric.api.networking.v1.ServerPlayConnectionEvents;
import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.ModContainer;
import net.fabricmc.loader.api.metadata.ModOrigin;
import net.minecraft.server.dedicated.DedicatedServer;
import net.minecraft.server.players.NameAndId;

public final class FabricServerEntry implements DedicatedServerModInitializer {
    @Override
    public void onInitializeServer() {
        ServerLifecycleEvents.SERVER_STARTING.register(server -> {
            CobbleAuthCommands.installServerHooks(server);
            CobbleAuth.setAutoEnrollGate(name -> {
                if (!CobbleAuth.whitelistGateEnabled()) {
                    return true;
                }
                var playerList = server.getPlayerList();
                if (!playerList.isUsingWhitelist()) {
                    return true;
                }
                return WhitelistSupport.isWhitelistedName(playerList.getWhiteList(), name);
            });

            CompatScan.Mode mode = CobbleAuth.compatMode();
            List<CompatScan.ModInfo> mods = new ArrayList<>();
            Set<String> allModIds = new HashSet<>();
            for (ModContainer container : FabricLoader.getInstance().getAllMods()) {
                String id = container.getMetadata().getId();
                String version = container.getMetadata().getVersion().getFriendlyString();
                mods.add(new CompatScan.ModInfo(id, version));
                allModIds.add(id.toLowerCase(Locale.ROOT));
            }

            List<CompatScan.MixinFinding> mixinFindings = new ArrayList<>();
            if (mode != CompatScan.Mode.OFF) {
                for (ModContainer container : FabricLoader.getInstance().getAllMods()) {
                    String id = container.getMetadata().getId();
                    if (CompatScan.isExcludedFromMixinScan(id)) {
                        continue;
                    }
                    String version = container.getMetadata().getVersion().getFriendlyString();
                    boolean nested = container.getOrigin().getKind() == ModOrigin.Kind.NESTED;
                    String fmj = readOptionalText(container.findPath("fabric.mod.json"));
                    if (fmj != null) {
                        List<String> configs = MixinScanner.parseFabricMixinConfigs(fmj);
                        mixinFindings.addAll(MixinScanner.scanMod(
                                id,
                                version,
                                configs,
                                path -> readOptionalBytes(container.findPath(path)),
                                nested));
                    }
                    Optional<Path> nestedJarsDir = container.findPath("META-INF/jars");
                    if (nestedJarsDir.isPresent() && Files.isDirectory(nestedJarsDir.get())) {
                        try (var stream = Files.list(nestedJarsDir.get())) {
                            for (Path jarPath : stream.toList()) {
                                if (Files.isRegularFile(jarPath)
                                        && jarPath.getFileName().toString().endsWith(".jar")) {
                                    mixinFindings.addAll(MixinScanner.scanFabricJar(
                                            Files.readAllBytes(jarPath), id, version, allModIds, true));
                                }
                            }
                        } catch (IOException e) {
                            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                                    "Failed scanning nested jars for " + id + ": " + e.getMessage());
                        }
                    }
                }
            }

            boolean enforceSecureProfile = server instanceof DedicatedServer dedicated
                    ? dedicated.getProperties().enforceSecureProfile
                    : server.enforceSecureProfile();
            CobbleAuth.runStartupPreflight(
                    "fabric",
                    server.usesAuthentication(),
                    enforceSecureProfile,
                    server.isSingleplayer(),
                    mods,
                    mixinFindings);
        });
        ServerPlayConnectionEvents.JOIN.register(
                (handler, sender, server) -> CobbleAuthCommands.notifyUpdateIfAvailable(handler.getPlayer()));
        ServerPlayConnectionEvents.DISCONNECT.register((handler, server) -> {
            if (handler.getPlayer() != null) {
                CobbleAuth.sessions().closeSession(handler.getPlayer().getUUID(), null);
            }
        });
        ServerLifecycleEvents.SERVER_STARTED.register(server -> CobbleAuth.scheduleStartupUpdateCheck());
        ServerLifecycleEvents.SERVER_STOPPED.register(server -> CobbleAuth.shutdown());
        ServerHandshake.register();
        Commands.register();
        CobbleAuth.LOGGER.log(System.Logger.Level.INFO, "Server adapter initialized");
    }

    private static String readOptionalText(Optional<Path> pathOpt) {
        byte[] bytes = readOptionalBytes(pathOpt);
        return bytes == null ? null : new String(bytes, StandardCharsets.UTF_8);
    }

    private static byte[] readOptionalBytes(Optional<Path> pathOpt) {
        if (pathOpt.isEmpty()) {
            return null;
        }
        Path p = pathOpt.get();
        if (!Files.isRegularFile(p)) {
            return null;
        }
        try {
            return Files.readAllBytes(p);
        } catch (IOException e) {
            return null;
        }
    }
}
//?}
