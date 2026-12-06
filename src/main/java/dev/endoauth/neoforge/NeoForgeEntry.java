package dev.endoauth.neoforge;

//? if neoforge {
/*import dev.endoauth.common.CompatScan;
import dev.endoauth.common.Endoauth;
import dev.endoauth.common.MixinScanner;
import dev.endoauth.neoforge.client.ClientHandshake;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.jar.Manifest;
import net.minecraft.server.dedicated.DedicatedServer;
import net.minecraft.server.players.NameAndId;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.ModList;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.jarcontents.JarContents;
import net.neoforged.fml.loading.FMLEnvironment;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.neoforge.event.server.ServerAboutToStartEvent;
import net.neoforged.neoforgespi.language.IConfigurable;
import net.neoforged.neoforgespi.language.IModFileInfo;
import net.neoforged.neoforgespi.language.IModInfo;
import net.neoforged.neoforgespi.locating.IModFile;

@Mod("endoauth")
public final class NeoForgeEntry {
    public NeoForgeEntry(IEventBus modEventBus) {
        Endoauth.init(FMLPaths.CONFIGDIR.get());
        NeoForge.EVENT_BUS.addListener(Commands::register);
        NeoForge.EVENT_BUS.addListener((ServerAboutToStartEvent event) -> {
            var server = event.getServer();
            Endoauth.setAutoEnrollGate(name -> {
                if (!Endoauth.whitelistGateEnabled()) {
                    return true;
                }
                var playerList = server.getPlayerList();
                if (!playerList.isUsingWhitelist()) {
                    return true;
                }
                return playerList.getWhiteList().isWhiteListed(NameAndId.createOffline(name));
            });

            CompatScan.Mode mode = Endoauth.compatMode();
            List<CompatScan.ModInfo> mods = new ArrayList<>();
            Set<String> allModIds = new HashSet<>();
            for (IModInfo mod : ModList.get().getMods()) {
                String id = mod.getModId();
                mods.add(new CompatScan.ModInfo(id, mod.getVersion().toString()));
                allModIds.add(id.toLowerCase(Locale.ROOT));
            }

            List<CompatScan.MixinFinding> mixinFindings = new ArrayList<>();
            if (mode != CompatScan.Mode.OFF) {
                for (IModFileInfo fileInfo : ModList.get().getModFiles()) {
                    IModFile file = fileInfo.getFile();
                    List<IModInfo> fileMods = fileInfo.getMods();
                    String primaryId = selectPrimaryModId(fileMods, file.getId());
                    String primaryVersion = selectPrimaryVersion(fileMods, fileInfo.versionString());
                    if (allModsExcluded(fileMods, primaryId)) {
                        continue;
                    }

                    JarContents contents = file.getContents();
                    Set<String> configs = new LinkedHashSet<>();
                    for (IConfigurable entry : fileInfo.getConfig().getConfigList("mixins")) {
                        Optional<Object> rawCfg = entry.getConfigElement("config");
                        if (rawCfg.isPresent() && rawCfg.get() instanceof String s && !s.isBlank()) {
                            configs.add(s.trim());
                        }
                    }
                    Manifest manifest = contents.getManifest();
                    if (manifest != null) {
                        String attr = manifest.getMainAttributes().getValue("MixinConfigs");
                        configs.addAll(MixinScanner.parseNeoForgeManifestMixinConfigs(attr));
                    }

                    boolean nested = file.getDiscoveryAttributes().parent() != null;
                    if (!configs.isEmpty()) {
                        mixinFindings.addAll(MixinScanner.scanMod(
                                primaryId,
                                primaryVersion,
                                List.copyOf(configs),
                                path -> contents.containsFile(path) ? contents.readFile(path) : null,
                                nested));
                    }

                    try {
                        contents.visitContent("META-INF/jarjar", (relPath, resource) -> {
                            if (relPath.endsWith(".jar")) {
                                try {
                                    mixinFindings.addAll(MixinScanner.scanNeoForgeJar(
                                            resource.readAllBytes(),
                                            primaryId,
                                            primaryVersion,
                                            allModIds,
                                            true));
                                } catch (IOException e) {
                                    Endoauth.LOGGER.log(System.Logger.Level.WARNING,
                                            "Failed reading nested jar " + relPath + " in " + primaryId
                                                    + ": " + e.getMessage());
                                }
                            }
                        });
                    } catch (RuntimeException ignored) {
                        // Missing META-INF/jarjar or non-scannable nested content
                    }
                }
            }

            boolean enforceSecureProfile = server instanceof DedicatedServer dedicated
                    ? dedicated.getProperties().enforceSecureProfile
                    : server.enforceSecureProfile();
            Endoauth.runStartupPreflight(
                    "neoforge",
                    server.usesAuthentication(),
                    enforceSecureProfile,
                    server.isSingleplayer(),
                    mods,
                    mixinFindings);
        });
        if (FMLEnvironment.getDist() == Dist.CLIENT) {
            ClientHandshake.init(modEventBus);
        }
        Endoauth.LOGGER.log(System.Logger.Level.INFO, "NeoForge adapter initialized");
    }

    private static boolean allModsExcluded(List<IModInfo> fileMods, String fallbackId) {
        if (fileMods == null || fileMods.isEmpty()) {
            return CompatScan.isExcludedFromMixinScan(fallbackId);
        }
        for (IModInfo m : fileMods) {
            if (!CompatScan.isExcludedFromMixinScan(m.getModId())) {
                return false;
            }
        }
        return true;
    }

    private static String selectPrimaryModId(List<IModInfo> fileMods, String fallbackId) {
        if (fileMods != null) {
            for (IModInfo m : fileMods) {
                if (!CompatScan.isExcludedFromMixinScan(m.getModId())) {
                    return m.getModId();
                }
            }
            if (!fileMods.isEmpty()) {
                return fileMods.get(0).getModId();
            }
        }
        return fallbackId == null ? "unknown" : fallbackId;
    }

    private static String selectPrimaryVersion(List<IModInfo> fileMods, String fallbackVersion) {
        if (fileMods != null) {
            for (IModInfo m : fileMods) {
                if (!CompatScan.isExcludedFromMixinScan(m.getModId())) {
                    return m.getVersion().toString();
                }
            }
            if (!fileMods.isEmpty()) {
                return fileMods.get(0).getVersion().toString();
            }
        }
        return fallbackVersion == null ? "-" : fallbackVersion;
    }
}
*///?}
