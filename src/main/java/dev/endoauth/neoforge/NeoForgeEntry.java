package dev.endoauth.neoforge;

//? if neoforge {
/*import dev.endoauth.common.CompatScan;
import dev.endoauth.common.Endoauth;
import dev.endoauth.neoforge.client.ClientHandshake;
import java.util.List;
import net.minecraft.server.players.NameAndId;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.ModList;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLEnvironment;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.neoforge.event.server.ServerStartingEvent;

@Mod("endoauth")
public final class NeoForgeEntry {
    public NeoForgeEntry(IEventBus modEventBus) {
        Endoauth.init(FMLPaths.CONFIGDIR.get());
        modEventBus.addListener(ServerHandshake::registerPayloads);
        modEventBus.addListener(ServerHandshake::registerConfigurationTasks);
        NeoForge.EVENT_BUS.addListener(Commands::register);
        NeoForge.EVENT_BUS.addListener((ServerStartingEvent event) -> {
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

            List<CompatScan.ModInfo> mods = ModList.get().getMods().stream()
                    .map(container -> new CompatScan.ModInfo(
                            container.getModId(),
                            container.getVersion().toString()))
                    .toList();
            CompatScan.Report report = CompatScan.evaluate(
                    "neoforge",
                    server.usesAuthentication(),
                    server.enforceSecureProfile(),
                    mods);
            Endoauth.setCompatReport(report);
            Endoauth.LOGGER.log(
                    "WARN".equals(report.verdict()) ? System.Logger.Level.WARNING : System.Logger.Level.INFO,
                    report.format());
        });
        if (FMLEnvironment.getDist() == Dist.CLIENT) {
            ClientHandshake.init(modEventBus);
        }
        Endoauth.LOGGER.log(System.Logger.Level.INFO, "NeoForge adapter initialized");
    }
}
*///?}
