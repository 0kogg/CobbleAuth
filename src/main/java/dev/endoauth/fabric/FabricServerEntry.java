package dev.endoauth.fabric;

//? if fabric {
import dev.endoauth.common.CompatScan;
import dev.endoauth.common.Endoauth;
import java.util.List;
import net.fabricmc.api.DedicatedServerModInitializer;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerLifecycleEvents;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.server.players.NameAndId;

public final class FabricServerEntry implements DedicatedServerModInitializer {
    @Override
    public void onInitializeServer() {
        ServerLifecycleEvents.SERVER_STARTING.register(server -> {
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

            List<CompatScan.ModInfo> mods = FabricLoader.getInstance().getAllMods().stream()
                    .map(container -> new CompatScan.ModInfo(
                            container.getMetadata().getId(),
                            container.getMetadata().getVersion().getFriendlyString()))
                    .toList();
            CompatScan.Report report = CompatScan.evaluate(
                    "fabric",
                    server.usesAuthentication(),
                    server.enforceSecureProfile(),
                    mods);
            Endoauth.setCompatReport(report);
            Endoauth.LOGGER.log(
                    "WARN".equals(report.verdict()) ? System.Logger.Level.WARNING : System.Logger.Level.INFO,
                    report.format());
        });
        ServerHandshake.register();
        Commands.register();
        Endoauth.LOGGER.log(System.Logger.Level.INFO, "Server adapter initialized");
    }
}
//?}
