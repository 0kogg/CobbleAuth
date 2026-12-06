package dev.endoauth.fabric;

//? if fabric {
import dev.endoauth.common.Endoauth;
import net.fabricmc.api.DedicatedServerModInitializer;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerLifecycleEvents;
import net.minecraft.server.players.NameAndId;

public final class FabricServerEntry implements DedicatedServerModInitializer {
    @Override
    public void onInitializeServer() {
        ServerLifecycleEvents.SERVER_STARTING.register(server -> Endoauth.setAutoEnrollGate(name -> {
            if (!Endoauth.whitelistGateEnabled()) {
                return true;
            }
            var playerList = server.getPlayerList();
            if (!playerList.isUsingWhitelist()) {
                return true;
            }
            return playerList.getWhiteList().isWhiteListed(NameAndId.createOffline(name));
        }));
        ServerHandshake.register();
        Commands.register();
        Endoauth.LOGGER.log(System.Logger.Level.INFO, "Server adapter initialized");
    }
}
//?}
