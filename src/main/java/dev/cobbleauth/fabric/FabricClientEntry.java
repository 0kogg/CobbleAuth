package dev.cobbleauth.fabric;

//? if fabric {
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.fabric.client.ClientHandshake;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.loader.api.FabricLoader;

public final class FabricClientEntry implements ClientModInitializer {
    @Override
    public void onInitializeClient() {
        ClientKeystore.init(FabricLoader.getInstance().getConfigDir());
        ClientHandshake.register();
        CobbleAuth.scheduleStartupUpdateCheck();
        CobbleAuth.LOGGER.log(System.Logger.Level.INFO, "Client adapter initialized");
    }
}
//?}
