package dev.cobbleauth.fabric;

//? if fabric {
import dev.cobbleauth.common.ClientConfig;
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.fabric.client.ClientHandshake;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.fabric.api.client.networking.v1.ClientPlayConnectionEvents;
import net.fabricmc.loader.api.FabricLoader;

public final class FabricClientEntry implements ClientModInitializer {
    @Override
    public void onInitializeClient() {
        var configDir = FabricLoader.getInstance().getConfigDir();
        ClientConfig.init(configDir);
        ClientKeystore.init(configDir);
        ClientHandshake.register();
        ClientPlayConnectionEvents.DISCONNECT.register((handler, client) -> {
            if (ClientConfig.values().lockKeystoreOnDisconnect() && ClientKeystore.lock()) {
                CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                        "Auto-locked encrypted client keystore on disconnect");
            }
        });
        CobbleAuth.scheduleClientUpdateCheck();
        CobbleAuth.LOGGER.log(System.Logger.Level.INFO, "Client adapter initialized");
    }
}
//?}
