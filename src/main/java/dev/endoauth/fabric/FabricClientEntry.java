package dev.endoauth.fabric;

//? if fabric {
import dev.endoauth.common.Endoauth;
import dev.endoauth.fabric.client.ClientHandshake;
import dev.endoauth.fabric.client.ClientKeystore;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.loader.api.FabricLoader;

public final class FabricClientEntry implements ClientModInitializer {
    @Override
    public void onInitializeClient() {
        ClientKeystore.init(FabricLoader.getInstance().getConfigDir());
        ClientHandshake.register();
        Endoauth.LOGGER.log(System.Logger.Level.INFO, "Client adapter initialized");
    }
}
//?}
