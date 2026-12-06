package dev.cobbleauth.fabric;

//? if fabric {
import dev.cobbleauth.common.CobbleAuth;
import net.fabricmc.api.ModInitializer;
import net.fabricmc.loader.api.FabricLoader;

public final class FabricEntry implements ModInitializer {
    @Override
    public void onInitialize() {
        CobbleAuth.init(FabricLoader.getInstance().getConfigDir());
    }
}
//?}
