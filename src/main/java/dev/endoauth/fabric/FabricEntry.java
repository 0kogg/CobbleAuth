package dev.endoauth.fabric;

//? if fabric {
import dev.endoauth.common.Endoauth;
import net.fabricmc.api.ModInitializer;
import net.fabricmc.loader.api.FabricLoader;

public final class FabricEntry implements ModInitializer {
    @Override
    public void onInitialize() {
        Endoauth.init(FabricLoader.getInstance().getConfigDir());
    }
}
//?}
