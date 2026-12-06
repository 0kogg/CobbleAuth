package dev.cobbleauth.fabric.client;

//? if fabric {
import com.terraformersmc.modmenu.api.ConfigScreenFactory;
import com.terraformersmc.modmenu.api.ModMenuApi;
import dev.cobbleauth.client.CobbleAuthConfigScreens;

/** Optional Mod Menu integration exposing CobbleAuth's client config GUI. */
public final class CobbleAuthModMenu implements ModMenuApi {
    @Override
    public ConfigScreenFactory<?> getModConfigScreenFactory() {
        return CobbleAuthConfigScreens::create;
    }
}
//?}
