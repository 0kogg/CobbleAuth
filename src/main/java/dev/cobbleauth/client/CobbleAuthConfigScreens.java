package dev.cobbleauth.client;

import net.minecraft.client.gui.screens.Screen;

/**
 * Opens the primary client config GUI via Cloth Config when installed, falling back cleanly
 * to {@link CobbleAuthClientScreen} when Cloth Config is not present.
 */
public final class CobbleAuthConfigScreens {
    private CobbleAuthConfigScreens() {
    }

    public static boolean isClothConfigAvailable() {
        try {
            Class.forName(
                    "me.shedaniel.clothconfig2.api.ConfigBuilder",
                    false,
                    CobbleAuthConfigScreens.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException | LinkageError ignored) {
            return false;
        }
    }

    public static Screen create(Screen parent) {
        if (isClothConfigAvailable()) {
            try {
                return CobbleAuthClothConfig.create(parent);
            } catch (Throwable ignored) {
                // Fall back to the built-in screen if Cloth Config fails to initialize.
            }
        }
        return new CobbleAuthClientScreen(parent);
    }
}
