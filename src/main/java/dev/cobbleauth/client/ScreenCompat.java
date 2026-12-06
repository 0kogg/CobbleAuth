package dev.cobbleauth.client;

import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.Screen;

/** Version-compatibility helper for switching client GUI screens across MC 26.1-26.3. */
public final class ScreenCompat {
    private ScreenCompat() {
    }

    public static void setScreen(Minecraft minecraft, Screen screen) {
        if (minecraft == null) {
            return;
        }
        //? if >=26.2 {
        minecraft.gui.setScreen(screen);
        //?} else {
        /*minecraft.setScreen(screen);
        *///?}
    }
}
