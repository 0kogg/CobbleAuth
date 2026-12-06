package dev.cobbleauth.client;

import net.minecraft.client.gui.screens.Screen;

/** Backward-compatible entry point delegating to {@link CobbleAuthClientScreen}. */
public final class CobbleAuthKeystoreScreen extends CobbleAuthClientScreen {
    public CobbleAuthKeystoreScreen(Screen parent) {
        super(parent, Tab.DEVICE);
    }
}
