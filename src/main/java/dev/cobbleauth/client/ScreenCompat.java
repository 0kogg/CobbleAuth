package dev.cobbleauth.client;

import java.net.URI;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.function.Supplier;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConfirmLinkScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.Connection;

/** Version-compatibility and disconnect-screen helpers for MC 26.1-26.3. */
public final class ScreenCompat {
    private static final Map<Connection, Supplier<Screen>> PENDING_DISCONNECT_SCREENS =
            Collections.synchronizedMap(new WeakHashMap<>());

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

    public static void confirmLink(Screen parent, String url) {
        if (url == null || url.isBlank()) {
            return;
        }
        //? if >=26.3 {
        ConfirmLinkScreen.confirmLinkNow(parent, URI.create(url));
        //?} else {
        /*ConfirmLinkScreen.confirmLinkNow(parent, url);
        *///?}
    }

    /** Queues a replacement screen so vanilla {@code DisconnectedScreen} won't overwrite it on disconnect. */
    public static void registerDisconnectScreen(Connection connection, Supplier<Screen> screenFactory) {
        if (connection != null && screenFactory != null) {
            PENDING_DISCONNECT_SCREENS.put(connection, screenFactory);
        }
    }

    /** Opens and consumes a pending replacement screen on disconnect, returning true if vanilla UI should be skipped. */
    public static boolean tryOpenPendingDisconnectScreen(Connection connection, Minecraft minecraft) {
        if (connection == null || minecraft == null) {
            return false;
        }
        Supplier<Screen> factory = PENDING_DISCONNECT_SCREENS.remove(connection);
        if (factory == null) {
            return false;
        }
        minecraft.execute(() -> setScreen(minecraft, factory.get()));
        return true;
    }
}
