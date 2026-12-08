package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientKeystore;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.client.gui.screens.multiplayer.JoinMultiplayerScreen;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.multiplayer.resolver.ServerAddress;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;

/** Warning and explicit re-pin confirmation screen when a server's Ed25519 fingerprint changes. */
public final class CobbleAuthPinMismatchScreen extends Screen {
    private final Screen parent;
    private final String pinKey;
    private final String expectedFingerprint;
    private final String receivedFingerprint;
    private final boolean unpinnedStrict;
    private final Runnable onAccept;

    public CobbleAuthPinMismatchScreen(
            Screen parent,
            String pinKey,
            String expectedFingerprint,
            String receivedFingerprint,
            Runnable onAccept) {
        super(Component.translatable(expectedFingerprint == null || expectedFingerprint.isBlank()
                ? "cobbleauth.gui.pin_mismatch.title.unpinned"
                : "cobbleauth.gui.pin_mismatch.title.changed"));
        this.parent = parent;
        this.pinKey = pinKey;
        this.unpinnedStrict = expectedFingerprint == null || expectedFingerprint.isBlank();
        this.expectedFingerprint = this.unpinnedStrict ? "<none>" : expectedFingerprint;
        this.receivedFingerprint = receivedFingerprint == null ? "<none>" : receivedFingerprint;
        this.onAccept = onAccept;
    }

    /** Registers this screen for the disconnecting connection (or opens directly when null). */
    public static void showOnDisconnect(
            Minecraft minecraft,
            Connection connection,
            ServerData currentServer,
            String pinKey,
            String expected,
            String received) {
        if (minecraft == null) {
            return;
        }
        ScreenCompat.registerDisconnectScreen(connection, () -> {
            Screen fallbackParent = new JoinMultiplayerScreen(new TitleScreen());
            Runnable reconnect = currentServer == null
                    ? null
                    : () -> ConnectScreen.startConnecting(
                            fallbackParent,
                            minecraft,
                            ServerAddress.parseString(currentServer.ip),
                            currentServer,
                            false,
                            null);
            return new CobbleAuthPinMismatchScreen(fallbackParent, pinKey, expected, received, reconnect);
        });
    }

    @Override
    protected void init() {
        int centerX = this.width / 2;
        int centerY = this.height / 2;

        String cancelKey = this.unpinnedStrict
                ? "cobbleauth.gui.pin_mismatch.cancel.unpinned"
                : "cobbleauth.gui.pin_mismatch.cancel.changed";
        String acceptKey = this.unpinnedStrict
                ? "cobbleauth.gui.pin_mismatch.accept.unpinned"
                : "cobbleauth.gui.pin_mismatch.accept.changed";
        this.addRenderableWidget(Button.builder(Component.translatable(cancelKey), button -> onClose())
                .bounds(centerX - 155, centerY + 34, 150, 20)
                .build());

        this.addRenderableWidget(Button.builder(
                        Component.translatable(acceptKey),
                        button -> {
                            ClientKeystore.replacePin(this.pinKey, this.receivedFingerprint);
                            if (this.onAccept != null) {
                                this.onAccept.run();
                            } else {
                                onClose();
                            }
                        })
                .bounds(centerX + 5, centerY + 34, 150, 20)
                .build());
    }

    @Override
    public void onClose() {
        ScreenCompat.setScreen(this.minecraft, this.parent);
    }

    @Override
    public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
        super.extractRenderState(graphics, mouseX, mouseY, partialTick);
        int centerX = this.width / 2;
        int centerY = this.height / 2;
        graphics.centeredText(this.font, this.title, centerX, centerY - 64,
                this.unpinnedStrict ? 0xFFFFD166 : 0xFFFF5555);
        graphics.centeredText(this.font,
                Component.translatable("cobbleauth.gui.pin_mismatch.server", this.pinKey),
                centerX, centerY - 46, 0xFFFFFFFF);
        graphics.centeredText(this.font,
                Component.translatable("cobbleauth.gui.pin_mismatch.expected", this.expectedFingerprint),
                centerX, centerY - 28, 0xFFAAAAAA);
        graphics.centeredText(this.font,
                Component.translatable("cobbleauth.gui.pin_mismatch.received", this.receivedFingerprint),
                centerX, centerY - 14, 0xFFFFAA00);
        String hintKey = this.unpinnedStrict
                ? "cobbleauth.gui.pin_mismatch.hint.unpinned"
                : "cobbleauth.gui.pin_mismatch.hint.changed";
        graphics.centeredText(this.font, Component.translatable(hintKey), centerX, centerY + 8, 0xFFDDDDDD);
    }
}
