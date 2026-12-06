package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientKeystore;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

/** Warning and explicit re-pin confirmation screen when a server's Ed25519 fingerprint changes. */
public final class CobbleAuthPinMismatchScreen extends Screen {
    private final Screen parent;
    private final String pinKey;
    private final String expectedFingerprint;
    private final String receivedFingerprint;
    private final Runnable onAccept;

    public CobbleAuthPinMismatchScreen(
            Screen parent,
            String pinKey,
            String expectedFingerprint,
            String receivedFingerprint,
            Runnable onAccept) {
        super(Component.literal("CobbleAuth Server Key Changed"));
        this.parent = parent;
        this.pinKey = pinKey;
        this.expectedFingerprint = expectedFingerprint == null ? "<none>" : expectedFingerprint;
        this.receivedFingerprint = receivedFingerprint == null ? "<none>" : receivedFingerprint;
        this.onAccept = onAccept;
    }

    @Override
    protected void init() {
        int centerX = this.width / 2;
        int centerY = this.height / 2;

        this.addRenderableWidget(Button.builder(Component.literal("Keep Old Pin (Cancel)"), button -> onClose())
                .bounds(centerX - 155, centerY + 34, 150, 20)
                .build());

        this.addRenderableWidget(Button.builder(
                        Component.literal("Accept New Pin"),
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
        if (this.minecraft != null) {
            this.minecraft.gui.setScreen(this.parent);
        }
    }

    @Override
    public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
        super.extractRenderState(graphics, mouseX, mouseY, partialTick);
        int centerX = this.width / 2;
        int centerY = this.height / 2;
        graphics.centeredText(this.font, this.title, centerX, centerY - 64, 0xFFFF5555);
        graphics.centeredText(this.font,
                Component.literal("Server: " + this.pinKey), centerX, centerY - 46, 0xFFFFFFFF);
        graphics.centeredText(this.font,
                Component.literal("Expected: " + this.expectedFingerprint), centerX, centerY - 28, 0xFFAAAAAA);
        graphics.centeredText(this.font,
                Component.literal("Received: " + this.receivedFingerprint), centerX, centerY - 14, 0xFFFFAA00);
        graphics.centeredText(this.font,
                Component.literal("Accept only if the server operator announced a server.key rotation."),
                centerX, centerY + 8, 0xFFDDDDDD);
    }
}
