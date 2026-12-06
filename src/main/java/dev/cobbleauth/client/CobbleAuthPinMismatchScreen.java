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
    private final boolean unpinnedStrict;
    private final Runnable onAccept;

    public CobbleAuthPinMismatchScreen(
            Screen parent,
            String pinKey,
            String expectedFingerprint,
            String receivedFingerprint,
            Runnable onAccept) {
        super(Component.literal(expectedFingerprint == null || expectedFingerprint.isBlank()
                ? "Unpinned Server (Strict Pinning)"
                : "CobbleAuth Server Key Changed"));
        this.parent = parent;
        this.pinKey = pinKey;
        this.unpinnedStrict = expectedFingerprint == null || expectedFingerprint.isBlank();
        this.expectedFingerprint = this.unpinnedStrict ? "<none>" : expectedFingerprint;
        this.receivedFingerprint = receivedFingerprint == null ? "<none>" : receivedFingerprint;
        this.onAccept = onAccept;
    }

    @Override
    protected void init() {
        int centerX = this.width / 2;
        int centerY = this.height / 2;

        String cancelLabel = this.unpinnedStrict ? "Do Not Trust (Cancel)" : "Keep Old Pin (Cancel)";
        String acceptLabel = this.unpinnedStrict ? "Trust & Pin Server" : "Accept New Pin";
        this.addRenderableWidget(Button.builder(Component.literal(cancelLabel), button -> onClose())
                .bounds(centerX - 155, centerY + 34, 150, 20)
                .build());

        this.addRenderableWidget(Button.builder(
                        Component.literal(acceptLabel),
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
                Component.literal("Server: " + this.pinKey), centerX, centerY - 46, 0xFFFFFFFF);
        graphics.centeredText(this.font,
                Component.literal("Expected: " + this.expectedFingerprint), centerX, centerY - 28, 0xFFAAAAAA);
        graphics.centeredText(this.font,
                Component.literal("Received: " + this.receivedFingerprint), centerX, centerY - 14, 0xFFFFAA00);
        String hint = this.unpinnedStrict
                ? "Strict pinning is enabled. Verify this fingerprint before trusting."
                : "Accept only if the server operator announced a server.key rotation.";
        graphics.centeredText(this.font, Component.literal(hint), centerX, centerY + 8, 0xFFDDDDDD);
    }
}
