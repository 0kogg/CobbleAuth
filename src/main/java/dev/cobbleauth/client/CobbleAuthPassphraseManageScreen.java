package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientKeystore;
import java.io.IOException;
import java.security.GeneralSecurityException;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

/** Optional sub-screen for encrypting client.key with a passphrase or rotating an existing passphrase. */
public final class CobbleAuthPassphraseManageScreen extends Screen {
    private final Screen parent;
    private EditBox oldPassBox;
    private EditBox newPassBox;
    private EditBox confirmPassBox;
    private Component statusText = Component.empty();
    private int statusColor = 0xFF55FF55;

    public CobbleAuthPassphraseManageScreen(Screen parent) {
        super(Component.literal(ClientKeystore.isEncryptedOnDisk()
                ? "Change Keystore Passphrase"
                : "Optional Passphrase Lock"));
        this.parent = parent;
    }

    @Override
    protected void init() {
        boolean encrypted = ClientKeystore.isEncryptedOnDisk();
        int boxWidth = Math.min(240, this.width - 32);
        int centerX = this.width / 2;
        int formHeight = encrypted ? 114 : 90;
        int startY = Math.max(36, (this.height - formHeight) / 2);

        this.oldPassBox = null;
        int y = startY;
        if (encrypted) {
            this.oldPassBox = maskedBox(centerX - boxWidth / 2, y, boxWidth, "Current passphrase");
            this.addRenderableWidget(this.oldPassBox);
            y += 24;
        }
        this.newPassBox = maskedBox(centerX - boxWidth / 2, y, boxWidth, "New passphrase");
        this.addRenderableWidget(this.newPassBox);
        y += 24;

        this.confirmPassBox = maskedBox(centerX - boxWidth / 2, y, boxWidth, "Confirm new passphrase");
        this.addRenderableWidget(this.confirmPassBox);
        y += 28;

        int half = (boxWidth - 8) / 2;
        String action = encrypted ? "Update" : "Encrypt Key";
        this.addRenderableWidget(Button.builder(Component.literal(action), b -> handleSave())
                .bounds(centerX - boxWidth / 2, y, half, 20)
                .build());
        this.addRenderableWidget(Button.builder(Component.literal("Back"), b -> onClose())
                .bounds(centerX - boxWidth / 2 + half + 8, y, boxWidth - half - 8, 20)
                .build());
    }

    private EditBox maskedBox(int x, int y, int width, String hint) {
        EditBox box = new EditBox(this.font, x, y, width, 18, Component.literal(hint));
        box.setMaxLength(256);
        box.setHint(Component.literal(hint));
        box.addFormatter((text, offset) ->
                FormattedCharSequence.forward("*".repeat(text.length()), Style.EMPTY));
        return box;
    }

    private void handleSave() {
        String next = this.newPassBox == null ? "" : this.newPassBox.getValue();
        String confirm = this.confirmPassBox == null ? "" : this.confirmPassBox.getValue();
        if (next.isEmpty()) {
            this.statusText = Component.literal("Passphrase cannot be empty.");
            this.statusColor = 0xFFFF5555;
            return;
        }
        if (!next.equals(confirm)) {
            this.statusText = Component.literal("Passphrases do not match.");
            this.statusColor = 0xFFFF5555;
            return;
        }
        try {
            if (ClientKeystore.isEncryptedOnDisk()) {
                char[] oldChars = this.oldPassBox == null ? new char[0] : this.oldPassBox.getValue().toCharArray();
                ClientKeystore.changePassphrase(oldChars, next.toCharArray());
            } else {
                ClientKeystore.encryptKey(next.toCharArray());
            }
            onClose();
        } catch (GeneralSecurityException | IOException | IllegalStateException e) {
            this.statusText = Component.literal("Failed: " + e.getMessage());
            this.statusColor = 0xFFFF5555;
        }
    }

    @Override
    public void onClose() {
        ScreenCompat.setScreen(this.minecraft, this.parent);
    }

    @Override
    public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
        super.extractRenderState(graphics, mouseX, mouseY, partialTick);
        int centerX = this.width / 2;
        boolean encrypted = ClientKeystore.isEncryptedOnDisk();
        int formHeight = encrypted ? 114 : 90;
        int startY = Math.max(36, (this.height - formHeight) / 2);

        graphics.centeredText(this.font, this.title, centerX, startY - 28, 0xFFFFFFFF);
        graphics.centeredText(this.font,
                Component.literal("Optional: encrypts client.key on disk for shared computers."),
                centerX, startY - 15, 0xFFAAAAAA);

        if (!this.statusText.getString().isEmpty()) {
            graphics.centeredText(this.font, this.statusText, centerX, startY + formHeight + 8, this.statusColor);
        }
    }
}
