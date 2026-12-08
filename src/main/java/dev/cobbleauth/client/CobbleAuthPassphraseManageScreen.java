package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientConfig;
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.CobbleAuth;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

/** Optional sub-screen for encrypting client.key with a passphrase or rotating an existing passphrase. */
public final class CobbleAuthPassphraseManageScreen extends Screen {
    private static final String PASSPHRASE_ALPHABET =
            "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_!@#%";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Screen parent;
    private EditBox oldPassBox;
    private EditBox newPassBox;
    private EditBox confirmPassBox;
    private Component statusText = Component.empty();
    private int statusColor = 0xFF55FF55;

    public CobbleAuthPassphraseManageScreen(Screen parent) {
        super(Component.translatable(ClientKeystore.isEncryptedOnDisk() && !ClientKeystore.isOsKeyringBacked()
                ? "cobbleauth.gui.passphrase.title.change"
                : "cobbleauth.gui.passphrase.title.enable"));
        this.parent = parent;
    }

    @Override
    protected void init() {
        boolean encryptedWithUserPass =
                ClientKeystore.isEncryptedOnDisk() && !ClientKeystore.isOsKeyringBacked();
        int boxWidth = Math.min(250, this.width - 32);
        int centerX = this.width / 2;
        int formHeight = encryptedWithUserPass ? 114 : 90;
        int startY = Math.max(36, (this.height - formHeight) / 2);

        this.oldPassBox = null;
        int y = startY;
        if (encryptedWithUserPass) {
            this.oldPassBox = maskedBox(
                    centerX - boxWidth / 2, y, boxWidth, "cobbleauth.gui.passphrase.current");
            this.addRenderableWidget(this.oldPassBox);
            y += 24;
        }
        int randW = 72;
        this.newPassBox = maskedBox(
                centerX - boxWidth / 2, y, boxWidth - randW - 4, "cobbleauth.gui.passphrase.next");
        this.addRenderableWidget(this.newPassBox);
        this.addRenderableWidget(Button.builder(
                        Component.translatable("cobbleauth.gui.passphrase.randomize"),
                        b -> handleRandomize())
                .bounds(centerX - boxWidth / 2 + (boxWidth - randW), y, randW, 18)
                .build());
        y += 24;

        this.confirmPassBox = maskedBox(
                centerX - boxWidth / 2, y, boxWidth, "cobbleauth.gui.passphrase.confirm");
        this.addRenderableWidget(this.confirmPassBox);
        y += 28;

        int half = (boxWidth - 8) / 2;
        String actionKey = encryptedWithUserPass
                ? "cobbleauth.gui.passphrase.update"
                : "cobbleauth.gui.passphrase.encrypt";
        this.addRenderableWidget(Button.builder(Component.translatable(actionKey), b -> handleSave())
                .bounds(centerX - boxWidth / 2, y, half, 20)
                .build());
        this.addRenderableWidget(Button.builder(Component.translatable("cobbleauth.gui.back"), b -> onClose())
                .bounds(centerX - boxWidth / 2 + half + 8, y, boxWidth - half - 8, 20)
                .build());
    }

    private EditBox maskedBox(int x, int y, int width, String hintKey) {
        Component label = Component.translatable(hintKey);
        EditBox box = new EditBox(this.font, x, y, width, 18, label);
        box.setMaxLength(256);
        box.setHint(label);
        box.addFormatter((text, offset) ->
                FormattedCharSequence.forward("*".repeat(text.length()), Style.EMPTY));
        return box;
    }

    private void handleRandomize() {
        StringBuilder sb = new StringBuilder(24);
        for (int i = 0; i < 24; i++) {
            sb.append(PASSPHRASE_ALPHABET.charAt(RANDOM.nextInt(PASSPHRASE_ALPHABET.length())));
        }
        String generated = sb.toString();
        if (this.newPassBox != null) {
            this.newPassBox.setValue(generated);
        }
        if (this.confirmPassBox != null) {
            this.confirmPassBox.setValue(generated);
        }
        if (this.minecraft != null) {
            this.minecraft.keyboardHandler.setClipboard(generated);
        }
        this.statusText = Component.translatable("cobbleauth.gui.passphrase.randomized");
        this.statusColor = 0xFF55FF55;
    }

    private void handleSave() {
        String next = this.newPassBox == null ? "" : this.newPassBox.getValue();
        String confirm = this.confirmPassBox == null ? "" : this.confirmPassBox.getValue();
        if (next.isEmpty()) {
            this.statusText = Component.translatable("cobbleauth.gui.passphrase.empty");
            this.statusColor = 0xFFFF5555;
            return;
        }
        if (!next.equals(confirm)) {
            this.statusText = Component.translatable("cobbleauth.gui.passphrase.mismatch");
            this.statusColor = 0xFFFF5555;
            return;
        }
        try {
            if (ClientKeystore.isEncryptedOnDisk() && !ClientKeystore.isOsKeyringBacked()) {
                char[] oldChars = this.oldPassBox == null ? new char[0] : this.oldPassBox.getValue().toCharArray();
                ClientKeystore.changePassphrase(oldChars, next.toCharArray());
            } else {
                ClientKeystore.encryptKey(next.toCharArray());
                if (ClientConfig.values().keystoreMode() != ClientConfig.KeystoreMode.PASSPHRASE) {
                    ClientConfig.save(ClientConfig.values().withKeystoreMode(ClientConfig.KeystoreMode.PASSPHRASE));
                }
            }
            ScreenCompat.setScreen(this.minecraft, this.parent);
        } catch (GeneralSecurityException | IOException | IllegalStateException e) {
            this.statusText = Component.translatable("cobbleauth.gui.error.failed", e.getMessage());
            this.statusColor = 0xFFFF5555;
        }
    }

    @Override
    public void onClose() {
        if (ClientKeystore.needsUserPassphraseSetup()) {
            try {
                ClientConfig.save(ClientConfig.values().withKeystoreMode(ClientConfig.KeystoreMode.AUTO));
                ClientKeystore.reloadFromConfig();
            } catch (IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                        "Failed to revert keystore mode after cancel: " + e.getMessage());
            }
        }
        ScreenCompat.setScreen(this.minecraft, this.parent);
    }

    @Override
    public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
        super.extractRenderState(graphics, mouseX, mouseY, partialTick);
        int centerX = this.width / 2;
        boolean encryptedWithUserPass =
                ClientKeystore.isEncryptedOnDisk() && !ClientKeystore.isOsKeyringBacked();
        int formHeight = encryptedWithUserPass ? 114 : 90;
        int startY = Math.max(36, (this.height - formHeight) / 2);

        graphics.centeredText(this.font, this.title, centerX, startY - 28, 0xFFFFFFFF);
        graphics.centeredText(this.font,
                Component.translatable("cobbleauth.gui.passphrase.subtitle"),
                centerX, startY - 15, 0xFFAAAAAA);

        if (!this.statusText.getString().isEmpty()) {
            graphics.centeredText(this.font, this.statusText, centerX, startY + formHeight + 8, this.statusColor);
        }
    }
}
