package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientKeystore;
import java.security.GeneralSecurityException;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

/** Prompt shown before multiplayer connect when client.key is encrypted and locked. */
public final class CobbleAuthPassphraseScreen extends Screen {
    private final Screen parent;
    private final Runnable onUnlocked;
    private EditBox passphraseBox;
    private Component errorText = Component.empty();

    public CobbleAuthPassphraseScreen(Screen parent, Runnable onUnlocked) {
        super(Component.translatable("cobbleauth.gui.unlock.title"));
        this.parent = parent;
        this.onUnlocked = onUnlocked;
    }

    @Override
    protected void init() {
        int centerX = this.width / 2;
        int centerY = this.height / 2;

        this.passphraseBox = new EditBox(
                this.font, centerX - 110, centerY - 12, 220, 20,
                Component.translatable("cobbleauth.gui.unlock.input"));
        this.passphraseBox.setMaxLength(256);
        this.passphraseBox.setHint(Component.translatable("cobbleauth.gui.unlock.hint"));
        this.passphraseBox.addFormatter((text, offset) ->
                FormattedCharSequence.forward("*".repeat(text.length()), Style.EMPTY));
        this.addRenderableWidget(this.passphraseBox);
        this.setInitialFocus(this.passphraseBox);

        this.addRenderableWidget(Button.builder(
                        Component.translatable("cobbleauth.gui.unlock.submit"),
                        button -> tryUnlock())
                .bounds(centerX - 110, centerY + 18, 130, 20)
                .build());

        this.addRenderableWidget(Button.builder(
                        Component.translatable("cobbleauth.gui.cancel"),
                        button -> onClose())
                .bounds(centerX + 26, centerY + 18, 84, 20)
                .build());
    }

    private void tryUnlock() {
        char[] passphrase = this.passphraseBox.getValue().toCharArray();
        try {
            ClientKeystore.unlock(passphrase);
            this.errorText = Component.empty();
            if (this.onUnlocked != null) {
                this.onUnlocked.run();
            } else {
                onClose();
            }
        } catch (GeneralSecurityException e) {
            this.errorText = Component.translatable("cobbleauth.gui.unlock.incorrect");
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
        int centerY = this.height / 2;
        graphics.centeredText(this.font, this.title, centerX, centerY - 48, 0xFFFFFFFF);
        graphics.centeredText(this.font,
                Component.translatable("cobbleauth.gui.unlock.subtitle"),
                centerX, centerY - 32, 0xFFAAAAAA);
        if (!this.errorText.getString().isEmpty()) {
            graphics.centeredText(this.font, this.errorText, centerX, centerY + 48, 0xFFFF5555);
        }
    }
}
