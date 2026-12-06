package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.InvitePin;
import dev.cobbleauth.common.UpdateChecker;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Optional;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

/** Client keystore management screen: unlock, encrypt, rotate passphrase, and pre-pin invites. */
public final class CobbleAuthKeystoreScreen extends Screen {
    private final Screen parent;
    private EditBox oldPassBox;
    private EditBox newPassBox;
    private EditBox confirmPassBox;
    private EditBox inviteBox;
    private Component statusText = Component.empty();
    private int statusColor = 0xFF55FF55;

    public CobbleAuthKeystoreScreen(Screen parent) {
        super(Component.literal("CobbleAuth Device & Pins"));
        this.parent = parent;
    }

    @Override
    protected void init() {
        int centerX = this.width / 2;
        int top = Math.max(48, this.height / 2 - 90);
        boolean encrypted = ClientKeystore.isEncryptedOnDisk();
        boolean locked = ClientKeystore.isLocked();

        this.oldPassBox = null;
        this.newPassBox = null;
        this.confirmPassBox = null;

        int y = top;
        if (encrypted && locked) {
            this.oldPassBox = maskedBox(centerX - 110, y, 220, "Current passphrase");
            this.addRenderableWidget(this.oldPassBox);
            y += 26;
            this.addRenderableWidget(Button.builder(Component.literal("Unlock Keystore"), button -> handleUnlock())
                    .bounds(centerX - 110, y, 220, 20)
                    .build());
            y += 30;
        } else {
            if (encrypted) {
                this.oldPassBox = maskedBox(centerX - 110, y, 220, "Current passphrase");
                this.addRenderableWidget(this.oldPassBox);
                y += 24;
            }
            this.newPassBox = maskedBox(centerX - 110, y, 220, "New passphrase");
            this.addRenderableWidget(this.newPassBox);
            y += 24;
            this.confirmPassBox = maskedBox(centerX - 110, y, 220, "Confirm new passphrase");
            this.addRenderableWidget(this.confirmPassBox);
            y += 26;
            String actionLabel = encrypted ? "Change Passphrase" : "Encrypt Client Key";
            this.addRenderableWidget(Button.builder(Component.literal(actionLabel), button -> handlePassphraseSave())
                    .bounds(centerX - 110, y, 220, 20)
                    .build());
            y += 30;
        }

        this.inviteBox = new EditBox(
                this.font, centerX - 140, y, 280, 20, Component.literal("Server invite pin"));
        this.inviteBox.setMaxLength(512);
        this.inviteBox.setHint(Component.literal("cobbleauth://pin?host=...&fp=... or host#cobbleauth=fp"));
        this.addRenderableWidget(this.inviteBox);
        y += 24;

        this.addRenderableWidget(Button.builder(Component.literal("Save Server Pin"), button -> handleSavePin())
                .bounds(centerX - 140, y, 136, 20)
                .build());
        this.addRenderableWidget(Button.builder(Component.literal("Done"), button -> onClose())
                .bounds(centerX + 4, y, 136, 20)
                .build());
    }

    private EditBox maskedBox(int x, int y, int width, String hint) {
        EditBox box = new EditBox(this.font, x, y, width, 20, Component.literal(hint));
        box.setMaxLength(256);
        box.setHint(Component.literal(hint));
        box.addFormatter((text, offset) ->
                FormattedCharSequence.forward("*".repeat(text.length()), Style.EMPTY));
        return box;
    }

    private void handleUnlock() {
        try {
            ClientKeystore.unlock(this.oldPassBox.getValue().toCharArray());
            setStatus("Keystore unlocked.", 0xFF55FF55);
            ScreenCompat.setScreen(this.minecraft, new CobbleAuthKeystoreScreen(this.parent));
        } catch (GeneralSecurityException e) {
            setStatus("Incorrect passphrase.", 0xFFFF5555);
        }
    }

    private void handlePassphraseSave() {
        String next = this.newPassBox.getValue();
        String confirm = this.confirmPassBox.getValue();
        if (next.isEmpty()) {
            setStatus("New passphrase cannot be empty.", 0xFFFF5555);
            return;
        }
        if (!next.equals(confirm)) {
            setStatus("New passphrases do not match.", 0xFFFF5555);
            return;
        }
        try {
            if (ClientKeystore.isEncryptedOnDisk()) {
                ClientKeystore.changePassphrase(this.oldPassBox.getValue().toCharArray(), next.toCharArray());
                setStatus("Keystore passphrase updated.", 0xFF55FF55);
            } else {
                ClientKeystore.encryptKey(next.toCharArray());
                setStatus("Client key encrypted on disk.", 0xFF55FF55);
                ScreenCompat.setScreen(this.minecraft, new CobbleAuthKeystoreScreen(this.parent));
            }
        } catch (GeneralSecurityException | IOException | IllegalStateException e) {
            setStatus("Failed: " + e.getMessage(), 0xFFFF5555);
        }
    }

    private void handleSavePin() {
        Optional<InvitePin.ParsedInvite> parsed = InvitePin.parse(this.inviteBox.getValue());
        if (parsed.isEmpty()) {
            setStatus("Invalid invite string. Expected host#cobbleauth=<16hex> or cobbleauth://pin?host=...&fp=...",
                    0xFFFF5555);
            return;
        }
        InvitePin.ParsedInvite invite = parsed.get();
        ClientKeystore.PrePinResult result = ClientKeystore.prePin(invite.normalizedPinKey(), invite.fingerprint());
        switch (result) {
            case PINNED -> setStatus("Pinned " + invite.normalizedPinKey() + " -> " + invite.fingerprint(), 0xFF55FF55);
            case ALREADY_MATCHES -> setStatus(
                    "Pin already matches " + invite.normalizedPinKey() + " (" + invite.fingerprint() + ").",
                    0xFF55FF55);
            case MISMATCH -> {
                String expected = ClientKeystore.getPin(invite.normalizedPinKey());
                ScreenCompat.setScreen(this.minecraft, new CobbleAuthPinMismatchScreen(
                        this,
                        invite.normalizedPinKey(),
                        expected,
                        invite.fingerprint(),
                        () -> ScreenCompat.setScreen(this.minecraft, this)));
            }
        }
    }

    private void setStatus(String message, int color) {
        this.statusText = Component.literal(message);
        this.statusColor = color;
    }

    @Override
    public void onClose() {
        ScreenCompat.setScreen(this.minecraft, this.parent);
    }

    @Override
    public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
        super.extractRenderState(graphics, mouseX, mouseY, partialTick);
        int centerX = this.width / 2;
        String state = ClientKeystore.isEncryptedOnDisk()
                ? (ClientKeystore.isLocked() ? "Encrypted (Locked)" : "Encrypted (Unlocked)")
                : "Plaintext (Unprotected)";
        graphics.centeredText(this.font, this.title, centerX, 14, 0xFFFFFFFF);
        graphics.centeredText(this.font,
                Component.literal("Device FP: " + ClientKeystore.publicKeyFingerprint() + " | " + state),
                centerX, 28, 0xFFAAAAAA);
        UpdateChecker.UpdateInfo updateInfo = CobbleAuth.updateChecker().latestInfo();
        if (updateInfo.state() == UpdateChecker.State.UPDATE_AVAILABLE) {
            graphics.centeredText(this.font,
                    Component.literal("Update available: " + updateInfo.latestVersion()
                            + " (running " + updateInfo.currentVersion() + ")"),
                    centerX, 38, 0xFFFFD166);
        }
        if (!this.statusText.getString().isEmpty()) {
            graphics.centeredText(this.font, this.statusText, centerX, this.height - 20, this.statusColor);
        }
    }
}
