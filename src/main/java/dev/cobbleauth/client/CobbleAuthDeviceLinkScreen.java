package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientHandshakeLogic;
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.InvitePin;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.client.gui.screens.multiplayer.JoinMultiplayerScreen;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.multiplayer.resolver.ServerAddress;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;

/**
 * Interactive screen opened when a server rejects an unrecognized device key ({@code unknown_key}),
 * letting the player enter a 6-character pairing code ({@code /cobbleauth mydevices link}) or one-time
 * backup recovery code ({@code /cobbleauth mydevices recovery}) and rejoin immediately.
 */
public final class CobbleAuthDeviceLinkScreen extends Screen {
    private final Screen parent;
    private final String pinKey;
    private final String reasonCode;
    private final Runnable onReconnect;
    private EditBox codeBox;
    private Component errorText = Component.empty();

    public CobbleAuthDeviceLinkScreen(
            Screen parent,
            String pinKey,
            String reasonCode,
            Runnable onReconnect) {
        super(Component.translatable("cobbleauth.gui.link.title"));
        this.parent = parent;
        this.pinKey = pinKey == null ? "" : pinKey;
        this.reasonCode = reasonCode == null ? "unknown_key" : reasonCode;
        this.onReconnect = onReconnect;
        if ("link_invalid".equals(this.reasonCode)) {
            this.errorText = Component.translatable("cobbleauth.gui.link.error.invalid");
        } else if ("link_expired".equals(this.reasonCode)) {
            this.errorText = Component.translatable("cobbleauth.gui.link.error.expired");
        }
    }

    /** Registers this screen for the disconnecting connection (or opens directly when null). */
    public static void showOnDisconnect(
            Minecraft minecraft,
            Connection connection,
            ServerData currentServer,
            String reasonCode) {
        if (minecraft == null) {
            return;
        }
        String pinKey = InvitePin.normalizePinKey(
                currentServer != null ? currentServer.ip : null,
                connection != null ? connection.getRemoteAddress() : null,
                CobbleAuth.SERVER_ID);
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
            return new CobbleAuthDeviceLinkScreen(fallbackParent, pinKey, reasonCode, reconnect);
        });
    }

    @Override
    protected void init() {
        int centerX = this.width / 2;
        int centerY = this.height / 2;

        this.codeBox = new EditBox(
                this.font,
                centerX - 110,
                centerY - 4,
                220,
                20,
                Component.translatable("cobbleauth.gui.link.input"));
        this.codeBox.setMaxLength(32);
        this.codeBox.setHint(Component.translatable("cobbleauth.gui.link.hint"));
        this.addRenderableWidget(this.codeBox);
        this.setInitialFocus(this.codeBox);

        this.addRenderableWidget(Button.builder(
                        Component.translatable("cobbleauth.gui.link.submit"),
                        button -> submitLink())
                .bounds(centerX - 110, centerY + 24, 134, 20)
                .build());

        this.addRenderableWidget(Button.builder(
                        Component.translatable("cobbleauth.gui.back"),
                        button -> onClose())
                .bounds(centerX + 30, centerY + 24, 80, 20)
                .build());
    }

    private void submitLink() {
        String code = this.codeBox == null ? "" : this.codeBox.getValue().trim();
        if (code.isEmpty()) {
            this.errorText = Component.translatable("cobbleauth.gui.link.error.empty");
            return;
        }
        if (this.pinKey.isEmpty()) {
            this.errorText = Component.translatable("cobbleauth.gui.link.error.no_server");
            return;
        }
        ClientHandshakeLogic.rememberLinkCode(this.pinKey, code);
        if (this.onReconnect != null) {
            this.onReconnect.run();
        } else {
            onClose();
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
        graphics.centeredText(this.font, this.title, centerX, centerY - 62, 0xFFFFD166);
        graphics.centeredText(
                this.font,
                Component.translatable("cobbleauth.gui.link.subtitle"),
                centerX,
                centerY - 44,
                0xFFDDDDDD);
        graphics.centeredText(
                this.font,
                Component.translatable("cobbleauth.gui.link.instructions"),
                centerX,
                centerY - 30,
                0xFF99CCFF);
        graphics.centeredText(
                this.font,
                Component.translatable("cobbleauth.gui.link.fingerprint", ClientKeystore.publicKeyFingerprint()),
                centerX,
                centerY - 18,
                0xFFAAAAAA);
        if (!this.errorText.getString().isEmpty()) {
            graphics.centeredText(this.font, this.errorText, centerX, centerY + 52, 0xFFFF5555);
        }
    }
}
