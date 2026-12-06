package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientConfig;
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.InvitePin;
import dev.cobbleauth.common.UpdateChecker;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.input.MouseButtonEvent;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

/** Tabbed client-side CobbleAuth GUI for device keystore security, pinned servers, and client settings. */
public class CobbleAuthClientScreen extends Screen {
    public enum Tab {
        DEVICE,
        PINS,
        SETTINGS
    }

    private static final int PANEL_HALF_WIDTH = 166;
    private static final int PANEL_TOP = 60;
    private static final int PIN_ROW_HEIGHT = 24;

    private final Screen parent;
    private Tab activeTab;

    private EditBox oldPassBox;
    private EditBox newPassBox;
    private EditBox confirmPassBox;
    private EditBox inviteBox;

    private List<Map.Entry<String, String>> pinEntries = List.of();
    private double pinScrollOffset = 0.0;

    private Component statusText = Component.empty();
    private int statusColor = 0xFF55FF55;

    public CobbleAuthClientScreen(Screen parent) {
        this(parent, Tab.DEVICE);
    }

    public CobbleAuthClientScreen(Screen parent, Tab initialTab) {
        super(Component.literal("CobbleAuth Client"));
        this.parent = parent;
        this.activeTab = initialTab == null ? Tab.DEVICE : initialTab;
    }

    @Override
    protected void init() {
        refreshPinEntries();
        int centerX = this.width / 2;
        int panelLeft = centerX - PANEL_HALF_WIDTH;
        int panelRight = centerX + PANEL_HALF_WIDTH;
        int panelBottom = panelBottom();

        Button deviceTab = Button.builder(Component.literal("Device & Key"), b -> switchTab(Tab.DEVICE))
                .bounds(centerX - 160, 38, 102, 18)
                .build();
        deviceTab.active = this.activeTab != Tab.DEVICE;
        this.addRenderableWidget(deviceTab);

        Button pinsTab = Button.builder(
                        Component.literal("Pins (" + this.pinEntries.size() + ")"),
                        b -> switchTab(Tab.PINS))
                .bounds(centerX - 52, 38, 104, 18)
                .build();
        pinsTab.active = this.activeTab != Tab.PINS;
        this.addRenderableWidget(pinsTab);

        Button settingsTab = Button.builder(Component.literal("Client Config"), b -> switchTab(Tab.SETTINGS))
                .bounds(centerX + 58, 38, 102, 18)
                .build();
        settingsTab.active = this.activeTab != Tab.SETTINGS;
        this.addRenderableWidget(settingsTab);

        this.oldPassBox = null;
        this.newPassBox = null;
        this.confirmPassBox = null;
        this.inviteBox = null;

        switch (this.activeTab) {
            case DEVICE -> initDeviceTab(centerX, panelLeft, panelRight);
            case PINS -> initPinsTab(panelLeft, panelRight);
            case SETTINGS -> initSettingsTab(panelLeft, panelRight, panelBottom);
        }

        this.addRenderableWidget(Button.builder(Component.literal("Done"), b -> onClose())
                .bounds(centerX - 56, this.height - 24, 112, 18)
                .build());
    }

    private void initDeviceTab(int centerX, int panelLeft, int panelRight) {
        boolean encrypted = ClientKeystore.isEncryptedOnDisk();
        boolean locked = ClientKeystore.isLocked();

        this.addRenderableWidget(Button.builder(Component.literal("Copy FP"), b -> copyFingerprint())
                .bounds(panelRight - 130, PANEL_TOP + 6, 56, 16)
                .build());
        this.addRenderableWidget(Button.builder(Component.literal("Copy Key"), b -> copyPublicKey())
                .bounds(panelRight - 70, PANEL_TOP + 6, 62, 16)
                .build());

        if (encrypted && !locked) {
            this.addRenderableWidget(Button.builder(Component.literal("Lock Now"), b -> handleLockNow())
                    .bounds(panelRight - 70, PANEL_TOP + 25, 62, 16)
                    .build());
        }

        int y = PANEL_TOP + 51;
        if (encrypted && locked) {
            this.oldPassBox = maskedBox(centerX - 110, y, 220, "Current passphrase");
            this.addRenderableWidget(this.oldPassBox);
            this.addRenderableWidget(Button.builder(Component.literal("Unlock Keystore"), b -> handleUnlock())
                    .bounds(centerX - 110, y + 22, 220, 18)
                    .build());
        } else if (encrypted) {
            this.oldPassBox = maskedBox(centerX - 110, y, 220, "Current passphrase");
            this.addRenderableWidget(this.oldPassBox);
            this.newPassBox = maskedBox(centerX - 110, y + 21, 220, "New passphrase");
            this.addRenderableWidget(this.newPassBox);
            this.confirmPassBox = maskedBox(centerX - 110, y + 42, 220, "Confirm new passphrase");
            this.addRenderableWidget(this.confirmPassBox);
            this.addRenderableWidget(Button.builder(Component.literal("Change Passphrase"), b -> handlePassphraseSave())
                    .bounds(centerX - 110, y + 63, 220, 18)
                    .build());
        } else {
            this.newPassBox = maskedBox(centerX - 110, y, 220, "New passphrase");
            this.addRenderableWidget(this.newPassBox);
            this.confirmPassBox = maskedBox(centerX - 110, y + 22, 220, "Confirm new passphrase");
            this.addRenderableWidget(this.confirmPassBox);
            this.addRenderableWidget(Button.builder(Component.literal("Encrypt Client Key"), b -> handlePassphraseSave())
                    .bounds(centerX - 110, y + 44, 220, 18)
                    .build());
        }
    }

    private void initPinsTab(int panelLeft, int panelRight) {
        this.inviteBox = new EditBox(
                this.font, panelLeft + 8, PANEL_TOP + 6, (panelRight - panelLeft) - 82, 18,
                Component.literal("Server invite pin"));
        this.inviteBox.setMaxLength(512);
        this.inviteBox.setHint(Component.literal("cobbleauth://pin?host=...&fp=... or host#cobbleauth=..."));
        this.addRenderableWidget(this.inviteBox);

        this.addRenderableWidget(Button.builder(Component.literal("Save Pin"), b -> handleSavePin())
                .bounds(panelRight - 70, PANEL_TOP + 6, 62, 18)
                .build());
    }

    private void initSettingsTab(int panelLeft, int panelRight, int panelBottom) {
        ClientConfig.Values cfg = ClientConfig.values();
        int rowY = PANEL_TOP + 7;
        int rowStep = 26;

        this.addRenderableWidget(Button.builder(onOffLabel(cfg.strictPinning()), b -> {
            updateConfig(ClientConfig.values().withStrictPinning(!ClientConfig.values().strictPinning()));
        }).bounds(panelRight - 60, rowY, 52, 18).build());

        this.addRenderableWidget(Button.builder(onOffLabel(cfg.showMultiplayerButton()), b -> {
            updateConfig(ClientConfig.values().withShowMultiplayerButton(!ClientConfig.values().showMultiplayerButton()));
        }).bounds(panelRight - 60, rowY + rowStep, 52, 18).build());

        this.addRenderableWidget(Button.builder(Component.literal("Check"), b -> handleManualUpdateCheck())
                .bounds(panelRight - 108, rowY + rowStep * 2, 44, 18)
                .build());
        this.addRenderableWidget(Button.builder(onOffLabel(cfg.updateChecker()), b -> {
            updateConfig(ClientConfig.values().withUpdateChecker(!ClientConfig.values().updateChecker()));
        }).bounds(panelRight - 60, rowY + rowStep * 2, 52, 18).build());

        this.addRenderableWidget(Button.builder(onOffLabel(cfg.lockKeystoreOnDisconnect()), b -> {
            updateConfig(ClientConfig.values()
                    .withLockKeystoreOnDisconnect(!ClientConfig.values().lockKeystoreOnDisconnect()));
        }).bounds(panelRight - 60, rowY + rowStep * 3, 52, 18).build());

        int resetY = Math.max(rowY + rowStep * 4 + 2, panelBottom - 22);
        if (resetY + 18 <= panelBottom - 2) {
            this.addRenderableWidget(Button.builder(Component.literal("Reset Defaults"), b -> handleResetDefaults())
                    .bounds(panelLeft + 8, resetY, 102, 16)
                    .build());
        }
    }

    private Component onOffLabel(boolean enabled) {
        return Component.literal(enabled ? "ON" : "OFF")
                .withStyle(style -> style.withColor(enabled ? 0xFF55FF55 : 0xFFFF7777));
    }

    private EditBox maskedBox(int x, int y, int width, String hint) {
        EditBox box = new EditBox(this.font, x, y, width, 18, Component.literal(hint));
        box.setMaxLength(256);
        box.setHint(Component.literal(hint));
        box.addFormatter((text, offset) ->
                FormattedCharSequence.forward("*".repeat(text.length()), Style.EMPTY));
        return box;
    }

    private void switchTab(Tab next) {
        if (this.activeTab == next) {
            return;
        }
        this.activeTab = next;
        this.statusText = Component.empty();
        rebuildScreen();
    }

    private void rebuildScreen() {
        this.clearWidgets();
        this.init();
    }

    private void refreshPinEntries() {
        this.pinEntries = new ArrayList<>(ClientKeystore.listPins().entrySet());
        clampScroll();
    }

    private int panelBottom() {
        return Math.max(PANEL_TOP + 120, this.height - 40);
    }

    private int listTop() {
        return PANEL_TOP + 29;
    }

    private int listBottom() {
        return panelBottom() - 6;
    }

    private int maxScroll() {
        int contentHeight = this.pinEntries.size() * PIN_ROW_HEIGHT;
        int viewHeight = Math.max(1, listBottom() - listTop());
        return Math.max(0, contentHeight - viewHeight);
    }

    private void clampScroll() {
        this.pinScrollOffset = Math.max(0.0, Math.min(this.pinScrollOffset, maxScroll()));
    }

    private void copyFingerprint() {
        String fp = ClientKeystore.publicKeyFingerprint();
        if (this.minecraft != null) {
            this.minecraft.keyboardHandler.setClipboard(fp);
        }
        setStatus("Copied device fingerprint: " + fp, 0xFF55FF55);
    }

    private void copyPublicKey() {
        String pub = ClientKeystore.publicKey();
        if (pub == null || pub.isEmpty()) {
            setStatus("No public key loaded yet.", 0xFFFF5555);
            return;
        }
        if (this.minecraft != null) {
            this.minecraft.keyboardHandler.setClipboard(pub);
        }
        setStatus("Copied full device public key to clipboard.", 0xFF55FF55);
    }

    private void handleLockNow() {
        if (ClientKeystore.lock()) {
            setStatus("Keystore locked in memory.", 0xFFFFD166);
            rebuildScreen();
        } else {
            setStatus("Keystore is already locked or plaintext.", 0xFFAAAAAA);
        }
    }

    private void handleUnlock() {
        if (this.oldPassBox == null) {
            return;
        }
        try {
            ClientKeystore.unlock(this.oldPassBox.getValue().toCharArray());
            setStatus("Keystore unlocked.", 0xFF55FF55);
            rebuildScreen();
        } catch (GeneralSecurityException e) {
            setStatus("Incorrect passphrase.", 0xFFFF5555);
        }
    }

    private void handlePassphraseSave() {
        String next = this.newPassBox == null ? "" : this.newPassBox.getValue();
        String confirm = this.confirmPassBox == null ? "" : this.confirmPassBox.getValue();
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
                char[] oldChars = this.oldPassBox == null ? new char[0] : this.oldPassBox.getValue().toCharArray();
                ClientKeystore.changePassphrase(oldChars, next.toCharArray());
                setStatus("Keystore passphrase updated.", 0xFF55FF55);
                rebuildScreen();
            } else {
                ClientKeystore.encryptKey(next.toCharArray());
                setStatus("Client key encrypted on disk.", 0xFF55FF55);
                rebuildScreen();
            }
        } catch (GeneralSecurityException | IOException | IllegalStateException e) {
            setStatus("Failed: " + e.getMessage(), 0xFFFF5555);
        }
    }

    private void handleSavePin() {
        String raw = this.inviteBox == null ? "" : this.inviteBox.getValue();
        Optional<InvitePin.ParsedInvite> parsed = InvitePin.parse(raw);
        if (parsed.isEmpty()) {
            setStatus("Invalid invite. Use host#cobbleauth=<16hex> or cobbleauth://pin?host=...&fp=...",
                    0xFFFF5555);
            return;
        }
        InvitePin.ParsedInvite invite = parsed.get();
        ClientKeystore.PrePinResult result = ClientKeystore.prePin(invite.normalizedPinKey(), invite.fingerprint());
        switch (result) {
            case PINNED -> {
                if (this.inviteBox != null) {
                    this.inviteBox.setValue("");
                }
                setStatus("Pinned " + invite.normalizedPinKey() + " -> " + invite.fingerprint(), 0xFF55FF55);
                rebuildScreen();
            }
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
                        () -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthClientScreen(this.parent, Tab.PINS))));
            }
        }
    }

    private void updateConfig(ClientConfig.Values updated) {
        try {
            ClientConfig.save(updated);
            setStatus("Saved client preferences.", 0xFF55FF55);
            rebuildScreen();
        } catch (IOException e) {
            setStatus("Failed to save config: " + e.getMessage(), 0xFFFF5555);
        }
    }

    private void handleResetDefaults() {
        try {
            ClientConfig.resetDefaults();
            setStatus("Reset client preferences to defaults.", 0xFFFFD166);
            rebuildScreen();
        } catch (IOException e) {
            setStatus("Failed to reset config: " + e.getMessage(), 0xFFFF5555);
        }
    }

    private void handleManualUpdateCheck() {
        setStatus("Checking for updates...", 0xFFAAAAAA);
        CobbleAuth.updateChecker().checkAsync().thenAccept(info -> {
            if (this.minecraft != null) {
                this.minecraft.execute(() -> {
                    switch (info.state()) {
                        case UP_TO_DATE -> setStatus("Up to date (" + info.currentVersion() + ").", 0xFF55FF55);
                        case UPDATE_AVAILABLE -> setStatus(
                                "Update available: " + info.latestVersion()
                                        + " (running " + info.currentVersion() + ")",
                                0xFFFFD166);
                        case FAILED -> setStatus("Update check failed: " + info.detail(), 0xFFFF7777);
                        default -> setStatus("Update check complete.", 0xFFAAAAAA);
                    }
                });
            }
        });
    }

    private void setStatus(String message, int color) {
        this.statusText = Component.literal(message);
        this.statusColor = color;
    }

    @Override
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollX, double scrollY) {
        if (this.activeTab == Tab.PINS && maxScroll() > 0) {
            int centerX = this.width / 2;
            int panelLeft = centerX - PANEL_HALF_WIDTH;
            int panelRight = centerX + PANEL_HALF_WIDTH;
            if (mouseX >= panelLeft && mouseX <= panelRight && mouseY >= listTop() && mouseY <= listBottom()) {
                this.pinScrollOffset -= scrollY * 14.0;
                clampScroll();
                return true;
            }
        }
        return super.mouseScrolled(mouseX, mouseY, scrollX, scrollY);
    }

    @Override
    public boolean mouseClicked(MouseButtonEvent event, boolean doubleClick) {
        if (this.activeTab == Tab.PINS && event.button() == 0) {
            double mouseX = event.x();
            double mouseY = event.y();
            int listTop = listTop();
            int listBottom = listBottom();
            int centerX = this.width / 2;
            int panelLeft = centerX - PANEL_HALF_WIDTH;
            int panelRight = centerX + PANEL_HALF_WIDTH;
            if (mouseX >= panelLeft + 8 && mouseX <= panelRight - 14 && mouseY >= listTop && mouseY <= listBottom) {
                int index = (int) Math.floor((mouseY - listTop + this.pinScrollOffset) / PIN_ROW_HEIGHT);
                if (index >= 0 && index < this.pinEntries.size()) {
                    int rowY = (int) Math.round(listTop + index * PIN_ROW_HEIGHT - this.pinScrollOffset);
                    int copyX = panelRight - 100;
                    int unpinX = panelRight - 56;
                    int btnY = rowY + 3;
                    Map.Entry<String, String> entry = this.pinEntries.get(index);
                    if (mouseY >= btnY && mouseY <= btnY + 16) {
                        if (mouseX >= copyX && mouseX <= copyX + 40) {
                            if (this.minecraft != null) {
                                this.minecraft.keyboardHandler.setClipboard(entry.getValue());
                            }
                            setStatus("Copied pin for " + entry.getKey() + ": " + entry.getValue(), 0xFF55FF55);
                            return true;
                        }
                        if (mouseX >= unpinX && mouseX <= unpinX + 42) {
                            ClientKeystore.removePin(entry.getKey());
                            setStatus("Unpinned " + entry.getKey() + ".", 0xFFFFD166);
                            rebuildScreen();
                            return true;
                        }
                    }
                }
            }
        }
        return super.mouseClicked(event, doubleClick);
    }

    @Override
    public void onClose() {
        ScreenCompat.setScreen(this.minecraft, this.parent);
    }

    @Override
    public void extractRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
        super.extractRenderState(graphics, mouseX, mouseY, partialTick);
        int centerX = this.width / 2;
        int panelLeft = centerX - PANEL_HALF_WIDTH;
        int panelRight = centerX + PANEL_HALF_WIDTH;
        int panelBottom = panelBottom();

        String state = ClientKeystore.isEncryptedOnDisk()
                ? (ClientKeystore.isLocked() ? "Encrypted (Locked)" : "Encrypted (Unlocked)")
                : "Plaintext (Unprotected)";
        graphics.centeredText(this.font, this.title, centerX, 8, 0xFFFFFFFF);
        graphics.centeredText(this.font,
                Component.literal("Device FP: " + ClientKeystore.publicKeyFingerprint() + "  |  " + state),
                centerX, 19, 0xFFAAAAAA);

        UpdateChecker.UpdateInfo updateInfo = CobbleAuth.updateChecker().latestInfo();
        if (updateInfo.state() == UpdateChecker.State.UPDATE_AVAILABLE) {
            graphics.centeredText(this.font,
                    Component.literal("Update available: " + updateInfo.latestVersion()
                            + " (running " + updateInfo.currentVersion() + ")"),
                    centerX, 29, 0xFFFFD166);
        }

        int tabBarX = switch (this.activeTab) {
            case DEVICE -> centerX - 160;
            case PINS -> centerX - 52;
            case SETTINGS -> centerX + 58;
        };
        int tabBarW = this.activeTab == Tab.PINS ? 104 : 102;
        graphics.fill(tabBarX, 56, tabBarX + tabBarW, 58, 0xFF55FF55);

        graphics.fill(panelLeft, PANEL_TOP, panelRight, panelBottom, 0x66000000);
        graphics.outline(panelLeft, PANEL_TOP, panelRight - panelLeft, panelBottom - PANEL_TOP, 0xFF4A4A4A);

        switch (this.activeTab) {
            case DEVICE -> renderDeviceTab(graphics, panelLeft, panelRight, state);
            case PINS -> renderPinsTab(graphics, panelLeft, panelRight, mouseX, mouseY);
            case SETTINGS -> renderSettingsTab(graphics, panelLeft, panelBottom);
        }

        if (!this.statusText.getString().isEmpty()) {
            graphics.centeredText(this.font, this.statusText, centerX, this.height - 36, this.statusColor);
        }
    }

    private void renderDeviceTab(
            GuiGraphicsExtractor graphics, int panelLeft, int panelRight, String state) {
        String fp = ClientKeystore.publicKeyFingerprint();
        String pub = ClientKeystore.publicKey();
        String pubPreview = (pub == null || pub.isEmpty())
                ? "<none>"
                : (pub.length() > 14 ? pub.substring(0, 8) + "..." + pub.substring(pub.length() - 6) : pub);
        graphics.text(this.font, "FP: " + fp + "  Key: " + pubPreview, panelLeft + 10, PANEL_TOP + 10, 0xFFDDDDDD);
        int stateColor = ClientKeystore.isEncryptedOnDisk()
                ? (ClientKeystore.isLocked() ? 0xFFFFAA00 : 0xFF55FF55)
                : 0xFFFF7777;
        graphics.text(this.font, "Keystore: " + state, panelLeft + 10, PANEL_TOP + 29, stateColor);
        graphics.fill(panelLeft + 8, PANEL_TOP + 45, panelRight - 8, PANEL_TOP + 46, 0xFF3A3A3A);
    }

    private void renderPinsTab(
            GuiGraphicsExtractor graphics, int panelLeft, int panelRight, int mouseX, int mouseY) {
        int listTop = listTop();
        int listBottom = listBottom();
        int listLeft = panelLeft + 8;
        int listRight = panelRight - 14;

        if (this.pinEntries.isEmpty()) {
            graphics.centeredText(this.font,
                    Component.literal("No pinned servers yet. Join a server or paste an invite above."),
                    (panelLeft + panelRight) / 2, (listTop + listBottom) / 2 - 4, 0xFF999999);
            return;
        }

        graphics.enableScissor(listLeft, listTop, panelRight - 6, listBottom);
        for (int i = 0; i < this.pinEntries.size(); i++) {
            int rowY = (int) Math.round(listTop + i * PIN_ROW_HEIGHT - this.pinScrollOffset);
            if (rowY + PIN_ROW_HEIGHT < listTop || rowY > listBottom) {
                continue;
            }
            Map.Entry<String, String> entry = this.pinEntries.get(i);
            boolean rowHover = mouseX >= listLeft && mouseX <= listRight && mouseY >= rowY && mouseY < rowY + PIN_ROW_HEIGHT - 2;
            graphics.fill(listLeft, rowY, listRight, rowY + PIN_ROW_HEIGHT - 2, rowHover ? 0x33FFFFFF : 0x1EFFFFFF);

            String host = entry.getKey();
            if (this.font.width(host) > 130) {
                host = this.font.plainSubstrByWidth(host, 122) + "...";
            }
            graphics.text(this.font, host, listLeft + 5, rowY + 3, 0xFFFFFFFF);
            graphics.text(this.font, entry.getValue(), listLeft + 5, rowY + 12, 0xFFFFD166);

            int copyX = panelRight - 100;
            int unpinX = panelRight - 56;
            int btnY = rowY + 3;
            boolean copyHover = mouseX >= copyX && mouseX <= copyX + 40 && mouseY >= btnY && mouseY <= btnY + 16;
            boolean unpinHover = mouseX >= unpinX && mouseX <= unpinX + 42 && mouseY >= btnY && mouseY <= btnY + 16;

            graphics.fill(copyX, btnY, copyX + 40, btnY + 16, copyHover ? 0xFF4F5D75 : 0xFF333B4A);
            graphics.outline(copyX, btnY, 40, 16, 0xFF6B778D);
            graphics.centeredText(this.font, "Copy", copyX + 20, btnY + 4, 0xFFFFFFFF);

            graphics.fill(unpinX, btnY, unpinX + 42, btnY + 16, unpinHover ? 0xFF8B2E2E : 0xFF5A2323);
            graphics.outline(unpinX, btnY, 42, 16, 0xFFB04A4A);
            graphics.centeredText(this.font, "Unpin", unpinX + 21, btnY + 4, 0xFFFFDDDD);
        }
        graphics.disableScissor();

        int maxScroll = maxScroll();
        if (maxScroll > 0) {
            int trackH = listBottom - listTop;
            int thumbH = Math.max(16, (int) ((double) trackH * trackH / (this.pinEntries.size() * PIN_ROW_HEIGHT)));
            int thumbY = listTop + (int) ((trackH - thumbH) * (this.pinScrollOffset / maxScroll));
            graphics.fill(panelRight - 10, listTop, panelRight - 7, listBottom, 0x44000000);
            graphics.fill(panelRight - 10, thumbY, panelRight - 7, thumbY + thumbH, 0xFFAAAAAA);
        }
    }

    private void renderSettingsTab(GuiGraphicsExtractor graphics, int panelLeft, int panelBottom) {
        int rowY = PANEL_TOP + 7;
        int rowStep = 26;
        drawSettingRow(graphics, panelLeft + 10, rowY,
                "Strict Server Pinning (No TOFU)", "Require pre-pinned servers before signing login");
        drawSettingRow(graphics, panelLeft + 10, rowY + rowStep,
                "Multiplayer Screen Button", "Show CobbleAuth button on Multiplayer menu");
        drawSettingRow(graphics, panelLeft + 10, rowY + rowStep * 2,
                "Client Update Checker", "Check GitHub/Modrinth on client startup");
        drawSettingRow(graphics, panelLeft + 10, rowY + rowStep * 3,
                "Auto-Lock Key on Disconnect", "Clear decrypted private key on disconnect");

        graphics.text(this.font, "config/" + ClientConfig.FILE_NAME,
                panelLeft + 116, Math.max(rowY + rowStep * 4 + 6, panelBottom - 18), 0xFF888888);
    }

    private void drawSettingRow(
            GuiGraphicsExtractor graphics, int x, int y, String title, String subtitle) {
        graphics.text(this.font, title, x, y + 1, 0xFFFFFFFF);
        graphics.text(this.font, subtitle, x, y + 11, 0xFF999999);
    }
}
