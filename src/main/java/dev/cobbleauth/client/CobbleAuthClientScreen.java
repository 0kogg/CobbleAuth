package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientConfig;
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.InvitePin;
import dev.cobbleauth.common.UpdateChecker;
import java.io.IOException;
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

/** Tabbed client-side CobbleAuth GUI for device identity, pinned servers, and client settings. */
public class CobbleAuthClientScreen extends Screen {
    public enum Tab {
        DEVICE,
        PINS,
        SETTINGS
    }

    private static final int PIN_ROW_HEIGHT = 24;

    private final Screen parent;
    private Tab activeTab;
    private boolean revealKey = false;

    private int panelWidth;
    private int panelLeft;
    private int panelRight;
    private int panelTop;
    private int panelBottom;
    private int headerTop;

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

    private void computeLayout() {
        this.panelWidth = Math.max(280, Math.min(368, this.width - 24));
        int centerX = this.width / 2;
        this.panelLeft = centerX - this.panelWidth / 2;
        this.panelRight = this.panelLeft + this.panelWidth;

        boolean hasUpdate = CobbleAuth.updateChecker().latestInfo().state() == UpdateChecker.State.UPDATE_AVAILABLE;
        int headerHeight = hasUpdate ? 56 : 44;
        int desiredPanelHeight = switch (this.activeTab) {
            case DEVICE -> 108;
            case PINS -> Math.min(156, Math.max(108, this.height - 120));
            case SETTINGS -> 142;
        };
        int footerHeight = 36;
        int totalHeight = headerHeight + desiredPanelHeight + footerHeight;
        if (totalHeight > this.height - 16) {
            desiredPanelHeight = Math.max(88, this.height - 16 - headerHeight - footerHeight);
            totalHeight = headerHeight + desiredPanelHeight + footerHeight;
        }

        this.headerTop = Math.max(8, (this.height - totalHeight) / 2);
        this.panelTop = this.headerTop + headerHeight;
        this.panelBottom = this.panelTop + desiredPanelHeight;
    }

    @Override
    protected void init() {
        refreshPinEntries();
        computeLayout();

        int centerX = this.width / 2;
        int tabGap = 4;
        int tabWidth = (this.panelWidth - tabGap * 2) / 3;
        int tabY = this.panelTop - 22;

        Button deviceTab = Button.builder(Component.literal("Device & Key"), b -> switchTab(Tab.DEVICE))
                .bounds(this.panelLeft, tabY, tabWidth, 18)
                .build();
        deviceTab.active = this.activeTab != Tab.DEVICE;
        this.addRenderableWidget(deviceTab);

        Button pinsTab = Button.builder(
                        Component.literal("Pins (" + this.pinEntries.size() + ")"),
                        b -> switchTab(Tab.PINS))
                .bounds(this.panelLeft + tabWidth + tabGap, tabY, tabWidth, 18)
                .build();
        pinsTab.active = this.activeTab != Tab.PINS;
        this.addRenderableWidget(pinsTab);

        Button settingsTab = Button.builder(Component.literal("Client Config"), b -> switchTab(Tab.SETTINGS))
                .bounds(this.panelLeft + (tabWidth + tabGap) * 2, tabY,
                        this.panelWidth - (tabWidth + tabGap) * 2, 18)
                .build();
        settingsTab.active = this.activeTab != Tab.SETTINGS;
        this.addRenderableWidget(settingsTab);

        this.inviteBox = null;

        switch (this.activeTab) {
            case DEVICE -> initDeviceTab();
            case PINS -> initPinsTab();
            case SETTINGS -> initSettingsTab();
        }

        int doneY = Math.min(this.height - 24, this.panelBottom + 14);
        this.addRenderableWidget(Button.builder(Component.literal("Done"), b -> onClose())
                .bounds(centerX - 56, doneY, 112, 18)
                .build());
    }

    private void initDeviceTab() {
        int btnY = this.panelTop + 28;
        int copyKeyW = 58;
        int copyIdW = 52;
        int showW = 44;
        int right = this.panelRight - 10;

        this.addRenderableWidget(Button.builder(
                        Component.literal(this.revealKey ? "Hide" : "Show"),
                        b -> {
                            this.revealKey = !this.revealKey;
                            rebuildScreen();
                        })
                .bounds(right - copyKeyW - copyIdW - showW - 8, btnY, showW, 18)
                .build());

        this.addRenderableWidget(Button.builder(Component.literal("Copy ID"), b -> copyFingerprint())
                .bounds(right - copyKeyW - copyIdW - 4, btnY, copyIdW, 18)
                .build());

        this.addRenderableWidget(Button.builder(Component.literal("Copy Key"), b -> copyPublicKey())
                .bounds(right - copyKeyW, btnY, copyKeyW, 18)
                .build());

        int actionY = this.panelTop + 76;
        if (ClientKeystore.isLocked()) {
            this.addRenderableWidget(Button.builder(
                            Component.literal("Unlock Keystore"),
                            b -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthPassphraseScreen(
                                    this, () -> ScreenCompat.setScreen(this.minecraft, this))))
                    .bounds(this.panelLeft + 10, actionY, 136, 18)
                    .build());
        } else if (ClientKeystore.isEncryptedOnDisk()) {
            this.addRenderableWidget(Button.builder(Component.literal("Lock Now"), b -> handleLockNow())
                    .bounds(this.panelLeft + 10, actionY, 82, 18)
                    .build());
            this.addRenderableWidget(Button.builder(
                            Component.literal("Change Passphrase..."),
                            b -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthPassphraseManageScreen(this)))
                    .bounds(this.panelLeft + 98, actionY, 146, 18)
                    .build());
        } else {
            this.addRenderableWidget(Button.builder(
                            Component.literal("Optional Passphrase Lock..."),
                            b -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthPassphraseManageScreen(this)))
                    .bounds(this.panelLeft + 10, actionY, 168, 18)
                    .build());
        }
    }

    private void initPinsTab() {
        int saveW = 62;
        this.inviteBox = new EditBox(
                this.font,
                this.panelLeft + 8,
                this.panelTop + 8,
                this.panelWidth - saveW - 22,
                18,
                Component.literal("Server invite pin"));
        this.inviteBox.setMaxLength(512);
        this.inviteBox.setHint(Component.literal("cobbleauth://pin?host=...&fp=... or host#cobbleauth=..."));
        this.addRenderableWidget(this.inviteBox);

        this.addRenderableWidget(Button.builder(Component.literal("Save Pin"), b -> handleSavePin())
                .bounds(this.panelRight - saveW - 8, this.panelTop + 8, saveW, 18)
                .build());
    }

    private void initSettingsTab() {
        ClientConfig.Values cfg = ClientConfig.values();
        int rowY = this.panelTop + 8;
        int rowStep = 26;
        int toggleX = this.panelRight - 58;

        this.addRenderableWidget(Button.builder(onOffLabel(cfg.strictPinning()), b -> {
            updateConfig(ClientConfig.values().withStrictPinning(!ClientConfig.values().strictPinning()));
        }).bounds(toggleX, rowY, 50, 18).build());

        this.addRenderableWidget(Button.builder(onOffLabel(cfg.showMultiplayerButton()), b -> {
            updateConfig(ClientConfig.values().withShowMultiplayerButton(!ClientConfig.values().showMultiplayerButton()));
        }).bounds(toggleX, rowY + rowStep, 50, 18).build());

        this.addRenderableWidget(Button.builder(Component.literal("Check"), b -> handleManualUpdateCheck())
                .bounds(toggleX - 48, rowY + rowStep * 2, 44, 18)
                .build());
        this.addRenderableWidget(Button.builder(onOffLabel(cfg.updateChecker()), b -> {
            updateConfig(ClientConfig.values().withUpdateChecker(!ClientConfig.values().updateChecker()));
        }).bounds(toggleX, rowY + rowStep * 2, 50, 18).build());

        this.addRenderableWidget(Button.builder(onOffLabel(cfg.lockKeystoreOnDisconnect()), b -> {
            updateConfig(ClientConfig.values()
                    .withLockKeystoreOnDisconnect(!ClientConfig.values().lockKeystoreOnDisconnect()));
        }).bounds(toggleX, rowY + rowStep * 3, 50, 18).build());

        int resetY = Math.min(this.panelBottom - 22, rowY + rowStep * 4 + 4);
        this.addRenderableWidget(Button.builder(Component.literal("Reset Defaults"), b -> handleResetDefaults())
                .bounds(this.panelLeft + 10, resetY, 100, 16)
                .build());
    }

    private Component onOffLabel(boolean enabled) {
        return Component.literal(enabled ? "ON" : "OFF")
                .withStyle(style -> style.withColor(enabled ? 0xFF55FF55 : 0xFFFF7777));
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

    private int listTop() {
        return this.panelTop + 32;
    }

    private int listBottom() {
        return this.panelBottom - 8;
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
        setStatus("Device ID copied to clipboard.", 0xFF55FF55);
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
        setStatus("Device public key copied to clipboard.", 0xFF55FF55);
    }

    private void handleLockNow() {
        if (ClientKeystore.lock()) {
            setStatus("Keystore locked in memory.", 0xFFFFD166);
            rebuildScreen();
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
                setStatus("Pinned " + invite.normalizedPinKey() + ".", 0xFF55FF55);
                rebuildScreen();
            }
            case ALREADY_MATCHES -> setStatus(
                    "Already pinned: " + invite.normalizedPinKey() + ".",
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
        if (this.activeTab == Tab.PINS && maxScroll() > 0
                && mouseX >= this.panelLeft && mouseX <= this.panelRight
                && mouseY >= listTop() && mouseY <= listBottom()) {
            this.pinScrollOffset -= scrollY * 14.0;
            clampScroll();
            return true;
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
            if (mouseX >= this.panelLeft + 8 && mouseX <= this.panelRight - 14
                    && mouseY >= listTop && mouseY <= listBottom) {
                int index = (int) Math.floor((mouseY - listTop + this.pinScrollOffset) / PIN_ROW_HEIGHT);
                if (index >= 0 && index < this.pinEntries.size()) {
                    int rowY = (int) Math.round(listTop + index * PIN_ROW_HEIGHT - this.pinScrollOffset);
                    int copyX = this.panelRight - 100;
                    int unpinX = this.panelRight - 56;
                    int btnY = rowY + 3;
                    Map.Entry<String, String> entry = this.pinEntries.get(index);
                    if (mouseY >= btnY && mouseY <= btnY + 16) {
                        if (mouseX >= copyX && mouseX <= copyX + 40) {
                            if (this.minecraft != null) {
                                this.minecraft.keyboardHandler.setClipboard(entry.getValue());
                            }
                            setStatus("Copied pin for " + entry.getKey() + ".", 0xFF55FF55);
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

        graphics.centeredText(this.font, this.title, centerX, this.headerTop, 0xFFFFFFFF);
        UpdateChecker.UpdateInfo updateInfo = CobbleAuth.updateChecker().latestInfo();
        if (updateInfo.state() == UpdateChecker.State.UPDATE_AVAILABLE) {
            graphics.centeredText(this.font,
                    Component.literal("Update available: " + updateInfo.latestVersion()
                            + " (running " + updateInfo.currentVersion() + ")"),
                    centerX, this.headerTop + 12, 0xFFFFD166);
        } else {
            graphics.centeredText(this.font,
                    Component.literal("v" + CobbleAuth.VERSION),
                    centerX, this.headerTop + 11, 0xFF888888);
        }

        int tabGap = 4;
        int tabWidth = (this.panelWidth - tabGap * 2) / 3;
        int tabY = this.panelTop - 22;
        int tabBarX = switch (this.activeTab) {
            case DEVICE -> this.panelLeft;
            case PINS -> this.panelLeft + tabWidth + tabGap;
            case SETTINGS -> this.panelLeft + (tabWidth + tabGap) * 2;
        };
        int tabBarW = this.activeTab == Tab.SETTINGS
                ? this.panelWidth - (tabWidth + tabGap) * 2
                : tabWidth;
        graphics.fill(tabBarX, tabY + 18, tabBarX + tabBarW, tabY + 20, 0xFF55FF55);

        graphics.fill(this.panelLeft, this.panelTop, this.panelRight, this.panelBottom, 0x77000000);
        graphics.outline(
                this.panelLeft, this.panelTop, this.panelWidth, this.panelBottom - this.panelTop, 0xFF4A4A4A);

        switch (this.activeTab) {
            case DEVICE -> renderDeviceTab(graphics);
            case PINS -> renderPinsTab(graphics, mouseX, mouseY);
            case SETTINGS -> renderSettingsTab(graphics);
        }

        if (!this.statusText.getString().isEmpty()) {
            graphics.centeredText(this.font, this.statusText, centerX, this.panelBottom + 3, this.statusColor);
        }
    }

    private void renderDeviceTab(GuiGraphicsExtractor graphics) {
        int textX = this.panelLeft + 10;
        String statusLabel;
        int statusColor;
        if (ClientKeystore.isLocked()) {
            statusLabel = "Locked (Passphrase required to sign in)";
            statusColor = 0xFFFFD166;
        } else if (ClientKeystore.isEncryptedOnDisk()) {
            statusLabel = "Ready (Encrypted)";
            statusColor = 0xFF55FF55;
        } else {
            statusLabel = "Ready";
            statusColor = 0xFF55FF55;
        }
        graphics.text(this.font, "Status: " + statusLabel, textX, this.panelTop + 11, statusColor);

        String displayedId = this.revealKey ? ClientKeystore.publicKeyFingerprint() : "****************";
        int maxIdWidth = (this.panelRight - 172) - textX;
        String idLine = "Device ID: " + displayedId;
        if (this.font.width(idLine) > maxIdWidth) {
            idLine = this.font.plainSubstrByWidth(idLine, Math.max(20, maxIdWidth - 8)) + "...";
        }
        graphics.text(this.font, idLine, textX, this.panelTop + 33, 0xFFDDDDDD);

        graphics.fill(this.panelLeft + 10, this.panelTop + 53, this.panelRight - 10, this.panelTop + 54, 0xFF3A3A3A);
        graphics.text(this.font,
                "Device ID is hidden on screen by default.",
                textX, this.panelTop + 61, 0xFF999999);
    }

    private void renderPinsTab(GuiGraphicsExtractor graphics, int mouseX, int mouseY) {
        int listTop = listTop();
        int listBottom = listBottom();
        int listLeft = this.panelLeft + 8;
        int listRight = this.panelRight - 14;

        if (this.pinEntries.isEmpty()) {
            graphics.centeredText(this.font,
                    Component.literal("No pinned servers yet. Join a server or paste an invite above."),
                    (this.panelLeft + this.panelRight) / 2, (listTop + listBottom) / 2 - 4, 0xFF999999);
            return;
        }

        graphics.enableScissor(listLeft, listTop, this.panelRight - 6, listBottom);
        int maxHostWidth = (this.panelRight - 108) - (listLeft + 5);
        for (int i = 0; i < this.pinEntries.size(); i++) {
            int rowY = (int) Math.round(listTop + i * PIN_ROW_HEIGHT - this.pinScrollOffset);
            if (rowY + PIN_ROW_HEIGHT < listTop || rowY > listBottom) {
                continue;
            }
            Map.Entry<String, String> entry = this.pinEntries.get(i);
            boolean rowHover = mouseX >= listLeft && mouseX <= listRight
                    && mouseY >= rowY && mouseY < rowY + PIN_ROW_HEIGHT - 2;
            graphics.fill(listLeft, rowY, listRight, rowY + PIN_ROW_HEIGHT - 2, rowHover ? 0x33FFFFFF : 0x1EFFFFFF);

            String host = entry.getKey();
            if (this.font.width(host) > maxHostWidth) {
                host = this.font.plainSubstrByWidth(host, Math.max(20, maxHostWidth - 8)) + "...";
            }
            graphics.text(this.font, host, listLeft + 5, rowY + 3, 0xFFFFFFFF);
            String shownPin = this.revealKey ? entry.getValue() : "••••••••••••••••";
            graphics.text(this.font, shownPin, listLeft + 5, rowY + 12, 0xFFFFD166);

            int copyX = this.panelRight - 100;
            int unpinX = this.panelRight - 56;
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
            graphics.fill(this.panelRight - 10, listTop, this.panelRight - 7, listBottom, 0x44000000);
            graphics.fill(this.panelRight - 10, thumbY, this.panelRight - 7, thumbY + thumbH, 0xFFAAAAAA);
        }
    }

    private void renderSettingsTab(GuiGraphicsExtractor graphics) {
        int textX = this.panelLeft + 10;
        int rowY = this.panelTop + 8;
        int rowStep = 26;
        int maxTextWidth = (this.panelRight - 66) - textX;
        int maxUpdateTextWidth = (this.panelRight - 114) - textX;

        drawSettingRow(graphics, textX, rowY, maxTextWidth,
                "Strict Server Pinning", "Require pre-pinned servers (no TOFU)");
        drawSettingRow(graphics, textX, rowY + rowStep, maxTextWidth,
                "Multiplayer Button", "Show CobbleAuth button in Multiplayer");
        drawSettingRow(graphics, textX, rowY + rowStep * 2, maxUpdateTextWidth,
                "Client Update Checker", "Check GitHub/Modrinth on launch");
        drawSettingRow(graphics, textX, rowY + rowStep * 3, maxTextWidth,
                "Lock Key on Disconnect", "Clear unlocked key on disconnect");

        String configPath = "config/" + ClientConfig.FILE_NAME;
        int pathX = this.panelLeft + 116;
        if (pathX + this.font.width(configPath) <= this.panelRight - 8) {
            int resetY = Math.min(this.panelBottom - 22, rowY + rowStep * 4 + 4);
            graphics.text(this.font, configPath, pathX, resetY + 4, 0xFF888888);
        }
    }

    private void drawSettingRow(
            GuiGraphicsExtractor graphics, int x, int y, int maxWidth, String title, String subtitle) {
        graphics.text(this.font, trimToWidth(title, maxWidth), x, y + 1, 0xFFFFFFFF);
        graphics.text(this.font, trimToWidth(subtitle, maxWidth), x, y + 11, 0xFF999999);
    }

    private String trimToWidth(String text, int maxWidth) {
        if (this.font.width(text) <= maxWidth) {
            return text;
        }
        return this.font.plainSubstrByWidth(text, Math.max(16, maxWidth - 8)) + "...";
    }
}
