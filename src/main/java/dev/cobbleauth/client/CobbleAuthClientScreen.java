package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientConfig;
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.InvitePin;
import dev.cobbleauth.common.OsKeyring;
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

/**
 * Built-in fallback client GUI used when Cloth Config is absent, and for direct key actions.
 * Never renders device keys or fingerprints on screen.
 */
public class CobbleAuthClientScreen extends Screen {
    public enum Tab {
        DEVICE,
        PINS,
        SETTINGS
    }

    private record SettingItem(
            String title,
            String subtitle,
            String valueText,
            int valueColor) {
    }

    private static final int PIN_ROW_HEIGHT = 22;
    private static final int SETTING_ROW_HEIGHT = 26;

    private final Screen parent;
    private Tab activeTab;

    private int panelWidth;
    private int panelLeft;
    private int panelRight;
    private int panelTop;
    private int panelBottom;
    private int headerTop;

    private EditBox inviteBox;
    private EditBox manualPathBox;

    private List<Map.Entry<String, String>> pinEntries = List.of();
    private double pinScrollOffset = 0.0;
    private double settingsScrollOffset = 0.0;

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
        this.panelWidth = Math.max(280, Math.min(372, this.width - 24));
        int centerX = this.width / 2;
        this.panelLeft = centerX - this.panelWidth / 2;
        this.panelRight = this.panelLeft + this.panelWidth;

        boolean hasUpdate = ClientConfig.values().showUpdateBadge()
                && CobbleAuth.updateChecker().latestInfo().state() == UpdateChecker.State.UPDATE_AVAILABLE;
        int headerHeight = hasUpdate ? 56 : 44;
        int desiredPanelHeight = switch (this.activeTab) {
            case DEVICE -> ClientConfig.values().keystoreMode() == ClientConfig.KeystoreMode.MANUAL ? 142 : 114;
            case PINS, SETTINGS -> Math.min(168, Math.max(114, this.height - 118));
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
        this.manualPathBox = null;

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
        int left = this.panelLeft + 10;
        int right = this.panelRight - 10;

        this.addRenderableWidget(Button.builder(Component.literal("Detect"), b -> {
            OsKeyring.Detection det = ClientKeystore.refreshKeyringDetection();
            setStatus("OS Keyring: " + det.kind().displayName() + " (" + det.detail() + ")",
                    det.available() ? 0xFF55FF55 : 0xFFFFD166);
            rebuildScreen();
        }).bounds(right - 54, this.panelTop + 26, 54, 16).build());

        int actionY = this.panelTop + 56;
        int btnGap = 5;
        int totalW = right - left;
        int btnW = (totalW - btnGap * 2) / 3;
        this.addRenderableWidget(Button.builder(Component.literal("Copy Device ID"), b -> copyFingerprint())
                .bounds(left, actionY, btnW, 18)
                .build());
        this.addRenderableWidget(Button.builder(Component.literal("Copy Public Key"), b -> copyPublicKey())
                .bounds(left + btnW + btnGap, actionY, btnW, 18)
                .build());
        this.addRenderableWidget(Button.builder(
                        Component.literal("Transfer / Rotate"),
                        b -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthBundleScreen(this)))
                .bounds(left + (btnW + btnGap) * 2, actionY, totalW - (btnW + btnGap) * 2, 18)
                .build());

        int securityY = actionY + 24;
        if (ClientKeystore.isLocked()) {
            this.addRenderableWidget(Button.builder(
                            Component.literal("Unlock Keystore"),
                            b -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthPassphraseScreen(
                                    this, () -> ScreenCompat.setScreen(this.minecraft, this))))
                    .bounds(left, securityY, 128, 18)
                    .build());
        } else if (ClientKeystore.isEncryptedOnDisk() && !ClientKeystore.isOsKeyringBacked()) {
            this.addRenderableWidget(Button.builder(Component.literal("Lock Now"), b -> handleLockNow())
                    .bounds(left, securityY, 76, 18)
                    .build());
            this.addRenderableWidget(Button.builder(
                            Component.literal("Change Passphrase..."),
                            b -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthPassphraseManageScreen(this)))
                    .bounds(left + 82, securityY, 138, 18)
                    .build());
        } else {
            this.addRenderableWidget(Button.builder(
                            Component.literal("Passphrase Lock..."),
                            b -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthPassphraseManageScreen(this)))
                    .bounds(left, securityY, 124, 18)
                    .build());
            this.addRenderableWidget(Button.builder(
                            Component.literal("Mode: " + ClientConfig.values().keystoreMode().configValue()),
                            b -> cycleKeystoreMode())
                    .bounds(left + 130, securityY, Math.max(96, right - (left + 130)), 18)
                    .build());
        }

        if (ClientConfig.values().keystoreMode() == ClientConfig.KeystoreMode.MANUAL) {
            int manualY = securityY + 24;
            int applyW = 74;
            this.manualPathBox = new EditBox(
                    this.font, left, manualY, (right - left) - applyW - 6, 18,
                    Component.literal("Manual keystore path"));
            this.manualPathBox.setMaxLength(512);
            this.manualPathBox.setHint(Component.literal("Custom directory or .key path"));
            this.manualPathBox.setValue(ClientConfig.values().manualKeystorePath());
            this.addRenderableWidget(this.manualPathBox);

            this.addRenderableWidget(Button.builder(Component.literal("Apply Path"), b -> handleApplyManualPath())
                    .bounds(right - applyW, manualY, applyW, 18)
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
        int topBtnY = this.panelTop + 7;
        this.addRenderableWidget(Button.builder(Component.literal("Check Updates"), b -> handleManualUpdateCheck())
                .bounds(this.panelLeft + 8, topBtnY, 96, 16)
                .build());
        this.addRenderableWidget(Button.builder(Component.literal("Reset Defaults"), b -> handleResetDefaults())
                .bounds(this.panelRight - 104, topBtnY, 96, 16)
                .build());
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
        clampPinScroll();
        clampSettingsScroll();
    }

    private int pinsListTop() {
        return this.panelTop + 32;
    }

    private int pinsListBottom() {
        return this.panelBottom - 8;
    }

    private int maxPinScroll() {
        int contentHeight = this.pinEntries.size() * PIN_ROW_HEIGHT;
        int viewHeight = Math.max(1, pinsListBottom() - pinsListTop());
        return Math.max(0, contentHeight - viewHeight);
    }

    private void clampPinScroll() {
        this.pinScrollOffset = Math.max(0.0, Math.min(this.pinScrollOffset, maxPinScroll()));
    }

    private int settingsListTop() {
        return this.panelTop + 28;
    }

    private int settingsListBottom() {
        return this.panelBottom - 8;
    }

    private List<SettingItem> buildSettingItems() {
        ClientConfig.Values cfg = ClientConfig.values();
        return List.of(
                new SettingItem(
                        "Keystore Mode",
                        "Auto, OS Keyring, Passphrase, Game Folder (DoNotCopy), Manual",
                        cfg.keystoreMode().displayName(),
                        0xFF7AD7F0),
                new SettingItem(
                        "Strict Server Pinning",
                        "Require pre-pinned servers (disable first-join TOFU)",
                        cfg.strictPinning() ? "ON" : "OFF",
                        cfg.strictPinning() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        "Require Link Encryption",
                        "Abort login if server lacks X25519 + AES-GCM encryption",
                        cfg.requireTransportEncryption() ? "ON" : "OFF",
                        cfg.requireTransportEncryption() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        "Auto-Accept Invite Pins",
                        "Pre-pin cobbleauth://pin?... links automatically on join",
                        cfg.autoAcceptInvitePins() ? "ON" : "OFF",
                        cfg.autoAcceptInvitePins() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        "Lock Key on Disconnect",
                        "Clear passphrase-unlocked private key on disconnect",
                        cfg.lockKeystoreOnDisconnect() ? "ON" : "OFF",
                        cfg.lockKeystoreOnDisconnect() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        "Send Client Version",
                        "Include mod version in login proof (OFF sends 'hidden')",
                        cfg.sendClientVersion() ? "ON" : "OFF",
                        cfg.sendClientVersion() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        "Multiplayer Button",
                        "Show CobbleAuth button on the Multiplayer menu",
                        cfg.showMultiplayerButton() ? "ON" : "OFF",
                        cfg.showMultiplayerButton() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        "Client Update Checker",
                        "Check GitHub Releases asynchronously on launch",
                        cfg.updateChecker() ? "ON" : "OFF",
                        cfg.updateChecker() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        "Show Update Badge",
                        "Display available update notifications in this header",
                        cfg.showUpdateBadge() ? "ON" : "OFF",
                        cfg.showUpdateBadge() ? 0xFF55FF55 : 0xFFFF7777));
    }

    private int maxSettingsScroll() {
        int contentHeight = buildSettingItems().size() * SETTING_ROW_HEIGHT;
        int viewHeight = Math.max(1, settingsListBottom() - settingsListTop());
        return Math.max(0, contentHeight - viewHeight);
    }

    private void clampSettingsScroll() {
        this.settingsScrollOffset = Math.max(0.0, Math.min(this.settingsScrollOffset, maxSettingsScroll()));
    }

    private void cycleKeystoreMode() {
        ClientConfig.Values next = ClientConfig.values()
                .withKeystoreMode(ClientConfig.values().keystoreMode().next());
        updateConfig(next, true);
    }

    private void handleApplyManualPath() {
        String raw = this.manualPathBox == null ? "" : this.manualPathBox.getValue().trim();
        ClientConfig.Values next = ClientConfig.values()
                .withKeystoreMode(ClientConfig.KeystoreMode.MANUAL)
                .withManualKeystorePath(raw);
        updateConfig(next, true);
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
            setStatus("Invalid invite. Use host#cobbleauth=<32hex> or cobbleauth://pin?host=...&fp=...",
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

    private void updateConfig(ClientConfig.Values updated, boolean reloadKeystore) {
        try {
            ClientConfig.save(updated);
            if (reloadKeystore) {
                ClientKeystore.reloadFromConfig();
                if (ClientKeystore.needsUserPassphraseSetup()) {
                    ScreenCompat.setScreen(this.minecraft, new CobbleAuthPassphraseManageScreen(this));
                    return;
                }
                setStatus("Saved and reloaded keystore (" + ClientKeystore.activeStorageLabel() + ").", 0xFF55FF55);
            } else {
                setStatus("Saved client preferences.", 0xFF55FF55);
            }
            rebuildScreen();
        } catch (Exception e) {
            setStatus("Failed: " + e.getMessage(), 0xFFFF5555);
        }
    }

    private void handleResetDefaults() {
        try {
            ClientConfig.resetDefaults();
            ClientKeystore.reloadFromConfig();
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
        if (this.activeTab == Tab.PINS && maxPinScroll() > 0
                && mouseX >= this.panelLeft && mouseX <= this.panelRight
                && mouseY >= pinsListTop() && mouseY <= pinsListBottom()) {
            this.pinScrollOffset -= scrollY * 14.0;
            clampPinScroll();
            return true;
        }
        if (this.activeTab == Tab.SETTINGS && maxSettingsScroll() > 0
                && mouseX >= this.panelLeft && mouseX <= this.panelRight
                && mouseY >= settingsListTop() && mouseY <= settingsListBottom()) {
            this.settingsScrollOffset -= scrollY * 16.0;
            clampSettingsScroll();
            return true;
        }
        return super.mouseScrolled(mouseX, mouseY, scrollX, scrollY);
    }

    @Override
    public boolean mouseClicked(MouseButtonEvent event, boolean doubleClick) {
        if (event.button() == 0) {
            double mouseX = event.x();
            double mouseY = event.y();
            if (this.activeTab == Tab.PINS && handlePinClick(mouseX, mouseY)) {
                return true;
            }
            if (this.activeTab == Tab.SETTINGS && handleSettingClick(mouseX, mouseY)) {
                return true;
            }
        }
        return super.mouseClicked(event, doubleClick);
    }

    private boolean handlePinClick(double mouseX, double mouseY) {
        int listTop = pinsListTop();
        int listBottom = pinsListBottom();
        if (mouseX < this.panelLeft + 8 || mouseX > this.panelRight - 14
                || mouseY < listTop || mouseY > listBottom) {
            return false;
        }
        int index = (int) Math.floor((mouseY - listTop + this.pinScrollOffset) / PIN_ROW_HEIGHT);
        if (index < 0 || index >= this.pinEntries.size()) {
            return false;
        }
        int rowY = (int) Math.round(listTop + index * PIN_ROW_HEIGHT - this.pinScrollOffset);
        int copyX = this.panelRight - 100;
        int unpinX = this.panelRight - 56;
        int btnY = rowY + 2;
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
        return false;
    }

    private boolean handleSettingClick(double mouseX, double mouseY) {
        int listTop = settingsListTop();
        int listBottom = settingsListBottom();
        if (mouseX < this.panelLeft + 8 || mouseX > this.panelRight - 14
                || mouseY < listTop || mouseY > listBottom) {
            return false;
        }
        int index = (int) Math.floor((mouseY - listTop + this.settingsScrollOffset) / SETTING_ROW_HEIGHT);
        List<SettingItem> items = buildSettingItems();
        if (index < 0 || index >= items.size()) {
            return false;
        }
        ClientConfig.Values cfg = ClientConfig.values();
        switch (index) {
            case 0 -> updateConfig(cfg.withKeystoreMode(cfg.keystoreMode().next()), true);
            case 1 -> updateConfig(cfg.withStrictPinning(!cfg.strictPinning()), false);
            case 2 -> updateConfig(cfg.withRequireTransportEncryption(!cfg.requireTransportEncryption()), false);
            case 3 -> updateConfig(cfg.withAutoAcceptInvitePins(!cfg.autoAcceptInvitePins()), false);
            case 4 -> updateConfig(cfg.withLockKeystoreOnDisconnect(!cfg.lockKeystoreOnDisconnect()), false);
            case 5 -> updateConfig(cfg.withSendClientVersion(!cfg.sendClientVersion()), false);
            case 6 -> updateConfig(cfg.withShowMultiplayerButton(!cfg.showMultiplayerButton()), false);
            case 7 -> updateConfig(cfg.withUpdateChecker(!cfg.updateChecker()), false);
            case 8 -> updateConfig(cfg.withShowUpdateBadge(!cfg.showUpdateBadge()), false);
            default -> {
                return false;
            }
        }
        return true;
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
        if (ClientConfig.values().showUpdateBadge()
                && updateInfo.state() == UpdateChecker.State.UPDATE_AVAILABLE) {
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
            case SETTINGS -> renderSettingsTab(graphics, mouseX, mouseY);
        }

        if (!this.statusText.getString().isEmpty()) {
            graphics.centeredText(this.font, this.statusText, centerX, this.panelBottom + 3, this.statusColor);
        }
    }

    private void renderDeviceTab(GuiGraphicsExtractor graphics) {
        int textX = this.panelLeft + 10;
        String statusLabel = ClientKeystore.isLocked()
                ? "Locked (unlock required to sign in)"
                : "Ready  |  Storage: " + ClientKeystore.activeStorageLabel();
        int stateColor = ClientKeystore.isLocked() ? 0xFFFFD166 : 0xFF55FF55;
        int maxTopWidth = this.panelWidth - 20;
        graphics.text(this.font, trimToWidth("Status: " + statusLabel, maxTopWidth), textX, this.panelTop + 10, stateColor);

        OsKeyring.Detection det = ClientKeystore.osKeyringDetection();
        String keyringLine = det.available()
                ? "OS Keyring: " + det.kind().displayName() + " (" + det.detail() + ")"
                : "OS Keyring: Not available (" + det.detail() + ")";
        int keyringMaxWidth = (this.panelRight - 68) - textX;
        graphics.text(this.font, trimToWidth(keyringLine, keyringMaxWidth),
                textX, this.panelTop + 29, det.available() ? 0xFFAAAAAA : 0xFFFFAA55);

        graphics.fill(this.panelLeft + 10, this.panelTop + 48, this.panelRight - 10, this.panelTop + 49, 0xFF3A3A3A);
    }

    private void renderPinsTab(GuiGraphicsExtractor graphics, int mouseX, int mouseY) {
        int listTop = pinsListTop();
        int listBottom = pinsListBottom();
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

            String host = trimToWidth(entry.getKey(), maxHostWidth);
            graphics.text(this.font, host, listLeft + 5, rowY + 6, 0xFFFFFFFF);

            int copyX = this.panelRight - 100;
            int unpinX = this.panelRight - 56;
            int btnY = rowY + 2;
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

        drawScrollbar(graphics, listTop, listBottom, this.pinEntries.size() * PIN_ROW_HEIGHT,
                this.pinScrollOffset, maxPinScroll());
    }

    private void renderSettingsTab(GuiGraphicsExtractor graphics, int mouseX, int mouseY) {
        int listTop = settingsListTop();
        int listBottom = settingsListBottom();
        int listLeft = this.panelLeft + 8;
        int listRight = this.panelRight - 14;

        List<SettingItem> items = buildSettingItems();
        graphics.enableScissor(listLeft, listTop, this.panelRight - 6, listBottom);
        for (int i = 0; i < items.size(); i++) {
            int rowY = (int) Math.round(listTop + i * SETTING_ROW_HEIGHT - this.settingsScrollOffset);
            if (rowY + SETTING_ROW_HEIGHT < listTop || rowY > listBottom) {
                continue;
            }
            SettingItem item = items.get(i);
            boolean rowHover = mouseX >= listLeft && mouseX <= listRight
                    && mouseY >= rowY && mouseY < rowY + SETTING_ROW_HEIGHT - 2;
            graphics.fill(listLeft, rowY, listRight, rowY + SETTING_ROW_HEIGHT - 2,
                    rowHover ? 0x33FFFFFF : 0x1EFFFFFF);

            int pillWidth = Math.max(44, this.font.width(item.valueText()) + 12);
            int pillX = listRight - pillWidth - 4;
            int pillY = rowY + 4;
            graphics.fill(pillX, pillY, pillX + pillWidth, pillY + 16, 0xFF282E3A);
            graphics.outline(pillX, pillY, pillWidth, 16, 0xFF5C667A);
            graphics.centeredText(this.font, item.valueText(), pillX + pillWidth / 2, pillY + 4, item.valueColor());

            int maxTextWidth = (pillX - 6) - (listLeft + 5);
            graphics.text(this.font, trimToWidth(item.title(), maxTextWidth), listLeft + 5, rowY + 3, 0xFFFFFFFF);
            graphics.text(this.font, trimToWidth(item.subtitle(), maxTextWidth), listLeft + 5, rowY + 13, 0xFF999999);
        }
        graphics.disableScissor();

        drawScrollbar(graphics, listTop, listBottom, items.size() * SETTING_ROW_HEIGHT,
                this.settingsScrollOffset, maxSettingsScroll());
    }

    private void drawScrollbar(
            GuiGraphicsExtractor graphics, int top, int bottom, int contentHeight, double offset, int maxScroll) {
        if (maxScroll <= 0 || contentHeight <= 0) {
            return;
        }
        int trackH = bottom - top;
        int thumbH = Math.max(16, (int) ((double) trackH * trackH / contentHeight));
        int thumbY = top + (int) ((trackH - thumbH) * (offset / maxScroll));
        graphics.fill(this.panelRight - 10, top, this.panelRight - 7, bottom, 0x44000000);
        graphics.fill(this.panelRight - 10, thumbY, this.panelRight - 7, thumbY + thumbH, 0xFFAAAAAA);
    }

    private String trimToWidth(String text, int maxWidth) {
        if (maxWidth <= 0) {
            return "";
        }
        if (this.font.width(text) <= maxWidth) {
            return text;
        }
        return this.font.plainSubstrByWidth(text, Math.max(12, maxWidth - 8)) + "...";
    }
}
