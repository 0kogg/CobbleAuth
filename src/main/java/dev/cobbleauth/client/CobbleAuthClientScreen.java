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
            Component title,
            Component subtitle,
            Component valueText,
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
        super(Component.translatable("cobbleauth.gui.client.title"));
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

        Button deviceTab = Button.builder(
                        Component.translatable("cobbleauth.gui.tab.device"), b -> switchTab(Tab.DEVICE))
                .bounds(this.panelLeft, tabY, tabWidth, 18)
                .build();
        deviceTab.active = this.activeTab != Tab.DEVICE;
        this.addRenderableWidget(deviceTab);

        Button pinsTab = Button.builder(
                        Component.translatable("cobbleauth.gui.tab.pins", this.pinEntries.size()),
                        b -> switchTab(Tab.PINS))
                .bounds(this.panelLeft + tabWidth + tabGap, tabY, tabWidth, 18)
                .build();
        pinsTab.active = this.activeTab != Tab.PINS;
        this.addRenderableWidget(pinsTab);

        Button settingsTab = Button.builder(
                        Component.translatable("cobbleauth.gui.tab.settings"), b -> switchTab(Tab.SETTINGS))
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
        this.addRenderableWidget(Button.builder(Component.translatable("cobbleauth.gui.done"), b -> onClose())
                .bounds(centerX - 56, doneY, 112, 18)
                .build());
    }

    private void initDeviceTab() {
        int left = this.panelLeft + 10;
        int right = this.panelRight - 10;

        this.addRenderableWidget(Button.builder(Component.translatable("cobbleauth.gui.device.detect"), b -> {
            OsKeyring.Detection det = ClientKeystore.refreshKeyringDetection();
            setStatus(Component.translatable(
                            "cobbleauth.gui.device.keyring_detected",
                            det.kind().displayName(),
                            det.detail()),
                    det.available() ? 0xFF55FF55 : 0xFFFFD166);
            rebuildScreen();
        }).bounds(right - 54, this.panelTop + 26, 54, 16).build());

        int actionY = this.panelTop + 56;
        int btnGap = 5;
        int totalW = right - left;
        int btnW = (totalW - btnGap * 2) / 3;
        this.addRenderableWidget(Button.builder(
                        Component.translatable("cobbleauth.gui.device.copy_id"), b -> copyFingerprint())
                .bounds(left, actionY, btnW, 18)
                .build());
        this.addRenderableWidget(Button.builder(
                        Component.translatable("cobbleauth.gui.device.copy_pub"), b -> copyPublicKey())
                .bounds(left + btnW + btnGap, actionY, btnW, 18)
                .build());
        this.addRenderableWidget(Button.builder(
                        Component.translatable("cobbleauth.gui.device.transfer_rotate"),
                        b -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthBundleScreen(this)))
                .bounds(left + (btnW + btnGap) * 2, actionY, totalW - (btnW + btnGap) * 2, 18)
                .build());

        int securityY = actionY + 24;
        if (ClientKeystore.isLocked()) {
            this.addRenderableWidget(Button.builder(
                            Component.translatable("cobbleauth.gui.device.unlock"),
                            b -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthPassphraseScreen(
                                    this, () -> ScreenCompat.setScreen(this.minecraft, this))))
                    .bounds(left, securityY, 128, 18)
                    .build());
        } else if (ClientKeystore.isEncryptedOnDisk() && !ClientKeystore.isOsKeyringBacked()) {
            this.addRenderableWidget(Button.builder(
                            Component.translatable("cobbleauth.gui.device.lock_now"), b -> handleLockNow())
                    .bounds(left, securityY, 76, 18)
                    .build());
            this.addRenderableWidget(Button.builder(
                            Component.translatable("cobbleauth.gui.device.change_passphrase"),
                            b -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthPassphraseManageScreen(this)))
                    .bounds(left + 82, securityY, 138, 18)
                    .build());
        } else {
            this.addRenderableWidget(Button.builder(
                            Component.translatable("cobbleauth.gui.device.passphrase_lock"),
                            b -> ScreenCompat.setScreen(this.minecraft, new CobbleAuthPassphraseManageScreen(this)))
                    .bounds(left, securityY, 124, 18)
                    .build());
            this.addRenderableWidget(Button.builder(
                            Component.translatable(
                                    "cobbleauth.gui.device.mode_btn",
                                    ClientConfig.values().keystoreMode().configValue()),
                            b -> cycleKeystoreMode())
                    .bounds(left + 130, securityY, Math.max(96, right - (left + 130)), 18)
                    .build());
        }

        if (ClientConfig.values().keystoreMode() == ClientConfig.KeystoreMode.MANUAL) {
            int manualY = securityY + 24;
            int applyW = 74;
            this.manualPathBox = new EditBox(
                    this.font, left, manualY, (right - left) - applyW - 6, 18,
                    Component.translatable("cobbleauth.gui.device.manual_path"));
            this.manualPathBox.setMaxLength(512);
            this.manualPathBox.setHint(Component.translatable("cobbleauth.gui.device.manual_path_hint"));
            this.manualPathBox.setValue(ClientConfig.values().manualKeystorePath());
            this.addRenderableWidget(this.manualPathBox);

            this.addRenderableWidget(Button.builder(
                            Component.translatable("cobbleauth.gui.device.apply_path"), b -> handleApplyManualPath())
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
                Component.translatable("cobbleauth.gui.pins.input"));
        this.inviteBox.setMaxLength(512);
        this.inviteBox.setHint(Component.translatable("cobbleauth.gui.pins.input_hint"));
        this.addRenderableWidget(this.inviteBox);

        this.addRenderableWidget(Button.builder(
                        Component.translatable("cobbleauth.gui.pins.save"), b -> handleSavePin())
                .bounds(this.panelRight - saveW - 8, this.panelTop + 8, saveW, 18)
                .build());
    }

    private void initSettingsTab() {
        int topBtnY = this.panelTop + 7;
        this.addRenderableWidget(Button.builder(
                        Component.translatable("cobbleauth.gui.settings.check_updates"),
                        b -> handleManualUpdateCheck())
                .bounds(this.panelLeft + 8, topBtnY, 96, 16)
                .build());
        this.addRenderableWidget(Button.builder(
                        Component.translatable("cobbleauth.gui.settings.reset_defaults"),
                        b -> handleResetDefaults())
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

    private static Component toggleLabel(boolean enabled) {
        return Component.translatable(enabled ? "cobbleauth.gui.toggle.on" : "cobbleauth.gui.toggle.off");
    }

    private List<SettingItem> buildSettingItems() {
        ClientConfig.Values cfg = ClientConfig.values();
        return List.of(
                new SettingItem(
                        Component.translatable("cobbleauth.gui.setting.vault_scope"),
                        Component.translatable("cobbleauth.gui.setting.vault_scope.desc"),
                        Component.translatable("cobbleauth.gui.vault_scope." + cfg.vaultScope().configValue()),
                        0xFF7AD7F0),
                new SettingItem(
                        Component.translatable("cobbleauth.gui.setting.keystore_mode"),
                        Component.translatable("cobbleauth.gui.setting.keystore_mode.desc"),
                        Component.translatable("cobbleauth.gui.keystore_mode." + cfg.keystoreMode().configValue()),
                        0xFF7AD7F0),
                new SettingItem(
                        Component.translatable("cobbleauth.gui.setting.strict_pinning"),
                        Component.translatable("cobbleauth.gui.setting.strict_pinning.desc"),
                        toggleLabel(cfg.strictPinning()),
                        cfg.strictPinning() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        Component.translatable("cobbleauth.gui.setting.require_encryption"),
                        Component.translatable("cobbleauth.gui.setting.require_encryption.desc"),
                        toggleLabel(cfg.requireTransportEncryption()),
                        cfg.requireTransportEncryption() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        Component.translatable("cobbleauth.gui.setting.auto_invite_pins"),
                        Component.translatable("cobbleauth.gui.setting.auto_invite_pins.desc"),
                        toggleLabel(cfg.autoAcceptInvitePins()),
                        cfg.autoAcceptInvitePins() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        Component.translatable("cobbleauth.gui.setting.lock_disconnect"),
                        Component.translatable("cobbleauth.gui.setting.lock_disconnect.desc"),
                        toggleLabel(cfg.lockKeystoreOnDisconnect()),
                        cfg.lockKeystoreOnDisconnect() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        Component.translatable("cobbleauth.gui.setting.send_version"),
                        Component.translatable("cobbleauth.gui.setting.send_version.desc"),
                        toggleLabel(cfg.sendClientVersion()),
                        cfg.sendClientVersion() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        Component.translatable("cobbleauth.gui.setting.multiplayer_button"),
                        Component.translatable("cobbleauth.gui.setting.multiplayer_button.desc"),
                        toggleLabel(cfg.showMultiplayerButton()),
                        cfg.showMultiplayerButton() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        Component.translatable("cobbleauth.gui.setting.update_checker"),
                        Component.translatable("cobbleauth.gui.setting.update_checker.desc"),
                        toggleLabel(cfg.updateChecker()),
                        cfg.updateChecker() ? 0xFF55FF55 : 0xFFFF7777),
                new SettingItem(
                        Component.translatable("cobbleauth.gui.setting.show_update_badge"),
                        Component.translatable("cobbleauth.gui.setting.show_update_badge.desc"),
                        toggleLabel(cfg.showUpdateBadge()),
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
        setStatus(Component.translatable("cobbleauth.gui.status.copied_id"), 0xFF55FF55);
    }

    private void copyPublicKey() {
        String pub = ClientKeystore.publicKey();
        if (pub == null || pub.isEmpty()) {
            setStatus(Component.translatable("cobbleauth.gui.status.no_pub"), 0xFFFF5555);
            return;
        }
        if (this.minecraft != null) {
            this.minecraft.keyboardHandler.setClipboard(pub);
        }
        setStatus(Component.translatable("cobbleauth.gui.status.copied_pub"), 0xFF55FF55);
    }

    private void handleLockNow() {
        if (ClientKeystore.lock()) {
            setStatus(Component.translatable("cobbleauth.gui.status.locked"), 0xFFFFD166);
            rebuildScreen();
        }
    }

    private void handleSavePin() {
        String raw = this.inviteBox == null ? "" : this.inviteBox.getValue();
        Optional<InvitePin.ParsedInvite> parsed = InvitePin.parse(raw);
        if (parsed.isEmpty()) {
            setStatus(Component.translatable("cobbleauth.gui.status.invalid_invite"), 0xFFFF5555);
            return;
        }
        InvitePin.ParsedInvite invite = parsed.get();
        ClientKeystore.PrePinResult result = ClientKeystore.prePin(invite.normalizedPinKey(), invite.fingerprint());
        switch (result) {
            case PINNED -> {
                if (this.inviteBox != null) {
                    this.inviteBox.setValue("");
                }
                setStatus(Component.translatable("cobbleauth.gui.status.pinned", invite.normalizedPinKey()),
                        0xFF55FF55);
                rebuildScreen();
            }
            case ALREADY_MATCHES -> setStatus(
                    Component.translatable("cobbleauth.gui.status.already_pinned", invite.normalizedPinKey()),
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
                setStatus(Component.translatable(
                                "cobbleauth.gui.status.saved_reloaded", ClientKeystore.activeStorageLabel()),
                        0xFF55FF55);
            } else {
                setStatus(Component.translatable("cobbleauth.gui.status.saved_prefs"), 0xFF55FF55);
            }
            rebuildScreen();
        } catch (Exception e) {
            setStatus(Component.translatable("cobbleauth.gui.error.failed", e.getMessage()), 0xFFFF5555);
        }
    }

    private void handleResetDefaults() {
        try {
            ClientConfig.resetDefaults();
            ClientKeystore.reloadFromConfig();
            setStatus(Component.translatable("cobbleauth.gui.status.reset_defaults"), 0xFFFFD166);
            rebuildScreen();
        } catch (IOException e) {
            setStatus(Component.translatable("cobbleauth.gui.status.reset_failed", e.getMessage()), 0xFFFF5555);
        }
    }

    private void handleManualUpdateCheck() {
        setStatus(Component.translatable("cobbleauth.gui.status.checking_updates"), 0xFFAAAAAA);
        CobbleAuth.updateChecker().checkAsync().thenAccept(info -> {
            if (this.minecraft != null) {
                this.minecraft.execute(() -> {
                    switch (info.state()) {
                        case UP_TO_DATE -> setStatus(
                                Component.translatable("cobbleauth.gui.status.up_to_date", info.currentVersion()),
                                0xFF55FF55);
                        case UPDATE_AVAILABLE -> setStatus(
                                Component.translatable(
                                        "cobbleauth.gui.status.update_available",
                                        info.latestVersion(),
                                        info.currentVersion()),
                                0xFFFFD166);
                        case FAILED -> setStatus(
                                Component.translatable("cobbleauth.gui.status.update_failed", info.detail()),
                                0xFFFF7777);
                        default -> setStatus(
                                Component.translatable("cobbleauth.gui.status.update_complete"), 0xFFAAAAAA);
                    }
                });
            }
        });
    }

    private void setStatus(Component message, int color) {
        this.statusText = message;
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
                setStatus(Component.translatable("cobbleauth.gui.pins.copied", entry.getKey()), 0xFF55FF55);
                return true;
            }
            if (mouseX >= unpinX && mouseX <= unpinX + 42) {
                ClientKeystore.removePin(entry.getKey());
                setStatus(Component.translatable("cobbleauth.gui.pins.unpinned", entry.getKey()), 0xFFFFD166);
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
            case 0 -> updateConfig(cfg.withVaultScope(cfg.vaultScope().next()), true);
            case 1 -> updateConfig(cfg.withKeystoreMode(cfg.keystoreMode().next()), true);
            case 2 -> updateConfig(cfg.withStrictPinning(!cfg.strictPinning()), false);
            case 3 -> updateConfig(cfg.withRequireTransportEncryption(!cfg.requireTransportEncryption()), false);
            case 4 -> updateConfig(cfg.withAutoAcceptInvitePins(!cfg.autoAcceptInvitePins()), false);
            case 5 -> updateConfig(cfg.withLockKeystoreOnDisconnect(!cfg.lockKeystoreOnDisconnect()), false);
            case 6 -> updateConfig(cfg.withSendClientVersion(!cfg.sendClientVersion()), false);
            case 7 -> updateConfig(cfg.withShowMultiplayerButton(!cfg.showMultiplayerButton()), false);
            case 8 -> updateConfig(cfg.withUpdateChecker(!cfg.updateChecker()), false);
            case 9 -> updateConfig(cfg.withShowUpdateBadge(!cfg.showUpdateBadge()), false);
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
                    Component.translatable(
                            "cobbleauth.gui.status.update_available",
                            updateInfo.latestVersion(),
                            updateInfo.currentVersion()),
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
                ? Component.translatable("cobbleauth.gui.device.status_locked").getString()
                : Component.translatable("cobbleauth.gui.device.status_ready", ClientKeystore.activeStorageLabel())
                        .getString();
        int stateColor = ClientKeystore.isLocked() ? 0xFFFFD166 : 0xFF55FF55;
        int maxTopWidth = this.panelWidth - 20;
        graphics.text(this.font, trimToWidth(statusLabel, maxTopWidth), textX, this.panelTop + 10, stateColor);

        OsKeyring.Detection det = ClientKeystore.osKeyringDetection();
        String keyringLine = det.available()
                ? Component.translatable(
                                "cobbleauth.gui.device.keyring_detected",
                                det.kind().displayName(),
                                det.detail())
                        .getString()
                : Component.translatable("cobbleauth.gui.device.keyring_unavailable", det.detail()).getString();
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
                    Component.translatable("cobbleauth.gui.pins.empty"),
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
            graphics.centeredText(this.font, Component.translatable("cobbleauth.gui.pins.copy"), copyX + 20, btnY + 4, 0xFFFFFFFF);

            graphics.fill(unpinX, btnY, unpinX + 42, btnY + 16, unpinHover ? 0xFF8B2E2E : 0xFF5A2323);
            graphics.outline(unpinX, btnY, 42, 16, 0xFFB04A4A);
            graphics.centeredText(this.font, Component.translatable("cobbleauth.gui.pins.unpin"), unpinX + 21, btnY + 4, 0xFFFFDDDD);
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

            String pillLabel = item.valueText().getString();
            int pillWidth = Math.max(44, this.font.width(pillLabel) + 12);
            int pillX = listRight - pillWidth - 4;
            int pillY = rowY + 4;
            graphics.fill(pillX, pillY, pillX + pillWidth, pillY + 16, 0xFF282E3A);
            graphics.outline(pillX, pillY, pillWidth, 16, 0xFF5C667A);
            graphics.centeredText(this.font, pillLabel, pillX + pillWidth / 2, pillY + 4, item.valueColor());

            int maxTextWidth = (pillX - 6) - (listLeft + 5);
            graphics.text(this.font, trimToWidth(item.title().getString(), maxTextWidth), listLeft + 5, rowY + 3, 0xFFFFFFFF);
            graphics.text(this.font, trimToWidth(item.subtitle().getString(), maxTextWidth), listLeft + 5, rowY + 13, 0xFF999999);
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
