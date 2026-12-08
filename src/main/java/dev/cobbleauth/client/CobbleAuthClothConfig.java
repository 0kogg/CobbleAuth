package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientConfig;
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.InvitePin;
import dev.cobbleauth.common.OsKeyring;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import me.shedaniel.clothconfig2.api.ConfigBuilder;
import me.shedaniel.clothconfig2.api.ConfigCategory;
import me.shedaniel.clothconfig2.api.ConfigEntryBuilder;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

/**
 * Cloth Config client screen builder. Loaded only when Cloth Config is present on the classpath;
 * callers must route through {@link CobbleAuthConfigScreens#create(Screen)}.
 */
public final class CobbleAuthClothConfig {
    private CobbleAuthClothConfig() {
    }

    public static Screen create(Screen parent) {
        ClientConfig.Values current = ClientConfig.values();
        ClientConfig.Values defaults = ClientConfig.Values.defaults();

        final ClientConfig.VaultScope[] vaultScope = {current.vaultScope()};
        final ClientConfig.KeystoreMode[] keystoreMode = {current.keystoreMode()};
        final String[] manualKeystorePath = {current.manualKeystorePath()};
        final boolean[] editPassphraseOnSave = {false};
        final boolean[] strictPinning = {current.strictPinning()};
        final boolean[] requireTransportEncryption = {current.requireTransportEncryption()};
        final boolean[] autoAcceptInvitePins = {current.autoAcceptInvitePins()};
        final boolean[] lockOnDisconnect = {current.lockKeystoreOnDisconnect()};
        final boolean[] sendClientVersion = {current.sendClientVersion()};
        final boolean[] showMultiplayerButton = {current.showMultiplayerButton()};
        final boolean[] updateChecker = {current.updateChecker()};
        final boolean[] showUpdateBadge = {current.showUpdateBadge()};

        List<String> currentPins = new ArrayList<>();
        for (Map.Entry<String, String> entry : ClientKeystore.listPins().entrySet()) {
            currentPins.add(entry.getKey() + "=" + entry.getValue());
        }
        final List<String> editedPins = new ArrayList<>(currentPins);

        ConfigBuilder builder = ConfigBuilder.create()
                .setParentScreen(parent)
                .setTitle(Component.translatable("cobbleauth.gui.config.title", CobbleAuth.VERSION));

        ConfigEntryBuilder entries = builder.entryBuilder();

        ConfigCategory generalCat = builder.getOrCreateCategory(
                Component.translatable("cobbleauth.gui.config.category.general"));
        OsKeyring.Detection detected = ClientKeystore.refreshKeyringDetection();
        Component keyState = Component.translatable(
                ClientKeystore.isLocked() ? "cobbleauth.gui.state.locked" : "cobbleauth.gui.state.ready");
        Component keyringLabel = detected.available()
                ? Component.literal(detected.kind().displayName())
                : Component.translatable("cobbleauth.gui.keyring.none");
        generalCat.addEntry(entries.startTextDescription(
                        Component.translatable("cobbleauth.gui.config.status_summary",
                                keyState, ClientKeystore.activeStorageLabel(), keyringLabel))
                .build());

        generalCat.addEntry(entries.startEnumSelector(
                        Component.translatable("cobbleauth.gui.setting.vault_scope"),
                        ClientConfig.VaultScope.class,
                        vaultScope[0])
                .setDefaultValue(defaults.vaultScope())
                .setEnumNameProvider(scope -> Component.translatable(
                        "cobbleauth.gui.vault_scope." + ((ClientConfig.VaultScope) scope).configValue()))
                .setTooltip(
                        Component.translatable("cobbleauth.gui.setting.vault_scope.tip_shared"),
                        Component.translatable("cobbleauth.gui.setting.vault_scope.tip_instance"))
                .setSaveConsumer(v -> vaultScope[0] = v)
                .build());

        generalCat.addEntry(entries.startEnumSelector(
                        Component.translatable("cobbleauth.gui.setting.keystore_mode"),
                        ClientConfig.KeystoreMode.class,
                        keystoreMode[0])
                .setDefaultValue(defaults.keystoreMode())
                .setEnumNameProvider(mode -> Component.translatable(
                        "cobbleauth.gui.keystore_mode." + ((ClientConfig.KeystoreMode) mode).configValue()))
                .setTooltip(
                        Component.translatable("cobbleauth.gui.keystore_mode.tip.auto"),
                        Component.translatable("cobbleauth.gui.keystore_mode.tip.os_keyring"),
                        Component.translatable("cobbleauth.gui.keystore_mode.tip.passphrase"),
                        Component.translatable("cobbleauth.gui.keystore_mode.tip.game_folder"),
                        Component.translatable("cobbleauth.gui.keystore_mode.tip.manual"))
                .setSaveConsumer(v -> keystoreMode[0] = v)
                .build());

        generalCat.addEntry(entries.startBooleanToggle(
                        Component.translatable("cobbleauth.gui.setting.edit_passphrase"),
                        editPassphraseOnSave[0])
                .setDefaultValue(false)
                .setTooltip(Component.translatable("cobbleauth.gui.setting.edit_passphrase.tip"))
                .setSaveConsumer(v -> editPassphraseOnSave[0] = v)
                .build());

        generalCat.addEntry(entries.startStrField(
                        Component.translatable("cobbleauth.gui.setting.manual_path"),
                        manualKeystorePath[0])
                .setDefaultValue(defaults.manualKeystorePath())
                .setTooltip(Component.translatable("cobbleauth.gui.setting.manual_path.tip"))
                .setSaveConsumer(v -> manualKeystorePath[0] = v == null ? "" : v.trim())
                .build());

        generalCat.addEntry(entries.startBooleanToggle(
                        Component.translatable("cobbleauth.gui.setting.lock_disconnect"),
                        lockOnDisconnect[0])
                .setDefaultValue(defaults.lockKeystoreOnDisconnect())
                .setTooltip(Component.translatable("cobbleauth.gui.setting.lock_disconnect.tip"))
                .setSaveConsumer(v -> lockOnDisconnect[0] = v)
                .build());

        generalCat.addEntry(entries.startBooleanToggle(
                        Component.translatable("cobbleauth.gui.setting.multiplayer_button"),
                        showMultiplayerButton[0])
                .setDefaultValue(defaults.showMultiplayerButton())
                .setTooltip(Component.translatable("cobbleauth.gui.setting.multiplayer_button.tip"))
                .setSaveConsumer(v -> showMultiplayerButton[0] = v)
                .build());

        generalCat.addEntry(entries.startBooleanToggle(
                        Component.translatable("cobbleauth.gui.setting.update_checker"),
                        updateChecker[0])
                .setDefaultValue(defaults.updateChecker())
                .setTooltip(Component.translatable("cobbleauth.gui.setting.update_checker.tip"))
                .setSaveConsumer(v -> updateChecker[0] = v)
                .build());

        generalCat.addEntry(entries.startBooleanToggle(
                        Component.translatable("cobbleauth.gui.setting.show_update_badge"),
                        showUpdateBadge[0])
                .setDefaultValue(defaults.showUpdateBadge())
                .setTooltip(Component.translatable("cobbleauth.gui.setting.show_update_badge.tip"))
                .setSaveConsumer(v -> showUpdateBadge[0] = v)
                .build());

        ConfigCategory securityCat = builder.getOrCreateCategory(
                Component.translatable("cobbleauth.gui.config.category.security"));
        securityCat.addEntry(entries.startBooleanToggle(
                        Component.translatable("cobbleauth.gui.setting.strict_pinning"),
                        strictPinning[0])
                .setDefaultValue(defaults.strictPinning())
                .setTooltip(Component.translatable("cobbleauth.gui.setting.strict_pinning.tip"))
                .setSaveConsumer(v -> strictPinning[0] = v)
                .build());

        securityCat.addEntry(entries.startBooleanToggle(
                        Component.translatable("cobbleauth.gui.setting.require_encryption"),
                        requireTransportEncryption[0])
                .setDefaultValue(defaults.requireTransportEncryption())
                .setTooltip(Component.translatable("cobbleauth.gui.setting.require_encryption.tip"))
                .setSaveConsumer(v -> requireTransportEncryption[0] = v)
                .build());

        securityCat.addEntry(entries.startBooleanToggle(
                        Component.translatable("cobbleauth.gui.setting.auto_invite_pins"),
                        autoAcceptInvitePins[0])
                .setDefaultValue(defaults.autoAcceptInvitePins())
                .setTooltip(Component.translatable("cobbleauth.gui.setting.auto_invite_pins.tip"))
                .setSaveConsumer(v -> autoAcceptInvitePins[0] = v)
                .build());

        securityCat.addEntry(entries.startBooleanToggle(
                        Component.translatable("cobbleauth.gui.setting.send_version"),
                        sendClientVersion[0])
                .setDefaultValue(defaults.sendClientVersion())
                .setTooltip(Component.translatable("cobbleauth.gui.setting.send_version.tip"))
                .setSaveConsumer(v -> sendClientVersion[0] = v)
                .build());

        ConfigCategory pinsCat = builder.getOrCreateCategory(
                Component.translatable("cobbleauth.gui.config.category.pins"));
        pinsCat.addEntry(entries.startTextDescription(
                        Component.translatable("cobbleauth.gui.config.pins.formats"))
                .build());
        pinsCat.addEntry(entries.startStrList(
                        Component.translatable("cobbleauth.gui.config.pins.list"), editedPins)
                .setDefaultValue(List.of())
                .setCellErrorSupplier(raw -> (raw == null || raw.isBlank() || parsePinEntry(raw).isPresent())
                        ? Optional.empty()
                        : Optional.of(Component.translatable("cobbleauth.gui.config.pins.invalid")))
                .setSaveConsumer(list -> {
                    editedPins.clear();
                    editedPins.addAll(list);
                })
                .build());

        builder.setSavingRunnable(() -> {
            ClientConfig.Values previous = ClientConfig.values();
            ClientConfig.Values next = new ClientConfig.Values(
                    vaultScope[0],
                    keystoreMode[0],
                    manualKeystorePath[0],
                    strictPinning[0],
                    requireTransportEncryption[0],
                    autoAcceptInvitePins[0],
                    lockOnDisconnect[0],
                    sendClientVersion[0],
                    showMultiplayerButton[0],
                    updateChecker[0],
                    showUpdateBadge[0]);
            try {
                ClientConfig.save(next);
                if (previous.vaultScope() != next.vaultScope()
                        || previous.keystoreMode() != next.keystoreMode()
                        || !previous.manualKeystorePath().equals(next.manualKeystorePath())) {
                    ClientKeystore.reloadFromConfig();
                }
            } catch (IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.ERROR,
                        "Failed to save client config: " + e.getMessage());
            }

            Map<String, String> nextPins = new LinkedHashMap<>();
            for (String raw : editedPins) {
                parsePinEntry(raw).ifPresent(parsed -> nextPins.put(parsed.normalizedPinKey(), parsed.fingerprint()));
            }
            ClientKeystore.replaceAllPins(nextPins);

            boolean openPassphraseSetup = editPassphraseOnSave[0] || ClientKeystore.needsUserPassphraseSetup();
            if (openPassphraseSetup) {
                Minecraft mc = Minecraft.getInstance();
                if (mc != null) {
                    mc.execute(() -> ScreenCompat.setScreen(mc, new CobbleAuthPassphraseManageScreen(parent)));
                }
            }
        });

        return builder.build();
    }

    static Optional<InvitePin.ParsedInvite> parsePinEntry(String raw) {
        if (raw == null) {
            return Optional.empty();
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return Optional.empty();
        }
        Optional<InvitePin.ParsedInvite> invite = InvitePin.parse(trimmed);
        if (invite.isPresent()) {
            return invite;
        }
        int eq = trimmed.indexOf('=');
        if (eq > 0 && eq < trimmed.length() - 1) {
            String host = trimmed.substring(0, eq).trim();
            String fp = trimmed.substring(eq + 1).trim();
            return InvitePin.parse(host + "#cobbleauth=" + fp);
        }
        return Optional.empty();
    }
}
