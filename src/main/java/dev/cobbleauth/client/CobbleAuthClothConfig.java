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
                .setTitle(Component.literal("CobbleAuth v" + CobbleAuth.VERSION));

        ConfigEntryBuilder entries = builder.entryBuilder();

        ConfigCategory generalCat = builder.getOrCreateCategory(Component.literal("General"));
        OsKeyring.Detection detected = ClientKeystore.refreshKeyringDetection();
        String keyState = ClientKeystore.isLocked() ? "Locked" : "Ready";
        String keyringLabel = detected.available() ? detected.kind().displayName() : "Not detected";
        generalCat.addEntry(entries.startTextDescription(
                        Component.literal("Status: " + keyState
                                + "  |  Backend: " + ClientKeystore.activeStorageLabel()
                                + "  |  OS Keyring: " + keyringLabel))
                .build());

        generalCat.addEntry(entries.startEnumSelector(
                        Component.literal("Keystore Mode"),
                        ClientConfig.KeystoreMode.class,
                        keystoreMode[0])
                .setDefaultValue(defaults.keystoreMode())
                .setEnumNameProvider(mode -> Component.literal(((ClientConfig.KeystoreMode) mode).displayName()))
                .setTooltip(
                        Component.literal("Auto: uses OS keyring when available (falls back to local file)"),
                        Component.literal("OS Keyring: GNOME Keyring / KWallet / macOS Keychain / Windows DPAPI"),
                        Component.literal("Passphrase: password-protected client.key"),
                        Component.literal("Game Folder: stores key in cobbleauth-DoNotCopyThisFolder"),
                        Component.literal("Manual Path: uses custom path below"))
                .setSaveConsumer(v -> keystoreMode[0] = v)
                .build());

        generalCat.addEntry(entries.startBooleanToggle(
                        Component.literal("Set / Randomize Passphrase"),
                        editPassphraseOnSave[0])
                .setDefaultValue(false)
                .setTooltip(Component.literal(
                        "Turn ON and Save to open the masked passphrase + Randomize setup screen (also opens automatically when switching to Passphrase mode)."))
                .setSaveConsumer(v -> editPassphraseOnSave[0] = v)
                .build());

        generalCat.addEntry(entries.startStrField(
                        Component.literal("Manual Keystore Path"),
                        manualKeystorePath[0])
                .setDefaultValue(defaults.manualKeystorePath())
                .setTooltip(Component.literal(
                        "Custom directory or .key file path used when Keystore Mode is Manual Path."))
                .setSaveConsumer(v -> manualKeystorePath[0] = v == null ? "" : v.trim())
                .build());

        generalCat.addEntry(entries.startBooleanToggle(
                        Component.literal("Lock Key on Disconnect"),
                        lockOnDisconnect[0])
                .setDefaultValue(defaults.lockKeystoreOnDisconnect())
                .setTooltip(Component.literal(
                        "Clear an encrypted private key from memory whenever you disconnect from a server."))
                .setSaveConsumer(v -> lockOnDisconnect[0] = v)
                .build());

        generalCat.addEntry(entries.startBooleanToggle(
                        Component.literal("Multiplayer Screen Button"),
                        showMultiplayerButton[0])
                .setDefaultValue(defaults.showMultiplayerButton())
                .setTooltip(Component.literal(
                        "Show the CobbleAuth button on the Multiplayer server list screen."))
                .setSaveConsumer(v -> showMultiplayerButton[0] = v)
                .build());

        generalCat.addEntry(entries.startBooleanToggle(
                        Component.literal("Client Update Checker"),
                        updateChecker[0])
                .setDefaultValue(defaults.updateChecker())
                .setTooltip(Component.literal(
                        "Check GitHub Releases asynchronously on client startup for newer versions."))
                .setSaveConsumer(v -> updateChecker[0] = v)
                .build());

        generalCat.addEntry(entries.startBooleanToggle(
                        Component.literal("Show Update Badge"),
                        showUpdateBadge[0])
                .setDefaultValue(defaults.showUpdateBadge())
                .setTooltip(Component.literal(
                        "Show update banner in the fallback CobbleAuth screen when a newer version exists."))
                .setSaveConsumer(v -> showUpdateBadge[0] = v)
                .build());

        ConfigCategory securityCat = builder.getOrCreateCategory(Component.literal("Security"));
        securityCat.addEntry(entries.startBooleanToggle(
                        Component.literal("Strict Server Pinning (No TOFU)"),
                        strictPinning[0])
                .setDefaultValue(defaults.strictPinning())
                .setTooltip(Component.literal(
                        "Require servers to be pre-pinned before signing login instead of trusting on first join."))
                .setSaveConsumer(v -> strictPinning[0] = v)
                .build());

        securityCat.addEntry(entries.startBooleanToggle(
                        Component.literal("Require Link Encryption"),
                        requireTransportEncryption[0])
                .setDefaultValue(defaults.requireTransportEncryption())
                .setTooltip(Component.literal(
                        "Abort login if a server does not offer X25519 + AES-GCM link encryption."))
                .setSaveConsumer(v -> requireTransportEncryption[0] = v)
                .build());

        securityCat.addEntry(entries.startBooleanToggle(
                        Component.literal("Auto-Accept Invite Pins"),
                        autoAcceptInvitePins[0])
                .setDefaultValue(defaults.autoAcceptInvitePins())
                .setTooltip(Component.literal(
                        "Automatically pre-pin cobbleauth://pin?... and #cobbleauth=... links when joining."))
                .setSaveConsumer(v -> autoAcceptInvitePins[0] = v)
                .build());

        securityCat.addEntry(entries.startBooleanToggle(
                        Component.literal("Send Client Version in Proof"),
                        sendClientVersion[0])
                .setDefaultValue(defaults.sendClientVersion())
                .setTooltip(Component.literal(
                        "Include the CobbleAuth version string in login proof packets (OFF sends 'hidden')."))
                .setSaveConsumer(v -> sendClientVersion[0] = v)
                .build());

        ConfigCategory pinsCat = builder.getOrCreateCategory(Component.literal("Pinned Servers"));
        pinsCat.addEntry(entries.startTextDescription(
                        Component.literal(
                                "Formats: host[:port]=<16hex>, host#cobbleauth=<16hex>, or cobbleauth://pin?host=...&fp=..."))
                .build());
        pinsCat.addEntry(entries.startStrList(Component.literal("Saved Server Pins"), editedPins)
                .setDefaultValue(List.of())
                .setCellErrorSupplier(raw -> (raw == null || raw.isBlank() || parsePinEntry(raw).isPresent())
                        ? Optional.empty()
                        : Optional.of(Component.literal("Invalid pin format")))
                .setSaveConsumer(list -> {
                    editedPins.clear();
                    editedPins.addAll(list);
                })
                .build());

        builder.setSavingRunnable(() -> {
            ClientConfig.Values previous = ClientConfig.values();
            ClientConfig.Values next = new ClientConfig.Values(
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
                if (previous.keystoreMode() != next.keystoreMode()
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
