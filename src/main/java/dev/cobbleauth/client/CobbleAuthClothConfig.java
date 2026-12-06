package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientConfig;
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.InvitePin;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import me.shedaniel.clothconfig2.api.ConfigBuilder;
import me.shedaniel.clothconfig2.api.ConfigCategory;
import me.shedaniel.clothconfig2.api.ConfigEntryBuilder;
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

        final boolean[] strictPinning = {current.strictPinning()};
        final boolean[] showMultiplayerButton = {current.showMultiplayerButton()};
        final boolean[] updateChecker = {current.updateChecker()};
        final boolean[] lockOnDisconnect = {current.lockKeystoreOnDisconnect()};

        List<String> currentPins = new ArrayList<>();
        for (Map.Entry<String, String> entry : ClientKeystore.listPins().entrySet()) {
            currentPins.add(entry.getKey() + "=" + entry.getValue());
        }
        final List<String> editedPins = new ArrayList<>(currentPins);

        ConfigBuilder builder = ConfigBuilder.create()
                .setParentScreen(parent)
                .setTitle(Component.literal("CobbleAuth Client Config"));

        ConfigEntryBuilder entries = builder.entryBuilder();

        ConfigCategory general = builder.getOrCreateCategory(Component.literal("Client Settings"));
        general.addEntry(entries.startBooleanToggle(
                        Component.literal("Strict Server Pinning (No TOFU)"),
                        strictPinning[0])
                .setDefaultValue(defaults.strictPinning())
                .setTooltip(Component.literal(
                        "Require servers to be pre-pinned before signing login instead of trusting on first join."))
                .setSaveConsumer(v -> strictPinning[0] = v)
                .build());

        general.addEntry(entries.startBooleanToggle(
                        Component.literal("Multiplayer Screen Button"),
                        showMultiplayerButton[0])
                .setDefaultValue(defaults.showMultiplayerButton())
                .setTooltip(Component.literal(
                        "Show the CobbleAuth button on the Multiplayer server list screen."))
                .setSaveConsumer(v -> showMultiplayerButton[0] = v)
                .build());

        general.addEntry(entries.startBooleanToggle(
                        Component.literal("Client Update Checker"),
                        updateChecker[0])
                .setDefaultValue(defaults.updateChecker())
                .setTooltip(Component.literal(
                        "Check GitHub Releases asynchronously on client startup for newer CobbleAuth versions."))
                .setSaveConsumer(v -> updateChecker[0] = v)
                .build());

        general.addEntry(entries.startBooleanToggle(
                        Component.literal("Auto-Lock Key on Disconnect"),
                        lockOnDisconnect[0])
                .setDefaultValue(defaults.lockKeystoreOnDisconnect())
                .setTooltip(Component.literal(
                        "Clear an encrypted private key from memory whenever you disconnect from a server."))
                .setSaveConsumer(v -> lockOnDisconnect[0] = v)
                .build());

        ConfigCategory pins = builder.getOrCreateCategory(Component.literal("Pinned Servers"));
        pins.addEntry(entries.startTextDescription(
                        Component.literal(
                                "Accepted formats: host[:port]=<16hex>, host#cobbleauth=<16hex>, or cobbleauth://pin?host=...&fp=..."))
                .build());
        pins.addEntry(entries.startStrList(Component.literal("Saved Server Pins"), editedPins)
                .setDefaultValue(List.of())
                .setCellErrorSupplier(raw -> parsePinEntry(raw).isPresent()
                        ? Optional.empty()
                        : Optional.of(Component.literal("Use host[:port]=<16hex> or cobbleauth://pin?...")))
                .setSaveConsumer(list -> {
                    editedPins.clear();
                    editedPins.addAll(list);
                })
                .build());

        ConfigCategory device = builder.getOrCreateCategory(Component.literal("Device"));
        String keyState = ClientKeystore.isLocked()
                ? "Locked (passphrase prompt opens on connect)"
                : (ClientKeystore.isEncryptedOnDisk() ? "Ready (Encrypted)" : "Ready");
        device.addEntry(entries.startTextDescription(
                        Component.literal("Version: " + CobbleAuth.VERSION + "  |  Keystore Status: " + keyState))
                .build());
        device.addEntry(entries.startTextDescription(
                        Component.literal("Device ID is hidden on screen by default for privacy."))
                .build());

        builder.setSavingRunnable(() -> {
            try {
                ClientConfig.save(new ClientConfig.Values(
                        strictPinning[0],
                        showMultiplayerButton[0],
                        updateChecker[0],
                        lockOnDisconnect[0]));
            } catch (IOException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.ERROR,
                        "Failed to save client config: " + e.getMessage());
            }

            Map<String, String> nextPins = new LinkedHashMap<>();
            for (String raw : editedPins) {
                parsePinEntry(raw).ifPresent(parsed -> nextPins.put(parsed.normalizedPinKey(), parsed.fingerprint()));
            }
            ClientKeystore.replaceAllPins(nextPins);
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
