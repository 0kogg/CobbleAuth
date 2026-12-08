package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientConfig;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.HandshakeWire;
import dev.cobbleauth.common.UpdateChecker;
import java.io.IOException;
import java.net.URI;
import java.util.Locale;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.client.gui.screens.multiplayer.JoinMultiplayerScreen;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.multiplayer.resolver.ServerAddress;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;

/** Actionable version mismatch screen shown when client and server CobbleAuth versions/protocols diverge. */
public final class CobbleAuthVersionMismatchScreen extends Screen {
    private final Screen parent;
    private final boolean clientTooOld;
    private final boolean versionWasHidden;
    private final String serverVersion;
    private final int serverMinProtocol;
    private final int serverMaxProtocol;
    private final String safeDownloadUrl;
    private final Runnable reconnectAction;
    private Component statusMessage;

    public CobbleAuthVersionMismatchScreen(
            Screen parent,
            boolean clientTooOld,
            boolean versionWasHidden,
            HandshakeWire.ProtocolHeader serverHeader,
            Runnable reconnectAction) {
        super(Component.translatable(versionWasHidden
                ? "cobbleauth.gui.version_mismatch.title.hidden"
                : (clientTooOld
                        ? "cobbleauth.gui.version_mismatch.title.update"
                        : "cobbleauth.gui.version_mismatch.title.server_older")));
        this.parent = parent;
        this.clientTooOld = clientTooOld;
        this.versionWasHidden = versionWasHidden;
        this.serverVersion = serverHeader != null ? serverHeader.modVersion() : "";
        this.serverMinProtocol = serverHeader != null ? serverHeader.minProtocol() : HandshakeWire.PROTOCOL_V1;
        this.serverMaxProtocol = serverHeader != null ? serverHeader.maxProtocol() : HandshakeWire.PROTOCOL_V1;
        this.safeDownloadUrl = sanitizeHttpUrl(serverHeader != null ? serverHeader.downloadUrl() : "");
        this.reconnectAction = reconnectAction;
    }

    /** Registers this screen for the disconnecting connection so vanilla disconnect UI won't overwrite it. */
    public static void showOnDisconnect(
            Minecraft minecraft,
            Connection connection,
            ServerData currentServer,
            HandshakeWire.ProtocolHeader serverHeader,
            boolean clientTooOld,
            boolean rejectedByModVersion) {
        if (minecraft == null) {
            return;
        }
        boolean hiddenCheck = rejectedByModVersion
                && clientTooOld
                && !ClientConfig.values().sendClientVersion()
                && (serverHeader == null || serverHeader.minProtocol() <= HandshakeWire.CURRENT_PROTOCOL_VERSION);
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
            return new CobbleAuthVersionMismatchScreen(
                    fallbackParent, clientTooOld, hiddenCheck, serverHeader, reconnect);
        });
    }

    @Override
    protected void init() {
        int centerX = this.width / 2;
        int centerY = this.height / 2;

        if (this.versionWasHidden) {
            this.addRenderableWidget(Button.builder(
                            Component.translatable(this.reconnectAction != null
                                    ? "cobbleauth.gui.version_mismatch.enable_reconnect"
                                    : "cobbleauth.gui.version_mismatch.enable_only"),
                            button -> enableVersionReportingAndReconnect())
                    .bounds(centerX - 155, centerY + 34, 150, 20)
                    .build());

            this.addRenderableWidget(Button.builder(
                            Component.translatable("cobbleauth.gui.back"), button -> onClose())
                    .bounds(centerX + 5, centerY + 34, 150, 20)
                    .build());
            return;
        }

        if (this.clientTooOld && this.safeDownloadUrl != null) {
            this.addRenderableWidget(Button.builder(
                            Component.translatable("cobbleauth.gui.version_mismatch.open_download"),
                            button -> ScreenCompat.confirmLink(this, this.safeDownloadUrl))
                    .bounds(centerX - 155, centerY + 34, 150, 20)
                    .build());

            this.addRenderableWidget(Button.builder(
                            Component.translatable("cobbleauth.gui.version_mismatch.copy_link"),
                            button -> {
                                if (this.minecraft != null) {
                                    this.minecraft.keyboardHandler.setClipboard(this.safeDownloadUrl);
                                    this.statusMessage = Component.translatable(
                                            "cobbleauth.gui.version_mismatch.copied_link");
                                }
                            })
                    .bounds(centerX + 5, centerY + 34, 150, 20)
                    .build());

            this.addRenderableWidget(Button.builder(
                            Component.translatable("cobbleauth.gui.back"), button -> onClose())
                    .bounds(centerX - 75, centerY + 60, 150, 20)
                    .build());
        } else {
            this.addRenderableWidget(Button.builder(
                            Component.translatable("cobbleauth.gui.back"), button -> onClose())
                    .bounds(centerX - 75, centerY + 34, 150, 20)
                    .build());
        }
    }

    private void enableVersionReportingAndReconnect() {
        try {
            ClientConfig.save(ClientConfig.values().withSendClientVersion(true));
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Failed saving client config", e);
            this.statusMessage = Component.translatable("cobbleauth.gui.version_mismatch.save_failed");
            return;
        }
        if (this.reconnectAction != null) {
            this.reconnectAction.run();
        } else {
            this.statusMessage = Component.translatable("cobbleauth.gui.version_mismatch.enabled");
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

        graphics.centeredText(this.font, this.title, centerX, centerY - 64, 0xFFFFAA00);
        graphics.centeredText(
                this.font,
                Component.translatable(
                        "cobbleauth.gui.version_mismatch.local",
                        CobbleAuth.VERSION,
                        HandshakeWire.CURRENT_PROTOCOL_VERSION),
                centerX,
                centerY - 42,
                0xFFFFFFFF);

        Component reqComponent;
        if (this.versionWasHidden) {
            reqComponent = Component.translatable("cobbleauth.gui.version_mismatch.req_hidden");
        } else if (this.clientTooOld) {
            reqComponent = this.serverVersion.isBlank()
                    ? Component.translatable(
                            "cobbleauth.gui.version_mismatch.req_proto", this.serverMinProtocol)
                    : Component.translatable(
                            "cobbleauth.gui.version_mismatch.req_ver",
                            this.serverVersion,
                            this.serverMinProtocol);
        } else {
            reqComponent = Component.translatable(
                    "cobbleauth.gui.version_mismatch.server_max", this.serverMaxProtocol);
        }
        graphics.centeredText(
                this.font,
                reqComponent,
                centerX,
                centerY - 26,
                this.versionWasHidden ? 0xFFFFD166 : 0xFF55FF55);

        String hintKey = this.versionWasHidden
                ? "cobbleauth.gui.version_mismatch.hint_hidden"
                : (this.clientTooOld
                        ? "cobbleauth.gui.version_mismatch.hint_update"
                        : "cobbleauth.gui.version_mismatch.hint_server_older");
        graphics.centeredText(this.font, Component.translatable(hintKey), centerX, centerY - 2, 0xFFDDDDDD);

        if (this.statusMessage != null) {
            graphics.centeredText(this.font, this.statusMessage, centerX, centerY + 14, 0xFF55FF55);
        }
    }

    static String sanitizeHttpUrl(String rawUrl) {
        String candidate = (rawUrl == null || rawUrl.isBlank()) ? UpdateChecker.RELEASES_PAGE_URL : rawUrl.trim();
        try {
            URI uri = URI.create(candidate);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if (("https".equals(scheme) || "http".equals(scheme)) && uri.getHost() != null) {
                return uri.toString();
            }
        } catch (IllegalArgumentException ignored) {
            // Fall through to safe default below.
        }
        return UpdateChecker.RELEASES_PAGE_URL;
    }
}
