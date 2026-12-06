package dev.cobbleauth.client;

import dev.cobbleauth.common.ClientKeystore;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

/** Device backup/transfer screen for exporting/importing encrypted .bundle files and rotating device keys. */
public final class CobbleAuthBundleScreen extends Screen {
    private final Screen parent;
    private EditBox pathBox;
    private EditBox passphraseBox;
    private boolean rotateArmed = false;
    private Component statusText = Component.empty();
    private int statusColor = 0xFF55FF55;

    public CobbleAuthBundleScreen(Screen parent) {
        super(Component.literal("Transfer & Rotate Device Key"));
        this.parent = parent;
    }

    @Override
    protected void init() {
        int boxWidth = Math.min(280, this.width - 32);
        int centerX = this.width / 2;
        int left = centerX - boxWidth / 2;
        int startY = Math.max(44, (this.height - 116) / 2);

        String previousPath = this.pathBox == null ? defaultBundlePath() : this.pathBox.getValue();
        this.pathBox = new EditBox(this.font, left, startY, boxWidth, 18, Component.literal("Bundle path"));
        this.pathBox.setMaxLength(512);
        this.pathBox.setValue(previousPath);
        this.addRenderableWidget(this.pathBox);

        this.passphraseBox = new EditBox(this.font, left, startY + 24, boxWidth, 18, Component.literal("Bundle passphrase"));
        this.passphraseBox.setMaxLength(256);
        this.passphraseBox.setHint(Component.literal("Bundle encryption passphrase"));
        this.passphraseBox.addFormatter((text, offset) ->
                FormattedCharSequence.forward("*".repeat(text.length()), Style.EMPTY));
        this.addRenderableWidget(this.passphraseBox);

        int half = (boxWidth - 6) / 2;
        this.addRenderableWidget(Button.builder(Component.literal("Export Bundle"), b -> handleExport())
                .bounds(left, startY + 50, half, 18)
                .build());
        this.addRenderableWidget(Button.builder(Component.literal("Import Bundle"), b -> handleImport())
                .bounds(left + half + 6, startY + 50, boxWidth - half - 6, 18)
                .build());

        String rotateLabel = this.rotateArmed ? "Confirm Rotate Keypair!" : "Rotate Keypair";
        this.addRenderableWidget(Button.builder(Component.literal(rotateLabel), b -> handleRotate())
                .bounds(left, startY + 74, half, 18)
                .build());
        this.addRenderableWidget(Button.builder(Component.literal("Back"), b -> onClose())
                .bounds(left + half + 6, startY + 74, boxWidth - half - 6, 18)
                .build());
    }

    private static String defaultBundlePath() {
        Path base = ClientKeystore.baseConfigDirectory();
        Path dir = base != null ? base.resolve("exports") : Path.of("config/exports");
        return dir.resolve("cobbleauth-device.bundle").toAbsolutePath().normalize().toString();
    }

    private void handleExport() {
        String rawPath = this.pathBox == null ? "" : this.pathBox.getValue().trim();
        String pass = this.passphraseBox == null ? "" : this.passphraseBox.getValue();
        if (rawPath.isEmpty() || pass.isEmpty()) {
            setStatus("Bundle path and passphrase are required.", 0xFFFF5555);
            return;
        }
        try {
            Path target = Path.of(rawPath);
            if (target.getParent() != null) {
                Files.createDirectories(target.getParent());
            }
            ClientKeystore.exportEncryptedBundle(target, pass.toCharArray());
            this.rotateArmed = false;
            setStatus("Exported encrypted bundle to " + target.getFileName(), 0xFF55FF55);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            setStatus("Export failed: " + e.getMessage(), 0xFFFF5555);
        }
    }

    private void handleImport() {
        String rawPath = this.pathBox == null ? "" : this.pathBox.getValue().trim();
        String pass = this.passphraseBox == null ? "" : this.passphraseBox.getValue();
        if (rawPath.isEmpty() || pass.isEmpty()) {
            setStatus("Bundle path and passphrase are required.", 0xFFFF5555);
            return;
        }
        try {
            int importedPins = ClientKeystore.importEncryptedBundle(
                    Path.of(rawPath), pass.toCharArray(), null);
            this.rotateArmed = false;
            setStatus("Imported keypair & " + importedPins + " pin(s).", 0xFF55FF55);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            setStatus("Import failed: " + e.getMessage(), 0xFFFF5555);
        }
    }

    private void handleRotate() {
        if (!this.rotateArmed) {
            this.rotateArmed = true;
            setStatus("Click again to replace your device keypair (servers will require allow-enroll).", 0xFFFFD166);
            this.clearWidgets();
            this.init();
            return;
        }
        try {
            ClientKeystore.rotateKeyPair(null);
            this.rotateArmed = false;
            setStatus("Generated new device keypair.", 0xFF55FF55);
            this.clearWidgets();
            this.init();
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            this.rotateArmed = false;
            setStatus("Rotate failed: " + e.getMessage(), 0xFFFF5555);
        }
    }

    private void setStatus(String text, int color) {
        this.statusText = Component.literal(text);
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
        int startY = Math.max(44, (this.height - 116) / 2);

        graphics.centeredText(this.font, this.title, centerX, startY - 28, 0xFFFFFFFF);
        graphics.centeredText(this.font,
                Component.literal("Transfer client.key + server pins across PCs or rotate keys."),
                centerX, startY - 15, 0xFFAAAAAA);

        if (!this.statusText.getString().isEmpty()) {
            graphics.centeredText(this.font, this.statusText, centerX, startY + 102, this.statusColor);
        }
    }
}
