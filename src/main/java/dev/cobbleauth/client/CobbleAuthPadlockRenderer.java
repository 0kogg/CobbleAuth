package dev.cobbleauth.client;

import dev.cobbleauth.common.StatusBeacon;
import java.util.ArrayList;
import java.util.List;
import net.minecraft.ChatFormatting;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.network.chat.Component;

/**
 * Renders the temporary crisp pixel-art HTTPS padlock badge next to multiplayer server entries
 * (verified green, detected blue, update amber, mismatch red) until designer icon PNGs are added.
 */
public final class CobbleAuthPadlockRenderer {
    public static final int BADGE_SIZE = 9;

    private CobbleAuthPadlockRenderer() {
    }

    public static void render(
            GuiGraphicsExtractor graphics,
            Minecraft minecraft,
            ServerData serverData,
            int lockX,
            int lockY,
            int mouseX,
            int mouseY) {
        if (!(serverData instanceof CobbleAuthServerDataExt ext)) {
            return;
        }
        StatusBeacon.VerificationResult result = ext.cobbleauth$getVerificationResult();
        if (result == null || result.badge() == StatusBeacon.Badge.NONE) {
            return;
        }

        drawPadlockIcon(graphics, lockX, lockY, result.badge());

        if (minecraft != null
                && mouseX >= lockX
                && mouseX <= lockX + BADGE_SIZE
                && mouseY >= lockY
                && mouseY <= lockY + BADGE_SIZE) {
            graphics.setComponentTooltipForNextFrame(
                    minecraft.font,
                    buildTooltip(result),
                    mouseX,
                    mouseY);
        }
    }

    private static void drawPadlockIcon(
            GuiGraphicsExtractor graphics, int x, int y, StatusBeacon.Badge badge) {
        int outline = 0xFF14181F;
        int shackleColor;
        int bodyLight;
        int bodyMain;
        int detailColor;
        switch (badge) {
            case VERIFIED -> {
                shackleColor = 0xFF86EFAC;
                bodyLight = 0xFF34D399;
                bodyMain = 0xFF059669;
                detailColor = 0xFFECFDF5;
            }
            case DETECTED -> {
                shackleColor = 0xFF93C5FD;
                bodyLight = 0xFF60A5FA;
                bodyMain = 0xFF2563EB;
                detailColor = 0xFFEFF6FF;
            }
            case UPDATE_REQUIRED -> {
                shackleColor = 0xFFFDE68A;
                bodyLight = 0xFFFBBF24;
                bodyMain = 0xFFD97706;
                detailColor = 0xFF1F2937;
            }
            case KEY_MISMATCH -> {
                shackleColor = 0xFFFCA5A5;
                bodyLight = 0xFFF87171;
                bodyMain = 0xFFDC2626;
                detailColor = 0xFFFFFFFF;
            }
            default -> {
                return;
            }
        }

        // 9x9 crisp pixel padlock:
        // top shackle arch
        graphics.fill(x + 2, y, x + 7, y + 1, shackleColor);
        graphics.fill(x + 2, y + 1, x + 3, y + 4, shackleColor);
        if (badge == StatusBeacon.Badge.KEY_MISMATCH) {
            // Broken/open shackle on right side when key mismatches
            graphics.fill(x + 6, y + 1, x + 7, y + 2, shackleColor);
        } else {
            graphics.fill(x + 6, y + 1, x + 7, y + 4, shackleColor);
        }

        // outer shadow & body
        graphics.fill(x + 1, y + 3, x + 8, y + 9, outline);
        graphics.fill(x + 2, y + 4, x + 7, y + 5, bodyLight);
        graphics.fill(x + 2, y + 5, x + 7, y + 8, bodyMain);

        // center keyhole / alert glyph
        if (badge == StatusBeacon.Badge.KEY_MISMATCH) {
            graphics.fill(x + 4, y + 5, x + 5, y + 7, detailColor);
            graphics.fill(x + 4, y + 7, x + 5, y + 8, detailColor);
        } else {
            graphics.fill(x + 4, y + 5, x + 5, y + 7, detailColor);
        }
    }

    private static List<Component> buildTooltip(StatusBeacon.VerificationResult result) {
        List<Component> lines = new ArrayList<>();
        switch (result.badge()) {
            case VERIFIED -> lines.add(Component.translatable("cobbleauth.gui.status.verified")
                    .withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD));
            case DETECTED -> lines.add(Component.translatable("cobbleauth.gui.status.detected")
                    .withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD));
            case UPDATE_REQUIRED -> lines.add(Component.translatable("cobbleauth.gui.status.update_required")
                    .withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD));
            case KEY_MISMATCH -> lines.add(Component.translatable("cobbleauth.gui.status.mismatch")
                    .withStyle(ChatFormatting.RED, ChatFormatting.BOLD));
            default -> {
            }
        }
        if (!result.serverVersion().isEmpty()) {
            lines.add(Component.translatable("cobbleauth.gui.status.version", result.serverVersion())
                    .withStyle(ChatFormatting.GRAY));
        }
        if (!result.fingerprint().isEmpty()) {
            String shortFp = result.fingerprint().length() > 16
                    ? result.fingerprint().substring(0, 16) + "..."
                    : result.fingerprint();
            lines.add(Component.translatable("cobbleauth.gui.status.fingerprint", shortFp)
                    .withStyle(ChatFormatting.DARK_GRAY));
        }
        return lines;
    }
}
