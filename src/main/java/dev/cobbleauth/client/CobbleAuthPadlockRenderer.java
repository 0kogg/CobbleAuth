package dev.cobbleauth.client;

import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.StatusBeacon;
import java.util.ArrayList;
import java.util.List;
import net.minecraft.ChatFormatting;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.renderer.RenderPipelines;
import net.minecraft.network.chat.Component;
import net.minecraft.resources.Identifier;

/**
 * Renders the designer-made 16x16 CAKE HTTPS padlock badge next to multiplayer server entries
 * (verified, detected, update required, key mismatch) from {@code textures/gui/cake/}.
 */
public final class CobbleAuthPadlockRenderer {
    public static final int BADGE_SIZE = 16;

    private static final Identifier VERIFIED_ICON = icon("cake_verif");
    private static final Identifier DETECTED_ICON = icon("cake_detected");
    private static final Identifier UPDATE_ICON = icon("cake_update");
    private static final Identifier MISMATCH_ICON = icon("cake_mismatch");

    private CobbleAuthPadlockRenderer() {
    }

    private static Identifier icon(String name) {
        return Identifier.fromNamespaceAndPath(CobbleAuth.NAMESPACE, "textures/gui/cake/" + name + ".png");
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
        Identifier texture = switch (badge) {
            case VERIFIED -> VERIFIED_ICON;
            case DETECTED -> DETECTED_ICON;
            case UPDATE_REQUIRED -> UPDATE_ICON;
            case KEY_MISMATCH -> MISMATCH_ICON;
            default -> null;
        };
        if (texture == null) {
            return;
        }
        graphics.blit(
                RenderPipelines.GUI_TEXTURED,
                texture,
                x,
                y,
                0.0F,
                0.0F,
                BADGE_SIZE,
                BADGE_SIZE,
                BADGE_SIZE,
                BADGE_SIZE);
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
