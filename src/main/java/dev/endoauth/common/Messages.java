package dev.endoauth.common;

import java.util.Locale;
import net.minecraft.ChatFormatting;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.MutableComponent;
import net.minecraft.network.chat.Style;

/** Player-facing authentication messages, shared by Fabric and NeoForge adapters. */
public final class Messages {
    private Messages() {
    }

    public static Component kick(String reasonCode) {
        String reason = reasonCode == null ? "unknown" : reasonCode.toLowerCase(Locale.ROOT);
        MutableComponent message = Component.empty()
                .append(header())
                .append("\n\n");

        String[] lines = textFor(reason).split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            if (i > 0) {
                message.append("\n");
            }
            message.append(Component.literal(lines[i])
                    .withStyle(i == 0 ? ChatFormatting.RED : ChatFormatting.GRAY));
        }
        return message;
    }

    private static Component header() {
        String text = "[Endoauth]";
        int startR = 53;
        int startG = 255;
        int startB = 121;
        int endR = 161;
        int endG = 255;
        int endB = 193;
        MutableComponent component = Component.empty();
        for (int i = 0; i < text.length(); i++) {
            float ratio = text.length() == 1 ? 0.0f : (float) i / (float) (text.length() - 1);
            int r = Math.round(startR + ratio * (endR - startR));
            int g = Math.round(startG + ratio * (endG - startG));
            int b = Math.round(startB + ratio * (endB - startB));
            int rgb = (r << 16) | (g << 8) | b;
            component.append(Component.literal(String.valueOf(text.charAt(i)))
                    .setStyle(Style.EMPTY.withColor(rgb).withBold(true)));
        }
        return component;
    }

    private static String textFor(String reason) {
        return switch (reason) {
            case "not_whitelisted" -> "Not whitelisted\n"
                    + "This name is not on the server whitelist yet.\n"
                    + "Ask an operator to add you, then rejoin.";
            case "unknown_key" -> "Key not registered\n"
                    + "This device is not enrolled yet.\n"
                    + "Ask an operator to authorize you, then rejoin to enroll this device.";
            case "requires_mod" -> "Endoauth mod required\n"
                    + "This server uses key authentication.\n"
                    + "Install Endoauth on the client, then rejoin.";
            case "rate_limited" -> "Too many attempts\n"
                    + "Wait a moment, then try again.";
            case "name_taken" -> "Name already claimed\n"
                    + "That name belongs to another account.";
            case "invalid_mode" -> "Wrong authentication mode\n"
                    + "Ask an operator to check this account.";
            case "premium_pending" -> "Premium approval pending\n"
                    + "Your premium identity was verified.\n"
                    + "An operator still needs to approve you.";
            case "replay", "challenge_mismatch", "bad_signature", "invalid_key", "malformed_proof" ->
                "Authentication failed\nPlease rejoin and try again.";
            case "internal_error" -> "Authentication failed\n"
                    + "The server hit an internal error. Please try again later.";
            default -> "Authentication failed\nPlease rejoin and try again. (" + reason + ")";
        };
    }
}
