package dev.cobbleauth.common;

import net.minecraft.ChatFormatting;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.MutableComponent;
import net.minecraft.network.chat.Style;

/** Player-facing authentication messages, backed by {@link Localization}. */
public final class Messages {
    private Messages() {
    }

    public static Component kick(String reasonCode) {
        return format(Verifier.kickText(reasonCode));
    }

    public static Component versionKick(String reasonCode) {
        return format(Verifier.versionKickText(reasonCode));
    }

    public static Component preAuthMessage(String reasonCode, String detailedText) {
        if (CobbleAuth.redactKickReasons()) {
            return kick(reasonCode);
        }
        return format(Verifier.stripHeaderPrefix(detailedText));
    }

    public static Component format(String rawText) {
        MutableComponent message = Component.empty()
                .append(header())
                .append("\n\n");

        String body = rawText == null ? "" : rawText;
        String[] lines = body.split("\n", -1);
        boolean inSolution = false;
        for (int i = 0; i < lines.length; i++) {
            if (i > 0) {
                message.append("\n");
            }
            String line = lines[i];
            if (line.trim().equalsIgnoreCase("Solution:")) {
                inSolution = true;
                message.append(Component.literal(line)
                        .withStyle(ChatFormatting.YELLOW, ChatFormatting.BOLD));
            } else if (i == 0) {
                message.append(Component.literal(line).withStyle(ChatFormatting.RED));
            } else if (inSolution) {
                message.append(Component.literal(line).withStyle(ChatFormatting.WHITE));
            } else {
                message.append(Component.literal(line).withStyle(ChatFormatting.GRAY));
            }
        }
        return message;
    }

    public static Component prefix() {
        return Component.empty().append(header()).append(" ");
    }

    public static MutableComponent chat(String text) {
        return Component.empty()
                .append(prefix())
                .append(Component.literal(text == null ? "" : text).withStyle(ChatFormatting.WHITE));
    }

    public static MutableComponent chat(Component body) {
        return Component.empty()
                .append(prefix())
                .append(body);
    }

    public static MutableComponent chatMuted(String text) {
        return Component.empty()
                .append(prefix())
                .append(Component.literal(text == null ? "" : text).withStyle(ChatFormatting.GRAY));
    }

    public static MutableComponent chatWarn(String text) {
        return Component.empty()
                .append(prefix())
                .append(Component.literal(text == null ? "" : text).withStyle(ChatFormatting.YELLOW));
    }

    public static MutableComponent chatError(String text) {
        return Component.empty()
                .append(prefix())
                .append(Component.literal(text == null ? "" : text).withStyle(ChatFormatting.RED));
    }

    public static Component header() {
        String text = "[CobbleAuth]";
        int startR = 85;
        int startG = 255;
        int startB = 85;
        int endR = 62;
        int endG = 196;
        int endB = 118;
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
}
