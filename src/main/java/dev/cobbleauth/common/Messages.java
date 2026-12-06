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

    private static Component header() {
        String text = "[CobbleAuth]";
        int startR = 56;
        int startG = 189;
        int startB = 248;
        int endR = 148;
        int endG = 163;
        int endB = 184;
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
