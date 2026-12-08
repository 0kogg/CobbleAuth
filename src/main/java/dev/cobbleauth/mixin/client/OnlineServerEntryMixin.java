package dev.cobbleauth.mixin.client;

import dev.cobbleauth.client.CobbleAuthPadlockRenderer;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.screens.multiplayer.ServerSelectionList;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.network.chat.Component;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Renders the CAKE HTTPS-style CobbleAuth status padlock next to server ping indicators. */
@Mixin(ServerSelectionList.OnlineServerEntry.class)
public abstract class OnlineServerEntryMixin {
    @Shadow
    @Final
    private Minecraft minecraft;

    @Shadow
    @Final
    private ServerData serverData;

    @Inject(method = "extractContent", at = @At("TAIL"))
    private void cobbleauth$renderStatusPadlock(
            GuiGraphicsExtractor graphics,
            int mouseX,
            int mouseY,
            boolean hovered,
            float partialTick,
            CallbackInfo ci) {
        if (this.serverData == null || this.minecraft == null) {
            return;
        }
        ServerSelectionList.Entry self = (ServerSelectionList.Entry) (Object) this;
        int pingBarsX = self.getContentRight() - 10 - 5;
        Component rightStatus = this.serverData.state() == ServerData.State.INCOMPATIBLE
                ? this.serverData.version
                : this.serverData.status;
        int statusWidth = rightStatus == null ? 0 : this.minecraft.font.width(rightStatus);
        int lockX = pingBarsX - statusWidth - 5 - CobbleAuthPadlockRenderer.BADGE_SIZE - 4;
        int lockY = self.getContentY();
        CobbleAuthPadlockRenderer.render(
                graphics, this.minecraft, this.serverData, lockX, lockY, mouseX, mouseY);
    }
}
