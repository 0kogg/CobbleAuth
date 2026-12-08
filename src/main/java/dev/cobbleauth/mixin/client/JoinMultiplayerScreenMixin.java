package dev.cobbleauth.mixin.client;

import dev.cobbleauth.client.CobbleAuthConfigScreens;
import dev.cobbleauth.client.ScreenCompat;
import dev.cobbleauth.common.ClientConfig;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.multiplayer.JoinMultiplayerScreen;
import net.minecraft.network.chat.Component;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Adds a CobbleAuth client GUI button to the Multiplayer screen when enabled in ClientConfig. */
@Mixin(JoinMultiplayerScreen.class)
public abstract class JoinMultiplayerScreenMixin extends Screen {
    private Button cobbleauth$button;

    protected JoinMultiplayerScreenMixin(Component title) {
        super(title);
    }

    @Inject(method = "init", at = @At("TAIL"))
    private void cobbleauth$addKeystoreButton(CallbackInfo ci) {
        if (!ClientConfig.values().showMultiplayerButton()) {
            this.cobbleauth$button = null;
            return;
        }
        this.cobbleauth$button = this.addRenderableWidget(
                Button.builder(
                                Component.translatable("cobbleauth.gui.multiplayer_button"),
                                btn -> ScreenCompat.setScreen(
                                        this.minecraft, CobbleAuthConfigScreens.create(this)))
                        .bounds(this.width - 88, 6, 80, 20)
                        .build());
    }

    @Inject(method = "repositionElements", at = @At("TAIL"))
    private void cobbleauth$repositionKeystoreButton(CallbackInfo ci) {
        if (this.cobbleauth$button != null) {
            this.cobbleauth$button.setX(this.width - 88);
            this.cobbleauth$button.setY(6);
        }
    }
}
