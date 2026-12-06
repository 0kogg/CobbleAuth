package dev.cobbleauth.mixin.client;

import dev.cobbleauth.client.CobbleAuthKeystoreScreen;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.multiplayer.JoinMultiplayerScreen;
import net.minecraft.network.chat.Component;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Adds an CobbleAuth keystore and pin management button to the Multiplayer screen. */
@Mixin(JoinMultiplayerScreen.class)
public abstract class JoinMultiplayerScreenMixin extends Screen {
    private Button cobbleauth$button;

    protected JoinMultiplayerScreenMixin(Component title) {
        super(title);
    }

    @Inject(method = "init", at = @At("TAIL"))
    private void cobbleauth$addKeystoreButton(CallbackInfo ci) {
        this.cobbleauth$button = this.addRenderableWidget(
                Button.builder(
                                Component.literal("CobbleAuth"),
                                btn -> {
                                    if (this.minecraft != null) {
                                        this.minecraft.gui.setScreen(new CobbleAuthKeystoreScreen(this));
                                    }
                                })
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
