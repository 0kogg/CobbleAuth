package dev.endoauth.mixin.client;

import dev.endoauth.client.EndoauthKeystoreScreen;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.multiplayer.JoinMultiplayerScreen;
import net.minecraft.network.chat.Component;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Adds an Endoauth keystore and pin management button to the Multiplayer screen. */
@Mixin(JoinMultiplayerScreen.class)
public abstract class JoinMultiplayerScreenMixin extends Screen {
    private Button endoauth$button;

    protected JoinMultiplayerScreenMixin(Component title) {
        super(title);
    }

    @Inject(method = "init", at = @At("TAIL"))
    private void endoauth$addKeystoreButton(CallbackInfo ci) {
        this.endoauth$button = this.addRenderableWidget(
                Button.builder(
                                Component.literal("Endoauth"),
                                btn -> {
                                    if (this.minecraft != null) {
                                        this.minecraft.gui.setScreen(new EndoauthKeystoreScreen(this));
                                    }
                                })
                        .bounds(this.width - 88, 6, 80, 20)
                        .build());
    }

    @Inject(method = "repositionElements", at = @At("TAIL"))
    private void endoauth$repositionKeystoreButton(CallbackInfo ci) {
        if (this.endoauth$button != null) {
            this.endoauth$button.setX(this.width - 88);
            this.endoauth$button.setY(6);
        }
    }
}
