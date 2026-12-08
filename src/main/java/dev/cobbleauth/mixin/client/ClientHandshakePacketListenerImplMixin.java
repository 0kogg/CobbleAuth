package dev.cobbleauth.mixin.client;

import dev.cobbleauth.client.ScreenCompat;
import net.minecraft.client.Minecraft;
import net.minecraft.client.multiplayer.ClientHandshakePacketListenerImpl;
import net.minecraft.network.Connection;
import net.minecraft.network.DisconnectionDetails;
import net.minecraft.network.chat.Component;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

/**
 * Handles offline-probe continuation and ensures custom CobbleAuth disconnect screens
 * (fingerprint mismatch / version mismatch) aren't overwritten by vanilla's disconnect UI.
 */
@Mixin(ClientHandshakePacketListenerImpl.class)
public abstract class ClientHandshakePacketListenerImplMixin {
    @Shadow
    @Final
    private Minecraft minecraft;

    @Shadow
    @Final
    private Connection connection;

    @Inject(method = "authenticateServer", at = @At("RETURN"), cancellable = true)
    private void cobbleauth$continueAfterOfflineJoinFailure(String joinServerId, CallbackInfoReturnable<Component> cir) {
        if (cir.getReturnValue() != null) {
            cir.setReturnValue(null);
        }
    }

    @Inject(method = "onDisconnect", at = @At("HEAD"), cancellable = true)
    private void cobbleauth$showPendingDisconnectScreen(DisconnectionDetails details, CallbackInfo ci) {
        if (ScreenCompat.tryOpenPendingDisconnectScreen(this.connection, this.minecraft)) {
            ci.cancel();
        }
    }
}
