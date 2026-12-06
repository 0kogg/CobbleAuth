package dev.cobbleauth.mixin.client;

import net.minecraft.client.multiplayer.ClientHandshakePacketListenerImpl;
import net.minecraft.network.chat.Component;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

/**
 * When an unknown name is premium-probed with vanilla State.KEY, a cracked/offline
 * session fails joinServer locally and would never send ServerboundKeyPacket.
 * Swallow that local failure so the server can fall back to the key challenge;
 * a real online server still rejects it in hasJoined.
 */
@Mixin(ClientHandshakePacketListenerImpl.class)
public abstract class ClientHandshakePacketListenerImplMixin {
    @Inject(method = "authenticateServer", at = @At("RETURN"), cancellable = true)
    private void cobbleauth$continueAfterOfflineJoinFailure(String joinServerId, CallbackInfoReturnable<Component> cir) {
        if (cir.getReturnValue() != null) {
            cir.setReturnValue(null);
        }
    }
}
