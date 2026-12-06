package dev.endoauth.mixin;

import dev.endoauth.common.Endoauth;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/**
 * Phase-timing spike: these trace points tell us whether our custom login-channel
 * verification can run before vanilla finalizes the authenticated profile.
 */
@Mixin(ServerLoginPacketListenerImpl.class)
public abstract class ServerLoginPacketListenerImplMixin {
    @Inject(method = "handleHello", at = @At("HEAD"))
    private void endoauth$traceHandleHello(CallbackInfo ci) {
        Endoauth.LOGGER.log(System.Logger.Level.DEBUG, "LOGIN PHASE: handleHello");
    }

    @Inject(method = "verifyLoginAndFinishConnectionSetup", at = @At("HEAD"))
    private void endoauth$traceVerifyAndFinish(CallbackInfo ci) {
        Endoauth.LOGGER.log(System.Logger.Level.DEBUG, "LOGIN PHASE: verifyLoginAndFinishConnectionSetup");
    }
}
