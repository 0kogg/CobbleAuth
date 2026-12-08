package dev.cobbleauth.mixin.client;

import dev.cobbleauth.client.CobbleAuthServerDataExt;
import dev.cobbleauth.common.StatusBeacon;
import net.minecraft.client.multiplayer.ServerData;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Stores verified CAKE status-beacon results directly on multiplayer {@link ServerData} entries. */
@Mixin(ServerData.class)
public abstract class ServerDataMixin implements CobbleAuthServerDataExt {
    @Unique
    private StatusBeacon.VerificationResult cobbleauth$verification =
            StatusBeacon.VerificationResult.NONE_RESULT;

    @Override
    public StatusBeacon.VerificationResult cobbleauth$getVerificationResult() {
        return this.cobbleauth$verification != null
                ? this.cobbleauth$verification
                : StatusBeacon.VerificationResult.NONE_RESULT;
    }

    @Override
    public void cobbleauth$setVerificationResult(StatusBeacon.VerificationResult result) {
        this.cobbleauth$verification = result != null
                ? result
                : StatusBeacon.VerificationResult.NONE_RESULT;
    }

    @Inject(method = "copyFrom", at = @At("TAIL"))
    private void cobbleauth$copyVerification(ServerData other, CallbackInfo ci) {
        if (other instanceof CobbleAuthServerDataExt ext) {
            this.cobbleauth$verification = ext.cobbleauth$getVerificationResult();
        }
    }
}
