package dev.cobbleauth.mixin.neoforge;

//? if neoforge {
/*import com.mojang.authlib.GameProfile;
import dev.cobbleauth.mixin.accessor.ServerLoginAccessor;
import dev.cobbleauth.neoforge.ServerHandshake;
import net.minecraft.network.protocol.login.ServerboundCustomQueryAnswerPacket;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.Redirect;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

// Gates vanilla login completion on CobbleAuth's custom query handshake on NeoForge.
@Mixin(ServerLoginPacketListenerImpl.class)
public abstract class ServerLoginQueryMixin {
    @Shadow
    private GameProfile authenticatedProfile;

    @Redirect(
            method = "tick",
            at = @At(
                    value = "INVOKE",
                    target = "Lnet/minecraft/server/network/ServerLoginPacketListenerImpl;verifyLoginAndFinishConnectionSetup(Lcom/mojang/authlib/GameProfile;)V"))
    private void cobbleauth$gateVerifyOnLoginQuery(ServerLoginPacketListenerImpl instance, GameProfile profile) {
        if (ServerHandshake.readyToVerify(instance)) {
            ((ServerLoginAccessor) (Object) instance)
                    .invokeVerifyLoginAndFinishConnectionSetup(this.authenticatedProfile);
        }
    }

    @Inject(method = "handleCustomQueryPacket", at = @At("HEAD"), cancellable = true)
    private void cobbleauth$handleCustomQueryAnswer(ServerboundCustomQueryAnswerPacket packet, CallbackInfo ci) {
        if (ServerHandshake.handleCustomQueryAnswer((ServerLoginPacketListenerImpl) (Object) this, packet)) {
            ci.cancel();
        }
    }
}
*///?}
