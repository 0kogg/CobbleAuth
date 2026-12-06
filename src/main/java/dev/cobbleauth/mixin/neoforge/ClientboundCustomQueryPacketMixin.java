package dev.cobbleauth.mixin.neoforge;

//? if neoforge {
/*import dev.cobbleauth.neoforge.LoginPayloads;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.protocol.login.ClientboundCustomQueryPacket;
import net.minecraft.network.protocol.login.custom.CustomQueryPayload;
import net.minecraft.resources.Identifier;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

// Decodes CobbleAuth login-phase challenge/result custom query payloads on NeoForge.
@Mixin(ClientboundCustomQueryPacket.class)
public abstract class ClientboundCustomQueryPacketMixin {
    @Inject(method = "readPayload", at = @At("HEAD"), cancellable = true)
    private static void cobbleauth$readCustomQueryPayload(
            Identifier id,
            FriendlyByteBuf buf,
            CallbackInfoReturnable<CustomQueryPayload> cir) {
        if (!LoginPayloads.isCobbleAuthChannel(id)) {
            return;
        }
        int len = buf.readableBytes();
        if (len < 0 || len > LoginPayloads.MAX_PAYLOAD_SIZE) {
            throw new IllegalArgumentException(
                    "Payload may not be larger than " + LoginPayloads.MAX_PAYLOAD_SIZE + " bytes");
        }
        byte[] bytes = new byte[len];
        buf.readBytes(bytes);
        cir.setReturnValue(new LoginPayloads.RawQueryPayload(id, bytes));
    }
}
*///?}
