package dev.cobbleauth.mixin.neoforge;

//? if neoforge {
/*import dev.cobbleauth.neoforge.LoginPayloads;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.protocol.login.ServerboundCustomQueryAnswerPacket;
import net.minecraft.network.protocol.login.custom.CustomQueryAnswerPayload;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

// Decodes CobbleAuth login-phase custom query answers on NeoForge.
@Mixin(ServerboundCustomQueryAnswerPacket.class)
public abstract class ServerboundCustomQueryAnswerPacketMixin {
    @Inject(method = "readPayload", at = @At("HEAD"), cancellable = true)
    private static void cobbleauth$readCustomQueryAnswerPayload(
            int transactionId,
            FriendlyByteBuf buf,
            CallbackInfoReturnable<CustomQueryAnswerPayload> cir) {
        if (!LoginPayloads.isCobbleAuthTransaction(transactionId)) {
            return;
        }
        CustomQueryAnswerPayload payload = buf.readNullable(b -> {
            int len = b.readableBytes();
            if (len < 0 || len > LoginPayloads.MAX_PAYLOAD_SIZE) {
                throw new IllegalArgumentException(
                        "Payload may not be larger than " + LoginPayloads.MAX_PAYLOAD_SIZE + " bytes");
            }
            byte[] bytes = new byte[len];
            b.readBytes(bytes);
            return new LoginPayloads.RawQueryAnswerPayload(bytes);
        });
        cir.setReturnValue(payload);
    }
}
*///?}
