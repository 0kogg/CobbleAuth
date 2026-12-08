package dev.cobbleauth.mixin;

import com.google.gson.JsonElement;
import io.netty.buffer.ByteBuf;
import java.util.function.Function;
import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.status.ClientboundStatusResponsePacket;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Redirect;

/** Embeds and extracts the signed {@code cobbleauth} beacon in status response JSON over port 25565. */
@Mixin(ClientboundStatusResponsePacket.class)
public abstract class ClientboundStatusResponsePacketMixin {
    @Redirect(
            method = "<clinit>",
            at = @At(
                    value = "INVOKE",
                    target = "Lnet/minecraft/network/codec/ByteBufCodecs;lenientJson(I)Lnet/minecraft/network/codec/StreamCodec;"))
    private static StreamCodec<ByteBuf, JsonElement> cobbleauth$wrapStatusJsonCodec(int maxLength) {
        StreamCodec<ByteBuf, JsonElement> delegate = ByteBufCodecs.lenientJson(maxLength);
        return new StreamCodec<>() {
            @Override
            public JsonElement decode(ByteBuf buf) {
                JsonElement decoded = delegate.decode(buf);
                StatusBeaconPackets.captureDecodedJson(decoded);
                return decoded;
            }

            @Override
            public void encode(ByteBuf buf, JsonElement value) {
                StatusBeaconPackets.injectOutboundJson(value);
                delegate.encode(buf, value);
            }
        };
    }

    @Redirect(
            method = "<clinit>",
            at = @At(
                    value = "INVOKE",
                    target = "Lnet/minecraft/network/codec/StreamCodec;composite(Lnet/minecraft/network/codec/StreamCodec;Ljava/util/function/Function;Ljava/util/function/Function;)Lnet/minecraft/network/codec/StreamCodec;"))
    private static <B, C, T1> StreamCodec<B, C> cobbleauth$wrapPacketCodec(
            StreamCodec<B, T1> inner, Function<C, T1> getter, Function<T1, C> factory) {
        StreamCodec<B, C> delegate = StreamCodec.composite(inner, getter, factory);
        return new StreamCodec<>() {
            @Override
            public C decode(B buf) {
                StatusBeaconPackets.clearThreadDecoded();
                C packet = delegate.decode(buf);
                if (packet instanceof ClientboundStatusResponsePacket statusPacket) {
                    StatusBeaconPackets.attachDecoded(statusPacket);
                } else {
                    StatusBeaconPackets.clearThreadDecoded();
                }
                return packet;
            }

            @Override
            public void encode(B buf, C value) {
                delegate.encode(buf, value);
            }
        };
    }
}
