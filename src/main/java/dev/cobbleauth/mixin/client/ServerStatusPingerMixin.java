package dev.cobbleauth.mixin.client;

import dev.cobbleauth.client.CobbleAuthServerDataExt;
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.InvitePin;
import dev.cobbleauth.common.StatusBeacon;
import dev.cobbleauth.mixin.StatusBeaconPackets;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.network.protocol.status.ClientboundStatusResponsePacket;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Verifies inbound CAKE status beacons against saved pins when a multiplayer ping finishes. */
@Mixin(targets = "net.minecraft.client.multiplayer.ServerStatusPinger$1")
public abstract class ServerStatusPingerMixin {
    @Shadow
    @Final
    ServerData val$data;

    @Inject(method = "handleStatusResponse", at = @At("RETURN"))
    private void cobbleauth$onStatusResponse(ClientboundStatusResponsePacket packet, CallbackInfo ci) {
        StatusBeacon.Payload payload = StatusBeaconPackets.take(packet);
        if (this.val$data instanceof CobbleAuthServerDataExt ext) {
            String pinKey = InvitePin.normalizePinKey(this.val$data.ip);
            String expectedPin = ClientKeystore.getPin(pinKey, this.val$data.ip);
            ext.cobbleauth$setVerificationResult(StatusBeacon.verify(payload, expectedPin));
        }
    }
}
