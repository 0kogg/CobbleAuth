package dev.cobbleauth.mixin.neoforge;

//? if neoforge {
/*import dev.cobbleauth.neoforge.client.ClientHandshake;
import net.minecraft.client.Minecraft;
import net.minecraft.client.multiplayer.ClientHandshakePacketListenerImpl;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.network.Connection;
import net.minecraft.network.protocol.login.ClientboundCustomQueryPacket;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

// Handles CobbleAuth login-phase custom queries on the NeoForge client.
@Mixin(ClientHandshakePacketListenerImpl.class)
public abstract class ClientLoginQueryMixin {
    @Shadow
    private Minecraft minecraft;

    @Shadow
    private ServerData serverData;

    @Shadow
    private Connection connection;

    @Inject(method = "handleCustomQuery", at = @At("HEAD"), cancellable = true)
    private void cobbleauth$handleCustomQuery(ClientboundCustomQueryPacket packet, CallbackInfo ci) {
        if (ClientHandshake.handleCustomQuery(this.minecraft, this.connection, this.serverData, packet)) {
            ci.cancel();
        }
    }
}
*///?}
