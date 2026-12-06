package dev.endoauth.mixin.client;

import dev.endoauth.client.EndoauthPassphraseScreen;
import dev.endoauth.client.EndoauthPinMismatchScreen;
import dev.endoauth.common.ClientKeystore;
import dev.endoauth.common.InvitePin;
import java.util.Optional;
import net.minecraft.client.Minecraft;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.multiplayer.TransferState;
import net.minecraft.client.multiplayer.resolver.ServerAddress;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.Screen;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/** Handles invite pre-pinning and deferred client keystore unlock prior to multiplayer connect. */
@Mixin(ConnectScreen.class)
public abstract class ConnectScreenMixin {
    @Inject(method = "startConnecting", at = @At("HEAD"), cancellable = true)
    private static void endoauth$beforeConnect(
            Screen parent,
            Minecraft minecraft,
            ServerAddress address,
            ServerData serverData,
            boolean isQuickPlay,
            TransferState transferState,
            CallbackInfo ci) {
        if (minecraft == null) {
            return;
        }
        ServerData effectiveData = serverData;
        if (serverData != null) {
            Optional<InvitePin.ParsedInvite> inviteOpt = InvitePin.parse(serverData.ip);
            if (inviteOpt.isPresent()) {
                InvitePin.ParsedInvite invite = inviteOpt.get();
                String cleanHost = InvitePin.extractHost(serverData.ip);
                ServerData cleanData = new ServerData(serverData.name, cleanHost, serverData.type());
                ClientKeystore.PrePinResult pinResult =
                        ClientKeystore.prePin(invite.normalizedPinKey(), invite.fingerprint());
                if (pinResult == ClientKeystore.PrePinResult.MISMATCH) {
                    String expected = ClientKeystore.getPin(invite.normalizedPinKey());
                    minecraft.gui.setScreen(new EndoauthPinMismatchScreen(
                            parent,
                            invite.normalizedPinKey(),
                            expected,
                            invite.fingerprint(),
                            () -> ConnectScreen.startConnecting(
                                    parent,
                                    minecraft,
                                    ServerAddress.parseString(cleanHost),
                                    cleanData,
                                    isQuickPlay,
                                    transferState)));
                    ci.cancel();
                    return;
                }
                effectiveData = cleanData;
            }
        }

        if (ClientKeystore.isLocked()) {
            final ServerData nextData = effectiveData;
            minecraft.gui.setScreen(new EndoauthPassphraseScreen(
                    parent,
                    () -> ConnectScreen.startConnecting(
                            parent, minecraft, address, nextData, isQuickPlay, transferState)));
            ci.cancel();
        }
    }
}
