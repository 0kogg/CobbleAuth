package dev.cobbleauth.mixin.client;

import dev.cobbleauth.client.CobbleAuthPassphraseScreen;
import dev.cobbleauth.client.CobbleAuthPinMismatchScreen;
import dev.cobbleauth.client.ScreenCompat;
import dev.cobbleauth.common.ClientConfig;
import dev.cobbleauth.common.ClientHandshakeLogic;
import dev.cobbleauth.common.ClientKeystore;
import dev.cobbleauth.common.InvitePin;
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
    private static void cobbleauth$beforeConnect(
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
                if (!invite.inviteToken().isEmpty()) {
                    ClientHandshakeLogic.rememberInviteToken(invite.normalizedPinKey(), invite.inviteToken());
                }
                String cleanHost = InvitePin.extractHost(serverData.ip);
                ServerData cleanData = new ServerData(serverData.name, cleanHost, serverData.type());
                if (ClientConfig.values().autoAcceptInvitePins()) {
                    ClientKeystore.PrePinResult pinResult =
                            ClientKeystore.prePin(invite.normalizedPinKey(), invite.fingerprint());
                    if (pinResult == ClientKeystore.PrePinResult.MISMATCH) {
                        String expected = ClientKeystore.getPin(invite.normalizedPinKey());
                        ScreenCompat.setScreen(minecraft, new CobbleAuthPinMismatchScreen(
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
                }
                effectiveData = cleanData;
            }
        }

        if (ClientKeystore.isLocked() && !ClientKeystore.tryUnlockWithOsKeyring()) {
            final ServerData nextData = effectiveData;
            ScreenCompat.setScreen(minecraft, new CobbleAuthPassphraseScreen(
                    parent,
                    () -> ConnectScreen.startConnecting(
                            parent, minecraft, address, nextData, isQuickPlay, transferState)));
            ci.cancel();
        }
    }
}
