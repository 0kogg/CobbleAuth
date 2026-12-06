package dev.endoauth.mixin.client;

import dev.endoauth.common.InvitePin;
import net.minecraft.client.multiplayer.resolver.ServerAddress;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.ModifyVariable;

/** Strips #endoauth=<fp> or endoauth://pin?... invite wrappers when parsing server addresses. */
@Mixin(ServerAddress.class)
public abstract class ServerAddressMixin {
    @ModifyVariable(method = "parseString", at = @At("HEAD"), argsOnly = true)
    private static String endoauth$stripInviteOnParse(String address) {
        return InvitePin.extractHost(address);
    }

    @ModifyVariable(method = "isValidAddress", at = @At("HEAD"), argsOnly = true)
    private static String endoauth$stripInviteOnValidate(String address) {
        return InvitePin.extractHost(address);
    }
}
