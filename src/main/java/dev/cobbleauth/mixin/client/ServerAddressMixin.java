package dev.cobbleauth.mixin.client;

import dev.cobbleauth.common.InvitePin;
import net.minecraft.client.multiplayer.resolver.ServerAddress;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.ModifyVariable;

/** Strips #cobbleauth=<fp> or cobbleauth://pin?... invite wrappers when parsing server addresses. */
@Mixin(ServerAddress.class)
public abstract class ServerAddressMixin {
    @ModifyVariable(method = "parseString", at = @At("HEAD"), argsOnly = true)
    private static String cobbleauth$stripInviteOnParse(String address) {
        return InvitePin.extractHost(address);
    }

    @ModifyVariable(method = "isValidAddress", at = @At("HEAD"), argsOnly = true)
    private static String cobbleauth$stripInviteOnValidate(String address) {
        return InvitePin.extractHost(address);
    }
}
