package dev.endoauth.fabric;

//? if fabric {
import dev.endoauth.common.EndoauthCommands;
import net.fabricmc.fabric.api.command.v2.CommandRegistrationCallback;

/** Fabric command registration adapter. */
public final class Commands {
    private Commands() {
    }

    public static void register() {
        CommandRegistrationCallback.EVENT.register(
                (dispatcher, registryAccess, environment) -> EndoauthCommands.register(dispatcher));
    }
}
//?}
