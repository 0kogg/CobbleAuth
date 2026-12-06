package dev.cobbleauth.fabric;

//? if fabric {
import dev.cobbleauth.common.CobbleAuthCommands;
import net.fabricmc.fabric.api.command.v2.CommandRegistrationCallback;

/** Fabric command registration adapter. */
public final class Commands {
    private Commands() {
    }

    public static void register() {
        CommandRegistrationCallback.EVENT.register(
                (dispatcher, registryAccess, environment) -> CobbleAuthCommands.register(dispatcher));
    }
}
//?}
