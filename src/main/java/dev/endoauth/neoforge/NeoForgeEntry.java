package dev.endoauth.neoforge;

//? if neoforge {
/*import dev.endoauth.common.Endoauth;
import dev.endoauth.neoforge.client.ClientHandshake;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLEnvironment;
import net.neoforged.fml.loading.FMLPaths;

@Mod("endoauth")
public final class NeoForgeEntry {
    public NeoForgeEntry(IEventBus modEventBus) {
        Endoauth.init(FMLPaths.CONFIGDIR.get());
        modEventBus.addListener(ServerHandshake::registerPayloads);
        modEventBus.addListener(ServerHandshake::registerConfigurationTasks);
        if (FMLEnvironment.getDist() == Dist.CLIENT) {
            ClientHandshake.init(modEventBus);
        }
        Endoauth.LOGGER.log(System.Logger.Level.INFO, "NeoForge adapter initialized");
    }
}
*///?}
