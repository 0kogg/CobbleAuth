package dev.cobbleauth.mixin.accessor;

import com.mojang.authlib.GameProfile;
import net.minecraft.network.Connection;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.gen.Accessor;
import org.spongepowered.asm.mixin.gen.Invoker;

@Mixin(ServerLoginPacketListenerImpl.class)
public interface ServerLoginAccessor {
    @Accessor("server")
    MinecraftServer getServer();

    @Accessor("connection")
    Connection getConnection();

    @Accessor("requestedUsername")
    String getRequestedUsername();

    @Accessor("authenticatedProfile")
    GameProfile getAuthenticatedProfile();

    @Accessor("authenticatedProfile")
    void setAuthenticatedProfile(GameProfile profile);

    @Invoker("startClientVerification")
    void invokeStartClientVerification(GameProfile profile);

    @Invoker("verifyLoginAndFinishConnectionSetup")
    void invokeVerifyLoginAndFinishConnectionSetup(GameProfile profile);
}
