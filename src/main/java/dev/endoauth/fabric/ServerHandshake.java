package dev.endoauth.fabric;

//? if fabric {
import dev.endoauth.common.Accounts;
import dev.endoauth.common.Crypto;
import dev.endoauth.common.Endoauth;
import dev.endoauth.common.EndoauthCommands;
import dev.endoauth.common.FloodgateLoginState;
import dev.endoauth.common.Messages;
import dev.endoauth.common.Verifier;
import dev.endoauth.mixin.accessor.ServerLoginAccessor;
import io.netty.buffer.Unpooled;
import com.mojang.authlib.GameProfile;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import net.fabricmc.fabric.api.networking.v1.ServerLoginConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerLoginNetworking;
import net.fabricmc.fabric.mixin.networking.accessor.ServerLoginPacketListenerImplAccessor;
import net.minecraft.network.Connection;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.chat.Component;
import net.minecraft.resources.Identifier;
import net.minecraft.server.players.NameAndId;
import net.minecraft.server.players.UserWhiteListEntry;

/** Fabric server side of the Ed25519 challenge-response login handshake. */
public final class ServerHandshake {
    public static final Identifier CHALLENGE = Identifier.fromNamespaceAndPath(Endoauth.NAMESPACE, "challenge");
    public static final Identifier RESULT = Identifier.fromNamespaceAndPath(Endoauth.NAMESPACE, "result");

    private ServerHandshake() {
    }

    public static void register() {
        ServerLoginConnectionEvents.QUERY_START.register((handler, server, sender, synchronizer) -> {
            Connection connection = ((ServerLoginPacketListenerImplAccessor) handler).getConnection();
            if (connection == null || !connection.isConnected()) {
                return;
            }
            if (((FloodgateLoginState) (Object) handler).endoauth$isFloodgateVerified()) {
                return;
            }

            String name = normalizeName(handler.getUserName());
            Accounts.Account account = Endoauth.accounts().byCurrentName(name).orElse(null);

            // Premium entries use vanilla's own encryption + hasJoined (see PremiumLoginMixin).
            // No custom query is sent, so players without our mod can join normally.
            if (account != null && account.mode == Accounts.Mode.PREMIUM) {
                return;
            }
            GameProfile authenticatedProfile = ((ServerLoginAccessor) (Object) handler).getAuthenticatedProfile();
            if (authenticatedProfile != null && authenticatedProfile.id() != null) {
                Accounts.Account byUuid = Endoauth.accounts()
                        .byProfileUuid(authenticatedProfile.id().toString())
                        .orElse(null);
                if (byUuid != null && byUuid.mode == Accounts.Mode.PREMIUM) {
                    return;
                }
            }
            // An unknown name is allowed through the challenge: a valid key identifies its
            // account and Verifier treats the new name as a rename. Only a name that belongs
            // to a different account is rejected.

            String ip = remoteIp(connection.getRemoteAddress());
            if (!Endoauth.limiter().allow(ip)) {
                Endoauth.stats().recordRateLimited();
                Endoauth.stats().recordFailure("rate_limited");
                deny(sender, "rate_limited");
                return;
            }

            String nonce = Base64.getEncoder().encodeToString(Crypto.randomBytes(24));
            long timestamp = System.currentTimeMillis() / 1000L;
            String encodedServerKey = Crypto.encode(Endoauth.serverPublicKey());
            byte[] signature;
            try {
                signature = Crypto.sign(Endoauth.serverPrivateKey(),
                        Crypto.challengeTranscript(Endoauth.SERVER_ID, Endoauth.serverFingerprint(), nonce, timestamp));
            } catch (GeneralSecurityException e) {
                Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to sign login challenge", e);
                Endoauth.stats().recordFailure("internal_error");
                deny(sender, "internal_error");
                return;
            }

            FriendlyByteBuf challenge = new FriendlyByteBuf(Unpooled.buffer());
            challenge.writeUtf(nonce);
            challenge.writeUtf(Endoauth.SERVER_ID);
            challenge.writeUtf(encodedServerKey);
            challenge.writeLong(timestamp);
            challenge.writeByteArray(signature);

            CompletableFuture<Void> done = new CompletableFuture<>();
            // Fabric routes a login-query response by the outgoing query's channel.
            // The proof therefore arrives on CHALLENGE, not on a separate proof channel.
            ServerLoginNetworking.registerReceiver(handler, CHALLENGE,
                    (mcServer, netHandler, understood, buf, loginSync, responseSender) -> {
                        if (!understood) {
                            Endoauth.stats().recordFailure("requires_mod");
                            deny(netHandler, "requires_mod");
                            done.complete(null);
                            return;
                        }
                        String clientKey;
                        byte[] proof;
                        String proofNonce;
                        long proofTimestamp;
                        String version;
                        try {
                            clientKey = buf.readUtf(2048);
                            proof = buf.readByteArray();
                            proofNonce = buf.readUtf(64);
                            proofTimestamp = buf.readLong();
                            version = buf.isReadable() ? buf.readUtf(64) : "0.0.0";
                        } catch (RuntimeException e) {
                            Endoauth.limiter().recordFailure(ip);
                            Endoauth.stats().recordFailure("malformed_proof");
                            deny(netHandler, "malformed_proof");
                            done.complete(null);
                            return;
                        }

                        mcServer.execute(() -> {
                            if (!nonce.equals(proofNonce) || proofTimestamp != timestamp) {
                                Endoauth.limiter().recordFailure(ip);
                                Endoauth.stats().recordFailure("challenge_mismatch");
                                sendResult(netHandler, false, "challenge_mismatch");
                                deny(netHandler, "challenge_mismatch");
                                Endoauth.LOGGER.log(System.Logger.Level.WARNING,
                                        "Login rejected for " + name + " (challenge_mismatch, client " + version + ")");
                                done.complete(null);
                                return;
                            }

                            byte[] transcript = Verifier.transcript(proofNonce, clientKey, proofTimestamp);
                            Verifier.Result result = Verifier.verify(ip, name, clientKey, proof, transcript, proofNonce);

                            sendResult(netHandler, result.accepted(), result.reason());

                            if (!result.accepted()) {
                                deny(netHandler, result.reason());
                            } else {
                                applyStableProfile(netHandler, result.account(), clientKey);
                                if (result.newlyEnrolled()) {
                                    EndoauthCommands.notifyEnrollment(mcServer, result.account(), clientKey, ip);
                                }
                            }
                            Endoauth.LOGGER.log(System.Logger.Level.INFO,
                                    "Login " + (result.accepted() ? "approved" : "rejected") + " for " + name
                                            + " (" + result.reason() + ", client " + version + ")");
                            done.complete(null);
                        });
                    });

            // The client answers RESULT as a login query too. Registering this no-op
            // handler lets Fabric consume that acknowledgement instead of falling
            // through to vanilla's unexpected-custom-query disconnect.
            ServerLoginNetworking.registerReceiver(handler, RESULT,
                    (mcServer, netHandler, understood, buf, loginSync, responseSender) -> {
                    });

            sender.sendPacket(CHALLENGE, challenge);
            synchronizer.waitFor(done);
        });
        Endoauth.LOGGER.log(System.Logger.Level.DEBUG, "Fabric server handshake registered");
    }

    private static void applyStableProfile(
            net.minecraft.server.network.ServerLoginPacketListenerImpl handler,
            Accounts.Account account,
            String clientKey) {
        if (account == null || account.profileUuid == null || account.profileUuid.isEmpty()) {
            return;
        }
        try {
            UUID stable = UUID.fromString(account.profileUuid);
            ServerLoginAccessor accessor = (ServerLoginAccessor) (Object) handler;
            GameProfile current = accessor.getAuthenticatedProfile();
            if (current == null) {
                return;
            }
            GameProfile effective = (stable.equals(current.id()) && account.name.equals(current.name()))
                    ? current
                    : new GameProfile(stable, account.name, current.properties());
            accessor.setAuthenticatedProfile(effective);
            Endoauth.sessions().record(effective.id(), clientKey);

            var server = accessor.getServer();
            if (server != null) {
                NameAndId id = new NameAndId(effective.id(), effective.name());
                var whitelist = server.getPlayerList().getWhiteList();
                if (!whitelist.isWhiteListed(id)) {
                    whitelist.add(new UserWhiteListEntry(id));
                    whitelist.save();
                }
            }
        } catch (IOException | RuntimeException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to apply stable profile", e);
        }
    }

    private static void sendResult(
            net.minecraft.server.network.ServerLoginPacketListenerImpl handler,
            boolean accepted,
            String reason) {
        FriendlyByteBuf response = new FriendlyByteBuf(Unpooled.buffer());
        response.writeBoolean(accepted);
        response.writeUtf(reason);
        ServerLoginNetworking.getSender(handler).sendPacket(RESULT, response);
    }

    private static String remoteIp(SocketAddress remote) {
        if (remote instanceof InetSocketAddress inet) {
            InetAddress addr = inet.getAddress();
            return addr != null ? addr.getHostAddress() : inet.getHostString();
        }
        return remote == null ? "unknown" : remote.toString();
    }

    private static String normalizeName(String connectionInfo) {
        int index = connectionInfo.lastIndexOf(" (");
        return index == -1 ? connectionInfo : connectionInfo.substring(0, index);
    }

    private static void deny(net.fabricmc.fabric.api.networking.v1.LoginPacketSender sender, String reason) {
        sender.disconnect(kick(reason));
    }

    private static void deny(net.minecraft.server.network.ServerLoginPacketListenerImpl handler, String reason) {
        handler.disconnect(kick(reason));
    }

    private static Component kick(String reason) {
        return Messages.kick(reason);
    }
}
//?}
