package dev.cobbleauth.common;

import com.mojang.authlib.GameProfile;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.players.NameAndId;
import net.minecraft.server.players.UserWhiteList;
import net.minecraft.server.players.UserWhiteListEntry;

/** Shared helpers for synchronizing CobbleAuth accounts with Minecraft's vanilla {@code whitelist.json}. */
public final class WhitelistSupport {
    private WhitelistSupport() {
    }

    public static boolean isWhitelistedName(UserWhiteList whitelist, String name) {
        if (whitelist == null || name == null || name.isBlank()) {
            return false;
        }
        String trimmed = name.trim();
        if (whitelist.isWhiteListed(NameAndId.createOffline(trimmed))) {
            return true;
        }
        for (UserWhiteListEntry entry : whitelist.getEntries()) {
            NameAndId user = entry.getUser();
            if (user != null && user.name() != null && user.name().equalsIgnoreCase(trimmed)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isWhitelisted(MinecraftServer server, GameProfile profile, Accounts.Account account) {
        if (server == null || profile == null) {
            return false;
        }
        UserWhiteList whitelist = server.getPlayerList().getWhiteList();
        if (whitelist.isWhiteListed(new NameAndId(profile.id(), profile.name()))) {
            return true;
        }
        if (isWhitelistedName(whitelist, profile.name())) {
            return true;
        }
        if (account != null) {
            if (account.profileUuid != null && !account.profileUuid.isBlank()) {
                try {
                    UUID uuid = UUID.fromString(account.profileUuid);
                    if (whitelist.isWhiteListed(new NameAndId(uuid, account.name))) {
                        return true;
                    }
                } catch (IllegalArgumentException ignored) {
                }
            }
            if (isWhitelistedName(whitelist, account.name)) {
                return true;
            }
            for (String alias : account.aliases) {
                if (isWhitelistedName(whitelist, alias)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Syncs a stable {@link GameProfile} into {@code whitelist.json} so renames/UUID upgrades pass
     * vanilla {@code canPlayerLogin}. When whitelist enforcement is active ({@code whitelist_gate=true}
     * or {@code white-list=true}), unwhitelisted players are never re-added silently.
     */
    public static void syncOnLogin(MinecraftServer server, GameProfile effective, Accounts.Account account) {
        if (server == null || effective == null) {
            return;
        }
        try {
            UserWhiteList whitelist = server.getPlayerList().getWhiteList();
            NameAndId id = new NameAndId(effective.id(), effective.name());
            if (whitelist.isWhiteListed(id)) {
                return;
            }
            boolean enforce = CobbleAuth.whitelistGateEnabled() || server.getPlayerList().isUsingWhitelist();
            if (enforce && !isWhitelisted(server, effective, account)) {
                return;
            }
            whitelist.add(new UserWhiteListEntry(id));
            whitelist.save();
            CobbleAuth.LOGGER.log(System.Logger.Level.DEBUG,
                    "Synced vanilla whitelist for " + effective.name());
        } catch (IOException | RuntimeException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR,
                    "Failed to sync vanilla whitelist for " + effective.name(), e);
        }
    }

    public static NameAndId resolveWhitelistId(String name, Accounts.Account account) {
        if (account != null && account.profileUuid != null && !account.profileUuid.isBlank()) {
            try {
                return new NameAndId(UUID.fromString(account.profileUuid), account.name);
            } catch (IllegalArgumentException ignored) {
            }
        }
        return new NameAndId(
                UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8)),
                name);
    }

    public static boolean addToVanillaWhitelist(MinecraftServer server, String name, Accounts.Account account)
            throws IOException {
        UserWhiteList whitelist = server.getPlayerList().getWhiteList();
        NameAndId id = resolveWhitelistId(name, account);
        if (whitelist.isWhiteListed(id) || (account == null && isWhitelistedName(whitelist, name))) {
            return false;
        }
        whitelist.add(new UserWhiteListEntry(id));
        whitelist.save();
        return true;
    }

    public static int removeFromVanillaWhitelist(MinecraftServer server, String name, Accounts.Account account)
            throws IOException {
        UserWhiteList whitelist = server.getPlayerList().getWhiteList();
        List<NameAndId> toRemove = new ArrayList<>();
        if (account != null && account.profileUuid != null && !account.profileUuid.isBlank()) {
            try {
                toRemove.add(new NameAndId(UUID.fromString(account.profileUuid), account.name));
            } catch (IllegalArgumentException ignored) {
            }
        }
        toRemove.add(NameAndId.createOffline(name));
        for (UserWhiteListEntry entry : whitelist.getEntries()) {
            NameAndId user = entry.getUser();
            if (user != null && user.name() != null && user.name().equalsIgnoreCase(name)) {
                toRemove.add(user);
            }
        }
        int removed = 0;
        for (NameAndId id : toRemove) {
            if (whitelist.isWhiteListed(id)) {
                whitelist.remove(id);
                removed++;
            }
        }
        if (removed > 0) {
            whitelist.save();
        }
        return removed;
    }
}
