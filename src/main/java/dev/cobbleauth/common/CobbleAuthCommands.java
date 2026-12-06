package dev.cobbleauth.common;

import static net.minecraft.commands.Commands.LEVEL_OWNERS;
import static net.minecraft.commands.Commands.argument;
import static net.minecraft.commands.Commands.hasPermission;
import static net.minecraft.commands.Commands.literal;

import com.mojang.brigadier.CommandDispatcher;
import com.mojang.brigadier.arguments.IntegerArgumentType;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import com.mojang.brigadier.suggestion.SuggestionProvider;
import dev.cobbleauth.api.CobbleAuthApi;
import dev.cobbleauth.api.KeyRevoked;
import dev.cobbleauth.api.PremiumBound;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import net.minecraft.ChatFormatting;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.SharedSuggestionProvider;
import net.minecraft.network.chat.ClickEvent;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.HoverEvent;
import net.minecraft.network.chat.MutableComponent;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.players.NameAndId;
import net.minecraft.server.players.UserWhiteListEntry;

/** Shared Brigadier commands for CobbleAuth operators and self-service device management. */
public final class CobbleAuthCommands {
    private static final SuggestionProvider<CommandSourceStack> ACCOUNT_SUGGESTIONS =
            (ctx, builder) -> SharedSuggestionProvider.suggest(
                    CobbleAuth.accounts().all().stream().map(a -> a.name), builder);

    private static final SuggestionProvider<CommandSourceStack> WHITELIST_SUGGESTIONS =
            (ctx, builder) -> SharedSuggestionProvider.suggest(
                    List.of(ctx.getSource().getServer().getPlayerList().getWhiteListNames()), builder);

    private CobbleAuthCommands() {
    }

    public static void register(CommandDispatcher<CommandSourceStack> dispatcher) {
        dispatcher.register(
                literal("cobbleauth")
                        .executes(ctx -> help(ctx.getSource()))
                        .then(literal("help").executes(ctx -> help(ctx.getSource())))
                        .then(literal("mydevices")
                                .requires(CommandSourceStack::isPlayer)
                                .executes(ctx -> myDevices(ctx.getSource()))
                                .then(literal("label")
                                        .then(argument("index", IntegerArgumentType.integer(1))
                                                .then(argument("label", StringArgumentType.greedyString())
                                                        .executes(ctx -> myDevicesLabel(
                                                                ctx.getSource(),
                                                                IntegerArgumentType.getInteger(ctx, "index"),
                                                                StringArgumentType.getString(ctx, "label"))))))
                                .then(literal("revoke")
                                        .then(argument("index", IntegerArgumentType.integer(1))
                                                .executes(ctx -> myDevicesRevoke(
                                                        ctx.getSource(),
                                                        IntegerArgumentType.getInteger(ctx, "index"),
                                                        false))
                                                .then(literal("confirm").executes(ctx -> myDevicesRevoke(
                                                        ctx.getSource(),
                                                        IntegerArgumentType.getInteger(ctx, "index"),
                                                        true)))))
                                .then(literal("recovery")
                                        .executes(ctx -> myDevicesRecovery(ctx.getSource()))))
                        .then(literal("recover")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .then(argument("code", StringArgumentType.word())
                                                .executes(ctx -> recoverAccount(
                                                        ctx.getSource(),
                                                        StringArgumentType.getString(ctx, "name"),
                                                        StringArgumentType.getString(ctx, "code"))))))
                        .then(literal("authorize")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("name", StringArgumentType.word())
                                        .executes(ctx -> authorize(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "name"),
                                                Accounts.Mode.KEY))
                                        .then(literal("key").executes(ctx -> authorize(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "name"),
                                                Accounts.Mode.KEY)))
                                        .then(literal("premium").executes(ctx -> authorize(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "name"),
                                                Accounts.Mode.PREMIUM)))))
                        .then(literal("unauthorize")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .executes(ctx -> unauthorize(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "name")))))
                        .then(literal("reset")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .executes(ctx -> reset(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "name")))))
                        .then(literal("list")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> list(ctx.getSource())))
                        .then(literal("compat")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> compat(ctx.getSource())))
                        .then(literal("fingerprint")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> fingerprint(ctx.getSource(), null))
                                .then(argument("host", StringArgumentType.greedyString())
                                        .executes(ctx -> fingerprint(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "host")))))
                        .then(literal("info")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("target", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .executes(ctx -> info(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "target")))))
                        .then(literal("pending")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> pending(ctx.getSource())))
                        .then(literal("approve")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("target", StringArgumentType.word())
                                        .executes(ctx -> approve(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "target")))))
                        .then(literal("deny")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("target", StringArgumentType.word())
                                        .executes(ctx -> deny(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "target")))))
                        .then(literal("reclaim")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .executes(ctx -> reclaim(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "name"),
                                                null, null, false, false))
                                        .then(literal("confirm")
                                                .executes(ctx -> reclaim(
                                                        ctx.getSource(),
                                                        StringArgumentType.getString(ctx, "name"),
                                                        null, null, false, true)))
                                        .then(literal("move")
                                                .then(argument("newName", StringArgumentType.word())
                                                        .executes(ctx -> reclaim(
                                                                ctx.getSource(),
                                                                StringArgumentType.getString(ctx, "name"),
                                                                null,
                                                                StringArgumentType.getString(ctx, "newName"),
                                                                false, false))
                                                        .then(literal("confirm")
                                                                .executes(ctx -> reclaim(
                                                                        ctx.getSource(),
                                                                        StringArgumentType.getString(ctx, "name"),
                                                                        null,
                                                                        StringArgumentType.getString(ctx, "newName"),
                                                                        false, true)))))
                                        .then(literal("wipe")
                                                .executes(ctx -> reclaim(
                                                        ctx.getSource(),
                                                        StringArgumentType.getString(ctx, "name"),
                                                        null, null, true, false))
                                                .then(literal("confirm")
                                                        .executes(ctx -> reclaim(
                                                                ctx.getSource(),
                                                                StringArgumentType.getString(ctx, "name"),
                                                                null, null, true, true))))
                                        .then(argument("mojangUuid", StringArgumentType.word())
                                                .executes(ctx -> reclaim(
                                                        ctx.getSource(),
                                                        StringArgumentType.getString(ctx, "name"),
                                                        StringArgumentType.getString(ctx, "mojangUuid"),
                                                        null, false, false))
                                                .then(literal("confirm")
                                                        .executes(ctx -> reclaim(
                                                                ctx.getSource(),
                                                                StringArgumentType.getString(ctx, "name"),
                                                                StringArgumentType.getString(ctx, "mojangUuid"),
                                                                null, false, true)))
                                                .then(literal("move")
                                                        .then(argument("newName", StringArgumentType.word())
                                                                .executes(ctx -> reclaim(
                                                                        ctx.getSource(),
                                                                        StringArgumentType.getString(ctx, "name"),
                                                                        StringArgumentType.getString(ctx, "mojangUuid"),
                                                                        StringArgumentType.getString(ctx, "newName"),
                                                                        false, false))
                                                                .then(literal("confirm")
                                                                        .executes(ctx -> reclaim(
                                                                                ctx.getSource(),
                                                                                StringArgumentType.getString(ctx, "name"),
                                                                                StringArgumentType.getString(ctx, "mojangUuid"),
                                                                                StringArgumentType.getString(ctx, "newName"),
                                                                                false, true)))))
                                                .then(literal("wipe")
                                                        .executes(ctx -> reclaim(
                                                                ctx.getSource(),
                                                                StringArgumentType.getString(ctx, "name"),
                                                                StringArgumentType.getString(ctx, "mojangUuid"),
                                                                null, true, false))
                                                        .then(literal("confirm")
                                                                .executes(ctx -> reclaim(
                                                                        ctx.getSource(),
                                                                        StringArgumentType.getString(ctx, "name"),
                                                                        StringArgumentType.getString(ctx, "mojangUuid"),
                                                                        null, true, true)))))))
                        .then(literal("rename")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .then(argument("newName", StringArgumentType.word())
                                                .executes(ctx -> renameAccount(
                                                        ctx.getSource(),
                                                        StringArgumentType.getString(ctx, "name"),
                                                        StringArgumentType.getString(ctx, "newName"))))))
                        .then(literal("merge")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("source", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .then(argument("target", StringArgumentType.word())
                                                .suggests(ACCOUNT_SUGGESTIONS)
                                                .executes(ctx -> mergeAccounts(
                                                        ctx.getSource(),
                                                        StringArgumentType.getString(ctx, "source"),
                                                        StringArgumentType.getString(ctx, "target"),
                                                        false))
                                                .then(literal("confirm")
                                                        .executes(ctx -> mergeAccounts(
                                                                ctx.getSource(),
                                                                StringArgumentType.getString(ctx, "source"),
                                                                StringArgumentType.getString(ctx, "target"),
                                                                true))))))
                        .then(literal("prune")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("days", IntegerArgumentType.integer(1, 3650))
                                        .executes(ctx -> pruneAccounts(
                                                ctx.getSource(),
                                                IntegerArgumentType.getInteger(ctx, "days"),
                                                false))
                                        .then(literal("confirm")
                                                .executes(ctx -> pruneAccounts(
                                                        ctx.getSource(),
                                                        IntegerArgumentType.getInteger(ctx, "days"),
                                                        true)))))
                        .then(literal("lookup")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("query", StringArgumentType.greedyString())
                                        .executes(ctx -> lookup(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "query")))))
                        .then(literal("devices")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .executes(ctx -> devices(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "name")))
                                        .then(literal("allow-enroll")
                                                .executes(ctx -> allowEnroll(
                                                        ctx.getSource(),
                                                        StringArgumentType.getString(ctx, "name"))))
                                        .then(literal("label")
                                                .then(argument("index", IntegerArgumentType.integer(1))
                                                        .then(argument("label", StringArgumentType.greedyString())
                                                                .executes(ctx -> labelDevice(
                                                                        ctx.getSource(),
                                                                        StringArgumentType.getString(ctx, "name"),
                                                                        IntegerArgumentType.getInteger(ctx, "index"),
                                                                        StringArgumentType.getString(ctx, "label"))))))))
                        .then(literal("revoke")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .then(argument("index", IntegerArgumentType.integer(1))
                                                .executes(ctx -> revoke(
                                                        ctx.getSource(),
                                                        StringArgumentType.getString(ctx, "name"),
                                                        IntegerArgumentType.getInteger(ctx, "index"))))))
                        .then(literal("revoke-all")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .executes(ctx -> revokeAll(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "name")))))
                        .then(literal("reload")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> reload(ctx.getSource())))
                        .then(literal("update")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> checkUpdate(ctx.getSource())))
                        .then(literal("stats")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> stats(ctx.getSource())))
                        .then(literal("metrics")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> metrics(ctx.getSource())))
                        .then(literal("audit")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> audit(ctx.getSource(), 20, null))
                                .then(argument("count", IntegerArgumentType.integer(1, 100))
                                        .executes(ctx -> audit(
                                                ctx.getSource(),
                                                IntegerArgumentType.getInteger(ctx, "count"),
                                                null))
                                        .then(argument("filter", StringArgumentType.greedyString())
                                                .executes(ctx -> audit(
                                                        ctx.getSource(),
                                                        IntegerArgumentType.getInteger(ctx, "count"),
                                                        StringArgumentType.getString(ctx, "filter"))))))
                        .then(literal("export")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> exportBackup(ctx.getSource(), false))
                                .then(literal("include-key")
                                        .executes(ctx -> exportBackup(ctx.getSource(), true))))
                        .then(literal("import")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(literal("whitelist")
                                        .executes(ctx -> importWhitelist(ctx.getSource())))
                                .then(literal("usernames")
                                        .then(argument("filename", StringArgumentType.word())
                                                .executes(ctx -> importUsernames(
                                                        ctx.getSource(),
                                                        StringArgumentType.getString(ctx, "filename"))))))
                        .then(buildWhitelistCommand("whitelist")));

        dispatcher.register(buildWhitelistCommand("cawhitelist"));
    }

    private static LiteralArgumentBuilder<CommandSourceStack> buildWhitelistCommand(String root) {
        return literal(root)
                .requires(hasPermission(LEVEL_OWNERS))
                .executes(ctx -> whitelistStatus(ctx.getSource()))
                .then(literal("status").executes(ctx -> whitelistStatus(ctx.getSource())))
                .then(literal("on").executes(ctx -> whitelistToggle(ctx.getSource(), true)))
                .then(literal("off").executes(ctx -> whitelistToggle(ctx.getSource(), false)))
                .then(literal("list").executes(ctx -> whitelistList(ctx.getSource())))
                .then(literal("reload").executes(ctx -> whitelistReload(ctx.getSource())))
                .then(literal("add")
                        .then(argument("player", StringArgumentType.word())
                                .executes(ctx -> whitelistAdd(
                                        ctx.getSource(),
                                        StringArgumentType.getString(ctx, "player"),
                                        null))
                                .then(literal("key").executes(ctx -> whitelistAdd(
                                        ctx.getSource(),
                                        StringArgumentType.getString(ctx, "player"),
                                        Accounts.Mode.KEY)))
                                .then(literal("premium").executes(ctx -> whitelistAdd(
                                        ctx.getSource(),
                                        StringArgumentType.getString(ctx, "player"),
                                        Accounts.Mode.PREMIUM)))))
                .then(literal("remove")
                        .then(argument("player", StringArgumentType.word())
                                .suggests(WHITELIST_SUGGESTIONS)
                                .executes(ctx -> whitelistRemove(
                                        ctx.getSource(),
                                        StringArgumentType.getString(ctx, "player")))));
    }

    public static void notifyEnrollment(
            MinecraftServer server,
            Accounts.Account account,
            String encodedPublicKey,
            String ip) {
        if (account == null) {
            return;
        }
        String fp = fingerprintOf(encodedPublicKey);
        String msg = "[CobbleAuth] New device enrolled for " + account.name + " (fp=" + fp + ", ip=" + ip + ")";
        CobbleAuth.LOGGER.log(System.Logger.Level.INFO, msg);
        if (server == null) {
            return;
        }
        Component alert = Component.literal(msg).withStyle(ChatFormatting.YELLOW);
        for (ServerPlayer player : server.getPlayerList().getPlayers()) {
            if (LEVEL_OWNERS.check(player.permissions())) {
                player.sendSystemMessage(alert);
            }
        }
    }

    private static int help(CommandSourceStack source) {
        boolean isOwner = hasPermission(LEVEL_OWNERS).test(source);
        if (!isOwner) {
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Self-service commands:\n"
                            + "  /cobbleauth help\n"
                            + "  /cobbleauth mydevices\n"
                            + "  /cobbleauth mydevices label <index> <label>\n"
                            + "  /cobbleauth mydevices revoke <index> [confirm]\n"
                            + "  /cobbleauth mydevices recovery"),
                    false);
            return 1;
        }
        source.sendSuccess(() -> Component.literal(
                "[CobbleAuth] Commands:\n"
                        + "  /cobbleauth help\n"
                        + "  /cobbleauth mydevices [label <index> <label> | revoke <index> [confirm] | recovery]\n"
                        + "  /cobbleauth recover <name> <code>\n"
                        + "  /cobbleauth fingerprint [host[:port]]\n"
                        + "  /cobbleauth authorize <name> [key|premium]\n"
                        + "  /cobbleauth unauthorize <name>\n"
                        + "  /cobbleauth reset <name>\n"
                        + "  /cobbleauth list\n"
                        + "  /cobbleauth info <name|uuid>\n"
                        + "  /cobbleauth lookup <ip|subnet|name>\n"
                        + "  /cobbleauth compat\n"
                        + "  /cobbleauth pending\n"
                        + "  /cobbleauth approve <name|uuid>\n"
                        + "  /cobbleauth deny <name|uuid>\n"
                        + "  /cobbleauth reclaim <name> [mojangUuid] [move <newName>|wipe] [confirm]\n"
                        + "  /cobbleauth rename <name> <newName>\n"
                        + "  /cobbleauth merge <source> <target> [confirm]\n"
                        + "  /cobbleauth prune <days> [confirm]\n"
                        + "  /cobbleauth devices <name> [label <index> <label> | allow-enroll]\n"
                        + "  /cobbleauth revoke <name> <index>\n"
                        + "  /cobbleauth revoke-all <name>\n"
                        + "  /cobbleauth reload\n"
                        + "  /cobbleauth update\n"
                        + "  /cobbleauth stats\n"
                        + "  /cobbleauth metrics\n"
                        + "  /cobbleauth audit [count] [filter]\n"
                        + "  /cobbleauth export [include-key]\n"
                        + "  /cobbleauth import <whitelist | usernames <filename>>\n"
                        + "  /cawhitelist <on|off|list|add <name>|remove <name>|reload|status>"),
                false);
        return 1;
    }

    private static int fingerprint(CommandSourceStack source, String hostArg) {
        String fp = CobbleAuth.serverFingerprint();
        String host = (hostArg != null && !hostArg.isBlank()) ? hostArg.trim() : CobbleAuth.serverHost();
        if (host == null || host.isBlank()) {
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Server fingerprint: " + fp
                            + "\n  Tip: pass a host (/cobbleauth fingerprint play.example.net:25565) or set server_host in cobbleauth.properties."),
                    false);
            return 1;
        }

        String uri = InvitePin.formatUri(host, fp);
        String fragment = InvitePin.formatAddressFragment(host, fp);
        MutableComponent out = Component.literal("[CobbleAuth] Server fingerprint: " + fp)
                .append("\n  URI: ")
                .append(copyChip(uri))
                .append("\n  Address: ")
                .append(copyChip(fragment));
        source.sendSuccess(() -> out, false);
        return 1;
    }

    private static int info(CommandSourceStack source, String target) {
        Accounts.Account account = CobbleAuth.accounts().byName(target)
                .or(() -> CobbleAuth.accounts().byProfileUuid(target))
                .orElse(null);
        if (account != null) {
            StringBuilder out = new StringBuilder("[CobbleAuth] Account ")
                    .append(account.name)
                    .append("\n  internalId=").append(account.internalId)
                    .append("\n  mode=").append(account.mode)
                    .append("\n  profileUuid=").append(account.profileUuid.isEmpty() ? "<pending>" : account.profileUuid)
                    .append("\n  allowNextDeviceEnroll=").append(account.allowNextDeviceEnroll);
            if (account.floodgateXuid != null && !account.floodgateXuid.isEmpty()) {
                out.append("\n  xuid=").append(account.floodgateXuid);
            }
            if (!account.aliases.isEmpty()) {
                out.append("\n  aliases=").append(String.join(",", account.aliases));
            }
            if (account.createdEpochMillis > 0) {
                out.append("\n  created=").append(formatEpoch(account.createdEpochMillis));
            }
            if (account.lastLoginEpochMillis > 0) {
                out.append("\n  lastLogin=").append(formatEpoch(account.lastLoginEpochMillis));
            }
            if (!account.recoveryHashes.isEmpty()) {
                out.append("\n  recoveryCodesRemaining=").append(account.recoveryHashes.size());
            }
            List<Accounts.DeviceInfo> devs = CobbleAuth.accounts().devices(account);
            out.append("\n  devices (").append(devs.size()).append("):");
            for (int i = 0; i < devs.size(); i++) {
                out.append("\n    ").append(formatDeviceText(i + 1, devs.get(i), false));
            }
            source.sendSuccess(() -> Component.literal(out.toString()), false);
            return 1;
        }

        PendingApprovals.PendingApproval pending = CobbleAuth.pendingApprovals().byUuid(target)
                .or(() -> CobbleAuth.pendingApprovals().byName(target))
                .orElse(null);
        if (pending != null) {
            StringBuilder out = new StringBuilder("[CobbleAuth] Pending approval ")
                    .append(pending.name())
                    .append("\n  mode=").append(pending.mode())
                    .append("\n  uuid=").append(pending.uuid())
                    .append("\n  ip=").append(pending.ip())
                    .append("\n  created=").append(formatEpoch(pending.createdEpochMillis()));
            if (pending.xuid() != null && !pending.xuid().isEmpty()) {
                out.append("\n  xuid=").append(pending.xuid());
            }
            source.sendSuccess(() -> Component.literal(out.toString()), false);
            return 1;
        }

        source.sendFailure(Component.literal("[CobbleAuth] Unknown account or pending entry: " + target));
        return 0;
    }

    private static int authorize(CommandSourceStack source, String name, Accounts.Mode mode) {
        if (CobbleAuth.accounts().byName(name).isPresent()) {
            source.sendFailure(Component.literal("[CobbleAuth] Account already exists for " + name));
            return 0;
        }
        String profileUuid = mode == Accounts.Mode.KEY
                ? UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8)).toString()
                : "";
        try {
            Accounts.Account account = CobbleAuth.accounts().create(name, mode, profileUuid);
            syncWhitelistAdd(source, account);
            CobbleAuth.audit().record("authorize", source.getTextName(), name,
                    "mode=" + mode.name() + " id=" + account.internalId);
            String note = mode == Accounts.Mode.KEY
                    ? "awaiting first-device enrollment"
                    : "UUID will be pinned on first premium login";
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Authorized " + account.name + " (mode=" + mode + ", uuid=" + profileUuid
                            + "; " + note + ")"),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to authorize " + name, e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to save account for " + name));
            return 0;
        }
    }

    private static int unauthorize(CommandSourceStack source, String name) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown account: " + name));
            return 0;
        }
        try {
            CobbleAuth.accounts().delete(account);
            syncWhitelistRemove(source, account);
            CobbleAuth.audit().record("unauthorize", source.getTextName(), account.name, "id=" + account.internalId);
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Unauthorized " + account.name + " (removed " + account.internalId + ")"),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to unauthorize " + name, e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to remove account for " + name));
            return 0;
        }
    }

    private static int reset(CommandSourceStack source, String name) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown account: " + name));
            return 0;
        }
        int cleared = account.publicKeys.size();
        try {
            CobbleAuth.accounts().clearKeys(account);
            CobbleAuth.audit().record("reset_keys", source.getTextName(), account.name, "cleared=" + cleared);
            CobbleAuthApi.fireKeyRevoked(new KeyRevoked(
                    account.internalId, account.name, "", source.getTextName(), true, Instant.now()));
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Cleared " + cleared + " key(s) for " + account.name
                            + "; next valid login will re-enroll."),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to reset keys for " + name, e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to reset keys for " + name));
            return 0;
        }
    }

    private static int list(CommandSourceStack source) {
        List<Accounts.Account> accounts = CobbleAuth.accounts().all();
        if (accounts.isEmpty()) {
            source.sendSuccess(() -> Component.literal("[CobbleAuth] No authorized accounts."), false);
            return 1;
        }
        StringBuilder out = new StringBuilder("[CobbleAuth] Authorized accounts (").append(accounts.size()).append("):");
        for (Accounts.Account account : accounts) {
            out.append("\n  ").append(account.name)
                    .append(" [").append(account.mode).append("]")
                    .append(" keys=").append(account.publicKeys.size())
                    .append(" uuid=").append(account.profileUuid);
            if (!account.aliases.isEmpty()) {
                out.append(" aliases=").append(String.join(",", account.aliases));
            }
        }
        source.sendSuccess(() -> Component.literal(out.toString()), false);
        return accounts.size();
    }

    private static int devices(CommandSourceStack source, String name) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown account: " + name));
            return 0;
        }
        List<Accounts.DeviceInfo> devs = CobbleAuth.accounts().devices(account);
        if (devs.isEmpty()) {
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] No enrolled devices for " + account.name + " (awaiting first-device enrollment)."),
                    false);
            return 1;
        }
        MutableComponent out = Component.literal(
                "[CobbleAuth] Devices for " + account.name + " (" + devs.size() + "):");
        for (int i = 0; i < devs.size(); i++) {
            int idx = i + 1;
            out.append("\n  ")
                    .append(formatDeviceText(idx, devs.get(i), false))
                    .append(" ")
                    .append(suggestAction("[Revoke]", "/cobbleauth revoke " + account.name + " " + idx,
                            "Prepare /cobbleauth revoke " + account.name + " " + idx, ChatFormatting.RED));
        }
        source.sendSuccess(() -> out, false);
        return devs.size();
    }

    private static int labelDevice(CommandSourceStack source, String name, int index, String label) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown account: " + name));
            return 0;
        }
        List<String> keys = CobbleAuth.accounts().keys(account);
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] Invalid device index " + index + " (expected 1.." + keys.size() + ")."));
            return 0;
        }
        String key = keys.get(index - 1);
        try {
            CobbleAuth.accounts().setKeyLabel(account, key, label);
            CobbleAuth.audit().record("label_device", source.getTextName(), account.name,
                    "index=" + index + " fp=" + fingerprintOf(key) + " label=" + label);
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Labeled device [" + index + "] for " + account.name + " as \"" + label + "\"."),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to label device for " + name, e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to save device label"));
            return 0;
        }
    }

    private static int allowEnroll(CommandSourceStack source, String name) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown account: " + name));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Component.literal("[CobbleAuth] " + account.name + " is a PREMIUM account."));
            return 0;
        }
        int max = CobbleAuth.maxDevicesPerAccount();
        if (max > 0 && account.publicKeys.size() >= max) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] " + account.name + " is already at max_devices_per_account (" + max + ")."));
            return 0;
        }
        try {
            CobbleAuth.accounts().setAllowNextDeviceEnroll(account, true);
            CobbleAuth.audit().record("allow_device_enroll", source.getTextName(), account.name,
                    "keys=" + account.publicKeys.size());
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Enabled one-shot next-device enrollment for " + account.name + "."),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to enable next-device enrollment for " + name, e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to update account"));
            return 0;
        }
    }

    private static int revoke(CommandSourceStack source, String name, int index) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown account: " + name));
            return 0;
        }
        List<String> keys = CobbleAuth.accounts().keys(account);
        if (keys.isEmpty()) {
            source.sendFailure(Component.literal("[CobbleAuth] " + account.name + " has no enrolled devices."));
            return 0;
        }
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] Invalid device index " + index + " (expected 1.." + keys.size() + ")."));
            return 0;
        }
        String targetKey = keys.get(index - 1);
        String fp = fingerprintOf(targetKey);
        try {
            CobbleAuth.accounts().revokeKey(account, targetKey);
            CobbleAuth.audit().record("revoke_key", source.getTextName(), account.name,
                    "index=" + index + " fp=" + fp);
            CobbleAuthApi.fireKeyRevoked(new KeyRevoked(
                    account.internalId, account.name, fp, source.getTextName(), false, Instant.now()));
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Revoked device [" + index + "] (" + fp + ") for " + account.name + "."),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to revoke device for " + name, e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to revoke device for " + name));
            return 0;
        }
    }

    private static int revokeAll(CommandSourceStack source, String name) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown account: " + name));
            return 0;
        }
        int cleared = account.publicKeys.size();
        try {
            CobbleAuth.accounts().revokeAllKeys(account);
            CobbleAuth.audit().record("revoke_all_keys", source.getTextName(), account.name, "cleared=" + cleared);
            CobbleAuthApi.fireKeyRevoked(new KeyRevoked(
                    account.internalId, account.name, "", source.getTextName(), true, Instant.now()));
            disconnectIfOnline(source, account);
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Break-glass: revoked all " + cleared + " device(s) for " + account.name
                            + "; re-enrollment required on next login."),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to revoke all devices for " + name, e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to revoke devices for " + name));
            return 0;
        }
    }

    private static int myDevices(CommandSourceStack source) {
        ServerPlayer player;
        try {
            player = source.getPlayerOrException();
        } catch (Exception e) {
            source.sendFailure(Component.literal("[CobbleAuth] This command must be run by a player."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] No CobbleAuth account bound to your player."));
            return 0;
        }
        List<Accounts.DeviceInfo> devs = CobbleAuth.accounts().devices(account);
        if (devs.isEmpty()) {
            source.sendSuccess(() -> Component.literal("[CobbleAuth] You have no enrolled devices."), false);
            return 1;
        }
        String activeKey = CobbleAuth.sessions().currentKey(player.getUUID());
        MutableComponent out = Component.literal("[CobbleAuth] Your enrolled devices (" + devs.size() + "):");
        for (int i = 0; i < devs.size(); i++) {
            int idx = i + 1;
            Accounts.DeviceInfo dev = devs.get(i);
            boolean current = dev.publicKey.equals(activeKey);
            out.append("\n  ")
                    .append(formatDeviceText(idx, dev, current))
                    .append(" ")
                    .append(suggestAction("[Revoke]",
                            current ? "/cobbleauth mydevices revoke " + idx + " confirm"
                                    : "/cobbleauth mydevices revoke " + idx,
                            current ? "Confirm revoking your active session key"
                                    : "Revoke device [" + idx + "]",
                            ChatFormatting.RED));
        }
        source.sendSuccess(() -> out, false);
        return devs.size();
    }

    private static int myDevicesLabel(CommandSourceStack source, int index, String label) {
        ServerPlayer player;
        try {
            player = source.getPlayerOrException();
        } catch (Exception e) {
            source.sendFailure(Component.literal("[CobbleAuth] This command must be run by a player."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] No CobbleAuth account bound to your player."));
            return 0;
        }
        List<String> keys = CobbleAuth.accounts().keys(account);
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] Invalid device index " + index + " (expected 1.." + keys.size() + ")."));
            return 0;
        }
        String key = keys.get(index - 1);
        try {
            CobbleAuth.accounts().setKeyLabel(account, key, label);
            CobbleAuth.audit().record("self_label_device", player.getScoreboardName(), account.name,
                    "index=" + index + " fp=" + fingerprintOf(key) + " label=" + label);
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Labeled your device [" + index + "] as \"" + label + "\"."), false);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to save self device label", e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to save device label."));
            return 0;
        }
    }

    private static int myDevicesRecovery(CommandSourceStack source) {
        ServerPlayer player;
        try {
            player = source.getPlayerOrException();
        } catch (Exception e) {
            source.sendFailure(Component.literal("[CobbleAuth] This command must be run by a player."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] No CobbleAuth account bound to your player."));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] Recovery codes are only for KEY accounts (mode=" + account.mode + ")."));
            return 0;
        }
        try {
            List<String> codes = CobbleAuth.accounts().generateRecoveryCodes(account, 5);
            CobbleAuth.audit().record("generate_recovery_codes", player.getScoreboardName(), account.name,
                    "count=" + codes.size());
            MutableComponent out = Component.literal(
                    "[CobbleAuth] Generated " + codes.size()
                            + " one-time recovery codes (any previous codes were replaced).\n"
                            + "Save these offline! Give one to an operator with /cobbleauth recover "
                            + account.name + " <code> if you ever lose all devices:");
            for (int i = 0; i < codes.size(); i++) {
                out.append("\n  " + (i + 1) + ". ").append(copyChip(codes.get(i)));
            }
            source.sendSuccess(() -> out, false);
            return codes.size();
        } catch (IOException | IllegalArgumentException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to generate recovery codes", e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to generate recovery codes."));
            return 0;
        }
    }

    private static int recoverAccount(CommandSourceStack source, String name, String code) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown account: " + name));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] Account " + account.name + " is mode " + account.mode + ", not KEY."));
            return 0;
        }
        try {
            if (!CobbleAuth.accounts().consumeRecoveryCode(account, code)) {
                CobbleAuth.audit().record("recovery_code_failed", source.getTextName(), account.name,
                        "id=" + account.internalId);
                source.sendFailure(Component.literal("[CobbleAuth] Invalid or already-used recovery code."));
                return 0;
            }
            CobbleAuth.audit().record("recovery_code_used", source.getTextName(), account.name,
                    "remaining=" + account.recoveryHashes.size());
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Recovery code verified for " + account.name
                            + ". One-shot next-device enrollment is now enabled ("
                            + account.recoveryHashes.size() + " code(s) remaining)."),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed recovery verification for " + name, e);
            source.sendFailure(Component.literal("[CobbleAuth] Recovery failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int pruneAccounts(CommandSourceStack source, int days, boolean confirm) {
        long cutoff = System.currentTimeMillis() - (long) days * 86_400_000L;
        List<Accounts.Account> candidates = CobbleAuth.accounts().findInactiveKeyAccounts(cutoff);
        if (candidates.isEmpty()) {
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] No inactive KEY accounts older than " + days + " day(s)."), false);
            return 0;
        }
        if (!confirm) {
            MutableComponent out = Component.literal(
                    "[CobbleAuth] Dry-run: found " + candidates.size()
                            + " inactive KEY account(s) (no activity for >= " + days + " days):");
            int previewCount = Math.min(15, candidates.size());
            for (int i = 0; i < previewCount; i++) {
                Accounts.Account a = candidates.get(i);
                out.append("\n  " + a.name + " (keys=" + a.publicKeys.size() + ", last="
                        + formatEpoch(CobbleAuth.accounts().lastActivityEpochMillis(a)) + ")");
            }
            if (candidates.size() > previewCount) {
                out.append("\n  ... and " + (candidates.size() - previewCount) + " more.");
            }
            out.append("\nRun with 'confirm': ")
                    .append(suggestAction("[Confirm Prune]", "/cobbleauth prune " + days + " confirm",
                            "Remove " + candidates.size() + " inactive KEY account(s)", ChatFormatting.RED));
            source.sendFailure(out);
            return candidates.size();
        }
        int deleted = 0;
        try {
            for (Accounts.Account a : candidates) {
                disconnectIfOnline(source, a, Messages.kick("unknown_key"));
                syncWhitelistRemove(source, a);
                if (CobbleAuth.accounts().delete(a)) {
                    deleted++;
                }
            }
            CobbleAuth.audit().record("prune_accounts", source.getTextName(), "prune",
                    "days=" + days + " deleted=" + deleted);
            int finalDeleted = deleted;
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Pruned " + finalDeleted + " inactive KEY account(s) older than " + days + " day(s)."),
                    true);
            return deleted;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed pruning accounts", e);
            source.sendFailure(Component.literal("[CobbleAuth] Prune failed after " + deleted + " deletion(s): "
                    + e.getMessage()));
            return deleted;
        }
    }

    private static int mergeAccounts(
            CommandSourceStack source, String sourceName, String targetName, boolean confirm) {
        Accounts.Account src = CobbleAuth.accounts().byCurrentName(sourceName).orElse(null);
        if (src == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown source account: " + sourceName));
            return 0;
        }
        Accounts.Account dst = CobbleAuth.accounts().byCurrentName(targetName).orElse(null);
        if (dst == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown target account: " + targetName));
            return 0;
        }
        if (src.internalId.equals(dst.internalId)) {
            source.sendFailure(Component.literal("[CobbleAuth] Source and target are the same account."));
            return 0;
        }
        if (src.mode != Accounts.Mode.KEY || dst.mode != Accounts.Mode.KEY) {
            source.sendFailure(Component.literal("[CobbleAuth] Both source and target must be KEY accounts."));
            return 0;
        }
        if (!confirm) {
            String cmd = "/cobbleauth merge " + src.name + " " + dst.name + " confirm";
            MutableComponent preview = Component.literal(
                    "[CobbleAuth] Merging KEY '" + src.name + "' (" + src.publicKeys.size()
                            + " key(s), uuid=" + src.profileUuid + ") -> '" + dst.name
                            + "' (uuid=" + dst.profileUuid + ") moves its keys/aliases and removes '"
                            + src.name + "'. Run with 'confirm': ")
                    .append(suggestAction("[Confirm Merge]", cmd, "Confirm merging accounts", ChatFormatting.GOLD));
            source.sendFailure(preview);
            return 0;
        }
        String removedName = src.name;
        String removedId = src.internalId;
        try {
            syncWhitelistRemove(source, src);
            disconnectIfOnline(source, src, Messages.format(
                    "Your account '" + removedName + "' was merged into '" + dst.name + "'.\n"
                            + "Solution:\nChange your launcher username to '" + dst.name + "' to rejoin."));
            int moved = CobbleAuth.accounts().mergeKeyAccounts(src, dst);
            CobbleAuth.audit().record("account_merge", source.getTextName(), dst.name,
                    "source=" + removedName + " sourceId=" + removedId + " movedKeys=" + moved);
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Merged '" + removedName + "' into '" + dst.name + "' ("
                            + moved + " new key(s) moved; target now has " + dst.publicKeys.size() + " key(s))."),
                    true);
            return 1;
        } catch (IOException | IllegalArgumentException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed merging accounts", e);
            source.sendFailure(Component.literal("[CobbleAuth] Merge failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int lookup(CommandSourceStack source, String rawQuery) {
        String q = rawQuery == null ? "" : rawQuery.trim();
        if (q.isEmpty()) {
            source.sendFailure(Component.literal("[CobbleAuth] Usage: /cobbleauth lookup <ip|subnet|name>"));
            return 0;
        }
        String needle = q.toLowerCase(Locale.ROOT);
        List<String> matchedAccounts = new ArrayList<>();
        for (Accounts.Account acc : CobbleAuth.accounts().all()) {
            boolean match = acc.name.toLowerCase(Locale.ROOT).contains(needle)
                    || acc.profileUuid.toLowerCase(Locale.ROOT).equals(needle);
            if (!match) {
                for (String alias : acc.aliases) {
                    if (alias.toLowerCase(Locale.ROOT).contains(needle)) {
                        match = true;
                        break;
                    }
                }
            }
            List<String> devMatches = new ArrayList<>();
            for (Accounts.DeviceInfo dev : CobbleAuth.accounts().devices(acc)) {
                String ip = dev.lastIp == null ? "" : dev.lastIp;
                if (ipMatchesQuery(ip, q)) {
                    match = true;
                    devMatches.add(dev.fingerprint + "@" + ip);
                }
            }
            if (match) {
                matchedAccounts.add(acc.name + " [" + acc.mode + ", id=" + acc.internalId + "]"
                        + (acc.aliases.isEmpty() ? "" : " aliases=" + String.join(",", acc.aliases))
                        + (devMatches.isEmpty() ? "" : " devs=" + String.join(",", devMatches)));
            }
        }

        List<String> matchedPending = new ArrayList<>();
        for (PendingApprovals.PendingApproval p : CobbleAuth.pendingApprovals().all()) {
            if (p.name().toLowerCase(Locale.ROOT).contains(needle)
                    || ipMatchesQuery(p.ip(), q)
                    || p.uuid().equalsIgnoreCase(q)) {
                matchedPending.add(p.name() + " [" + p.mode() + (p.reclaim() ? ",RECLAIM" : "") + "] ip=" + p.ip());
            }
        }

        List<String> auditHits = CobbleAuth.audit().tail(10, q);
        if (matchedAccounts.isEmpty() && matchedPending.isEmpty() && auditHits.isEmpty()) {
            source.sendSuccess(() -> Component.literal("[CobbleAuth] No matches found for '" + q + "'."), false);
            return 0;
        }

        StringBuilder out = new StringBuilder("[CobbleAuth] Lookup for '").append(q).append("':");
        if (!matchedAccounts.isEmpty()) {
            out.append("\n  Accounts (").append(matchedAccounts.size()).append("):");
            for (String m : matchedAccounts) {
                out.append("\n    ").append(m);
            }
        }
        if (!matchedPending.isEmpty()) {
            out.append("\n  Pending (").append(matchedPending.size()).append("):");
            for (String p : matchedPending) {
                out.append("\n    ").append(p);
            }
        }
        if (!auditHits.isEmpty()) {
            out.append("\n  Recent audit hits (").append(auditHits.size()).append("):");
            for (String line : auditHits) {
                out.append("\n    ").append(line);
            }
        }
        source.sendSuccess(() -> Component.literal(out.toString()), false);
        return matchedAccounts.size() + matchedPending.size() + auditHits.size();
    }

    private static boolean ipMatchesQuery(String ip, String query) {
        if (ip == null || ip.isEmpty() || query == null || query.isEmpty()) {
            return false;
        }
        String q = query.trim();
        if (ip.equalsIgnoreCase(q)) {
            return true;
        }
        if (q.endsWith(".0/24")) {
            String prefix = q.substring(0, q.length() - "0/24".length());
            return ip.startsWith(prefix);
        }
        if (q.endsWith("/24") || q.endsWith("/48")) {
            int slash = q.indexOf('/');
            String base = q.substring(0, slash);
            int dot = base.lastIndexOf('.');
            if (dot > 0) {
                return ip.startsWith(base.substring(0, dot + 1));
            }
            int colon = base.lastIndexOf(':');
            if (colon > 0) {
                return ip.toLowerCase(Locale.ROOT).startsWith(base.substring(0, colon + 1).toLowerCase(Locale.ROOT));
            }
        }
        return ip.contains(q);
    }

    private static int myDevicesRevoke(CommandSourceStack source, int index, boolean confirm) {
        ServerPlayer player;
        try {
            player = source.getPlayerOrException();
        } catch (Exception e) {
            source.sendFailure(Component.literal("[CobbleAuth] This command must be run by a player."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] No CobbleAuth account bound to your player."));
            return 0;
        }
        List<String> keys = CobbleAuth.accounts().keys(account);
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] Invalid device index " + index + " (expected 1.." + keys.size() + ")."));
            return 0;
        }
        String targetKey = keys.get(index - 1);
        String activeKey = CobbleAuth.sessions().currentKey(player.getUUID());
        boolean isCurrent = targetKey.equals(activeKey);
        if (isCurrent && !confirm) {
            MutableComponent warn = Component.literal(
                    "[CobbleAuth] Device [" + index + "] is your ACTIVE session key! Re-run with 'confirm': ")
                    .append(suggestAction("[Confirm revoke current device]",
                            "/cobbleauth mydevices revoke " + index + " confirm",
                            "Click to confirm revoking your current session key",
                            ChatFormatting.RED));
            source.sendFailure(warn);
            return 0;
        }
        String fp = fingerprintOf(targetKey);
        try {
            CobbleAuth.accounts().revokeKey(account, targetKey);
            if (isCurrent) {
                CobbleAuth.sessions().clear(player.getUUID());
            }
            CobbleAuth.audit().record("self_revoke_key", player.getScoreboardName(), account.name,
                    "index=" + index + " fp=" + fp + (isCurrent ? " self_current=true" : ""));
            CobbleAuthApi.fireKeyRevoked(new KeyRevoked(
                    account.internalId, account.name, fp, player.getScoreboardName(), false, Instant.now()));
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Revoked device [" + index + "] (" + fp + ")."), false);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to self-revoke device", e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to revoke device."));
            return 0;
        }
    }

    private static int compat(CommandSourceStack source) {
        var report = CobbleAuth.compatReport();
        String text = report == null
                ? "[CobbleAuth] Compatibility report not available yet (server starting?)."
                : report.format();
        source.sendSuccess(() -> Component.literal(text), false);
        return 1;
    }

    private static int pending(CommandSourceStack source) {
        try {
            CobbleAuth.pendingApprovals().pruneExpired(CobbleAuth.pendingTtlHours());
        } catch (IOException ignored) {
            // Non-fatal; stale items still filtered on next save.
        }
        var pending = CobbleAuth.pendingApprovals().all();
        if (pending.isEmpty()) {
            source.sendSuccess(() -> Component.literal("[CobbleAuth] No pending approvals."), false);
            return 1;
        }
        MutableComponent out = Component.literal("[CobbleAuth] Pending approvals (" + pending.size() + "):");
        for (var entry : pending) {
            String xuidPart = (entry.xuid() != null && !entry.xuid().isEmpty())
                    ? " xuid=" + entry.xuid()
                    : "";
            String reclaimTag = entry.reclaim() ? " [RECLAIM]" : "";
            out.append("\n  " + entry.name() + " [" + entry.mode() + "]" + reclaimTag
                            + " uuid=" + entry.uuid() + xuidPart + " ip=" + entry.ip() + " ");
            if (entry.reclaim()) {
                out.append(suggestAction("[Reclaim]", "/cobbleauth reclaim " + entry.name() + " confirm",
                        "Review & confirm name reclaim for " + entry.name(), ChatFormatting.GOLD));
            } else {
                out.append(runAction("[Approve]", "/cobbleauth approve " + entry.uuid(),
                        "Approve " + entry.name(), ChatFormatting.GREEN));
            }
            out.append(" ")
                    .append(runAction("[Deny]", "/cobbleauth deny " + entry.uuid(),
                            "Deny " + entry.name(), ChatFormatting.RED));
        }
        source.sendSuccess(() -> out, false);
        return pending.size();
    }

    private static int approve(CommandSourceStack source, String target) {
        var pending = CobbleAuth.pendingApprovals().byUuid(target)
                .or(() -> CobbleAuth.pendingApprovals().byName(target))
                .orElse(null);
        if (pending == null) {
            source.sendFailure(Component.literal("[CobbleAuth] No pending approval for " + target));
            return 0;
        }
        if (CobbleAuth.accounts().byProfileUuid(pending.uuid()).isPresent()) {
            source.sendFailure(Component.literal("[CobbleAuth] UUID already bound: " + pending.uuid()));
            return 0;
        }
        if (CobbleAuth.accounts().byCurrentName(pending.name()).isPresent()) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] Name already bound to another account: " + pending.name()));
            return 0;
        }
        try {
            Accounts.Mode mode = pending.mode() == null ? Accounts.Mode.PREMIUM : pending.mode();
            Accounts.Account account = CobbleAuth.accounts().create(
                    pending.name(), mode, pending.uuid());
            if (mode == Accounts.Mode.FLOODGATE && pending.xuid() != null && !pending.xuid().isEmpty()) {
                CobbleAuth.accounts().setFloodgateXuid(account, pending.xuid());
            }
            syncWhitelistAdd(source, account);
            CobbleAuth.pendingApprovals().remove(pending.uuid());
            String auditAction = mode == Accounts.Mode.FLOODGATE ? "approve_floodgate" : "approve_premium";
            CobbleAuth.audit().record(auditAction, source.getTextName(), pending.name(),
                    "uuid=" + pending.uuid() + " id=" + account.internalId
                            + (mode == Accounts.Mode.FLOODGATE && pending.xuid() != null
                                    ? " xuid=" + pending.xuid() : ""));
            if (mode == Accounts.Mode.PREMIUM) {
                CobbleAuthApi.firePremiumBound(new PremiumBound(
                        account.internalId, account.name, pending.uuid(),
                        source.getTextName(), false, Instant.now()));
            }
            String label = mode.name().toLowerCase(Locale.ROOT);
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Approved " + label + " " + pending.name() + " (" + pending.uuid() + ")"), true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to approve pending entry " + target, e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to approve " + target));
            return 0;
        }
    }

    private static int deny(CommandSourceStack source, String target) {
        var pending = CobbleAuth.pendingApprovals().byUuid(target)
                .or(() -> CobbleAuth.pendingApprovals().byName(target))
                .orElse(null);
        if (pending == null) {
            source.sendFailure(Component.literal("[CobbleAuth] No pending approval for " + target));
            return 0;
        }
        try {
            Accounts.Mode mode = pending.mode() == null ? Accounts.Mode.PREMIUM : pending.mode();
            String label = mode.name().toLowerCase(Locale.ROOT);
            String auditAction = mode == Accounts.Mode.FLOODGATE ? "deny_floodgate" : "deny_premium";
            CobbleAuth.pendingApprovals().remove(pending.uuid());
            CobbleAuth.audit().record(auditAction, source.getTextName(), pending.name(), "uuid=" + pending.uuid());
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Denied pending " + label + " " + pending.name() + " (" + pending.uuid() + ")."), true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to deny pending entry " + target, e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to remove pending entry for " + target));
            return 0;
        }
    }

    private static int reload(CommandSourceStack source) {
        try {
            String summary = CobbleAuth.reloadConfig();
            CobbleAuth.audit().record("reload_config", source.getTextName(), "cobbleauth.properties", "");
            source.sendSuccess(() -> Component.literal(summary), true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to reload configuration", e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to reload configuration: " + e.getMessage()));
            return 0;
        }
    }

    private static boolean isAvailableForKeyName(String candidate) {
        return Accounts.isValidMinecraftUsername(candidate)
                && CobbleAuth.accounts().byCurrentName(candidate).isEmpty()
                && !CobbleAuth.isReservedName(candidate)
                && CobbleAuth.pendingApprovals().byName(candidate).isEmpty()
                && !CobbleAuth.isProbedPremiumNameReserved(candidate);
    }

    private static int reclaim(
            CommandSourceStack source,
            String name,
            String explicitUuid,
            String explicitNewKeyName,
            boolean wipe,
            boolean confirm) {
        Accounts.Account squatted = CobbleAuth.accounts().byCurrentName(name).orElse(null);
        if (squatted == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown current account: " + name));
            return 0;
        }
        if (squatted.mode != Accounts.Mode.KEY) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] Account " + squatted.name + " is mode " + squatted.mode + ", not KEY."));
            return 0;
        }

        String mojangUuid = explicitUuid;
        PendingApprovals.PendingApproval pending = CobbleAuth.pendingApprovals().byName(name).orElse(null);
        if (mojangUuid == null || mojangUuid.isBlank()) {
            if (pending == null || !pending.reclaim()) {
                source.sendFailure(Component.literal(
                        "[CobbleAuth] No verified Mojang reclaim request queued for " + name
                                + ". Either have the premium player attempt login once or pass an explicit Mojang UUID: "
                                + "/cobbleauth reclaim " + name + " <mojangUuid> confirm"));
                return 0;
            }
            mojangUuid = pending.uuid();
        }
        UUID parsedUuid;
        try {
            parsedUuid = UUID.fromString(mojangUuid.trim());
        } catch (IllegalArgumentException e) {
            source.sendFailure(Component.literal("[CobbleAuth] Invalid Mojang UUID: " + mojangUuid));
            return 0;
        }
        String normalizedUuid = parsedUuid.toString();
        var conflicting = CobbleAuth.accounts().byProfileUuid(normalizedUuid).orElse(null);
        if (conflicting != null && !conflicting.internalId.equals(squatted.internalId)) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] Mojang UUID " + normalizedUuid + " is already bound to account " + conflicting.name));
            return 0;
        }

        String verifiedName = (pending != null && pending.name() != null && !pending.name().isEmpty())
                ? pending.name()
                : squatted.name;
        String movedKeyName = null;
        if (!wipe) {
            if (explicitNewKeyName != null && !explicitNewKeyName.isBlank()) {
                movedKeyName = explicitNewKeyName.trim();
                if (!isAvailableForKeyName(movedKeyName) || movedKeyName.equalsIgnoreCase(verifiedName)) {
                    source.sendFailure(Component.literal(
                            "[CobbleAuth] Target username '" + movedKeyName
                                    + "' is invalid, already in use, or reserved."));
                    return 0;
                }
            } else {
                movedKeyName = CobbleAuth.accounts().nextAvailableSuffixedName(
                        squatted.name, CobbleAuthCommands::isAvailableForKeyName);
            }
        }

        if (!confirm) {
            StringBuilder cmd = new StringBuilder("/cobbleauth reclaim ").append(squatted.name);
            if (explicitUuid != null && !explicitUuid.isBlank()) {
                cmd.append(" ").append(normalizedUuid);
            }
            if (wipe) {
                cmd.append(" wipe confirm");
                MutableComponent warn = Component.literal(
                        "[CobbleAuth] Reclaiming '" + squatted.name + "' (WIPE) from KEY (" + squatted.profileUuid
                                + ") to PREMIUM (" + normalizedUuid + ") revokes " + squatted.publicKeys.size()
                                + " key(s) and CHANGES the profile UUID. Inventories/claims tied to the old UUID"
                                + " will NOT transfer! Run with 'confirm': ")
                        .append(suggestAction("[Confirm Wipe Reclaim]", cmd.toString(),
                                "Confirm destructive mode/UUID reclaim", ChatFormatting.RED));
                source.sendFailure(warn);
                return 0;
            }
            if (explicitNewKeyName != null && !explicitNewKeyName.isBlank()) {
                cmd.append(" move ").append(movedKeyName);
            }
            cmd.append(" confirm");
            MutableComponent preview = Component.literal(
                    "[CobbleAuth] Reclaiming '" + squatted.name + "' will move KEY account ("
                            + squatted.internalId + ", uuid=" + squatted.profileUuid + ", "
                            + squatted.publicKeys.size() + " key(s)) -> '" + movedKeyName
                            + "' (preserving its keys, UUID & inventory) and bind '" + verifiedName
                            + "' to PREMIUM (" + normalizedUuid + "). Run with 'confirm': ")
                    .append(suggestAction("[Confirm Reclaim]", cmd.toString(),
                            "Confirm non-destructive name reclaim", ChatFormatting.GOLD));
            source.sendFailure(preview);
            return 0;
        }

        String oldName = squatted.name;
        String oldUuid = squatted.profileUuid;
        int keyCount = squatted.publicKeys.size();
        try {
            var whitelist = source.getServer().getPlayerList().getWhiteList();
            boolean wasWhitelisted = WhitelistSupport.isWhitelistedName(whitelist, oldName)
                    || whitelist.isWhiteListed(whitelistId(squatted));
            syncWhitelistRemove(source, squatted);

            if (wipe) {
                CobbleAuth.accounts().reclaimToPremium(squatted, normalizedUuid, verifiedName);
                CobbleAuth.pendingApprovals().remove(normalizedUuid);
                CobbleAuth.reserveProbedPremiumName(verifiedName);
                syncWhitelistAdd(source, squatted);
                disconnectIfOnline(source, squatted, Messages.kick("unknown_key"));
                CobbleAuth.audit().record("reclaim_to_premium", source.getTextName(), verifiedName,
                        "mode=wipe oldUuid=" + oldUuid + " newUuid=" + normalizedUuid + " revokedKeys=" + keyCount);
                CobbleAuthApi.fireKeyRevoked(new KeyRevoked(
                        squatted.internalId, verifiedName, "", source.getTextName(), true, Instant.now()));
                CobbleAuthApi.firePremiumBound(new PremiumBound(
                        squatted.internalId, verifiedName, normalizedUuid,
                        source.getTextName(), true, Instant.now()));
                source.sendSuccess(() -> Component.literal(
                        "[CobbleAuth] Reclaimed " + verifiedName + " to PREMIUM (" + normalizedUuid
                                + "); revoked " + keyCount + " key(s). Old UUID was " + oldUuid + "."),
                        true);
                return 1;
            }

            Accounts.Account premiumAccount = CobbleAuth.accounts().reclaimByMovingKeyAccount(
                    squatted, movedKeyName, normalizedUuid, verifiedName);
            CobbleAuth.pendingApprovals().remove(normalizedUuid);
            CobbleAuth.reserveProbedPremiumName(verifiedName);
            if (wasWhitelisted) {
                syncWhitelistAdd(source, squatted);
            }
            syncWhitelistAdd(source, premiumAccount);
            disconnectIfOnline(source, squatted, Messages.format(
                    "Username '" + verifiedName + "' was reclaimed by its Mojang owner.\n"
                            + "Your account and inventory were kept safe under '" + squatted.name + "'.\n"
                            + "Solution:\n"
                            + "Change your launcher username to '" + squatted.name + "' to rejoin."));
            CobbleAuth.audit().record("reclaim_move", source.getTextName(), verifiedName,
                    "movedKeyId=" + squatted.internalId + " movedKeyName=" + squatted.name
                            + " oldUuid=" + oldUuid + " premiumUuid=" + normalizedUuid);
            CobbleAuthApi.firePremiumBound(new PremiumBound(
                    premiumAccount.internalId, verifiedName, normalizedUuid,
                    source.getTextName(), true, Instant.now()));
            final String finalMovedName = squatted.name;
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Reclaimed '" + verifiedName + "' for PREMIUM (" + normalizedUuid
                            + "). Earlier KEY account (" + squatted.internalId + ", uuid=" + oldUuid
                            + ") was moved to '" + finalMovedName + "' with all " + keyCount
                            + " key(s) intact."),
                    true);
            return 1;
        } catch (IOException | IllegalArgumentException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed reclaiming account " + name, e);
            source.sendFailure(Component.literal("[CobbleAuth] Reclaim failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int renameAccount(CommandSourceStack source, String oldName, String newName) {
        Accounts.Account account = CobbleAuth.accounts().byCurrentName(oldName).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[CobbleAuth] Unknown account: " + oldName));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] Only KEY accounts can be renamed (got " + account.mode + ")."));
            return 0;
        }
        String trimmedNew = newName == null ? "" : newName.trim();
        if (!isAvailableForKeyName(trimmedNew)) {
            source.sendFailure(Component.literal(
                    "[CobbleAuth] Target username '" + trimmedNew
                            + "' is invalid (must be 1-16 chars [a-zA-Z0-9_]), already in use, or reserved."));
            return 0;
        }
        String previousName = account.name;
        try {
            var whitelist = source.getServer().getPlayerList().getWhiteList();
            boolean wasWhitelisted = WhitelistSupport.isWhitelistedName(whitelist, previousName)
                    || whitelist.isWhiteListed(whitelistId(account));
            syncWhitelistRemove(source, account);
            CobbleAuth.accounts().rename(account, trimmedNew);
            if (wasWhitelisted) {
                syncWhitelistAdd(source, account);
            }
            disconnectIfOnline(source, account, Messages.format(
                    "Your account was renamed from '" + previousName + "' to '" + account.name + "'.\n"
                            + "Solution:\n"
                            + "Change your launcher username to '" + account.name + "' to rejoin."));
            CobbleAuth.audit().record("admin_rename", source.getTextName(), account.name,
                    "id=" + account.internalId + " old=" + previousName);
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Renamed KEY account '" + previousName + "' -> '" + account.name
                            + "' (id=" + account.internalId + ", uuid=" + account.profileUuid + ")."),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed renaming account " + oldName, e);
            source.sendFailure(Component.literal("[CobbleAuth] Rename failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int stats(CommandSourceStack source) {
        source.sendSuccess(() -> Component.literal(CobbleAuth.stats().format()), false);
        return 1;
    }

    private static int metrics(CommandSourceStack source) {
        String text = MetricsServer.formatPrometheus(CobbleAuth.stats());
        source.sendSuccess(() -> Component.literal(text), false);
        return 1;
    }

    public static void notifyUpdateIfAvailable(ServerPlayer player) {
        if (player == null || !CobbleAuth.updateCheckerEnabled() || !LEVEL_OWNERS.check(player.permissions())) {
            return;
        }
        UpdateChecker.UpdateInfo info = CobbleAuth.updateChecker().latestInfo();
        if (info.state() != UpdateChecker.State.UPDATE_AVAILABLE) {
            return;
        }
        if (!CobbleAuth.updateChecker().markNotified(player.getUUID())) {
            return;
        }
        player.sendSystemMessage(formatUpdateNotice(info));
    }

    private static int checkUpdate(CommandSourceStack source) {
        if (!CobbleAuth.updateCheckerEnabled()) {
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Update checker is disabled (update_checker=false in cobbleauth.properties). "
                            + "Running v" + CobbleAuth.VERSION + "."),
                    false);
            return 1;
        }
        source.sendSuccess(() -> Component.literal("[CobbleAuth] Checking for updates..."), false);
        MinecraftServer server = source.getServer();
        CobbleAuth.updateChecker().checkAsync().thenAccept(info -> {
            Runnable reply = () -> {
                if (info.state() == UpdateChecker.State.UPDATE_AVAILABLE) {
                    source.sendSuccess(() -> formatUpdateNotice(info), false);
                } else {
                    source.sendSuccess(() -> Component.literal("[CobbleAuth] " + info.detail()), false);
                }
            };
            if (server != null) {
                server.execute(reply);
            } else {
                reply.run();
            }
        });
        return 1;
    }

    private static Component formatUpdateNotice(UpdateChecker.UpdateInfo info) {
        MutableComponent link = Component.literal(info.releaseUrl())
                .withStyle(style -> style
                        .withColor(ChatFormatting.AQUA)
                        .withUnderlined(true)
                        .withClickEvent(new ClickEvent.OpenUrl(URI.create(info.releaseUrl())))
                        .withHoverEvent(new HoverEvent.ShowText(Component.literal("Open release page"))));
        return Component.literal("[CobbleAuth] Update available: " + info.latestVersion()
                + " (current: " + info.currentVersion() + ") ")
                .withStyle(ChatFormatting.YELLOW)
                .append(link);
    }

    private static int audit(CommandSourceStack source, int count, String filter) {
        List<String> lines = CobbleAuth.audit().tail(count, filter);
        if (lines.isEmpty()) {
            source.sendSuccess(() -> Component.literal("[CobbleAuth] No matching audit entries."), false);
            return 1;
        }
        StringBuilder out = new StringBuilder("[CobbleAuth] Audit log (").append(lines.size()).append("):");
        for (String line : lines) {
            out.append("\n  ").append(line);
        }
        source.sendSuccess(() -> Component.literal(out.toString()), false);
        return lines.size();
    }

    private static int exportBackup(CommandSourceStack source, boolean includeKey) {
        try {
            BackupExport.ExportResult result = BackupExport.export(CobbleAuth.configDirectory(), includeKey);
            CobbleAuth.audit().record("export_backup", source.getTextName(),
                    result.archivePath().getFileName().toString(), "includeKey=" + result.includedServerKey());
            StringBuilder out = new StringBuilder("[CobbleAuth] Exported backup archive: ")
                    .append(result.archivePath())
                    .append("\n  Included: ").append(String.join(", ", result.includedFiles()));
            if (result.includedServerKey()) {
                out.append("\n  WARNING: Archive includes secret server.key! Store it securely.");
            }
            source.sendSuccess(() -> Component.literal(out.toString()), true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to export CobbleAuth backup", e);
            source.sendFailure(Component.literal("[CobbleAuth] Backup export failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int importWhitelist(CommandSourceStack source) {
        List<AccountImporter.WhitelistEntry> entries = new ArrayList<>();
        for (UserWhiteListEntry entry : source.getServer().getPlayerList().getWhiteList().getEntries()) {
            NameAndId user = entry.getUser();
            if (user != null) {
                entries.add(new AccountImporter.WhitelistEntry(user.id(), user.name()));
            }
        }
        try {
            AccountImporter.ImportResult res = AccountImporter.importWhitelistEntries(entries);
            CobbleAuth.audit().record("import_whitelist", source.getTextName(), "whitelist.json",
                    "key=" + res.importedKey() + " premium=" + res.importedPremium()
                            + " skipped=" + res.skippedExisting());
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Imported whitelist: key=" + res.importedKey()
                            + ", premium=" + res.importedPremium()
                            + ", skippedExisting=" + res.skippedExisting()
                            + ", skippedInvalid=" + res.skippedInvalid()),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Whitelist import failed", e);
            source.sendFailure(Component.literal("[CobbleAuth] Whitelist import failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int importUsernames(CommandSourceStack source, String filename) {
        try {
            AccountImporter.ImportResult res = AccountImporter.importUsernamesFile(
                    CobbleAuth.configDirectory(), filename);
            for (Accounts.Account created : res.createdAccounts()) {
                syncWhitelistAdd(source, created);
            }
            CobbleAuth.audit().record("import_usernames", source.getTextName(), filename,
                    "key=" + res.importedKey() + " skipped=" + res.skippedExisting());
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Imported usernames from " + filename
                            + ": key=" + res.importedKey()
                            + " (awaiting first-device enrollment)"
                            + ", skippedExisting=" + res.skippedExisting()
                            + ", skippedInvalid=" + res.skippedInvalid()),
                    true);
            return 1;
        } catch (IOException | IllegalArgumentException e) {
            source.sendFailure(Component.literal("[CobbleAuth] Import failed: " + e.getMessage()));
            return 0;
        }
    }

    private static Accounts.Account findPlayerAccount(ServerPlayer player) {
        return CobbleAuth.accounts().byProfileUuid(player.getUUID().toString())
                .or(() -> CobbleAuth.accounts().byCurrentName(player.getScoreboardName()))
                .orElse(null);
    }

    private static void disconnectIfOnline(CommandSourceStack source, Accounts.Account account) {
        disconnectIfOnline(source, account, Messages.kick("unknown_key"));
    }

    private static void disconnectIfOnline(
            CommandSourceStack source, Accounts.Account account, Component reason) {
        if (account.profileUuid == null || account.profileUuid.isEmpty()) {
            return;
        }
        try {
            UUID uuid = UUID.fromString(account.profileUuid);
            CobbleAuth.sessions().clear(uuid);
            ServerPlayer online = source.getServer().getPlayerList().getPlayer(uuid);
            if (online != null && online.connection != null) {
                online.connection.disconnect(reason);
            }
        } catch (IllegalArgumentException ignored) {
            // non-UUID profile id
        }
    }

    private static String formatDeviceText(int index, Accounts.DeviceInfo dev, boolean isCurrentSession) {
        StringBuilder sb = new StringBuilder("[").append(index).append("] ").append(dev.fingerprint);
        if (dev.label != null && !dev.label.isEmpty()) {
            sb.append(" \"").append(dev.label).append("\"");
        }
        if (isCurrentSession) {
            sb.append(" [THIS SESSION]");
        }
        sb.append(" lastIp=").append((dev.lastIp == null || dev.lastIp.isEmpty()) ? "-" : dev.lastIp);
        sb.append(" lastSeen=").append(formatEpoch(dev.lastSeenEpochMillis));
        return sb.toString();
    }

    private static String formatEpoch(long epochMillis) {
        return epochMillis <= 0 ? "never" : Instant.ofEpochMilli(epochMillis).toString();
    }

    private static Component copyChip(String value) {
        return Component.literal(value)
                .withStyle(style -> style
                        .withColor(ChatFormatting.AQUA)
                        .withUnderlined(true)
                        .withClickEvent(new ClickEvent.CopyToClipboard(value))
                        .withHoverEvent(new HoverEvent.ShowText(Component.literal("Click to copy"))));
    }

    private static Component runAction(String label, String command, String hover, ChatFormatting color) {
        return Component.literal(label)
                .withStyle(style -> style
                        .withColor(color)
                        .withClickEvent(new ClickEvent.RunCommand(command))
                        .withHoverEvent(new HoverEvent.ShowText(Component.literal(hover))));
    }

    private static Component suggestAction(String label, String command, String hover, ChatFormatting color) {
        return Component.literal(label)
                .withStyle(style -> style
                        .withColor(color)
                        .withClickEvent(new ClickEvent.SuggestCommand(command))
                        .withHoverEvent(new HoverEvent.ShowText(Component.literal(hover))));
    }

    private static NameAndId whitelistId(Accounts.Account account) {
        try {
            return new NameAndId(UUID.fromString(account.profileUuid), account.name);
        } catch (IllegalArgumentException | NullPointerException e) {
            return NameAndId.createOffline(account.name);
        }
    }

    private static void syncWhitelistAdd(CommandSourceStack source, Accounts.Account account) throws IOException {
        if (account.profileUuid == null || account.profileUuid.isEmpty()) {
            return;
        }
        NameAndId id = whitelistId(account);
        var whitelist = source.getServer().getPlayerList().getWhiteList();
        if (!whitelist.isWhiteListed(id)) {
            whitelist.add(new UserWhiteListEntry(id));
            whitelist.save();
        }
    }

    private static void syncWhitelistRemove(CommandSourceStack source, Accounts.Account account) throws IOException {
        var whitelist = source.getServer().getPlayerList().getWhiteList();
        whitelist.remove(whitelistId(account));
        whitelist.save();
    }

    private static int whitelistStatus(CommandSourceStack source) {
        MinecraftServer server = source.getServer();
        boolean vanillaOn = server.isUsingWhitelist();
        boolean gateOn = CobbleAuth.whitelistGateEnabled();
        int count = server.getPlayerList().getWhiteListNames().length;
        source.sendSuccess(() -> Component.literal(
                "[CobbleAuth] Whitelist status: " + (vanillaOn && gateOn ? "ON" : (vanillaOn || gateOn ? "PARTIAL" : "OFF"))
                        + "\n  vanilla white-list=" + (vanillaOn ? "on" : "off")
                        + "\n  cobbleauth whitelist_gate=" + (gateOn ? "true" : "false")
                        + "\n  whitelisted players=" + count),
                false);
        return 1;
    }

    private static int whitelistToggle(CommandSourceStack source, boolean enabled) {
        MinecraftServer server = source.getServer();
        try {
            CobbleAuth.setWhitelistGate(enabled);
            server.setUsingWhitelist(enabled);
            if (enabled) {
                server.kickUnlistedPlayers();
            }
            CobbleAuth.audit().record(enabled ? "whitelist_on" : "whitelist_off",
                    source.getTextName(), "whitelist", enabled ? "enabled" : "disabled");
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Whitelist is now " + (enabled ? "ON" : "OFF")
                            + " (whitelist_gate=" + enabled + ", vanilla whitelist=" + (enabled ? "on" : "off") + ")."),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to update whitelist_gate", e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to update whitelist setting: " + e.getMessage()));
            return 0;
        }
    }

    private static int whitelistList(CommandSourceStack source) {
        String[] names = source.getServer().getPlayerList().getWhiteListNames();
        if (names.length == 0) {
            source.sendSuccess(() -> Component.literal("[CobbleAuth] The whitelist is empty."), false);
            return 1;
        }
        MutableComponent out = Component.literal("[CobbleAuth] Whitelisted players (" + names.length + "):");
        for (String name : names) {
            Accounts.Account acc = CobbleAuth.accounts().byCurrentName(name).orElse(null);
            String state = acc == null
                    ? "awaiting first join"
                    : acc.mode + (acc.mode == Accounts.Mode.KEY ? " keys=" + acc.publicKeys.size() : "");
            out.append("\n  " + name + " [" + state + "] ")
                    .append(runAction("[Remove]", "/cawhitelist remove " + name,
                            "Remove " + name + " from whitelist", ChatFormatting.RED));
        }
        source.sendSuccess(() -> out, false);
        return names.length;
    }

    private static int whitelistAdd(CommandSourceStack source, String playerName, Accounts.Mode optionalMode) {
        MinecraftServer server = source.getServer();
        String trimmed = playerName == null ? "" : playerName.trim();
        if (trimmed.isEmpty()) {
            source.sendFailure(Component.literal("[CobbleAuth] Player name cannot be empty."));
            return 0;
        }
        try {
            Accounts.Account account = CobbleAuth.accounts().byName(trimmed).orElse(null);
            if (account == null && optionalMode != null) {
                String uuid = optionalMode == Accounts.Mode.KEY
                        ? UUID.nameUUIDFromBytes(("OfflinePlayer:" + trimmed).getBytes(StandardCharsets.UTF_8)).toString()
                        : "";
                account = CobbleAuth.accounts().create(trimmed, optionalMode, uuid);
            }
            boolean added = WhitelistSupport.addToVanillaWhitelist(server, trimmed, account);
            CobbleAuth.pendingApprovals().byName(trimmed).ifPresent(pending -> {
                try {
                    CobbleAuth.pendingApprovals().remove(pending.uuid());
                } catch (IOException ignored) {
                }
            });
            if (!added) {
                source.sendSuccess(() -> Component.literal(
                        "[CobbleAuth] " + trimmed + " is already on the whitelist."), false);
                return 1;
            }
            CobbleAuth.audit().record("whitelist_add", source.getTextName(), trimmed,
                    optionalMode == null ? "auto-type" : "mode=" + optionalMode);
            String modeNote = account != null
                    ? "account=" + account.mode
                    : (optionalMode != null ? "mode=" + optionalMode : "supports key, premium, or Bedrock on first join");
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Added " + trimmed + " to the whitelist (" + modeNote + ")."), true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to add " + trimmed + " to whitelist", e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to add " + trimmed + ": " + e.getMessage()));
            return 0;
        }
    }

    private static int whitelistRemove(CommandSourceStack source, String playerName) {
        MinecraftServer server = source.getServer();
        String trimmed = playerName == null ? "" : playerName.trim();
        Accounts.Account account = CobbleAuth.accounts().byName(trimmed).orElse(null);
        try {
            int removed = WhitelistSupport.removeFromVanillaWhitelist(server, trimmed, account);
            CobbleAuth.pendingApprovals().byName(trimmed).ifPresent(pending -> {
                try {
                    CobbleAuth.pendingApprovals().remove(pending.uuid());
                } catch (IOException ignored) {
                }
            });
            if (removed == 0) {
                source.sendFailure(Component.literal(
                        "[CobbleAuth] " + trimmed + " is not on the whitelist."));
                return 0;
            }
            if (server.isUsingWhitelist()) {
                server.kickUnlistedPlayers();
            }
            CobbleAuth.audit().record("whitelist_remove", source.getTextName(), trimmed, "removed=" + removed);
            String extra = account != null
                    ? " (enrolled device keys kept; run /cobbleauth unauthorize " + account.name + " to delete account)"
                    : "";
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Removed " + trimmed + " from the whitelist" + extra + "."), true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to remove " + trimmed + " from whitelist", e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to remove " + trimmed + ": " + e.getMessage()));
            return 0;
        }
    }

    private static int whitelistReload(CommandSourceStack source) {
        MinecraftServer server = source.getServer();
        try {
            server.getPlayerList().reloadWhiteList();
            CobbleAuth.reloadConfig();
            int count = server.getPlayerList().getWhiteListNames().length;
            source.sendSuccess(() -> Component.literal(
                    "[CobbleAuth] Reloaded whitelist (" + count + " entries, whitelist_gate="
                            + CobbleAuth.whitelistGateEnabled() + ")."),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to reload whitelist", e);
            source.sendFailure(Component.literal("[CobbleAuth] Failed to reload whitelist: " + e.getMessage()));
            return 0;
        }
    }

    private static String fingerprintOf(String encodedKey) {
        try {
            return Crypto.fingerprint(Crypto.decodePublicKey(encodedKey));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return "invalid-key";
        }
    }
}
