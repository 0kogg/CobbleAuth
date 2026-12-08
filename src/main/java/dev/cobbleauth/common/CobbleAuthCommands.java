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

    private static final SuggestionProvider<CommandSourceStack> PENDING_SUGGESTIONS =
            (ctx, builder) -> SharedSuggestionProvider.suggest(
                    CobbleAuth.pendingApprovals().all().stream().map(PendingApprovals.PendingApproval::name),
                    builder);

    private static final SuggestionProvider<CommandSourceStack> ACCOUNT_OR_PENDING_SUGGESTIONS =
            (ctx, builder) -> {
                List<String> names = new ArrayList<>();
                for (Accounts.Account a : CobbleAuth.accounts().all()) {
                    names.add(a.name);
                }
                for (PendingApprovals.PendingApproval p : CobbleAuth.pendingApprovals().all()) {
                    names.add(p.name());
                }
                return SharedSuggestionProvider.suggest(names, builder);
            };

    private static final SuggestionProvider<CommandSourceStack> ONLINE_PLAYER_SUGGESTIONS =
            (ctx, builder) -> SharedSuggestionProvider.suggest(
                    ctx.getSource().getServer().getPlayerList().getPlayers().stream()
                            .map(ServerPlayer::getScoreboardName),
                    builder);

    private static final SuggestionProvider<CommandSourceStack> WHITELIST_SUGGESTIONS =
            (ctx, builder) -> SharedSuggestionProvider.suggest(
                    List.of(ctx.getSource().getServer().getPlayerList().getWhiteListNames()), builder);

    private static final SuggestionProvider<CommandSourceStack> WHITELIST_ADD_SUGGESTIONS =
            (ctx, builder) -> {
                var playerList = ctx.getSource().getServer().getPlayerList();
                var whitelist = playerList.getWhiteList();
                return SharedSuggestionProvider.suggest(
                        playerList.getPlayers().stream()
                                .filter(p -> !whitelist.isWhiteListed(new NameAndId(p.getUUID(), p.getScoreboardName())))
                                .map(ServerPlayer::getScoreboardName),
                        builder);
            };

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
                                        .executes(ctx -> myDevicesRecovery(ctx.getSource())))
                                .then(literal("link")
                                        .executes(ctx -> myDevicesLink(ctx.getSource())))
                                .then(literal("allow-once")
                                        .executes(ctx -> myDevicesAllowOnce(ctx.getSource()))))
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
                                        .suggests(ONLINE_PLAYER_SUGGESTIONS)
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
                                        .suggests(ACCOUNT_OR_PENDING_SUGGESTIONS)
                                        .executes(ctx -> info(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "target")))))
                        .then(literal("pending")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> pending(ctx.getSource())))
                        .then(literal("approve")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("target", StringArgumentType.word())
                                        .suggests(PENDING_SUGGESTIONS)
                                        .executes(ctx -> approve(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "target")))))
                        .then(literal("deny")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .then(argument("target", StringArgumentType.word())
                                        .suggests(PENDING_SUGGESTIONS)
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
                                        .then(literal("link")
                                                .executes(ctx -> devicesLink(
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
                        .then(literal("alerts")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> alertsStatus(ctx.getSource()))
                                .then(literal("on").executes(ctx -> alertsToggle(ctx.getSource(), true)))
                                .then(literal("off").executes(ctx -> alertsToggle(ctx.getSource(), false))))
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
                                .suggests(WHITELIST_ADD_SUGGESTIONS)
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
                                        StringArgumentType.getString(ctx, "player")))))
                .then(literal("invite")
                        .executes(ctx -> whitelistInvite(ctx.getSource(), 1, 24))
                        .then(literal("list").executes(ctx -> whitelistInviteList(ctx.getSource())))
                        .then(literal("revoke")
                                .then(argument("id", StringArgumentType.word())
                                        .executes(ctx -> whitelistInviteRevoke(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "id")))))
                        .then(argument("uses", IntegerArgumentType.integer(1, 1000))
                                .executes(ctx -> whitelistInvite(
                                        ctx.getSource(),
                                        IntegerArgumentType.getInteger(ctx, "uses"),
                                        24))
                                .then(argument("hours", IntegerArgumentType.integer(1, 8760))
                                        .executes(ctx -> whitelistInvite(
                                                ctx.getSource(),
                                                IntegerArgumentType.getInteger(ctx, "uses"),
                                                IntegerArgumentType.getInteger(ctx, "hours"))))));
    }

    /** Registers server-side interactive hooks (such as online new-device alerts on unknown_key). */
    public static void installServerHooks(MinecraftServer server) {
        CobbleAuth.setUnknownKeyNotifier((playerName, ip) -> {
            if (server == null || playerName == null || playerName.isBlank()) {
                return;
            }
            server.execute(() -> {
                ServerPlayer online = server.getPlayerList().getPlayerByName(playerName);
                if (online == null) {
                    return;
                }
                Component prompt = Messages.chat(
                                Component.literal("Another device tried to log in as you from ")
                                        .withStyle(ChatFormatting.YELLOW)
                                        .append(Component.literal(ip == null ? "unknown" : ip)
                                                .withStyle(ChatFormatting.WHITE, ChatFormatting.BOLD)))
                        .append("\n  ")
                        .append(runAction("[Allow Next Device Once]", "/cobbleauth mydevices allow-once",
                                "Allow your new PC to enroll automatically on next connect", ChatFormatting.GREEN))
                        .append(" ")
                        .append(runAction("[Get 6-Digit Link Code]", "/cobbleauth mydevices link",
                                "Generate a 5-minute pairing code for the new PC", ChatFormatting.AQUA));
                online.sendSystemMessage(prompt);
            });
        });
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
        CobbleAuth.LOGGER.log(System.Logger.Level.INFO,
                "[CobbleAuth] New device enrolled for " + account.name + " (fp=" + fp + ", ip=" + ip + ")");
        if (server == null || !CobbleAuth.notifyEnrollmentsInChat()) {
            return;
        }
        Component alert = Messages.chat(
                Component.literal("New device linked for ").withStyle(ChatFormatting.YELLOW)
                        .append(Component.literal(account.name).withStyle(ChatFormatting.WHITE, ChatFormatting.BOLD))
                        .append(" ")
                        .append(runAction("[Inspect]", "/cobbleauth info " + account.name,
                                "Inspect " + account.name + " (fp=" + fp + ")", ChatFormatting.AQUA)));
        for (ServerPlayer player : server.getPlayerList().getPlayers()) {
            if (LEVEL_OWNERS.check(player.permissions())) {
                player.sendSystemMessage(alert);
            }
        }
    }

    private static int help(CommandSourceStack source) {
        boolean isOwner = hasPermission(LEVEL_OWNERS).test(source);
        if (!isOwner) {
            MutableComponent out = Messages.chat(
                    Component.literal("Your Security & Devices").withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD)
                            .append(Component.literal(" — pick an option").withStyle(ChatFormatting.DARK_GRAY)))
                    .append("\n  ").append(runAction("[My Devices]", "/cobbleauth mydevices",
                            "View your registered devices", ChatFormatting.AQUA))
                    .append(" ").append(runAction("[Link New PC]", "/cobbleauth mydevices link",
                            "Get a 5-minute 6-character code to link another PC", ChatFormatting.GREEN))
                    .append(" ").append(runAction("[Recovery Codes]", "/cobbleauth mydevices recovery",
                            "Generate one-time backup recovery codes", ChatFormatting.GOLD))
                    .append(" ").append(suggestAction("[Label]", "/cobbleauth mydevices label 1 ",
                            "Label one of your devices", ChatFormatting.GREEN))
                    .append(" ").append(suggestAction("[Revoke]", "/cobbleauth mydevices revoke ",
                            "Revoke a registered device", ChatFormatting.RED));
            source.sendSuccess(() -> out, false);
            return 1;
        }
        MutableComponent out = Messages.chat(
                Component.literal("Admin Quick Menu").withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD)
                        .append(Component.literal(" — click any action").withStyle(ChatFormatting.DARK_GRAY)))
                .append("\n  ").append(Component.literal("Whitelist: ").withStyle(ChatFormatting.GRAY))
                .append(runAction("[Status]", "/cawhitelist", "Check whitelist status", ChatFormatting.GREEN))
                .append(" ").append(runAction("[On]", "/cawhitelist on", "Enable whitelist", ChatFormatting.GREEN))
                .append(" ").append(runAction("[Off]", "/cawhitelist off", "Disable whitelist", ChatFormatting.RED))
                .append(" ").append(runAction("[List]", "/cawhitelist list", "List whitelisted players", ChatFormatting.AQUA))
                .append(" ").append(suggestAction("[Add]", "/cawhitelist add ", "Add a player to whitelist", ChatFormatting.YELLOW))
                .append(" ").append(runAction("[Invite]", "/cawhitelist invite", "Create signed 1-click invite link", ChatFormatting.GREEN))
                .append("\n  ").append(Component.literal("Players: ").withStyle(ChatFormatting.GRAY))
                .append(runAction("[Players]", "/cobbleauth list", "List registered players", ChatFormatting.AQUA))
                .append(" ").append(runAction("[Pending]", "/cobbleauth pending", "View pending approvals & reclaims", ChatFormatting.GOLD))
                .append(" ").append(suggestAction("[Info]", "/cobbleauth info ", "Inspect a player", ChatFormatting.AQUA))
                .append(" ").append(suggestAction("[Reclaim]", "/cobbleauth reclaim ", "Return a name to its Mojang owner", ChatFormatting.GOLD))
                .append(" ").append(suggestAction("[Rename]", "/cobbleauth rename ", "Rename an offline key player", ChatFormatting.AQUA))
                .append("\n  ").append(Component.literal("Tools: ").withStyle(ChatFormatting.GRAY))
                .append(runAction("[Fingerprint]", "/cobbleauth fingerprint", "Get server pin invite", ChatFormatting.AQUA))
                .append(" ").append(suggestAction("[Lookup]", "/cobbleauth lookup ", "Search IP, subnet, or alias", ChatFormatting.AQUA))
                .append(" ").append(suggestAction("[Prune]", "/cobbleauth prune 30", "Find inactive key accounts", ChatFormatting.YELLOW))
                .append(" ").append(runAction("[Reload]", "/cobbleauth reload", "Reload config", ChatFormatting.GREEN))
                .append(" ").append(runAction("[Alerts]", "/cobbleauth alerts", "Toggle enrollment chat alerts", ChatFormatting.YELLOW))
                .append(" ").append(runAction("[Compat]", "/cobbleauth compat", "Check server compatibility", ChatFormatting.GRAY))
                .append(" ").append(runAction("[Stats]", "/cobbleauth stats", "View auth stats", ChatFormatting.GRAY));
        source.sendSuccess(() -> out, false);
        return 1;
    }

    private static int fingerprint(CommandSourceStack source, String hostArg) {
        String fp = CobbleAuth.serverFingerprint();
        String host = (hostArg != null && !hostArg.isBlank()) ? hostArg.trim() : CobbleAuth.serverHost();
        if (host == null || host.isBlank()) {
            MutableComponent out = Messages.chat(Component.literal("Server fingerprint: ").withStyle(ChatFormatting.GRAY))
                    .append(copyChip(fp))
                    .append("\n  ").append(suggestAction("[Generate Invite Link]", "/cobbleauth fingerprint ",
                            "Pass your server address (e.g. play.example.net:25565)", ChatFormatting.GREEN));
            source.sendSuccess(() -> out, false);
            return 1;
        }

        String uri = InvitePin.formatUri(host, fp);
        String fragment = InvitePin.formatAddressFragment(host, fp);
        MutableComponent out = Messages.chat(Component.literal("Server fingerprint: ").withStyle(ChatFormatting.GRAY))
                .append(copyChip(fp))
                .append("\n  ").append(Component.literal("Invite URI: ").withStyle(ChatFormatting.GRAY)).append(copyChip(uri))
                .append("\n  ").append(Component.literal("Server IP pin: ").withStyle(ChatFormatting.GRAY)).append(copyChip(fragment));
        source.sendSuccess(() -> out, false);
        return 1;
    }

    private static int info(CommandSourceStack source, String target) {
        Accounts.Account account = CobbleAuth.accounts().byName(target)
                .or(() -> CobbleAuth.accounts().byProfileUuid(target))
                .orElse(null);
        if (account != null) {
            MutableComponent out = Messages.chat(Component.literal(account.name).withStyle(ChatFormatting.WHITE, ChatFormatting.BOLD))
                    .append(" ").append(modeBadge(account.mode))
                    .append("\n  ").append(Component.literal("UUID: ").withStyle(ChatFormatting.GRAY))
                    .append(account.profileUuid.isEmpty()
                            ? Component.literal("pending first join").withStyle(ChatFormatting.DARK_GRAY)
                            : copyChip(account.profileUuid));
            if (!account.aliases.isEmpty()) {
                out.append("\n  ").append(Component.literal("Aliases: ").withStyle(ChatFormatting.GRAY))
                        .append(Component.literal(String.join(", ", account.aliases)).withStyle(ChatFormatting.WHITE));
            }
            if (account.floodgateXuid != null && !account.floodgateXuid.isEmpty()) {
                out.append("\n  ").append(Component.literal("Bedrock XUID: ").withStyle(ChatFormatting.GRAY))
                        .append(Component.literal(account.floodgateXuid).withStyle(ChatFormatting.WHITE));
            }
            if (account.lastLoginEpochMillis > 0 || account.createdEpochMillis > 0) {
                out.append("\n  ").append(Component.literal("Last seen: ").withStyle(ChatFormatting.GRAY))
                        .append(Component.literal(formatRelativeTime(account.lastLoginEpochMillis)).withStyle(ChatFormatting.WHITE))
                        .append(Component.literal(" · Joined: ").withStyle(ChatFormatting.GRAY))
                        .append(Component.literal(formatRelativeTime(account.createdEpochMillis)).withStyle(ChatFormatting.WHITE));
            }
            if (account.mode == Accounts.Mode.KEY) {
                out.append("\n  ").append(Component.literal("Next-device enroll: ").withStyle(ChatFormatting.GRAY))
                        .append(Component.literal(account.allowNextDeviceEnroll ? "allowed" : "locked")
                                .withStyle(account.allowNextDeviceEnroll ? ChatFormatting.GREEN : ChatFormatting.DARK_GRAY));
                if (!account.recoveryHashes.isEmpty()) {
                    out.append(Component.literal(" · Recovery codes: " + account.recoveryHashes.size()).withStyle(ChatFormatting.GRAY));
                }
            }
            List<Accounts.DeviceInfo> devs = CobbleAuth.accounts().devices(account);
            if (account.mode == Accounts.Mode.KEY || !devs.isEmpty()) {
                out.append("\n  ").append(Component.literal("Devices (" + devs.size() + "):").withStyle(ChatFormatting.GRAY));
                for (int i = 0; i < devs.size(); i++) {
                    int idx = i + 1;
                    out.append("\n    ").append(formatDeviceRow(idx, devs.get(i), false))
                            .append(" ").append(suggestAction("[Revoke]", "/cobbleauth revoke " + account.name + " " + idx,
                                    "Revoke device #" + idx, ChatFormatting.RED));
                }
            }
            source.sendSuccess(() -> out, false);
            return 1;
        }

        PendingApprovals.PendingApproval pending = CobbleAuth.pendingApprovals().byUuid(target)
                .or(() -> CobbleAuth.pendingApprovals().byName(target))
                .orElse(null);
        if (pending != null) {
            MutableComponent out = Messages.chat(Component.literal(pending.name()).withStyle(ChatFormatting.YELLOW, ChatFormatting.BOLD))
                    .append(" ").append(modeBadge(pending.mode()))
                    .append(Component.literal(pending.reclaim() ? " · reclaim request" : " · pending approval").withStyle(ChatFormatting.GOLD))
                    .append("\n  ").append(Component.literal("UUID: ").withStyle(ChatFormatting.GRAY)).append(copyChip(pending.uuid()))
                    .append("\n  ").append(Component.literal("Seen: ").withStyle(ChatFormatting.GRAY))
                    .append(Component.literal(formatRelativeTime(pending.createdEpochMillis()) + " · IP: " + pending.ip()).withStyle(ChatFormatting.WHITE));
            source.sendSuccess(() -> out, false);
            return 1;
        }

        source.sendFailure(Messages.chatError("No account or pending entry found for '" + target + "'."));
        return 0;
    }

    private static int authorize(CommandSourceStack source, String name, Accounts.Mode mode) {
        if (CobbleAuth.accounts().byName(name).isPresent()) {
            source.sendFailure(Messages.chatError("An account already exists for " + name + "."));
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
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Authorized ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(account.name).withStyle(ChatFormatting.GREEN))
                            .append(Component.literal(" as " + modeLabel(mode) + ".").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to authorize " + name, e);
            source.sendFailure(Messages.chatError("Failed to save account for " + name + "."));
            return 0;
        }
    }

    private static int unauthorize(CommandSourceStack source, String name) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Messages.chatError("Unknown player: " + name));
            return 0;
        }
        try {
            CobbleAuth.accounts().delete(account);
            syncWhitelistRemove(source, account);
            CobbleAuth.audit().record("unauthorize", source.getTextName(), account.name, "id=" + account.internalId);
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Removed account ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(account.name).withStyle(ChatFormatting.YELLOW))
                            .append(Component.literal(".").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to unauthorize " + name, e);
            source.sendFailure(Messages.chatError("Failed to remove account for " + name + "."));
            return 0;
        }
    }

    private static int reset(CommandSourceStack source, String name) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Messages.chatError("Unknown player: " + name));
            return 0;
        }
        int cleared = account.publicKeys.size();
        try {
            CobbleAuth.accounts().clearKeys(account);
            CobbleAuth.audit().record("reset_keys", source.getTextName(), account.name, "cleared=" + cleared);
            CobbleAuthApi.fireKeyRevoked(new KeyRevoked(
                    account.internalId, account.name, "", source.getTextName(), true, Instant.now()));
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Wiped ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(String.valueOf(cleared)).withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD))
                            .append(Component.literal(" device key(s) for ").withStyle(ChatFormatting.WHITE))
                            .append(Component.literal(account.name).withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD))
                            .append(Component.literal(" — their next login will enroll fresh.").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to reset keys for " + name, e);
            source.sendFailure(Messages.chatError("Failed to reset keys for " + name + "."));
            return 0;
        }
    }

    private static int list(CommandSourceStack source) {
        List<Accounts.Account> accounts = CobbleAuth.accounts().all();
        if (accounts.isEmpty()) {
            source.sendSuccess(() -> Messages.chatMuted("No registered players yet."), false);
            return 1;
        }
        MutableComponent out = Messages.chat(
                Component.literal("Registered players (" + accounts.size() + "):").withStyle(ChatFormatting.WHITE));
        for (Accounts.Account account : accounts) {
            String devText = account.mode == Accounts.Mode.KEY
                    ? " · " + account.publicKeys.size() + " device" + (account.publicKeys.size() == 1 ? "" : "s")
                    : "";
            out.append("\n  ").append(Component.literal("• ").withStyle(ChatFormatting.DARK_GRAY))
                    .append(Component.literal(account.name).withStyle(modeColor(account.mode), ChatFormatting.BOLD))
                    .append(" ").append(modeBadge(account.mode))
                    .append(Component.literal(devText).withStyle(ChatFormatting.GRAY))
                    .append(" ").append(runAction("[Info]", "/cobbleauth info " + account.name,
                            "UUID: " + account.profileUuid
                                    + (account.aliases.isEmpty() ? "" : "\nAliases: " + String.join(", ", account.aliases)),
                            ChatFormatting.AQUA));
        }
        source.sendSuccess(() -> out, false);
        return accounts.size();
    }

    private static int devices(CommandSourceStack source, String name) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Messages.chatError("Unknown player: " + name));
            return 0;
        }
        List<Accounts.DeviceInfo> devs = CobbleAuth.accounts().devices(account);
        if (devs.isEmpty()) {
            source.sendSuccess(() -> Messages.chatMuted(
                    account.name + " has no enrolled devices yet (waiting for first join)."), false);
            return 1;
        }
        MutableComponent out = Messages.chat(
                Component.literal("Devices for " + account.name + " (" + devs.size() + "):").withStyle(ChatFormatting.WHITE));
        for (int i = 0; i < devs.size(); i++) {
            int idx = i + 1;
            out.append("\n  ")
                    .append(formatDeviceRow(idx, devs.get(i), false))
                    .append(" ")
                    .append(suggestAction("[Revoke]", "/cobbleauth revoke " + account.name + " " + idx,
                            "Revoke device #" + idx, ChatFormatting.RED));
        }
        source.sendSuccess(() -> out, false);
        return devs.size();
    }

    private static int labelDevice(CommandSourceStack source, String name, int index, String label) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Messages.chatError("Unknown player: " + name));
            return 0;
        }
        List<String> keys = CobbleAuth.accounts().keys(account);
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Messages.chatError(
                    "Invalid device number " + index + " (choose 1.." + keys.size() + ")."));
            return 0;
        }
        String key = keys.get(index - 1);
        try {
            CobbleAuth.accounts().setKeyLabel(account, key, label);
            CobbleAuth.audit().record("label_device", source.getTextName(), account.name,
                    "index=" + index + " fp=" + fingerprintOf(key) + " label=" + label);
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Labeled device #" + index + " for " + account.name + " as ")
                            .withStyle(ChatFormatting.WHITE)
                            .append(Component.literal("\"" + label + "\"").withStyle(ChatFormatting.AQUA))
                            .append(Component.literal(".").withStyle(ChatFormatting.WHITE))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to label device for " + name, e);
            source.sendFailure(Messages.chatError("Failed to save device label."));
            return 0;
        }
    }

    private static int allowEnroll(CommandSourceStack source, String name) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Messages.chatError("Unknown player: " + name));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Messages.chatError(
                    account.name + " uses " + modeLabel(account.mode) + " login and doesn't use device keys."));
            return 0;
        }
        int max = CobbleAuth.maxDevicesPerAccount();
        if (max > 0 && account.publicKeys.size() >= max) {
            source.sendFailure(Messages.chatError(
                    account.name + " is already at the maximum of " + max + " device(s)."));
            return 0;
        }
        try {
            CobbleAuth.accounts().setAllowNextDeviceEnroll(account, true);
            CobbleAuth.audit().record("allow_device_enroll", source.getTextName(), account.name,
                    "keys=" + account.publicKeys.size());
            source.sendSuccess(() -> Messages.chat(
                    Component.literal(account.name).withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD)
                            .append(Component.literal(" can now link ").withStyle(ChatFormatting.WHITE))
                            .append(Component.literal("1 new device").withStyle(ChatFormatting.AQUA))
                            .append(Component.literal(" on their next login!").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to enable next-device enrollment for " + name, e);
            source.sendFailure(Messages.chatError("Failed to update account."));
            return 0;
        }
    }

    private static int revoke(CommandSourceStack source, String name, int index) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Messages.chatError("Unknown player: " + name));
            return 0;
        }
        List<String> keys = CobbleAuth.accounts().keys(account);
        if (keys.isEmpty()) {
            source.sendFailure(Messages.chatError(account.name + " has no enrolled devices."));
            return 0;
        }
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Messages.chatError(
                    "Invalid device number " + index + " (choose 1.." + keys.size() + ")."));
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
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Revoked device ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal("#" + index).withStyle(ChatFormatting.GOLD))
                            .append(Component.literal(" for ").withStyle(ChatFormatting.WHITE))
                            .append(Component.literal(account.name).withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD))
                            .append(Component.literal(" (" + fp + ").").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to revoke device for " + name, e);
            source.sendFailure(Messages.chatError("Failed to revoke device for " + name + "."));
            return 0;
        }
    }

    private static int revokeAll(CommandSourceStack source, String name) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Messages.chatError("Unknown player: " + name));
            return 0;
        }
        int cleared = account.publicKeys.size();
        try {
            CobbleAuth.accounts().revokeAllKeys(account);
            CobbleAuth.audit().record("revoke_all_keys", source.getTextName(), account.name, "cleared=" + cleared);
            CobbleAuthApi.fireKeyRevoked(new KeyRevoked(
                    account.internalId, account.name, "", source.getTextName(), true, Instant.now()));
            disconnectIfOnline(source, account);
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Locked out & revoked all ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(String.valueOf(cleared)).withStyle(ChatFormatting.RED, ChatFormatting.BOLD))
                            .append(Component.literal(" device(s) for ").withStyle(ChatFormatting.WHITE))
                            .append(Component.literal(account.name).withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD))
                            .append(Component.literal(" — fresh enrollment required.").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to revoke all devices for " + name, e);
            source.sendFailure(Messages.chatError("Failed to revoke devices for " + name + "."));
            return 0;
        }
    }

    private static int myDevices(CommandSourceStack source) {
        ServerPlayer player;
        try {
            player = source.getPlayerOrException();
        } catch (Exception e) {
            source.sendFailure(Messages.chatError("Only players can run this command."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Messages.chatError("No CobbleAuth account is linked to your player."));
            return 0;
        }
        List<Accounts.DeviceInfo> devs = CobbleAuth.accounts().devices(account);
        if (devs.isEmpty()) {
            source.sendSuccess(() -> Messages.chatMuted("You have no enrolled devices."), false);
            return 1;
        }
        String activeKey = CobbleAuth.sessions().currentKey(player.getUUID());
        MutableComponent out = Messages.chat(
                Component.literal("Your enrolled devices (" + devs.size() + "):").withStyle(ChatFormatting.WHITE));
        for (int i = 0; i < devs.size(); i++) {
            int idx = i + 1;
            Accounts.DeviceInfo dev = devs.get(i);
            boolean current = dev.publicKey.equals(activeKey);
            out.append("\n  ")
                    .append(formatDeviceRow(idx, dev, current))
                    .append(" ")
                    .append(suggestAction("[Revoke]",
                            current ? "/cobbleauth mydevices revoke " + idx + " confirm"
                                    : "/cobbleauth mydevices revoke " + idx,
                            current ? "Confirm revoking your active session key"
                                    : "Revoke device #" + idx,
                            ChatFormatting.RED));
        }
        out.append("\n  ")
                .append(runAction("[+ Link New PC (6-Digit Code)]", "/cobbleauth mydevices link",
                        "Generate a 5-minute code for your new PC", ChatFormatting.GREEN))
                .append(" ")
                .append(runAction("[Allow Next PC Once]", "/cobbleauth mydevices allow-once",
                        "Allow one new device without a code on next join", ChatFormatting.AQUA));
        source.sendSuccess(() -> out, false);
        return devs.size();
    }

    private static int myDevicesLabel(CommandSourceStack source, int index, String label) {
        ServerPlayer player;
        try {
            player = source.getPlayerOrException();
        } catch (Exception e) {
            source.sendFailure(Messages.chatError("Only players can run this command."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Messages.chatError("No CobbleAuth account is linked to your player."));
            return 0;
        }
        List<String> keys = CobbleAuth.accounts().keys(account);
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Messages.chatError(
                    "Invalid device number " + index + " (choose 1.." + keys.size() + ")."));
            return 0;
        }
        String key = keys.get(index - 1);
        try {
            CobbleAuth.accounts().setKeyLabel(account, key, label);
            CobbleAuth.audit().record("self_label_device", player.getScoreboardName(), account.name,
                    "index=" + index + " fp=" + fingerprintOf(key) + " label=" + label);
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Labeled device #" + index + " as ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal("\"" + label + "\"").withStyle(ChatFormatting.AQUA))
                            .append(Component.literal(".").withStyle(ChatFormatting.WHITE))),
                    false);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to save self device label", e);
            source.sendFailure(Messages.chatError("Failed to save device label."));
            return 0;
        }
    }

    private static int myDevicesRecovery(CommandSourceStack source) {
        ServerPlayer player;
        try {
            player = source.getPlayerOrException();
        } catch (Exception e) {
            source.sendFailure(Messages.chatError("Only players can run this command."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Messages.chatError("No CobbleAuth account is linked to your player."));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Messages.chatError(
                    "Recovery codes are only needed for Offline Key accounts (yours is " + modeLabel(account.mode) + ")."));
            return 0;
        }
        try {
            List<String> codes = CobbleAuth.accounts().generateRecoveryCodes(account, 5);
            CobbleAuth.audit().record("generate_recovery_codes", player.getScoreboardName(), account.name,
                    "count=" + codes.size());
            MutableComponent out = Messages.chat(
                    Component.literal("Generated " + codes.size() + " one-time recovery codes").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(" (previous codes replaced)").withStyle(ChatFormatting.GRAY)))
                    .append("\n  ").append(Component.literal("Save these offline! Give one to an admin if you ever lose all devices:")
                            .withStyle(ChatFormatting.GRAY));
            for (int i = 0; i < codes.size(); i++) {
                out.append("\n  ").append(Component.literal((i + 1) + ". ").withStyle(ChatFormatting.DARK_GRAY))
                        .append(copyChip(codes.get(i)));
            }
            source.sendSuccess(() -> out, false);
            return codes.size();
        } catch (IOException | IllegalArgumentException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to generate recovery codes", e);
            source.sendFailure(Messages.chatError("Failed to generate recovery codes."));
            return 0;
        }
    }

    private static int recoverAccount(CommandSourceStack source, String name, String code) {
        Accounts.Account account = CobbleAuth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Messages.chatError("Unknown player: " + name));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Messages.chatError(
                    account.name + " uses " + modeLabel(account.mode) + " login and doesn't use recovery codes."));
            return 0;
        }
        try {
            if (!CobbleAuth.accounts().consumeRecoveryCode(account, code)) {
                CobbleAuth.audit().record("recovery_code_failed", source.getTextName(), account.name,
                        "id=" + account.internalId);
                source.sendFailure(Messages.chatError("Invalid or already-used recovery code."));
                return 0;
            }
            CobbleAuth.audit().record("recovery_code_used", source.getTextName(), account.name,
                    "remaining=" + account.recoveryHashes.size());
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Recovery code accepted for ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(account.name).withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD))
                            .append(Component.literal("! Next login can link a new device ").withStyle(ChatFormatting.GRAY))
                            .append(Component.literal("(" + account.recoveryHashes.size() + " left)").withStyle(ChatFormatting.AQUA))
                            .append(Component.literal(".").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed recovery verification for " + name, e);
            source.sendFailure(Messages.chatError("Recovery failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int pruneAccounts(CommandSourceStack source, int days, boolean confirm) {
        long cutoff = System.currentTimeMillis() - (long) days * 86_400_000L;
        List<Accounts.Account> candidates = CobbleAuth.accounts().findInactiveKeyAccounts(cutoff);
        if (candidates.isEmpty()) {
            source.sendSuccess(() -> Messages.chatMuted(
                    "No inactive Offline Key accounts older than " + days + " day(s)."), false);
            return 0;
        }
        if (!confirm) {
            MutableComponent out = Messages.chatWarn(
                    "Found " + candidates.size() + " inactive Offline Key account(s) older than " + days + " days:");
            int previewCount = Math.min(15, candidates.size());
            for (int i = 0; i < previewCount; i++) {
                Accounts.Account a = candidates.get(i);
                long lastActivity = CobbleAuth.accounts().lastActivityEpochMillis(a);
                out.append("\n  ").append(Component.literal("• ").withStyle(ChatFormatting.DARK_GRAY))
                        .append(Component.literal(a.name).withStyle(ChatFormatting.WHITE))
                        .append(Component.literal(" · " + a.publicKeys.size() + " key(s) · seen "
                                + formatRelativeTime(lastActivity)).withStyle(ChatFormatting.GRAY));
            }
            if (candidates.size() > previewCount) {
                out.append("\n  ").append(Component.literal("... and " + (candidates.size() - previewCount) + " more.")
                        .withStyle(ChatFormatting.DARK_GRAY));
            }
            out.append("\n  ").append(suggestAction("[Confirm Prune]", "/cobbleauth prune " + days + " confirm",
                    "Remove " + candidates.size() + " inactive account(s)", ChatFormatting.RED));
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
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Pruned ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(String.valueOf(finalDeleted)).withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD))
                            .append(Component.literal(" inactive account(s) older than ").withStyle(ChatFormatting.WHITE))
                            .append(Component.literal(days + "d").withStyle(ChatFormatting.AQUA))
                            .append(Component.literal(".").withStyle(ChatFormatting.GRAY))),
                    true);
            return deleted;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed pruning accounts", e);
            source.sendFailure(Messages.chatError("Prune failed after " + deleted + " deletion(s): " + e.getMessage()));
            return deleted;
        }
    }

    private static int mergeAccounts(
            CommandSourceStack source, String sourceName, String targetName, boolean confirm) {
        Accounts.Account src = CobbleAuth.accounts().byCurrentName(sourceName).orElse(null);
        if (src == null) {
            source.sendFailure(Messages.chatError("Unknown source player: " + sourceName));
            return 0;
        }
        Accounts.Account dst = CobbleAuth.accounts().byCurrentName(targetName).orElse(null);
        if (dst == null) {
            source.sendFailure(Messages.chatError("Unknown target player: " + targetName));
            return 0;
        }
        if (src.internalId.equals(dst.internalId)) {
            source.sendFailure(Messages.chatError("Source and target are the same account."));
            return 0;
        }
        if (src.mode != Accounts.Mode.KEY || dst.mode != Accounts.Mode.KEY) {
            source.sendFailure(Messages.chatError("Both accounts must use Offline Key login."));
            return 0;
        }
        if (!confirm) {
            String cmd = "/cobbleauth merge " + src.name + " " + dst.name + " confirm";
            MutableComponent preview = Messages.chatWarn(
                    "Merge " + src.name + " (" + src.publicKeys.size() + " key(s)) into " + dst.name + "? ")
                    .append(suggestAction("[Confirm Merge]", cmd, "Moves keys and removes " + src.name, ChatFormatting.GOLD));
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
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Merged ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(removedName).withStyle(ChatFormatting.YELLOW))
                            .append(Component.literal(" → ").withStyle(ChatFormatting.DARK_GRAY))
                            .append(Component.literal(dst.name).withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD))
                            .append(Component.literal(" · ").withStyle(ChatFormatting.DARK_GRAY))
                            .append(Component.literal(moved + " key(s) moved").withStyle(ChatFormatting.AQUA))
                            .append(Component.literal(" (" + dst.publicKeys.size() + " total).").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException | IllegalArgumentException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed merging accounts", e);
            source.sendFailure(Messages.chatError("Merge failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int lookup(CommandSourceStack source, String rawQuery) {
        String q = rawQuery == null ? "" : rawQuery.trim();
        if (q.isEmpty()) {
            source.sendFailure(Messages.chatError("Usage: /cobbleauth lookup <ip|subnet|name>"));
            return 0;
        }
        String needle = q.toLowerCase(Locale.ROOT);
        List<Accounts.Account> matchedAccounts = new ArrayList<>();
        List<String> matchedAccountNotes = new ArrayList<>();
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
                    devMatches.add(ip);
                }
            }
            if (match) {
                matchedAccounts.add(acc);
                String note = acc.aliases.isEmpty() ? "" : "aliases: " + String.join(", ", acc.aliases);
                if (!devMatches.isEmpty()) {
                    note = note.isEmpty() ? "matched IP" : note + " · matched IP";
                }
                matchedAccountNotes.add(note);
            }
        }

        List<PendingApprovals.PendingApproval> matchedPending = new ArrayList<>();
        for (PendingApprovals.PendingApproval p : CobbleAuth.pendingApprovals().all()) {
            if (p.name().toLowerCase(Locale.ROOT).contains(needle)
                    || ipMatchesQuery(p.ip(), q)
                    || p.uuid().equalsIgnoreCase(q)) {
                matchedPending.add(p);
            }
        }

        List<String> auditHits = CobbleAuth.audit().tail(10, q);
        if (matchedAccounts.isEmpty() && matchedPending.isEmpty() && auditHits.isEmpty()) {
            source.sendSuccess(() -> Messages.chatMuted("No matches found for '" + q + "'."), false);
            return 0;
        }

        MutableComponent out = Messages.chat(
                Component.literal("Results for \"" + q + "\":").withStyle(ChatFormatting.WHITE));
        if (!matchedAccounts.isEmpty()) {
            out.append("\n  ").append(Component.literal("Players (" + matchedAccounts.size() + "):").withStyle(ChatFormatting.GRAY));
            for (int i = 0; i < matchedAccounts.size(); i++) {
                Accounts.Account acc = matchedAccounts.get(i);
                String note = matchedAccountNotes.get(i);
                out.append("\n    ").append(Component.literal("• ").withStyle(ChatFormatting.DARK_GRAY))
                        .append(Component.literal(acc.name).withStyle(ChatFormatting.WHITE))
                        .append(" ").append(modeBadge(acc.mode));
                if (!note.isEmpty()) {
                    out.append(Component.literal(" · " + note).withStyle(ChatFormatting.GRAY));
                }
                out.append(" ").append(runAction("[Info]", "/cobbleauth info " + acc.name,
                        "View player details", ChatFormatting.AQUA));
            }
        }
        if (!matchedPending.isEmpty()) {
            out.append("\n  ").append(Component.literal("Pending (" + matchedPending.size() + "):").withStyle(ChatFormatting.GRAY));
            for (PendingApprovals.PendingApproval p : matchedPending) {
                out.append("\n    ").append(Component.literal("• ").withStyle(ChatFormatting.DARK_GRAY))
                        .append(Component.literal(p.name()).withStyle(ChatFormatting.YELLOW))
                        .append(" ").append(modeBadge(p.mode()))
                        .append(Component.literal(" · " + p.ip()).withStyle(ChatFormatting.GRAY));
            }
        }
        if (!auditHits.isEmpty()) {
            out.append("\n  ").append(Component.literal("Audit hits (" + auditHits.size() + "):").withStyle(ChatFormatting.GRAY));
            for (String line : auditHits) {
                out.append("\n    ").append(Component.literal(line).withStyle(ChatFormatting.DARK_GRAY));
            }
        }
        source.sendSuccess(() -> out, false);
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
            source.sendFailure(Messages.chatError("Only players can run this command."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Messages.chatError("No CobbleAuth account is linked to your player."));
            return 0;
        }
        List<String> keys = CobbleAuth.accounts().keys(account);
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Messages.chatError(
                    "Invalid device number " + index + " (choose 1.." + keys.size() + ")."));
            return 0;
        }
        String targetKey = keys.get(index - 1);
        String activeKey = CobbleAuth.sessions().currentKey(player.getUUID());
        boolean isCurrent = targetKey.equals(activeKey);
        if (isCurrent && !confirm) {
            MutableComponent warn = Messages.chatWarn(
                    "Device #" + index + " is your active session key! ")
                    .append(suggestAction("[Confirm Revoke]",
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
            source.sendSuccess(() -> Messages.chat(
                    "Revoked device #" + index + " (" + fp + ")."), false);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to self-revoke device", e);
            source.sendFailure(Messages.chatError("Failed to revoke device."));
            return 0;
        }
    }

    private static int compat(CommandSourceStack source) {
        var report = CobbleAuth.compatReport();
        if (report == null) {
            source.sendSuccess(() -> Messages.chatMuted("Compatibility report is not ready yet."), false);
            return 1;
        }
        int errors = report.errorCount();
        int warnings = report.warningCount();
        ChatFormatting verdictColor = errors > 0
                ? ChatFormatting.RED
                : (warnings > 0 ? ChatFormatting.YELLOW : ChatFormatting.GREEN);
        String verdictText = errors > 0
                ? errors + " issue(s) to fix"
                : (warnings > 0 ? warnings + " warning(s)" : "Ready");

        MutableComponent out = Messages.chat(
                Component.literal("Compatibility: ").withStyle(ChatFormatting.WHITE)
                        .append(Component.literal(verdictText).withStyle(style -> style
                                .withColor(verdictColor)
                                .withBold(true)
                                .withHoverEvent(new HoverEvent.ShowText(Component.literal(report.format()))))))
                .append("\n  ").append(Component.literal("Server mode: ").withStyle(ChatFormatting.GRAY))
                .append(Component.literal(report.onlineMode() ? "Mojang-only" : "Mixed / Offline Key")
                        .withStyle(report.onlineMode() ? ChatFormatting.YELLOW : ChatFormatting.GREEN))
                .append(Component.literal(" · Secure profile: ").withStyle(ChatFormatting.GRAY))
                .append(Component.literal(report.enforceSecureProfile() ? "on" : "off")
                        .withStyle(report.enforceSecureProfile() && !report.onlineMode() ? ChatFormatting.YELLOW : ChatFormatting.WHITE))
                .append(Component.literal(" · Floodgate: ").withStyle(ChatFormatting.GRAY))
                .append(Component.literal(report.floodgatePresent() ? "yes" : "no").withStyle(ChatFormatting.WHITE));

        for (CompatScan.Finding f : report.findings()) {
            if (f.severity() == CompatScan.Severity.ERROR || f.severity() == CompatScan.Severity.WARN) {
                ChatFormatting fColor = f.severity() == CompatScan.Severity.ERROR ? ChatFormatting.RED : ChatFormatting.YELLOW;
                out.append("\n  ").append(Component.literal("• ").withStyle(fColor))
                        .append(Component.literal(f.detail()).withStyle(ChatFormatting.WHITE));
            }
        }
        source.sendSuccess(() -> out, false);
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
            source.sendSuccess(() -> Messages.chatMuted("No pending approvals right now."), false);
            return 1;
        }
        MutableComponent out = Messages.chat(
                Component.literal("Pending approvals (" + pending.size() + "):").withStyle(ChatFormatting.WHITE));
        for (var entry : pending) {
            Accounts.Mode mode = entry.mode() == null ? Accounts.Mode.PREMIUM : entry.mode();
            String hoverDetails = "UUID: " + entry.uuid()
                    + (entry.xuid() != null && !entry.xuid().isEmpty() ? "\nXUID: " + entry.xuid() : "")
                    + "\nIP: " + entry.ip();
            out.append("\n  ").append(Component.literal("• ").withStyle(ChatFormatting.DARK_GRAY))
                    .append(Component.literal(entry.name()).withStyle(style -> style
                            .withColor(ChatFormatting.YELLOW)
                            .withHoverEvent(new HoverEvent.ShowText(Component.literal(hoverDetails)))))
                    .append(" ").append(modeBadge(mode));
            if (entry.reclaim()) {
                out.append(Component.literal(" [Reclaim]").withStyle(ChatFormatting.GOLD));
            }
            out.append(Component.literal(" · " + formatRelativeTime(entry.createdEpochMillis()) + " ").withStyle(ChatFormatting.GRAY));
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
            source.sendFailure(Messages.chatError("No pending request found for " + target + "."));
            return 0;
        }
        if (CobbleAuth.accounts().byProfileUuid(pending.uuid()).isPresent()) {
            source.sendFailure(Messages.chatError("That UUID is already linked to another player."));
            return 0;
        }
        if (CobbleAuth.accounts().byCurrentName(pending.name()).isPresent()) {
            source.sendFailure(Messages.chatError(
                    "Username " + pending.name() + " is already taken by an existing account."));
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
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Approved ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(pending.name()).withStyle(ChatFormatting.GREEN))
                            .append(Component.literal(" (" + modeLabel(mode) + ").").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to approve pending entry " + target, e);
            source.sendFailure(Messages.chatError("Failed to approve " + target + "."));
            return 0;
        }
    }

    private static int deny(CommandSourceStack source, String target) {
        var pending = CobbleAuth.pendingApprovals().byUuid(target)
                .or(() -> CobbleAuth.pendingApprovals().byName(target))
                .orElse(null);
        if (pending == null) {
            source.sendFailure(Messages.chatError("No pending request found for " + target + "."));
            return 0;
        }
        try {
            Accounts.Mode mode = pending.mode() == null ? Accounts.Mode.PREMIUM : pending.mode();
            String auditAction = mode == Accounts.Mode.FLOODGATE ? "deny_floodgate" : "deny_premium";
            CobbleAuth.pendingApprovals().remove(pending.uuid());
            CobbleAuth.audit().record(auditAction, source.getTextName(), pending.name(), "uuid=" + pending.uuid());
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Denied pending request for ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(pending.name()).withStyle(ChatFormatting.YELLOW))
                            .append(Component.literal(" (" + modeLabel(mode) + ").").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to deny pending entry " + target, e);
            source.sendFailure(Messages.chatError("Failed to remove pending request for " + target + "."));
            return 0;
        }
    }

    private static int reload(CommandSourceStack source) {
        try {
            String fullSummary = CobbleAuth.reloadConfig();
            CobbleAuth.audit().record("reload_config", source.getTextName(), "cobbleauth.properties", "");
            int maxDevs = CobbleAuth.maxDevicesPerAccount();
            boolean wlOn = CobbleAuth.whitelistGateEnabled();
            boolean alertsOn = CobbleAuth.notifyEnrollmentsInChat();
            MutableComponent msg = Messages.chat(
                    Component.literal("Config reloaded!").withStyle(style -> style
                            .withColor(ChatFormatting.GREEN)
                            .withBold(true)
                            .withHoverEvent(new HoverEvent.ShowText(Component.literal(fullSummary))))
                            .append(Component.literal(" · Whitelist ").withStyle(ChatFormatting.GRAY))
                            .append(Component.literal(wlOn ? "ON" : "OFF").withStyle(wlOn ? ChatFormatting.GREEN : ChatFormatting.YELLOW))
                            .append(Component.literal(" · Alerts ").withStyle(ChatFormatting.GRAY))
                            .append(Component.literal(alertsOn ? "ON" : "OFF").withStyle(alertsOn ? ChatFormatting.YELLOW : ChatFormatting.DARK_GRAY))
                            .append(Component.literal(" · Max devices ").withStyle(ChatFormatting.GRAY))
                            .append(Component.literal(maxDevs <= 0 ? "∞" : String.valueOf(maxDevs)).withStyle(ChatFormatting.AQUA)));
            source.sendSuccess(() -> msg, true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to reload configuration", e);
            source.sendFailure(Messages.chatError("Failed to reload configuration: " + e.getMessage()));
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
            source.sendFailure(Messages.chatError("Unknown player: " + name));
            return 0;
        }
        if (squatted.mode != Accounts.Mode.KEY) {
            source.sendFailure(Messages.chatError(
                    squatted.name + " uses " + modeLabel(squatted.mode) + " login, not Offline Key."));
            return 0;
        }

        String mojangUuid = explicitUuid;
        PendingApprovals.PendingApproval pending = CobbleAuth.pendingApprovals().byName(name).orElse(null);
        if (mojangUuid == null || mojangUuid.isBlank()) {
            if (pending == null || !pending.reclaim()) {
                source.sendFailure(Messages.chatError(
                        "No pending Mojang reclaim request for " + name
                                + ". Have the Mojang owner try joining once, or run /cobbleauth reclaim "
                                + name + " <mojangUuid> confirm."));
                return 0;
            }
            mojangUuid = pending.uuid();
        }
        UUID parsedUuid;
        try {
            parsedUuid = UUID.fromString(mojangUuid.trim());
        } catch (IllegalArgumentException e) {
            source.sendFailure(Messages.chatError("Invalid Mojang UUID: " + mojangUuid));
            return 0;
        }
        String normalizedUuid = parsedUuid.toString();
        var conflicting = CobbleAuth.accounts().byProfileUuid(normalizedUuid).orElse(null);
        if (conflicting != null && !conflicting.internalId.equals(squatted.internalId)) {
            source.sendFailure(Messages.chatError(
                    "That Mojang UUID is already bound to " + conflicting.name + "."));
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
                    source.sendFailure(Messages.chatError(
                            "Target username '" + movedKeyName + "' is invalid, already taken, or reserved."));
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
                MutableComponent warn = Messages.chatWarn(
                        "WIPE reclaim for " + squatted.name + " will revoke " + squatted.publicKeys.size()
                                + " key(s) and change their UUID (inventories won't transfer). ")
                        .append(suggestAction("[Confirm Wipe]", cmd.toString(),
                                "Confirm destructive mode/UUID reclaim", ChatFormatting.RED));
                source.sendFailure(warn);
                return 0;
            }
            if (explicitNewKeyName != null && !explicitNewKeyName.isBlank()) {
                cmd.append(" move ").append(movedKeyName);
            }
            cmd.append(" confirm");
            MutableComponent preview = Messages.chatWarn(
                    "Reclaim '" + squatted.name + "'? Existing Offline Key account moves safely to '" + movedKeyName
                            + "' and '" + verifiedName + "' binds to Mojang. ")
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
                source.sendSuccess(() -> Messages.chat(
                        Component.literal("Reclaimed ").withStyle(ChatFormatting.WHITE)
                                .append(Component.literal(verifiedName).withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD))
                                .append(Component.literal(" for Mojang ").withStyle(ChatFormatting.WHITE))
                                .append(Component.literal("(cleared " + keyCount + " old key(s)).").withStyle(ChatFormatting.GRAY))),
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
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Reclaimed ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(verifiedName).withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD))
                            .append(Component.literal(" for Mojang! Earlier account moved safely to ").withStyle(ChatFormatting.GRAY))
                            .append(Component.literal(finalMovedName).withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD))
                            .append(Component.literal(" (" + keyCount + " key(s) intact).").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException | IllegalArgumentException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed reclaiming account " + name, e);
            source.sendFailure(Messages.chatError("Reclaim failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int renameAccount(CommandSourceStack source, String oldName, String newName) {
        Accounts.Account account = CobbleAuth.accounts().byCurrentName(oldName).orElse(null);
        if (account == null) {
            source.sendFailure(Messages.chatError("Unknown player: " + oldName));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Messages.chatError(
                    "Only Offline Key accounts can be renamed (" + account.name + " is " + modeLabel(account.mode) + ")."));
            return 0;
        }
        String trimmedNew = newName == null ? "" : newName.trim();
        if (!isAvailableForKeyName(trimmedNew)) {
            source.sendFailure(Messages.chatError(
                    "Username '" + trimmedNew + "' is invalid (1-16 chars [a-zA-Z0-9_]), already taken, or reserved."));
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
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Renamed ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(previousName).withStyle(ChatFormatting.YELLOW))
                            .append(Component.literal(" → ").withStyle(ChatFormatting.DARK_GRAY))
                            .append(Component.literal(account.name).withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD))
                            .append(Component.literal(".").withStyle(ChatFormatting.WHITE))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed renaming account " + oldName, e);
            source.sendFailure(Messages.chatError("Rename failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int stats(CommandSourceStack source) {
        Stats s = CobbleAuth.stats();
        int totalAccounts = CobbleAuth.accounts().all().size();
        int pendingCount = CobbleAuth.pendingApprovals().all().size();
        MutableComponent out = Messages.chat(
                Component.literal("Server stats").withStyle(ChatFormatting.WHITE))
                .append("\n  ").append(Component.literal("Players: ").withStyle(ChatFormatting.GRAY))
                .append(Component.literal(totalAccounts + " registered").withStyle(ChatFormatting.WHITE))
                .append(Component.literal(" · " + pendingCount + " pending").withStyle(pendingCount > 0 ? ChatFormatting.YELLOW : ChatFormatting.GRAY))
                .append("\n  ").append(Component.literal("Logins: ").withStyle(ChatFormatting.GRAY))
                .append(Component.literal(s.authSuccess() + " verified").withStyle(ChatFormatting.GREEN))
                .append(Component.literal(" · " + s.enrollments() + " enrolled · " + s.reloads() + " reload(s)").withStyle(ChatFormatting.GRAY));
        if (s.floodgateLogins() > 0) {
            out.append("\n  ").append(Component.literal("Bedrock logins: ").withStyle(ChatFormatting.GRAY))
                    .append(Component.literal(String.valueOf(s.floodgateLogins())).withStyle(ChatFormatting.GOLD));
        }
        var failures = s.failuresByReason();
        if (s.rateLimited() > 0 || !failures.isEmpty()) {
            long totalFailures = failures.values().stream().mapToLong(Long::longValue).sum();
            out.append("\n  ").append(Component.literal("Blocked: ").withStyle(ChatFormatting.GRAY))
                    .append(Component.literal(totalFailures + " failed · " + s.rateLimited() + " rate-limited")
                            .withStyle(ChatFormatting.YELLOW));
        }
        source.sendSuccess(() -> out, false);
        return 1;
    }

    private static int metrics(CommandSourceStack source) {
        String text = MetricsServer.formatPrometheus(CobbleAuth.stats());
        source.sendSuccess(() -> Messages.chat(
                Component.literal("Prometheus metrics:\n").withStyle(ChatFormatting.WHITE)
                        .append(Component.literal(text).withStyle(ChatFormatting.GRAY))),
                false);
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
            source.sendSuccess(() -> Messages.chatMuted(
                    "Update checker is disabled (v" + CobbleAuth.VERSION + ")."),
                    false);
            return 1;
        }
        source.sendSuccess(() -> Messages.chatMuted("Checking for updates..."), false);
        MinecraftServer server = source.getServer();
        CobbleAuth.updateChecker().checkAsync().thenAccept(info -> {
            Runnable reply = () -> {
                if (info.state() == UpdateChecker.State.UPDATE_AVAILABLE) {
                    source.sendSuccess(() -> formatUpdateNotice(info), false);
                } else if (info.state() == UpdateChecker.State.UP_TO_DATE) {
                    source.sendSuccess(() -> Messages.chat(
                            Component.literal("You're up to date! ").withStyle(ChatFormatting.GREEN)
                                    .append(Component.literal(info.detail()).withStyle(ChatFormatting.GRAY))),
                            false);
                } else {
                    source.sendSuccess(() -> Messages.chatWarn(info.detail()), false);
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
        MutableComponent link = Component.literal("[Open Release]")
                .withStyle(style -> style
                        .withColor(ChatFormatting.AQUA)
                        .withUnderlined(true)
                        .withClickEvent(new ClickEvent.OpenUrl(URI.create(info.releaseUrl())))
                        .withHoverEvent(new HoverEvent.ShowText(Component.literal("Open " + info.releaseUrl()))));
        return Messages.chat(
                Component.literal("New update available! ").withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD)
                        .append(Component.literal(info.latestVersion()).withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD))
                        .append(Component.literal(" (current: " + info.currentVersion() + ") ").withStyle(ChatFormatting.GRAY))
                        .append(link));
    }

    private static int audit(CommandSourceStack source, int count, String filter) {
        List<String> lines = CobbleAuth.audit().tail(count, filter);
        if (lines.isEmpty()) {
            source.sendSuccess(() -> Messages.chatMuted("No matching audit entries."), false);
            return 1;
        }
        MutableComponent out = Messages.chat(
                Component.literal("Recent audit entries (" + lines.size() + "):").withStyle(ChatFormatting.WHITE));
        for (String line : lines) {
            out.append("\n  ").append(Component.literal(line).withStyle(ChatFormatting.GRAY));
        }
        source.sendSuccess(() -> out, false);
        return lines.size();
    }

    private static int exportBackup(CommandSourceStack source, boolean includeKey) {
        try {
            BackupExport.ExportResult result = BackupExport.export(CobbleAuth.configDirectory(), includeKey);
            CobbleAuth.audit().record("export_backup", source.getTextName(),
                    result.archivePath().getFileName().toString(), "includeKey=" + result.includedServerKey());
            MutableComponent out = Messages.chat(
                    Component.literal("Exported backup: ").withStyle(ChatFormatting.WHITE)
                            .append(copyChip(result.archivePath().toString())))
                    .append("\n  ").append(Component.literal("Included: " + String.join(", ", result.includedFiles()))
                            .withStyle(ChatFormatting.GRAY));
            if (result.includedServerKey()) {
                out.append("\n  ").append(Component.literal("Warning: Archive includes server.key — store it securely!")
                        .withStyle(ChatFormatting.RED));
            }
            source.sendSuccess(() -> out, true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to export CobbleAuth backup", e);
            source.sendFailure(Messages.chatError("Backup export failed: " + e.getMessage()));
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
            int total = res.importedKey() + res.importedPremium();
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Imported ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(String.valueOf(total)).withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD))
                            .append(Component.literal(" player(s) from whitelist ").withStyle(ChatFormatting.WHITE))
                            .append(Component.literal("(" + res.importedKey() + " Offline Key, " + res.importedPremium()
                                    + " Mojang, " + res.skippedExisting() + " skipped).").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Whitelist import failed", e);
            source.sendFailure(Messages.chatError("Whitelist import failed: " + e.getMessage()));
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
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Imported ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(String.valueOf(res.importedKey())).withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD))
                            .append(Component.literal(" Offline Key player(s) from ").withStyle(ChatFormatting.WHITE))
                            .append(Component.literal(filename).withStyle(ChatFormatting.AQUA))
                            .append(Component.literal(" (" + res.skippedExisting() + " skipped).").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException | IllegalArgumentException e) {
            source.sendFailure(Messages.chatError("Import failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int alertsStatus(CommandSourceStack source) {
        boolean enabled = CobbleAuth.notifyEnrollmentsInChat();
        MutableComponent msg = Messages.chat(
                Component.literal("Enrollment chat alerts are ").withStyle(ChatFormatting.WHITE)
                        .append(Component.literal(enabled ? "ON" : "OFF")
                                .withStyle(enabled ? ChatFormatting.GREEN : ChatFormatting.GRAY, ChatFormatting.BOLD))
                        .append(" ")
                        .append(enabled
                                ? runAction("[Turn Off]", "/cobbleauth alerts off", "Silence new-device chat alerts", ChatFormatting.RED)
                                : runAction("[Turn On]", "/cobbleauth alerts on", "Notify admins in chat on new device link", ChatFormatting.GREEN)));
        source.sendSuccess(() -> msg, false);
        return 1;
    }

    private static int alertsToggle(CommandSourceStack source, boolean enabled) {
        try {
            CobbleAuth.setNotifyEnrollmentsInChat(enabled);
            CobbleAuth.audit().record("alerts_toggle", source.getTextName(), "notify_enrollments_in_chat",
                    Boolean.toString(enabled));
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Enrollment chat alerts turned ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(enabled ? "ON" : "OFF")
                                    .withStyle(enabled ? ChatFormatting.GREEN : ChatFormatting.YELLOW, ChatFormatting.BOLD))
                            .append(Component.literal(enabled
                                    ? " — admins will get a ping when someone links a new device."
                                    : " — keeping chat quiet (still logged to server console).")
                                    .withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to update notify_enrollments_in_chat", e);
            source.sendFailure(Messages.chatError("Failed to update alert setting: " + e.getMessage()));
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

    private static String modeLabel(Accounts.Mode mode) {
        return switch (mode) {
            case PREMIUM -> "Mojang";
            case KEY -> "Offline Key";
            case FLOODGATE -> "Bedrock";
        };
    }

    private static ChatFormatting modeColor(Accounts.Mode mode) {
        return switch (mode) {
            case PREMIUM -> ChatFormatting.AQUA;
            case KEY -> ChatFormatting.GREEN;
            case FLOODGATE -> ChatFormatting.GOLD;
        };
    }

    private static Component modeBadge(Accounts.Mode mode) {
        return Component.literal("[" + modeLabel(mode) + "]").withStyle(modeColor(mode));
    }

    private static String formatRelativeTime(long epochMillis) {
        if (epochMillis <= 0) {
            return "never";
        }
        long diffSeconds = Math.max(0, (System.currentTimeMillis() - epochMillis) / 1000L);
        if (diffSeconds < 60) {
            return "just now";
        }
        long minutes = diffSeconds / 60;
        if (minutes < 60) {
            return minutes + "m ago";
        }
        long hours = minutes / 60;
        if (hours < 24) {
            return hours + "h ago";
        }
        long days = hours / 24;
        if (days < 30) {
            return days + "d ago";
        }
        return Instant.ofEpochMilli(epochMillis).toString().substring(0, 10);
    }

    private static Component formatDeviceRow(int index, Accounts.DeviceInfo dev, boolean isCurrentSession) {
        String shortFp = dev.fingerprint.length() > 14
                ? dev.fingerprint.substring(0, 12) + "..."
                : dev.fingerprint;
        String ipText = (dev.lastIp == null || dev.lastIp.isEmpty()) ? "unknown" : dev.lastIp;
        String hoverText = "Fingerprint: " + dev.fingerprint
                + "\nLast IP: " + ipText
                + "\nLast seen: " + formatEpoch(dev.lastSeenEpochMillis)
                + (dev.enrolledEpochMillis > 0 ? "\nEnrolled: " + formatEpoch(dev.enrolledEpochMillis) : "")
                + "\nClick to copy fingerprint";

        MutableComponent row = Component.literal("#" + index + " ").withStyle(ChatFormatting.DARK_GRAY);
        if (dev.label != null && !dev.label.isEmpty()) {
            row.append(Component.literal(dev.label).withStyle(ChatFormatting.WHITE))
                    .append(Component.literal(" · ").withStyle(ChatFormatting.DARK_GRAY));
        }
        row.append(Component.literal(shortFp).withStyle(style -> style
                .withColor(ChatFormatting.AQUA)
                .withClickEvent(new ClickEvent.CopyToClipboard(dev.fingerprint))
                .withHoverEvent(new HoverEvent.ShowText(Component.literal(hoverText)))));
        if (isCurrentSession) {
            row.append(Component.literal(" [this session]").withStyle(ChatFormatting.GREEN));
        }
        row.append(Component.literal(" · seen " + formatRelativeTime(dev.lastSeenEpochMillis)).withStyle(ChatFormatting.GRAY));
        return row;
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
        if (vanillaOn == gateOn) {
            boolean enabled = vanillaOn;
            MutableComponent msg = Messages.chat(
                    Component.literal("Whitelist is ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(enabled ? "ON" : "OFF")
                                    .withStyle(enabled ? ChatFormatting.GREEN : ChatFormatting.GOLD, ChatFormatting.BOLD))
                            .append(Component.literal(" — ").withStyle(ChatFormatting.DARK_GRAY))
                            .append(Component.literal(String.valueOf(count)).withStyle(ChatFormatting.AQUA))
                            .append(Component.literal(" player" + (count == 1 ? "" : "s")
                                    + (enabled ? " allowed " : " saved ")).withStyle(ChatFormatting.GRAY))
                            .append(runAction("[List]", "/cawhitelist list", "Show whitelisted players", ChatFormatting.AQUA))
                            .append(" ")
                            .append(enabled
                                    ? runAction("[Turn Off]", "/cawhitelist off", "Disable the whitelist", ChatFormatting.RED)
                                    : runAction("[Turn On]", "/cawhitelist on", "Enable the whitelist", ChatFormatting.GREEN)));
            source.sendSuccess(() -> msg, false);
        } else {
            MutableComponent msg = Messages.chat(
                    Component.literal("Whitelist is out of sync ").withStyle(ChatFormatting.YELLOW, ChatFormatting.BOLD)
                            .append(Component.literal("(server=" + (vanillaOn ? "on" : "off")
                                    + ", mod=" + (gateOn ? "on" : "off") + ", ").withStyle(ChatFormatting.GRAY))
                            .append(Component.literal(count + " player" + (count == 1 ? "" : "s")).withStyle(ChatFormatting.AQUA))
                            .append(Component.literal(") ").withStyle(ChatFormatting.GRAY))
                            .append(runAction("[Turn On]", "/cawhitelist on", "Enable and sync whitelist", ChatFormatting.GREEN))
                            .append(" ")
                            .append(runAction("[Turn Off]", "/cawhitelist off", "Disable and sync whitelist", ChatFormatting.RED)));
            source.sendSuccess(() -> msg, false);
        }
        return 1;
    }

    private static int whitelistToggle(CommandSourceStack source, boolean enabled) {
        MinecraftServer server = source.getServer();
        if (enabled && server.isUsingWhitelist() && CobbleAuth.whitelistGateEnabled()) {
            source.sendFailure(Messages.chat(
                    Component.translatable("commands.whitelist.alreadyOn").withStyle(ChatFormatting.GREEN)));
            return 0;
        }
        if (!enabled && !server.isUsingWhitelist() && !CobbleAuth.whitelistGateEnabled()) {
            source.sendFailure(Messages.chat(
                    Component.translatable("commands.whitelist.alreadyOff").withStyle(ChatFormatting.YELLOW)));
            return 0;
        }
        try {
            CobbleAuth.setWhitelistGate(enabled);
            server.setUsingWhitelist(enabled);
            if (enabled) {
                server.kickUnlistedPlayers();
            }
            int count = server.getPlayerList().getWhiteListNames().length;
            CobbleAuth.audit().record(enabled ? "whitelist_on" : "whitelist_off",
                    source.getTextName(), "whitelist", enabled ? "enabled" : "disabled");
            source.sendSuccess(() -> Messages.chat(
                    Component.translatable(enabled ? "commands.whitelist.enabled" : "commands.whitelist.disabled")
                            .withStyle(enabled ? ChatFormatting.GREEN : ChatFormatting.YELLOW, ChatFormatting.BOLD)
                            .append(Component.literal(enabled
                                    ? " — only invited players can join (" + count + " on list)."
                                    : " — anyone can join (keys & Mojang checks still protect accounts).")
                                    .withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to update whitelist_gate", e);
            source.sendFailure(Messages.chatError("Failed to update whitelist setting: " + e.getMessage()));
            return 0;
        }
    }

    private static int whitelistList(CommandSourceStack source) {
        String[] names = source.getServer().getPlayerList().getWhiteListNames();
        if (names.length == 0) {
            source.sendSuccess(() -> Messages.chat(
                    Component.translatable("commands.whitelist.none").withStyle(ChatFormatting.GRAY)
                            .append(Component.literal(" — ").withStyle(ChatFormatting.DARK_GRAY))
                            .append(suggestAction("[+ Add Player]", "/cawhitelist add ", "Invite someone to the whitelist", ChatFormatting.GREEN))),
                    false);
            return 0;
        }
        MutableComponent playerList = Component.empty();
        for (int i = 0; i < names.length; i++) {
            if (i > 0) {
                playerList.append(Component.literal(", ").withStyle(ChatFormatting.DARK_GRAY));
            }
            String name = names[i];
            Accounts.Account acc = CobbleAuth.accounts().byCurrentName(name).orElse(null);
            ChatFormatting nameColor = acc == null ? ChatFormatting.YELLOW : modeColor(acc.mode);
            String hover = acc == null
                    ? "Awaiting first join\nClick to remove from whitelist"
                    : modeLabel(acc.mode)
                            + (acc.mode == Accounts.Mode.KEY ? " (" + acc.publicKeys.size() + " key" + (acc.publicKeys.size() == 1 ? "" : "s") + ")" : "")
                            + "\nClick to view player details";
            String clickCmd = acc == null ? "/cawhitelist remove " + name : "/cobbleauth info " + name;
            playerList.append(suggestAction(name, clickCmd, hover, nameColor));
        }
        source.sendSuccess(() -> Messages.chat(
                Component.translatable("commands.whitelist.list",
                                Component.literal(String.valueOf(names.length)).withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD),
                                playerList)
                        .withStyle(ChatFormatting.WHITE)),
                false);
        return names.length;
    }

    private static int whitelistAdd(CommandSourceStack source, String playerName, Accounts.Mode optionalMode) {
        MinecraftServer server = source.getServer();
        String trimmed = playerName == null ? "" : playerName.trim();
        if (trimmed.isEmpty()) {
            source.sendFailure(Messages.chatError("Player name cannot be empty."));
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
                source.sendFailure(Messages.chat(
                        Component.literal(trimmed).withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD)
                                .append(Component.literal(" is already on the whitelist.").withStyle(ChatFormatting.YELLOW))));
                return 0;
            }
            CobbleAuth.audit().record("whitelist_add", source.getTextName(), trimmed,
                    optionalMode == null ? "auto-type" : "mode=" + optionalMode);
            MutableComponent msg = Messages.chat(
                    Component.translatable("commands.whitelist.add.success",
                                    Component.literal(trimmed).withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD))
                            .withStyle(ChatFormatting.WHITE));
            if (optionalMode != null) {
                msg.append(" ").append(modeBadge(optionalMode));
            } else {
                msg.append(Component.literal(" — ready to join!").withStyle(ChatFormatting.GRAY));
            }
            source.sendSuccess(() -> msg, true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to add " + trimmed + " to whitelist", e);
            source.sendFailure(Messages.chatError("Failed to add " + trimmed + ": " + e.getMessage()));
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
                source.sendFailure(Messages.chat(
                        Component.literal(trimmed).withStyle(ChatFormatting.AQUA)
                                .append(Component.literal(" is not on the whitelist.").withStyle(ChatFormatting.RED))));
                return 0;
            }
            if (server.isUsingWhitelist()) {
                server.kickUnlistedPlayers();
            }
            CobbleAuth.audit().record("whitelist_remove", source.getTextName(), trimmed, "removed=" + removed);
            MutableComponent msg = Messages.chat(
                    Component.translatable("commands.whitelist.remove.success",
                                    Component.literal(trimmed).withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD))
                            .withStyle(ChatFormatting.WHITE));
            if (account != null) {
                msg.append(" ").append(suggestAction("[Delete Account]", "/cobbleauth unauthorize " + account.name,
                        "Also delete stored device keys and account data", ChatFormatting.DARK_GRAY));
            }
            source.sendSuccess(() -> msg, true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to remove " + trimmed + " from whitelist", e);
            source.sendFailure(Messages.chatError("Failed to remove " + trimmed + ": " + e.getMessage()));
            return 0;
        }
    }

    private static int whitelistReload(CommandSourceStack source) {
        MinecraftServer server = source.getServer();
        try {
            server.getPlayerList().reloadWhiteList();
            CobbleAuth.reloadConfig();
            int count = server.getPlayerList().getWhiteListNames().length;
            source.sendSuccess(() -> Messages.chat(
                    Component.translatable("commands.whitelist.reloaded").withStyle(ChatFormatting.GREEN)
                            .append(Component.literal(" (" + count + " player" + (count == 1 ? "" : "s") + ").")
                                    .withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to reload whitelist", e);
            source.sendFailure(Messages.chatError("Failed to reload whitelist: " + e.getMessage()));
            return 0;
        }
    }

    private static int myDevicesLink(CommandSourceStack source) {
        ServerPlayer player;
        try {
            player = source.getPlayerOrException();
        } catch (Exception e) {
            source.sendFailure(Messages.chatError("Only players can run this command."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Messages.chatError("No CobbleAuth account is linked to your player."));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Messages.chatError(
                    "Device linking is only used by Offline Key accounts (yours is " + modeLabel(account.mode) + ")."));
            return 0;
        }
        DeviceLinkCodes.LinkEntry code = CobbleAuth.deviceLinkCodes().createCode(account.internalId);
        CobbleAuth.audit().record("device_link_code_created", player.getScoreboardName(), account.name, "ttl=300s");
        MutableComponent out = Messages.chat(
                        Component.literal("New PC pairing code (expires in 5m): ").withStyle(ChatFormatting.WHITE)
                                .append(copyChip(code.formattedCode())))
                .append("\n  ").append(Component.literal("Type ").withStyle(ChatFormatting.GRAY))
                .append(Component.literal(code.formattedCode()).withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD))
                .append(Component.literal(" on your other PC when prompted at login.").withStyle(ChatFormatting.GRAY));
        source.sendSuccess(() -> out, false);
        return 1;
    }

    private static int myDevicesAllowOnce(CommandSourceStack source) {
        ServerPlayer player;
        try {
            player = source.getPlayerOrException();
        } catch (Exception e) {
            source.sendFailure(Messages.chatError("Only players can run this command."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Messages.chatError("No CobbleAuth account is linked to your player."));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Messages.chatError(
                    "Allow-once enrollment is only for Offline Key accounts."));
            return 0;
        }
        try {
            CobbleAuth.accounts().setAllowNextDeviceEnroll(account, true);
            CobbleAuth.audit().record("self_allow_next_device", player.getScoreboardName(), account.name, "");
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Your next unknown-device login attempt will automatically link to ")
                            .withStyle(ChatFormatting.WHITE)
                            .append(Component.literal(account.name).withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD))
                            .append(Component.literal(" (one-time).").withStyle(ChatFormatting.GRAY))),
                    false);
            return 1;
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed setting allowNextDeviceEnroll", e);
            source.sendFailure(Messages.chatError("Failed to enable next-device enrollment."));
            return 0;
        }
    }

    private static int devicesLink(CommandSourceStack source, String targetName) {
        Accounts.Account account = CobbleAuth.accounts().byName(targetName).orElse(null);
        if (account == null) {
            source.sendFailure(Messages.chatError("Unknown player: " + targetName));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Messages.chatError(
                    account.name + " uses " + modeLabel(account.mode) + " login and doesn't use device keys."));
            return 0;
        }
        DeviceLinkCodes.LinkEntry code = CobbleAuth.deviceLinkCodes().createCode(account.internalId);
        CobbleAuth.audit().record("admin_device_link_code", source.getTextName(), account.name, "ttl=300s");
        MutableComponent out = Messages.chat(
                        Component.literal("Pairing code for ").withStyle(ChatFormatting.WHITE)
                                .append(Component.literal(account.name).withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD))
                                .append(Component.literal(" (5m): ").withStyle(ChatFormatting.GRAY))
                                .append(copyChip(code.formattedCode())))
                .append("\n  ").append(Component.literal("Player enters this code directly in the CobbleAuth Link Screen.")
                        .withStyle(ChatFormatting.DARK_GRAY));
        source.sendSuccess(() -> out, true);
        return 1;
    }

    private static int whitelistInvite(CommandSourceStack source, int uses, int hours) {
        if (CobbleAuth.inviteTokens() == null || CobbleAuth.serverPrivateKey() == null) {
            source.sendFailure(Messages.chatError("CobbleAuth invite store is not initialized."));
            return 0;
        }
        try {
            long ttlSec = (long) hours * 3600L;
            InviteTokens.CreatedInvite created = CobbleAuth.inviteTokens().createInvite(
                    CobbleAuth.serverPrivateKey(), uses, ttlSec, source.getTextName());
            String fp = CobbleAuth.serverFingerprint();
            String configuredHost = CobbleAuth.serverHost();
            String displayAddress = (configuredHost != null && !configuredHost.isBlank())
                    ? InvitePin.formatAddressFragment(configuredHost, fp, created.token())
                    : "<your-server-ip>#cobbleauth=" + fp + "&invite=" + created.token();

            CobbleAuth.audit().record("whitelist_invite_created", source.getTextName(), created.record().id(),
                    "uses=" + uses + " hours=" + hours);

            MutableComponent out = Messages.chat(
                            Component.literal("CAKE Whitelist Invite ").withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD)
                                    .append(Component.literal("#" + created.record().id()).withStyle(ChatFormatting.AQUA))
                                    .append(Component.literal(" (" + uses + (uses == 1 ? " use" : " uses") + ", "
                                            + hours + "h)").withStyle(ChatFormatting.GRAY)))
                    .append("\n  ").append(Component.literal("Server Address (paste in Direct Connect / Add Server): ")
                            .withStyle(ChatFormatting.GRAY))
                    .append(copyChip(displayAddress));
            if (configuredHost != null && !configuredHost.isBlank()) {
                out.append("\n  ").append(Component.literal("URI: ").withStyle(ChatFormatting.GRAY))
                        .append(copyChip(InvitePin.formatUri(configuredHost, fp, created.token())));
            } else {
                out.append("\n  ").append(Component.literal("Tip: set server_host in cobbleauth.properties to prefill your IP.")
                        .withStyle(ChatFormatting.DARK_GRAY));
            }
            source.sendSuccess(() -> out, true);
            return 1;
        } catch (IOException | GeneralSecurityException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed creating whitelist invite", e);
            source.sendFailure(Messages.chatError("Failed to create invite: " + e.getMessage()));
            return 0;
        }
    }

    private static int whitelistInviteList(CommandSourceStack source) {
        if (CobbleAuth.inviteTokens() == null) {
            source.sendFailure(Messages.chatError("CobbleAuth invite store is not initialized."));
            return 0;
        }
        List<InviteTokens.InviteRecord> list = CobbleAuth.inviteTokens().listActive();
        if (list.isEmpty()) {
            source.sendSuccess(() -> Messages.chat(
                            Component.literal("No active whitelist invites.").withStyle(ChatFormatting.GRAY))
                    .append(" ")
                    .append(runAction("[Create Invite]", "/cawhitelist invite",
                            "Create a single-use 24h invite", ChatFormatting.GREEN)),
                    false);
            return 0;
        }
        long now = java.time.Instant.now().getEpochSecond();
        MutableComponent out = Messages.chat(
                Component.literal("Active Whitelist Invites (" + list.size() + ")").withStyle(ChatFormatting.AQUA, ChatFormatting.BOLD));
        for (InviteTokens.InviteRecord rec : list) {
            long remHours = Math.max(0L, (rec.expiresAtEpochSec() - now + 3599L) / 3600L);
            out.append("\n  ")
                    .append(Component.literal("#" + rec.id()).withStyle(ChatFormatting.WHITE, ChatFormatting.BOLD))
                    .append(Component.literal("  " + rec.usedCount() + "/" + rec.maxUses() + " used  ·  ~"
                            + remHours + "h left  ·  by " + rec.createdBy()).withStyle(ChatFormatting.GRAY))
                    .append(" ")
                    .append(runAction("[Revoke]", "/cawhitelist invite revoke " + rec.id(),
                            "Revoke invite #" + rec.id(), ChatFormatting.RED));
        }
        source.sendSuccess(() -> out, false);
        return list.size();
    }

    private static int whitelistInviteRevoke(CommandSourceStack source, String id) {
        if (CobbleAuth.inviteTokens() == null) {
            source.sendFailure(Messages.chatError("CobbleAuth invite store is not initialized."));
            return 0;
        }
        try {
            if (!CobbleAuth.inviteTokens().revoke(id)) {
                source.sendFailure(Messages.chatError("Invite not found or already revoked: " + id));
                return 0;
            }
            CobbleAuth.audit().record("whitelist_invite_revoked", source.getTextName(), id, "");
            source.sendSuccess(() -> Messages.chat(
                    Component.literal("Revoked invite ").withStyle(ChatFormatting.WHITE)
                            .append(Component.literal("#" + id).withStyle(ChatFormatting.RED, ChatFormatting.BOLD))
                            .append(Component.literal(".").withStyle(ChatFormatting.GRAY))),
                    true);
            return 1;
        } catch (IOException e) {
            source.sendFailure(Messages.chatError("Failed to revoke invite: " + e.getMessage()));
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
