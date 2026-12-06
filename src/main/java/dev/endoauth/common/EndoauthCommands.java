package dev.endoauth.common;

import static net.minecraft.commands.Commands.LEVEL_OWNERS;
import static net.minecraft.commands.Commands.argument;
import static net.minecraft.commands.Commands.hasPermission;
import static net.minecraft.commands.Commands.literal;

import com.mojang.brigadier.CommandDispatcher;
import com.mojang.brigadier.arguments.IntegerArgumentType;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.suggestion.SuggestionProvider;
import java.io.IOException;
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

/** Shared Brigadier commands for Endoauth operators and self-service device management. */
public final class EndoauthCommands {
    private static final SuggestionProvider<CommandSourceStack> ACCOUNT_SUGGESTIONS =
            (ctx, builder) -> SharedSuggestionProvider.suggest(
                    Endoauth.accounts().all().stream().map(a -> a.name), builder);

    private EndoauthCommands() {
    }

    public static void register(CommandDispatcher<CommandSourceStack> dispatcher) {
        dispatcher.register(
                literal("endoauth")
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
                                                        true))))))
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
                        .then(literal("stats")
                                .requires(hasPermission(LEVEL_OWNERS))
                                .executes(ctx -> stats(ctx.getSource())))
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
                                                        StringArgumentType.getString(ctx, "filename")))))));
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
        String msg = "[Endoauth] New device enrolled for " + account.name + " (fp=" + fp + ", ip=" + ip + ")";
        Endoauth.LOGGER.log(System.Logger.Level.INFO, msg);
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
                    "[Endoauth] Self-service commands:\n"
                            + "  /endoauth help\n"
                            + "  /endoauth mydevices\n"
                            + "  /endoauth mydevices label <index> <label>\n"
                            + "  /endoauth mydevices revoke <index> [confirm]"),
                    false);
            return 1;
        }
        source.sendSuccess(() -> Component.literal(
                "[Endoauth] Commands:\n"
                        + "  /endoauth help\n"
                        + "  /endoauth mydevices [label <index> <label> | revoke <index> [confirm]]\n"
                        + "  /endoauth fingerprint [host[:port]]\n"
                        + "  /endoauth authorize <name> [key|premium]\n"
                        + "  /endoauth unauthorize <name>\n"
                        + "  /endoauth reset <name>\n"
                        + "  /endoauth list\n"
                        + "  /endoauth info <name|uuid>\n"
                        + "  /endoauth compat\n"
                        + "  /endoauth pending\n"
                        + "  /endoauth approve <name|uuid>\n"
                        + "  /endoauth deny <name|uuid>\n"
                        + "  /endoauth devices <name> [label <index> <label> | allow-enroll]\n"
                        + "  /endoauth revoke <name> <index>\n"
                        + "  /endoauth revoke-all <name>\n"
                        + "  /endoauth reload\n"
                        + "  /endoauth stats\n"
                        + "  /endoauth audit [count] [filter]\n"
                        + "  /endoauth export [include-key]\n"
                        + "  /endoauth import <whitelist | usernames <filename>>"),
                false);
        return 1;
    }

    private static int fingerprint(CommandSourceStack source, String hostArg) {
        String fp = Endoauth.serverFingerprint();
        String host = (hostArg != null && !hostArg.isBlank()) ? hostArg.trim() : Endoauth.serverHost();
        if (host == null || host.isBlank()) {
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Server fingerprint: " + fp
                            + "\n  Tip: pass a host (/endoauth fingerprint play.example.net:25565) or set server_host in endoauth.properties."),
                    false);
            return 1;
        }

        String uri = InvitePin.formatUri(host, fp);
        String fragment = InvitePin.formatAddressFragment(host, fp);
        MutableComponent out = Component.literal("[Endoauth] Server fingerprint: " + fp)
                .append("\n  URI: ")
                .append(copyChip(uri))
                .append("\n  Address: ")
                .append(copyChip(fragment));
        source.sendSuccess(() -> out, false);
        return 1;
    }

    private static int info(CommandSourceStack source, String target) {
        Accounts.Account account = Endoauth.accounts().byName(target)
                .or(() -> Endoauth.accounts().byProfileUuid(target))
                .orElse(null);
        if (account != null) {
            StringBuilder out = new StringBuilder("[Endoauth] Account ")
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
            List<Accounts.DeviceInfo> devs = Endoauth.accounts().devices(account);
            out.append("\n  devices (").append(devs.size()).append("):");
            for (int i = 0; i < devs.size(); i++) {
                out.append("\n    ").append(formatDeviceText(i + 1, devs.get(i), false));
            }
            source.sendSuccess(() -> Component.literal(out.toString()), false);
            return 1;
        }

        PendingApprovals.PendingApproval pending = Endoauth.pendingApprovals().byUuid(target)
                .or(() -> Endoauth.pendingApprovals().byName(target))
                .orElse(null);
        if (pending != null) {
            StringBuilder out = new StringBuilder("[Endoauth] Pending approval ")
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

        source.sendFailure(Component.literal("[Endoauth] Unknown account or pending entry: " + target));
        return 0;
    }

    private static int authorize(CommandSourceStack source, String name, Accounts.Mode mode) {
        if (Endoauth.accounts().byName(name).isPresent()) {
            source.sendFailure(Component.literal("[Endoauth] Account already exists for " + name));
            return 0;
        }
        String profileUuid = mode == Accounts.Mode.KEY
                ? UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8)).toString()
                : "";
        try {
            Accounts.Account account = Endoauth.accounts().create(name, mode, profileUuid);
            syncWhitelistAdd(source, account);
            Endoauth.audit().record("authorize", source.getTextName(), name,
                    "mode=" + mode.name() + " id=" + account.internalId);
            String note = mode == Accounts.Mode.KEY
                    ? "awaiting first-device enrollment"
                    : "UUID will be pinned on first premium login";
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Authorized " + account.name + " (mode=" + mode + ", uuid=" + profileUuid
                            + "; " + note + ")"),
                    true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to authorize " + name, e);
            source.sendFailure(Component.literal("[Endoauth] Failed to save account for " + name));
            return 0;
        }
    }

    private static int unauthorize(CommandSourceStack source, String name) {
        Accounts.Account account = Endoauth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[Endoauth] Unknown account: " + name));
            return 0;
        }
        try {
            Endoauth.accounts().delete(account);
            syncWhitelistRemove(source, account);
            Endoauth.audit().record("unauthorize", source.getTextName(), account.name, "id=" + account.internalId);
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Unauthorized " + account.name + " (removed " + account.internalId + ")"),
                    true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to unauthorize " + name, e);
            source.sendFailure(Component.literal("[Endoauth] Failed to remove account for " + name));
            return 0;
        }
    }

    private static int reset(CommandSourceStack source, String name) {
        Accounts.Account account = Endoauth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[Endoauth] Unknown account: " + name));
            return 0;
        }
        int cleared = account.publicKeys.size();
        try {
            Endoauth.accounts().clearKeys(account);
            Endoauth.audit().record("reset_keys", source.getTextName(), account.name, "cleared=" + cleared);
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Cleared " + cleared + " key(s) for " + account.name
                            + "; next valid login will re-enroll."),
                    true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to reset keys for " + name, e);
            source.sendFailure(Component.literal("[Endoauth] Failed to reset keys for " + name));
            return 0;
        }
    }

    private static int list(CommandSourceStack source) {
        List<Accounts.Account> accounts = Endoauth.accounts().all();
        if (accounts.isEmpty()) {
            source.sendSuccess(() -> Component.literal("[Endoauth] No authorized accounts."), false);
            return 1;
        }
        StringBuilder out = new StringBuilder("[Endoauth] Authorized accounts (").append(accounts.size()).append("):");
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
        Accounts.Account account = Endoauth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[Endoauth] Unknown account: " + name));
            return 0;
        }
        List<Accounts.DeviceInfo> devs = Endoauth.accounts().devices(account);
        if (devs.isEmpty()) {
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] No enrolled devices for " + account.name + " (awaiting first-device enrollment)."),
                    false);
            return 1;
        }
        MutableComponent out = Component.literal(
                "[Endoauth] Devices for " + account.name + " (" + devs.size() + "):");
        for (int i = 0; i < devs.size(); i++) {
            int idx = i + 1;
            out.append("\n  ")
                    .append(formatDeviceText(idx, devs.get(i), false))
                    .append(" ")
                    .append(suggestAction("[Revoke]", "/endoauth revoke " + account.name + " " + idx,
                            "Prepare /endoauth revoke " + account.name + " " + idx, ChatFormatting.RED));
        }
        source.sendSuccess(() -> out, false);
        return devs.size();
    }

    private static int labelDevice(CommandSourceStack source, String name, int index, String label) {
        Accounts.Account account = Endoauth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[Endoauth] Unknown account: " + name));
            return 0;
        }
        List<String> keys = Endoauth.accounts().keys(account);
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Component.literal(
                    "[Endoauth] Invalid device index " + index + " (expected 1.." + keys.size() + ")."));
            return 0;
        }
        String key = keys.get(index - 1);
        try {
            Endoauth.accounts().setKeyLabel(account, key, label);
            Endoauth.audit().record("label_device", source.getTextName(), account.name,
                    "index=" + index + " fp=" + fingerprintOf(key) + " label=" + label);
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Labeled device [" + index + "] for " + account.name + " as \"" + label + "\"."),
                    true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to label device for " + name, e);
            source.sendFailure(Component.literal("[Endoauth] Failed to save device label"));
            return 0;
        }
    }

    private static int allowEnroll(CommandSourceStack source, String name) {
        Accounts.Account account = Endoauth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[Endoauth] Unknown account: " + name));
            return 0;
        }
        if (account.mode != Accounts.Mode.KEY) {
            source.sendFailure(Component.literal("[Endoauth] " + account.name + " is a PREMIUM account."));
            return 0;
        }
        int max = Endoauth.maxDevicesPerAccount();
        if (max > 0 && account.publicKeys.size() >= max) {
            source.sendFailure(Component.literal(
                    "[Endoauth] " + account.name + " is already at max_devices_per_account (" + max + ")."));
            return 0;
        }
        try {
            Endoauth.accounts().setAllowNextDeviceEnroll(account, true);
            Endoauth.audit().record("allow_device_enroll", source.getTextName(), account.name,
                    "keys=" + account.publicKeys.size());
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Enabled one-shot next-device enrollment for " + account.name + "."),
                    true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to enable next-device enrollment for " + name, e);
            source.sendFailure(Component.literal("[Endoauth] Failed to update account"));
            return 0;
        }
    }

    private static int revoke(CommandSourceStack source, String name, int index) {
        Accounts.Account account = Endoauth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[Endoauth] Unknown account: " + name));
            return 0;
        }
        List<String> keys = Endoauth.accounts().keys(account);
        if (keys.isEmpty()) {
            source.sendFailure(Component.literal("[Endoauth] " + account.name + " has no enrolled devices."));
            return 0;
        }
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Component.literal(
                    "[Endoauth] Invalid device index " + index + " (expected 1.." + keys.size() + ")."));
            return 0;
        }
        String targetKey = keys.get(index - 1);
        String fp = fingerprintOf(targetKey);
        try {
            Endoauth.accounts().revokeKey(account, targetKey);
            Endoauth.audit().record("revoke_key", source.getTextName(), account.name,
                    "index=" + index + " fp=" + fp);
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Revoked device [" + index + "] (" + fp + ") for " + account.name + "."),
                    true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to revoke device for " + name, e);
            source.sendFailure(Component.literal("[Endoauth] Failed to revoke device for " + name));
            return 0;
        }
    }

    private static int revokeAll(CommandSourceStack source, String name) {
        Accounts.Account account = Endoauth.accounts().byName(name).orElse(null);
        if (account == null) {
            source.sendFailure(Component.literal("[Endoauth] Unknown account: " + name));
            return 0;
        }
        int cleared = account.publicKeys.size();
        try {
            Endoauth.accounts().revokeAllKeys(account);
            Endoauth.audit().record("revoke_all_keys", source.getTextName(), account.name, "cleared=" + cleared);
            disconnectIfOnline(source, account);
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Break-glass: revoked all " + cleared + " device(s) for " + account.name
                            + "; re-enrollment required on next login."),
                    true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to revoke all devices for " + name, e);
            source.sendFailure(Component.literal("[Endoauth] Failed to revoke devices for " + name));
            return 0;
        }
    }

    private static int myDevices(CommandSourceStack source) {
        ServerPlayer player;
        try {
            player = source.getPlayerOrException();
        } catch (Exception e) {
            source.sendFailure(Component.literal("[Endoauth] This command must be run by a player."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Component.literal("[Endoauth] No Endoauth account bound to your player."));
            return 0;
        }
        List<Accounts.DeviceInfo> devs = Endoauth.accounts().devices(account);
        if (devs.isEmpty()) {
            source.sendSuccess(() -> Component.literal("[Endoauth] You have no enrolled devices."), false);
            return 1;
        }
        String activeKey = Endoauth.sessions().currentKey(player.getUUID());
        MutableComponent out = Component.literal("[Endoauth] Your enrolled devices (" + devs.size() + "):");
        for (int i = 0; i < devs.size(); i++) {
            int idx = i + 1;
            Accounts.DeviceInfo dev = devs.get(i);
            boolean current = dev.publicKey.equals(activeKey);
            out.append("\n  ")
                    .append(formatDeviceText(idx, dev, current))
                    .append(" ")
                    .append(suggestAction("[Revoke]",
                            current ? "/endoauth mydevices revoke " + idx + " confirm"
                                    : "/endoauth mydevices revoke " + idx,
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
            source.sendFailure(Component.literal("[Endoauth] This command must be run by a player."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Component.literal("[Endoauth] No Endoauth account bound to your player."));
            return 0;
        }
        List<String> keys = Endoauth.accounts().keys(account);
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Component.literal(
                    "[Endoauth] Invalid device index " + index + " (expected 1.." + keys.size() + ")."));
            return 0;
        }
        String key = keys.get(index - 1);
        try {
            Endoauth.accounts().setKeyLabel(account, key, label);
            Endoauth.audit().record("self_label_device", player.getScoreboardName(), account.name,
                    "index=" + index + " fp=" + fingerprintOf(key) + " label=" + label);
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Labeled your device [" + index + "] as \"" + label + "\"."), false);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to save self device label", e);
            source.sendFailure(Component.literal("[Endoauth] Failed to save device label."));
            return 0;
        }
    }

    private static int myDevicesRevoke(CommandSourceStack source, int index, boolean confirm) {
        ServerPlayer player;
        try {
            player = source.getPlayerOrException();
        } catch (Exception e) {
            source.sendFailure(Component.literal("[Endoauth] This command must be run by a player."));
            return 0;
        }
        Accounts.Account account = findPlayerAccount(player);
        if (account == null) {
            source.sendFailure(Component.literal("[Endoauth] No Endoauth account bound to your player."));
            return 0;
        }
        List<String> keys = Endoauth.accounts().keys(account);
        if (index < 1 || index > keys.size()) {
            source.sendFailure(Component.literal(
                    "[Endoauth] Invalid device index " + index + " (expected 1.." + keys.size() + ")."));
            return 0;
        }
        String targetKey = keys.get(index - 1);
        String activeKey = Endoauth.sessions().currentKey(player.getUUID());
        boolean isCurrent = targetKey.equals(activeKey);
        if (isCurrent && !confirm) {
            MutableComponent warn = Component.literal(
                    "[Endoauth] Device [" + index + "] is your ACTIVE session key! Re-run with 'confirm': ")
                    .append(suggestAction("[Confirm revoke current device]",
                            "/endoauth mydevices revoke " + index + " confirm",
                            "Click to confirm revoking your current session key",
                            ChatFormatting.RED));
            source.sendFailure(warn);
            return 0;
        }
        String fp = fingerprintOf(targetKey);
        try {
            Endoauth.accounts().revokeKey(account, targetKey);
            if (isCurrent) {
                Endoauth.sessions().clear(player.getUUID());
            }
            Endoauth.audit().record("self_revoke_key", player.getScoreboardName(), account.name,
                    "index=" + index + " fp=" + fp + (isCurrent ? " self_current=true" : ""));
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Revoked device [" + index + "] (" + fp + ")."), false);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to self-revoke device", e);
            source.sendFailure(Component.literal("[Endoauth] Failed to revoke device."));
            return 0;
        }
    }

    private static int compat(CommandSourceStack source) {
        var report = Endoauth.compatReport();
        String text = report == null
                ? "[Endoauth] Compatibility report not available yet (server starting?)."
                : report.format();
        source.sendSuccess(() -> Component.literal(text), false);
        return 1;
    }

    private static int pending(CommandSourceStack source) {
        var pending = Endoauth.pendingApprovals().all();
        if (pending.isEmpty()) {
            source.sendSuccess(() -> Component.literal("[Endoauth] No pending approvals."), false);
            return 1;
        }
        MutableComponent out = Component.literal("[Endoauth] Pending approvals (" + pending.size() + "):");
        for (var entry : pending) {
            String xuidPart = (entry.xuid() != null && !entry.xuid().isEmpty())
                    ? " xuid=" + entry.xuid()
                    : "";
            out.append("\n  " + entry.name() + " [" + entry.mode() + "] uuid=" + entry.uuid()
                            + xuidPart + " ip=" + entry.ip() + " ")
                    .append(runAction("[Approve]", "/endoauth approve " + entry.uuid(),
                            "Approve " + entry.name(), ChatFormatting.GREEN))
                    .append(" ")
                    .append(runAction("[Deny]", "/endoauth deny " + entry.uuid(),
                            "Deny " + entry.name(), ChatFormatting.RED));
        }
        source.sendSuccess(() -> out, false);
        return pending.size();
    }

    private static int approve(CommandSourceStack source, String target) {
        var pending = Endoauth.pendingApprovals().byUuid(target)
                .or(() -> Endoauth.pendingApprovals().byName(target))
                .orElse(null);
        if (pending == null) {
            source.sendFailure(Component.literal("[Endoauth] No pending approval for " + target));
            return 0;
        }
        if (Endoauth.accounts().byProfileUuid(pending.uuid()).isPresent()) {
            source.sendFailure(Component.literal("[Endoauth] UUID already bound: " + pending.uuid()));
            return 0;
        }
        if (Endoauth.accounts().byCurrentName(pending.name()).isPresent()) {
            source.sendFailure(Component.literal(
                    "[Endoauth] Name already bound to another account: " + pending.name()));
            return 0;
        }
        try {
            Accounts.Mode mode = pending.mode() == null ? Accounts.Mode.PREMIUM : pending.mode();
            Accounts.Account account = Endoauth.accounts().create(
                    pending.name(), mode, pending.uuid());
            if (mode == Accounts.Mode.FLOODGATE && pending.xuid() != null && !pending.xuid().isEmpty()) {
                Endoauth.accounts().setFloodgateXuid(account, pending.xuid());
            }
            syncWhitelistAdd(source, account);
            Endoauth.pendingApprovals().remove(pending.uuid());
            String auditAction = mode == Accounts.Mode.FLOODGATE ? "approve_floodgate" : "approve_premium";
            Endoauth.audit().record(auditAction, source.getTextName(), pending.name(),
                    "uuid=" + pending.uuid() + " id=" + account.internalId
                            + (mode == Accounts.Mode.FLOODGATE && pending.xuid() != null
                                    ? " xuid=" + pending.xuid() : ""));
            String label = mode.name().toLowerCase(Locale.ROOT);
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Approved " + label + " " + pending.name() + " (" + pending.uuid() + ")"), true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to approve pending entry " + target, e);
            source.sendFailure(Component.literal("[Endoauth] Failed to approve " + target));
            return 0;
        }
    }

    private static int deny(CommandSourceStack source, String target) {
        var pending = Endoauth.pendingApprovals().byUuid(target)
                .or(() -> Endoauth.pendingApprovals().byName(target))
                .orElse(null);
        if (pending == null) {
            source.sendFailure(Component.literal("[Endoauth] No pending approval for " + target));
            return 0;
        }
        try {
            Accounts.Mode mode = pending.mode() == null ? Accounts.Mode.PREMIUM : pending.mode();
            String label = mode.name().toLowerCase(Locale.ROOT);
            String auditAction = mode == Accounts.Mode.FLOODGATE ? "deny_floodgate" : "deny_premium";
            Endoauth.pendingApprovals().remove(pending.uuid());
            Endoauth.audit().record(auditAction, source.getTextName(), pending.name(), "uuid=" + pending.uuid());
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Denied pending " + label + " " + pending.name() + " (" + pending.uuid() + ")."), true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to deny pending entry " + target, e);
            source.sendFailure(Component.literal("[Endoauth] Failed to remove pending entry for " + target));
            return 0;
        }
    }

    private static int reload(CommandSourceStack source) {
        try {
            String summary = Endoauth.reloadConfig();
            Endoauth.audit().record("reload_config", source.getTextName(), "endoauth.properties", "");
            source.sendSuccess(() -> Component.literal(summary), true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to reload configuration", e);
            source.sendFailure(Component.literal("[Endoauth] Failed to reload configuration: " + e.getMessage()));
            return 0;
        }
    }

    private static int stats(CommandSourceStack source) {
        source.sendSuccess(() -> Component.literal(Endoauth.stats().format()), false);
        return 1;
    }

    private static int audit(CommandSourceStack source, int count, String filter) {
        List<String> lines = Endoauth.audit().tail(count, filter);
        if (lines.isEmpty()) {
            source.sendSuccess(() -> Component.literal("[Endoauth] No matching audit entries."), false);
            return 1;
        }
        StringBuilder out = new StringBuilder("[Endoauth] Audit log (").append(lines.size()).append("):");
        for (String line : lines) {
            out.append("\n  ").append(line);
        }
        source.sendSuccess(() -> Component.literal(out.toString()), false);
        return lines.size();
    }

    private static int exportBackup(CommandSourceStack source, boolean includeKey) {
        try {
            BackupExport.ExportResult result = BackupExport.export(Endoauth.configDirectory(), includeKey);
            Endoauth.audit().record("export_backup", source.getTextName(),
                    result.archivePath().getFileName().toString(), "includeKey=" + result.includedServerKey());
            StringBuilder out = new StringBuilder("[Endoauth] Exported backup archive: ")
                    .append(result.archivePath())
                    .append("\n  Included: ").append(String.join(", ", result.includedFiles()));
            if (result.includedServerKey()) {
                out.append("\n  WARNING: Archive includes secret server.key! Store it securely.");
            }
            source.sendSuccess(() -> Component.literal(out.toString()), true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to export Endoauth backup", e);
            source.sendFailure(Component.literal("[Endoauth] Backup export failed: " + e.getMessage()));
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
            Endoauth.audit().record("import_whitelist", source.getTextName(), "whitelist.json",
                    "key=" + res.importedKey() + " premium=" + res.importedPremium()
                            + " skipped=" + res.skippedExisting());
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Imported whitelist: key=" + res.importedKey()
                            + ", premium=" + res.importedPremium()
                            + ", skippedExisting=" + res.skippedExisting()
                            + ", skippedInvalid=" + res.skippedInvalid()),
                    true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Whitelist import failed", e);
            source.sendFailure(Component.literal("[Endoauth] Whitelist import failed: " + e.getMessage()));
            return 0;
        }
    }

    private static int importUsernames(CommandSourceStack source, String filename) {
        try {
            AccountImporter.ImportResult res = AccountImporter.importUsernamesFile(
                    Endoauth.configDirectory(), filename);
            for (Accounts.Account created : res.createdAccounts()) {
                syncWhitelistAdd(source, created);
            }
            Endoauth.audit().record("import_usernames", source.getTextName(), filename,
                    "key=" + res.importedKey() + " skipped=" + res.skippedExisting());
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Imported usernames from " + filename
                            + ": key=" + res.importedKey()
                            + " (awaiting first-device enrollment)"
                            + ", skippedExisting=" + res.skippedExisting()
                            + ", skippedInvalid=" + res.skippedInvalid()),
                    true);
            return 1;
        } catch (IOException | IllegalArgumentException e) {
            source.sendFailure(Component.literal("[Endoauth] Import failed: " + e.getMessage()));
            return 0;
        }
    }

    private static Accounts.Account findPlayerAccount(ServerPlayer player) {
        return Endoauth.accounts().byProfileUuid(player.getUUID().toString())
                .or(() -> Endoauth.accounts().byCurrentName(player.getScoreboardName()))
                .orElse(null);
    }

    private static void disconnectIfOnline(CommandSourceStack source, Accounts.Account account) {
        if (account.profileUuid == null || account.profileUuid.isEmpty()) {
            return;
        }
        try {
            UUID uuid = UUID.fromString(account.profileUuid);
            Endoauth.sessions().clear(uuid);
            ServerPlayer online = source.getServer().getPlayerList().getPlayer(uuid);
            if (online != null && online.connection != null) {
                online.connection.disconnect(Messages.kick("unknown_key"));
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

    private static String fingerprintOf(String encodedKey) {
        try {
            return Crypto.fingerprint(Crypto.decodePublicKey(encodedKey));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return "invalid-key";
        }
    }
}
