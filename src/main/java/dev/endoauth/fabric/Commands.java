package dev.endoauth.fabric;

//? if fabric {
import static net.minecraft.commands.Commands.LEVEL_OWNERS;
import static net.minecraft.commands.Commands.argument;
import static net.minecraft.commands.Commands.hasPermission;
import static net.minecraft.commands.Commands.literal;

import com.mojang.brigadier.arguments.IntegerArgumentType;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.suggestion.SuggestionProvider;
import dev.endoauth.common.Accounts;
import dev.endoauth.common.Crypto;
import dev.endoauth.common.Endoauth;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.UUID;
import net.fabricmc.fabric.api.command.v2.CommandRegistrationCallback;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.SharedSuggestionProvider;
import net.minecraft.network.chat.Component;
import net.minecraft.server.players.NameAndId;
import net.minecraft.server.players.UserWhiteListEntry;

/** Owner-only Brigadier commands for managing Endoauth accounts and enrolled devices. */
public final class Commands {
    private static final SuggestionProvider<CommandSourceStack> ACCOUNT_SUGGESTIONS =
            (ctx, builder) -> SharedSuggestionProvider.suggest(
                    Endoauth.accounts().all().stream().map(a -> a.name), builder);

    private Commands() {
    }

    public static void register() {
        CommandRegistrationCallback.EVENT.register((dispatcher, registryAccess, environment) -> dispatcher.register(
                literal("endoauth")
                        .requires(hasPermission(LEVEL_OWNERS))
                        .executes(ctx -> help(ctx.getSource()))
                        .then(literal("help").executes(ctx -> help(ctx.getSource())))
                        .then(literal("authorize")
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
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .executes(ctx -> unauthorize(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "name")))))
                        .then(literal("reset")
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .executes(ctx -> reset(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "name")))))
                        .then(literal("list").executes(ctx -> list(ctx.getSource())))
                        .then(literal("compat").executes(ctx -> compat(ctx.getSource())))
                        .then(literal("pending").executes(ctx -> pending(ctx.getSource())))
                        .then(literal("approve")
                                .then(argument("target", StringArgumentType.word())
                                        .executes(ctx -> approve(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "target")))))
                        .then(literal("devices")
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .executes(ctx -> devices(
                                                ctx.getSource(),
                                                StringArgumentType.getString(ctx, "name")))))
                        .then(literal("revoke")
                                .then(argument("name", StringArgumentType.word())
                                        .suggests(ACCOUNT_SUGGESTIONS)
                                        .then(argument("index", IntegerArgumentType.integer(1))
                                                .executes(ctx -> revoke(
                                                        ctx.getSource(),
                                                        StringArgumentType.getString(ctx, "name"),
                                                        IntegerArgumentType.getInteger(ctx, "index"))))))));
    }

    private static int help(CommandSourceStack source) {
        source.sendSuccess(() -> Component.literal(
                "[Endoauth] Commands:\n"
                        + "  /endoauth help\n"
                        + "  /endoauth authorize <name> [key|premium]\n"
                        + "  /endoauth unauthorize <name>\n"
                        + "  /endoauth reset <name>\n"
                        + "  /endoauth list\n"
                        + "  /endoauth compat\n"
                        + "  /endoauth pending\n"
                        + "  /endoauth approve <name|uuid>\n"
                        + "  /endoauth devices <name>\n"
                        + "  /endoauth revoke <name> <index>"),
                false);
        return 1;
    }

    private static int authorize(CommandSourceStack source, String name, Accounts.Mode mode) {
        if (Endoauth.accounts().byName(name).isPresent()) {
            source.sendFailure(Component.literal("[Endoauth] Account already exists for " + name));
            return 0;
        }
        // Key accounts get the vanilla offline UUID up front. Premium accounts get their
        // real Mojang UUID on first successful hasJoined (see PremiumLoginMixin).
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
        List<String> keys = Endoauth.accounts().keys(account);
        if (keys.isEmpty()) {
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] No enrolled devices for " + account.name + " (awaiting first-device enrollment)."),
                    false);
            return 1;
        }
        StringBuilder out = new StringBuilder("[Endoauth] Devices for ")
                .append(account.name).append(" (").append(keys.size()).append("):");
        for (int i = 0; i < keys.size(); i++) {
            out.append("\n  [").append(i + 1).append("] ").append(fingerprintOf(keys.get(i)));
        }
        source.sendSuccess(() -> Component.literal(out.toString()), false);
        return keys.size();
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
            source.sendSuccess(() -> Component.literal("[Endoauth] No pending premium approvals."), false);
            return 1;
        }
        StringBuilder out = new StringBuilder("[Endoauth] Pending premium approvals (")
                .append(pending.size()).append("):");
        for (var entry : pending) {
            out.append("\n  ").append(entry.name()).append(" uuid=").append(entry.uuid())
                    .append(" ip=").append(entry.ip());
        }
        source.sendSuccess(() -> Component.literal(out.toString()), false);
        return pending.size();
    }

    private static int approve(CommandSourceStack source, String target) {
        var pending = Endoauth.pendingApprovals().byUuid(target)
                .or(() -> Endoauth.pendingApprovals().byName(target))
                .orElse(null);
        if (pending == null) {
            source.sendFailure(Component.literal("[Endoauth] No pending premium approval for " + target));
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
            Accounts.Account account = Endoauth.accounts().create(
                    pending.name(), Accounts.Mode.PREMIUM, pending.uuid());
            syncWhitelistAdd(source, account);
            Endoauth.pendingApprovals().remove(pending.uuid());
            Endoauth.audit().record("approve_premium", source.getTextName(), pending.name(),
                    "uuid=" + pending.uuid() + " id=" + account.internalId);
            source.sendSuccess(() -> Component.literal(
                    "[Endoauth] Approved premium " + pending.name() + " (" + pending.uuid() + ")"), true);
            return 1;
        } catch (IOException e) {
            Endoauth.LOGGER.log(System.Logger.Level.ERROR, "Failed to approve pending premium " + target, e);
            source.sendFailure(Component.literal("[Endoauth] Failed to approve " + target));
            return 0;
        }
    }

    private static NameAndId whitelistId(Accounts.Account account) {
        try {
            return new NameAndId(UUID.fromString(account.profileUuid), account.name);
        } catch (IllegalArgumentException | NullPointerException e) {
            return NameAndId.createOffline(account.name);
        }
    }

    private static void syncWhitelistAdd(CommandSourceStack source, Accounts.Account account) throws IOException {
        // Premium accounts have no pinned UUID until first hasJoined; PremiumLoginMixin syncs then.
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
//?}
