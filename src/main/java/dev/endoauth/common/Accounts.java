package dev.endoauth.common;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;

/** Persistent account records. Only public keys are stored; no reusable secrets. */
public final class Accounts {
    public enum Mode { PREMIUM, KEY }

    public static final class Account {
        public final String internalId;
        public String name;
        public Mode mode;
        public String profileUuid;
        public final Set<String> publicKeys = new LinkedHashSet<>();
        public final List<String> aliases = new ArrayList<>();

        private Account(String internalId, String name, Mode mode, String profileUuid) {
            this.internalId = internalId;
            this.name = name;
            this.mode = mode;
            this.profileUuid = profileUuid;
        }
    }

    private final Path file;
    private final Map<String, Account> byId = new LinkedHashMap<>();

    private Accounts(Path file) {
        this.file = file;
    }

    public static Accounts load(Path directory) throws IOException {
        Accounts store = new Accounts(directory.resolve("accounts.properties"));
        if (!Files.exists(store.file)) {
            return store;
        }
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(store.file)) {
            properties.load(in);
        }
        String ids = properties.getProperty("accounts", "");
        for (String id : ids.split(",")) {
            if (id.isEmpty()) continue;
            String prefix = "account." + id + ".";
            Account account = new Account(
                    id,
                    properties.getProperty(prefix + "name", ""),
                    Mode.valueOf(properties.getProperty(prefix + "mode", Mode.KEY.name())),
                    properties.getProperty(prefix + "profileUuid", UUID.randomUUID().toString()));
            String keys = properties.getProperty(prefix + "keys", "");
            Collections.addAll(account.publicKeys, keys.split(","));
            account.publicKeys.remove("");
            String aliases = properties.getProperty(prefix + "aliases", "");
            Collections.addAll(account.aliases, aliases.split(","));
            account.aliases.remove("");
            store.byId.put(id, account);
        }
        return store;
    }

    public synchronized void save() throws IOException {
        Properties properties = new Properties();
        properties.setProperty("accounts", String.join(",", byId.keySet()));
        for (Account account : byId.values()) {
            String prefix = "account." + account.internalId + ".";
            properties.setProperty(prefix + "name", account.name);
            properties.setProperty(prefix + "mode", account.mode.name());
            properties.setProperty(prefix + "profileUuid", account.profileUuid);
            properties.setProperty(prefix + "keys", String.join(",", account.publicKeys));
            properties.setProperty(prefix + "aliases", String.join(",", account.aliases));
        }
        try (OutputStream out = Files.newOutputStream(file)) {
            properties.store(out, "Endoauth accounts - public keys only");
        }
    }

    public synchronized Account create(String name, Mode mode, String profileUuid) throws IOException {
        Account account = new Account(UUID.randomUUID().toString(), name, mode, profileUuid);
        byId.put(account.internalId, account);
        save();
        return account;
    }

    public synchronized Optional<Account> byName(String name) {
        if (name == null || name.isEmpty()) return Optional.empty();
        String needle = name.toLowerCase(Locale.ROOT);
        for (Account account : byId.values()) {
            if (account.name.toLowerCase(Locale.ROOT).equals(needle)) return Optional.of(account);
            for (String alias : account.aliases) {
                if (alias.toLowerCase(Locale.ROOT).equals(needle)) return Optional.of(account);
            }
        }
        return Optional.empty();
    }

    /** Login routing lookup: current display name only, never historical aliases. */
    public synchronized Optional<Account> byCurrentName(String name) {
        if (name == null || name.isEmpty()) return Optional.empty();
        String needle = name.toLowerCase(Locale.ROOT);
        for (Account account : byId.values()) {
            if (account.name.toLowerCase(Locale.ROOT).equals(needle)) return Optional.of(account);
        }
        return Optional.empty();
    }

    public synchronized Optional<Account> byProfileUuid(String profileUuid) {
        if (profileUuid == null || profileUuid.isEmpty()) return Optional.empty();
        for (Account account : byId.values()) {
            if (profileUuid.equalsIgnoreCase(account.profileUuid)) return Optional.of(account);
        }
        return Optional.empty();
    }

    public synchronized Optional<Account> byPublicKey(String encodedKey) {
        if (encodedKey == null || encodedKey.isEmpty()) return Optional.empty();
        for (Account account : byId.values()) {
            if (account.publicKeys.contains(encodedKey)) return Optional.of(account);
        }
        return Optional.empty();
    }

    public synchronized void addKey(Account account, String encodedKey) throws IOException {
        account.publicKeys.add(encodedKey);
        save();
    }

    public synchronized void revokeKey(Account account, String encodedKey) throws IOException {
        account.publicKeys.remove(encodedKey);
        save();
    }

    public synchronized void clearKeys(Account account) throws IOException {
        account.publicKeys.clear();
        save();
    }

    public synchronized boolean delete(Account account) throws IOException {
        if (byId.remove(account.internalId) == null) {
            return false;
        }
        save();
        return true;
    }

    public synchronized List<Account> all() {
        return new ArrayList<>(byId.values());
    }

    public synchronized List<String> keys(Account account) {
        return new ArrayList<>(account.publicKeys);
    }

    public synchronized void setProfileUuid(Account account, String uuid) throws IOException {
        account.profileUuid = uuid;
        save();
    }

    /** Preserves the profile UUID; the new name is what other mods display. */
    public synchronized void rename(Account account, String newName) throws IOException {
        if (!account.aliases.contains(account.name) && !account.name.isEmpty()) {
            account.aliases.add(account.name);
        }
        account.name = newName;
        save();
    }
}
