package dev.cobbleauth.common;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/** Imports manual accounts from vanilla whitelists or password-auth username exports without secrets. */
public final class AccountImporter {
    public record WhitelistEntry(UUID uuid, String name) {
    }

    public record ImportResult(
            int importedKey,
            int importedPremium,
            int skippedExisting,
            int skippedInvalid,
            List<Accounts.Account> createdAccounts) {
        public ImportResult(int importedKey, int importedPremium, int skippedExisting, int skippedInvalid) {
            this(importedKey, importedPremium, skippedExisting, skippedInvalid, List.of());
        }
    }

    private static final Set<String> CSV_HEADER_TOKENS = Set.of(
            "username", "name", "player", "playername", "player_name", "realname");
    private static final Set<String> JSON_NAME_KEYS = Set.of(
            "name", "username", "player_name", "realname");

    private AccountImporter() {
    }

    public static ImportResult importWhitelistEntries(Collection<WhitelistEntry> entries) throws IOException {
        int importedKey = 0;
        int importedPremium = 0;
        int skippedExisting = 0;
        int skippedInvalid = 0;
        List<Accounts.Account> created = new ArrayList<>();

        if (entries == null) {
            return new ImportResult(0, 0, 0, 0, List.of());
        }

        for (WhitelistEntry entry : entries) {
            if (entry == null || !isValidUsername(entry.name())) {
                skippedInvalid++;
                continue;
            }
            String name = entry.name().trim();
            if (CobbleAuth.accounts().byName(name).isPresent()) {
                skippedExisting++;
                continue;
            }
            if (entry.uuid() != null && CobbleAuth.accounts().byProfileUuid(entry.uuid().toString()).isPresent()) {
                skippedExisting++;
                continue;
            }

            UUID offline = offlineUuid(name);
            if (entry.uuid() == null || entry.uuid().equals(offline)) {
                Accounts.Account acc = CobbleAuth.accounts().create(name, Accounts.Mode.KEY, offline.toString());
                CobbleAuth.audit().record("import_key", "System", name, "source=whitelist uuid=" + offline);
                created.add(acc);
                importedKey++;
            } else {
                Accounts.Account acc = CobbleAuth.accounts().create(
                        name, Accounts.Mode.PREMIUM, entry.uuid().toString());
                CobbleAuth.audit().record("import_premium", "System", name, "source=whitelist uuid=" + entry.uuid());
                created.add(acc);
                importedPremium++;
            }
        }
        return new ImportResult(importedKey, importedPremium, skippedExisting, skippedInvalid, List.copyOf(created));
    }

    public static ImportResult importUsernamesFile(Path configDir, String fileName) throws IOException {
        if (configDir == null) {
            throw new IllegalArgumentException("Config directory is required");
        }
        if (fileName == null || fileName.isBlank()
                || fileName.contains("..") || fileName.contains("/") || fileName.contains("\\")) {
            throw new IllegalArgumentException("Import filename must be a simple name inside config/imports/");
        }
        Path importsDir = configDir.resolve("imports").normalize();
        Path target = importsDir.resolve(fileName.trim()).normalize();
        if (!target.startsWith(importsDir) || target.equals(importsDir)) {
            throw new IllegalArgumentException("Import path must stay inside config/imports/");
        }
        if (!Files.isRegularFile(target)) {
            throw new NoSuchFileException(target.toString());
        }

        String content = Files.readString(target, StandardCharsets.UTF_8);
        List<String> extracted = extractUsernames(content);

        int importedKey = 0;
        int skippedExisting = 0;
        int skippedInvalid = 0;
        List<Accounts.Account> created = new ArrayList<>();
        Set<String> seen = new HashSet<>();

        for (String candidate : extracted) {
            if (!isValidUsername(candidate)) {
                skippedInvalid++;
                continue;
            }
            String lower = candidate.toLowerCase(Locale.ROOT);
            if (!seen.add(lower)) {
                skippedExisting++;
                continue;
            }
            if (CobbleAuth.accounts().byName(candidate).isPresent()) {
                skippedExisting++;
                continue;
            }
            String uuid = offlineUuid(candidate).toString();
            Accounts.Account acc = CobbleAuth.accounts().create(candidate, Accounts.Mode.KEY, uuid);
            CobbleAuth.audit().record("import_key", "System", candidate, "source=" + fileName + " uuid=" + uuid);
            created.add(acc);
            importedKey++;
        }
        return new ImportResult(importedKey, 0, skippedExisting, skippedInvalid, List.copyOf(created));
    }

    private static List<String> extractUsernames(String content) {
        String trimmed = content == null ? "" : content.trim();
        if (trimmed.isEmpty()) {
            return List.of();
        }
        if (trimmed.startsWith("[")) {
            List<String> jsonNames = extractJsonUsernames(trimmed);
            if (!jsonNames.isEmpty()) {
                return jsonNames;
            }
        }

        List<String> names = new ArrayList<>();
        String[] lines = content.split("\\R");
        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            String[] cols = line.split("[,;\\t:]", -1);
            String first = cols[0].trim();
            if (first.length() >= 2 && first.startsWith("\"") && first.endsWith("\"")) {
                first = first.substring(1, first.length() - 1).trim();
            }
            if (first.isEmpty()) {
                continue;
            }
            if (cols.length > 1 && CSV_HEADER_TOKENS.contains(first.toLowerCase(Locale.ROOT))) {
                continue;
            }
            names.add(first);
        }
        return names;
    }

    private static List<String> extractJsonUsernames(String json) {
        List<String> names = new ArrayList<>();
        int i = 0;
        int n = json.length();
        int depth = 0;
        while (i < n) {
            char c = json.charAt(i);
            if (c == '[') {
                depth++;
                i++;
            } else if (c == ']') {
                depth--;
                i++;
                if (depth <= 0) {
                    break;
                }
            } else if (c == '"' && depth == 1) {
                int[] next = new int[1];
                String str = readJsonString(json, i, next);
                i = next[0];
                if (str != null && !str.isBlank()) {
                    names.add(str.trim());
                }
            } else if (c == '{') {
                int objStart = i;
                int objDepth = 0;
                boolean inStr = false;
                while (i < n) {
                    char oc = json.charAt(i);
                    if (inStr) {
                        if (oc == '\\' && i + 1 < n) {
                            i += 2;
                            continue;
                        }
                        if (oc == '"') {
                            inStr = false;
                        }
                    } else {
                        if (oc == '"') {
                            inStr = true;
                        } else if (oc == '{') {
                            objDepth++;
                        } else if (oc == '}') {
                            objDepth--;
                            if (objDepth == 0) {
                                i++;
                                break;
                            }
                        }
                    }
                    i++;
                }
                String objStr = json.substring(objStart, i);
                String extracted = extractObjectUsername(objStr);
                if (extracted != null && !extracted.isBlank()) {
                    names.add(extracted.trim());
                }
            } else {
                i++;
            }
        }
        return names;
    }

    private static String extractObjectUsername(String obj) {
        int i = 0;
        int n = obj.length();
        while (i < n) {
            char c = obj.charAt(i);
            if (c == '"') {
                int[] next = new int[1];
                String key = readJsonString(obj, i, next);
                i = next[0];
                if (key == null) {
                    return null;
                }
                while (i < n && Character.isWhitespace(obj.charAt(i))) i++;
                if (i < n && obj.charAt(i) == ':') {
                    i++;
                    while (i < n && Character.isWhitespace(obj.charAt(i))) i++;
                    if (i < n && obj.charAt(i) == '"') {
                        String val = readJsonString(obj, i, next);
                        i = next[0];
                        if (JSON_NAME_KEYS.contains(key) && val != null) {
                            return val;
                        }
                    }
                }
            } else {
                i++;
            }
        }
        return null;
    }

    private static String readJsonString(String s, int quoteStart, int[] outNextIndex) {
        StringBuilder sb = new StringBuilder();
        int i = quoteStart + 1;
        int n = s.length();
        while (i < n) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < n) {
                char esc = s.charAt(i + 1);
                sb.append(esc);
                i += 2;
            } else if (c == '"') {
                outNextIndex[0] = i + 1;
                return sb.toString();
            } else {
                sb.append(c);
                i++;
            }
        }
        outNextIndex[0] = n;
        return null;
    }

    private static boolean isValidUsername(String name) {
        if (name == null) {
            return false;
        }
        String s = name.trim();
        if (s.length() < 3 || s.length() > 16) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static UUID offlineUuid(String name) {
        return UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8));
    }
}
