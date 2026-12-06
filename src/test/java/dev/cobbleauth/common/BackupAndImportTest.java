package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BackupAndImportTest {
    @TempDir
    Path config;

    @BeforeEach
    void setUp() {
        CobbleAuth.init(config);
    }

    @Test
    void exportsWithAndWithoutServerKey() throws Exception {
        CobbleAuth.accounts().create("Alice", Accounts.Mode.KEY, UUID.randomUUID().toString());
        CobbleAuth.audit().record("test", "Console", "Alice", "backup-test");

        BackupExport.ExportResult withoutKey = BackupExport.export(config, false);
        assertFalse(withoutKey.includedServerKey());
        Set<String> namesWithoutKey = zipEntries(withoutKey.archivePath());
        assertFalse(namesWithoutKey.contains("server.key"));
        assertTrue(namesWithoutKey.contains("accounts.properties"));
        assertTrue(namesWithoutKey.contains("cobbleauth.properties"));
        assertTrue(namesWithoutKey.contains("audit.log"));
        assertTrue(namesWithoutKey.contains("MANIFEST.txt"));

        BackupExport.ExportResult withKey = BackupExport.export(config, true);
        assertTrue(withKey.includedServerKey());
        Set<String> namesWithKey = zipEntries(withKey.archivePath());
        assertTrue(namesWithKey.contains("server.key"));
    }

    @Test
    void importsWhitelistCsvJsonPlainAndRejectsTraversal() throws Exception {
        UUID offlineBob = UUID.nameUUIDFromBytes("OfflinePlayer:Bob".getBytes(StandardCharsets.UTF_8));
        UUID mojangCarol = UUID.fromString("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
        AccountImporter.ImportResult wl = AccountImporter.importWhitelistEntries(List.of(
                new AccountImporter.WhitelistEntry(offlineBob, "Bob"),
                new AccountImporter.WhitelistEntry(mojangCarol, "Carol"),
                new AccountImporter.WhitelistEntry(mojangCarol, "bad name!")));
        assertEquals(1, wl.importedKey());
        assertEquals(1, wl.importedPremium());
        assertEquals(1, wl.skippedInvalid());
        assertEquals(Accounts.Mode.KEY, CobbleAuth.accounts().byCurrentName("Bob").orElseThrow().mode);
        assertEquals(Accounts.Mode.PREMIUM, CobbleAuth.accounts().byCurrentName("Carol").orElseThrow().mode);

        Path imports = config.resolve("imports");
        Files.createDirectories(imports);
        Files.writeString(imports.resolve("authme.csv"),
                "username,password,ip\n"
                        + "Dave,$2a$10$secretHashNeverImported,127.0.0.1\n"
                        + "Bob,$2a$10$ignored,127.0.0.1\n"
                        + "# comment line\n"
                        + "x\n");
        AccountImporter.ImportResult csv = AccountImporter.importUsernamesFile(config, "authme.csv");
        assertEquals(1, csv.importedKey());
        assertEquals(1, csv.skippedExisting());
        assertEquals(1, csv.skippedInvalid());
        assertFalse(Files.readString(config.resolve("accounts.properties")).contains("secretHash"));

        Files.writeString(imports.resolve("players.json"),
                "[\"Eve\", {\"username\":\"Frank\"}, {\"name\":\"Eve\"}]\n");
        AccountImporter.ImportResult json = AccountImporter.importUsernamesFile(config, "players.json");
        assertEquals(2, json.importedKey());
        assertEquals(1, json.skippedExisting());

        assertThrows(IllegalArgumentException.class,
                () -> AccountImporter.importUsernamesFile(config, "../accounts.properties"));
    }

    private static Set<String> zipEntries(Path zipPath) throws Exception {
        Set<String> names = new HashSet<>();
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(zipPath))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                names.add(entry.getName());
            }
        }
        return names;
    }
}
