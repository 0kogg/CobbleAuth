package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class StatsAndAuditTest {
    @TempDir
    Path config;

    @Test
    void tracksStatsAndFormatsSummary() {
        Stats stats = new Stats();
        stats.recordAuthSuccess();
        stats.recordAuthSuccess();
        stats.recordEnrollment();
        stats.recordPremiumProbe();
        stats.recordKeyFallback();
        stats.recordFailure("unknown_key");
        stats.recordFailure("unknown_key");
        stats.recordReload();

        String report = stats.format();
        assertTrue(report.contains("auth_success: 2"));
        assertTrue(report.contains("enrollments: 1"));
        assertTrue(report.contains("premium_probes: 1"));
        assertTrue(report.contains("key_fallbacks: 1"));
        assertTrue(report.contains("config_reloads: 1"));
        assertTrue(report.contains("unknown_key: 2"));
    }

    @Test
    void escapesTabsAndNewlinesAndTailsFilteredAuditEntries() {
        AuditLog log = new AuditLog(config);
        log.record("enroll", "Op\t1", "Alice\nEvil", "line1\r\nline2");
        log.record("revoke", "Op2", "Bob", "index=1");
        log.record("reload", "Console", "cobbleauth.properties", "");

        List<String> all = log.tail(10, null);
        assertEquals(3, all.size());
        assertFalse(all.get(0).contains("\n"));
        assertFalse(all.get(0).contains("\r"));
        assertEquals(5, all.get(0).split("\t", -1).length);

        List<String> filtered = log.tail(10, "bob");
        assertEquals(1, filtered.size());
        assertTrue(filtered.get(0).contains("Bob"));

        List<String> limited = log.tail(1, null);
        assertEquals(1, limited.size());
        assertTrue(limited.get(0).contains("reload"));
    }
}
