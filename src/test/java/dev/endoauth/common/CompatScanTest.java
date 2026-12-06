package dev.endoauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class CompatScanTest {
    @Test
    void warnsWhenSecureProfileEnforcedWithoutNcr() {
        CompatScan.Report report = CompatScan.evaluate(
                "fabric", false, true, List.of());
        assertEquals("WARN", report.verdict());
        assertFalse(report.ncrPresent());
        assertTrue(report.format().contains("enforce-secure-profile: true"));
    }

    @Test
    void detectsNcrAndFloodgateWithoutConflicts() {
        CompatScan.Report report = CompatScan.evaluate(
                "neoforge",
                false,
                false,
                List.of(
                        new CompatScan.ModInfo("nochatreports", "2.21.3"),
                        new CompatScan.ModInfo("floodgate", "3.0")));
        assertEquals("OK", report.verdict());
        assertTrue(report.ncrPresent());
        assertTrue(report.floodgatePresent());
        assertTrue(report.conflicts().isEmpty());
    }

    @Test
    void flagsKnownAuthModConflicts() {
        CompatScan.Report report = CompatScan.evaluate(
                "fabric",
                true,
                false,
                List.of(new CompatScan.ModInfo("easyauth", "3.0")));
        assertEquals("WARN", report.verdict());
        assertEquals(1, report.conflicts().size());
        assertTrue(report.conflicts().get(0).contains("easyauth"));
    }
}
