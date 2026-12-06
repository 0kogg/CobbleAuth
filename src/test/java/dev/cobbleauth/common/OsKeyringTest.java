package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class OsKeyringTest {
    @Test
    void detectsLinuxMacOsAndWindowsBackendsCleanly() {
        OsKeyring.Detection linuxSecret = OsKeyring.detectFromEnvironment(
                "Linux", "GNOME", "unix:path=/run/user/1000/bus", true, true, false, false, false);
        assertTrue(linuxSecret.available());
        assertEquals(OsKeyring.Kind.LINUX_SECRET_SERVICE, linuxSecret.kind());

        OsKeyring.Detection linuxKwallet = OsKeyring.detectFromEnvironment(
                "Linux", "KDE", "unix:path=/run/user/1000/bus", false, false, true, false, false);
        assertTrue(linuxKwallet.available());
        assertEquals(OsKeyring.Kind.LINUX_KWALLET, linuxKwallet.kind());

        OsKeyring.Detection linuxNoDbus = OsKeyring.detectFromEnvironment(
                "Linux", "GNOME", "", true, true, true, false, false);
        assertFalse(linuxNoDbus.available());
        assertEquals(OsKeyring.Kind.NONE, linuxNoDbus.kind());

        OsKeyring.Detection mac = OsKeyring.detectFromEnvironment(
                "Mac OS X", "", "", false, false, false, true, false);
        assertTrue(mac.available());
        assertEquals(OsKeyring.Kind.MACOS_KEYCHAIN, mac.kind());

        OsKeyring.Detection win = OsKeyring.detectFromEnvironment(
                "Windows 11", "", "", false, false, false, false, true);
        assertTrue(win.available());
        assertEquals(OsKeyring.Kind.WINDOWS_DPAPI, win.kind());
    }

    @Test
    void accountIdIsolatesDifferentConfigDirectories() {
        String a = OsKeyring.accountId(Path.of("/tmp/instanceA/config"));
        String b = OsKeyring.accountId(Path.of("/tmp/instanceB/config"));
        assertTrue(a.startsWith("client-"));
        assertNotEquals(a, b);
    }
}
