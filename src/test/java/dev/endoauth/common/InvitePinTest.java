package dev.endoauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class InvitePinTest {
    private static final String FP = "0123456789abcdef";

    @Test
    void parsesUriWithAndWithoutPort() {
        Optional<InvitePin.ParsedInvite> withPort = InvitePin.parse(
                "endoauth://pin?host=Play.Example.NET:25566&fp=0123456789ABCDEF");
        assertTrue(withPort.isPresent());
        assertEquals("play.example.net", withPort.get().host());
        assertEquals(25566, withPort.get().port());
        assertEquals("play.example.net:25566", withPort.get().normalizedPinKey());
        assertEquals(FP, withPort.get().fingerprint());

        Optional<InvitePin.ParsedInvite> defaultPort = InvitePin.parse(
                "endoauth://pin?fp=" + FP + "&host=play.example.net");
        assertTrue(defaultPort.isPresent());
        assertEquals(25565, defaultPort.get().port());
        assertEquals("play.example.net:25565", defaultPort.get().normalizedPinKey());
        assertEquals("play.example.net", InvitePin.extractHost("endoauth://pin?fp=" + FP + "&host=play.example.net"));
    }

    @Test
    void parsesFragmentAndIpv6Addresses() {
        Optional<InvitePin.ParsedInvite> frag = InvitePin.parse("play.example.net#endoauth=" + FP);
        assertTrue(frag.isPresent());
        assertEquals("play.example.net:25565", frag.get().normalizedPinKey());
        assertEquals("play.example.net", InvitePin.extractHost("play.example.net#endoauth=" + FP));

        Optional<InvitePin.ParsedInvite> ipv6 = InvitePin.parse("[2001:db8::1]:25575#endoauth=" + FP);
        assertTrue(ipv6.isPresent());
        assertEquals("2001:db8::1", ipv6.get().host());
        assertEquals(25575, ipv6.get().port());
        assertEquals("[2001:db8::1]:25575", ipv6.get().normalizedPinKey());
        assertEquals("[2001:db8::1]:25575", InvitePin.extractHost("[2001:db8::1]:25575#endoauth=" + FP));
    }

    @Test
    void rejectsInvalidFingerprintsAndMalformedInvites() {
        assertTrue(InvitePin.parse(null).isEmpty());
        assertTrue(InvitePin.parse("").isEmpty());
        assertTrue(InvitePin.parse("play.example.net#endoauth=nothex").isEmpty());
        assertTrue(InvitePin.parse("play.example.net#endoauth=0123").isEmpty());
        assertTrue(InvitePin.parse("endoauth://pin?host=&fp=" + FP).isEmpty());
        assertTrue(InvitePin.parse("endoauth://pin?host=bad:99999&fp=" + FP).isEmpty());
        assertEquals("play.example.net:25565", InvitePin.extractHost("play.example.net:25565"));
        assertFalse(InvitePin.isValidFingerprint("xyz"));
    }

    @Test
    void normalizesSocketAndServerDataKeys() {
        assertEquals("example.org:25565",
                InvitePin.normalizePinKey("Example.ORG", null, "endoauth-server"));
        assertEquals("127.0.0.1:25576",
                InvitePin.normalizePinKey(null, InetSocketAddress.createUnresolved("127.0.0.1", 25576), "fallback"));
        assertEquals("endoauth-server",
                InvitePin.normalizePinKey(null, null, "endoauth-server"));
    }
}
