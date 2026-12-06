package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class InvitePinTest {
    private static final String FP = "0123456789abcdef0123456789abcdef";

    @Test
    void parsesUriWithAndWithoutPort() {
        Optional<InvitePin.ParsedInvite> withPort = InvitePin.parse(
                "cobbleauth://pin?host=Play.Example.NET:25566&fp=0123456789ABCDEF0123456789ABCDEF");
        assertTrue(withPort.isPresent());
        assertEquals("play.example.net", withPort.get().host());
        assertEquals(25566, withPort.get().port());
        assertEquals("play.example.net:25566", withPort.get().normalizedPinKey());
        assertEquals(FP, withPort.get().fingerprint());

        Optional<InvitePin.ParsedInvite> defaultPort = InvitePin.parse(
                "cobbleauth://pin?fp=" + FP + "&host=play.example.net");
        assertTrue(defaultPort.isPresent());
        assertEquals(25565, defaultPort.get().port());
        assertEquals("play.example.net:25565", defaultPort.get().normalizedPinKey());
        assertEquals("play.example.net", InvitePin.extractHost("cobbleauth://pin?fp=" + FP + "&host=play.example.net"));
    }

    @Test
    void parsesFragmentAndIpv6Addresses() {
        Optional<InvitePin.ParsedInvite> frag = InvitePin.parse("play.example.net#cobbleauth=" + FP);
        assertTrue(frag.isPresent());
        assertEquals("play.example.net:25565", frag.get().normalizedPinKey());
        assertEquals("play.example.net", InvitePin.extractHost("play.example.net#cobbleauth=" + FP));

        Optional<InvitePin.ParsedInvite> ipv6 = InvitePin.parse("[2001:db8::1]:25575#cobbleauth=" + FP);
        assertTrue(ipv6.isPresent());
        assertEquals("2001:db8::1", ipv6.get().host());
        assertEquals(25575, ipv6.get().port());
        assertEquals("[2001:db8::1]:25575", ipv6.get().normalizedPinKey());
        assertEquals("[2001:db8::1]:25575", InvitePin.extractHost("[2001:db8::1]:25575#cobbleauth=" + FP));
    }

    @Test
    void rejectsInvalidFingerprintsAndMalformedInvites() {
        assertTrue(InvitePin.parse(null).isEmpty());
        assertTrue(InvitePin.parse("").isEmpty());
        assertTrue(InvitePin.parse("play.example.net#cobbleauth=nothex").isEmpty());
        assertTrue(InvitePin.parse("play.example.net#cobbleauth=0123").isEmpty());
        assertTrue(InvitePin.parse("cobbleauth://pin?host=&fp=" + FP).isEmpty());
        assertTrue(InvitePin.parse("cobbleauth://pin?host=bad:99999&fp=" + FP).isEmpty());
        assertEquals("play.example.net:25565", InvitePin.extractHost("play.example.net:25565"));
        assertFalse(InvitePin.isValidFingerprint("xyz"));
    }

    @Test
    void normalizesSocketAndServerDataKeysNeverBareServerId() {
        assertEquals("example.org:25565",
                InvitePin.normalizePinKey("Example.ORG", null, "cobbleauth-server"));
        assertEquals("127.0.0.1:25576",
                InvitePin.normalizePinKey(null, InetSocketAddress.createUnresolved("127.0.0.1", 25576), "fallback"));
        assertEquals("",
                InvitePin.normalizePinKey(null, null, "cobbleauth-server"));
    }

    @Test
    void acceptsLegacyEndoauthInvitesForBackwardsCompatibility() {
        Optional<InvitePin.ParsedInvite> uri = InvitePin.parse(
                "endoauth://pin?host=play.example.net:25565&fp=" + FP);
        assertTrue(uri.isPresent());
        assertEquals("play.example.net:25565", uri.get().normalizedPinKey());

        Optional<InvitePin.ParsedInvite> frag = InvitePin.parse("play.example.net#endoauth=" + FP);
        assertTrue(frag.isPresent());
        assertEquals("play.example.net:25565", frag.get().normalizedPinKey());
    }
}
