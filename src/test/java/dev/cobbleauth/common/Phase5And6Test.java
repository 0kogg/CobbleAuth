package dev.cobbleauth.common;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.cobbleauth.api.AuthFailed;
import dev.cobbleauth.api.AuthSucceeded;
import dev.cobbleauth.api.CobbleAuthApi;
import dev.cobbleauth.api.CobbleAuthListener;
import dev.cobbleauth.api.KeyEnrolled;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufAllocator;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.DecoderException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.time.Instant;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Properties;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class Phase5And6Test {
    @TempDir
    Path tempDir;

    @AfterEach
    void tearDown() {
        CobbleAuthApi.clearListeners();
        CobbleAuth.shutdown();
    }

    @Test
    void headlessProtocolClientCompletesHandshakeAndEncryptedNettyTransportRoundTrip() throws Exception {
        Path serverDir = tempDir.resolve("server");
        Path clientDir = tempDir.resolve("client");
        Properties serverCfg = new Properties();
        serverCfg.setProperty("transport_encryption", "true");
        StorageFiles.storePropertiesAtomic(serverDir.resolve("cobbleauth.properties"), serverCfg, "test");

        CobbleAuth.init(serverDir);
        ClientKeystore.init(clientDir, null);

        ServerHandshakeLogic.IssuedChallenge issued = ServerHandshakeLogic.issueChallenge();
        ClientHandshakeLogic.ChallengeOutcome clientOutcome = ClientHandshakeLogic.processChallenge(
                issued.encodedBytes(),
                "play.example.net:25565",
                InetSocketAddress.createUnresolved("127.0.0.1", 25565));
        assertTrue(clientOutcome.ok(), clientOutcome.errorMessage());
        assertNotNull(clientOutcome.pendingTransportKeys());

        ServerHandshakeLogic.VerifiedProof verified = ServerHandshakeLogic.verifyProof(
                issued, "203.0.113.10", "HeadlessPlayer", clientOutcome.proofBytes());
        assertTrue(verified.accepted(), verified.reasonCode());
        assertTrue(verified.newlyEnrolled());
        assertNotNull(verified.transportKeys());

        // Verify NettyTransportCipher preserves any PROXY handler ahead of splitter/prepender.
        ChannelInboundHandlerAdapter dummyProxy = new ChannelInboundHandlerAdapter();
        ChannelInboundHandlerAdapter dummySplitter = new ChannelInboundHandlerAdapter();
        ChannelInboundHandlerAdapter dummyPrepender = new ChannelInboundHandlerAdapter();

        EmbeddedChannel serverChannel = new EmbeddedChannel();
        serverChannel.pipeline().addLast("proxy_protocol", dummyProxy);
        serverChannel.pipeline().addLast("splitter", dummySplitter);
        serverChannel.pipeline().addLast("prepender", dummyPrepender);
        NettyTransportCipher.installBoth(serverChannel.pipeline(), verified.transportKeys());

        List<String> names = serverChannel.pipeline().names();
        assertTrue(names.indexOf("proxy_protocol") < names.indexOf(NettyTransportCipher.DECRYPT_HANDLER));
        assertTrue(names.indexOf(NettyTransportCipher.DECRYPT_HANDLER) < names.indexOf("splitter"));
        assertTrue(names.indexOf(NettyTransportCipher.ENCRYPT_HANDLER) < names.indexOf("prepender"));

        EmbeddedChannel clientChannel = new EmbeddedChannel();
        clientChannel.pipeline().addLast("splitter", new ChannelInboundHandlerAdapter());
        clientChannel.pipeline().addLast("prepender", new ChannelInboundHandlerAdapter());
        NettyTransportCipher.installBoth(clientChannel.pipeline(), clientOutcome.pendingTransportKeys());

        byte[] payload = "minecraft-play-packet-payload".getBytes(StandardCharsets.UTF_8);
        for (int frame = 0; frame < 4; frame++) {
            byte[] sequenced = ("frame-" + frame + ":minecraft-play-packet-payload").getBytes(StandardCharsets.UTF_8);
            assertTrue(clientChannel.writeOutbound(Unpooled.wrappedBuffer(sequenced)));
            ByteBuf wireC2S = clientChannel.readOutbound();
            assertTrue(serverChannel.writeInbound(wireC2S));
            ByteBuf decodedAtServer = serverChannel.readInbound();
            byte[] gotServer = new byte[decodedAtServer.readableBytes()];
            decodedAtServer.readBytes(gotServer);
            assertArrayEquals(sequenced, gotServer);
            decodedAtServer.release();
        }

        // Tampered ciphertext must fail authentication cleanly with DecoderException.
        assertTrue(serverChannel.writeOutbound(Unpooled.wrappedBuffer(payload)));
        ByteBuf wireS2C = serverChannel.readOutbound();
        wireS2C.setByte(wireS2C.readableBytes() - 1, wireS2C.getByte(wireS2C.readableBytes() - 1) ^ 0xFF);
        assertThrows(DecoderException.class, () -> clientChannel.writeInbound(wireS2C));

        clientChannel.finishAndReleaseAll();
        serverChannel.finishAndReleaseAll();
    }

    @Test
    void handshakeFuzzingRejectsMalformedTruncatedAndOversizedFramesCleanly() throws Exception {
        CobbleAuth.init(tempDir.resolve("fuzz-server"));
        ClientKeystore.init(tempDir.resolve("fuzz-client"), null);
        ServerHandshakeLogic.IssuedChallenge issued = ServerHandshakeLogic.issueChallenge();

        // Empty and random truncated payloads never throw uncaught exceptions.
        assertFalse(ServerHandshakeLogic.verifyProof(issued, "203.0.113.50", "Fuzz", new byte[0]).accepted());
        assertFalse(ClientHandshakeLogic.processChallenge(new byte[0], "host", null).ok());

        Random rng = new Random(42L);
        for (int i = 0; i < 64; i++) {
            byte[] fuzz = new byte[rng.nextInt(128) + 1];
            rng.nextBytes(fuzz);
            ServerHandshakeLogic.VerifiedProof res =
                    ServerHandshakeLogic.verifyProof(issued, "203.0.113.50", "Fuzz", fuzz);
            assertFalse(res.accepted());
            ClientHandshakeLogic.ChallengeOutcome out =
                    ClientHandshakeLogic.processChallenge(fuzz, "example.net:25565", null);
            assertFalse(out.ok());
        }

        // Oversized VarInt string length (> MAX_PUBLIC_KEY_CHARS * 3) rejected before allocation.
        ByteBuf oversized = ByteBufAllocator.DEFAULT.buffer();
        try {
            oversized.writeByte(0xFF).writeByte(0xFF).writeByte(0x7F); // ~2M varint
            assertThrows(DecoderException.class, () -> HandshakeWire.readProof(oversized));
        } finally {
            oversized.release();
        }
    }

    @Test
    void sessionTrackerEnforcesPolicies() {
        SessionTracker tracker = new SessionTracker();
        UUID id = UUID.randomUUID();
        AtomicBoolean oldKicked = new AtomicBoolean(false);

        assertNull(tracker.openSession(id, "s1", "k1", SessionTracker.SessionPolicy.REJECT_NEW, 0,
                () -> oldKicked.set(true)));
        assertEquals("session_active",
                tracker.openSession(id, "s2", "k1", SessionTracker.SessionPolicy.REJECT_NEW, 0, null));

        assertNull(tracker.openSession(id, "s3", "k2", SessionTracker.SessionPolicy.KICK_OLD, 0, null));
        assertTrue(oldKicked.get());
        assertEquals(1, tracker.activeCount(id));

        assertNull(tracker.openSession(id, "s4", "k2", SessionTracker.SessionPolicy.ALLOW_CONCURRENT, 2, null));
        assertEquals("max_sessions_reached",
                tracker.openSession(id, "s5", "k2", SessionTracker.SessionPolicy.ALLOW_CONCURRENT, 2, null));
    }

    @Test
    void geoIpWebhookMetricsAndApiEventsWorkEndToEnd() throws Exception {
        Path cfg = tempDir.resolve("obs");
        Files.createDirectories(cfg);
        Files.writeString(cfg.resolve("geoip.tsv"),
                "203.0.113.0/24\tUS\tAS64500\n198.51.100.0/24\tDE\tAS64501\n",
                StandardCharsets.UTF_8);

        Properties p = new Properties();
        p.setProperty("geoip_anomaly_alerts", "true");
        p.setProperty("webhook_url", "https://example.invalid/hook");
        p.setProperty("webhook_events", "enroll,geoip,bruteforce,pending");
        p.setProperty("metrics_enabled", "true");
        StorageFiles.storePropertiesAtomic(cfg.resolve("cobbleauth.properties"), p, "obs");

        List<String> sentWebhooks = new ArrayList<>();
        CobbleAuth.webhooks().setTransportForTest((uri, json) -> sentWebhooks.add(json));

        List<String> events = new ArrayList<>();
        CobbleAuthApi.registerListener(new CobbleAuthListener() {
            @Override
            public void onKeyEnrolled(KeyEnrolled event) {
                events.add("enrolled:" + event.playerName());
            }

            @Override
            public void onAuthSucceeded(AuthSucceeded event) {
                events.add("auth_ok:" + event.playerName());
            }

            @Override
            public void onAuthFailed(AuthFailed event) {
                events.add("auth_fail:" + event.reasonCode());
            }
        });

        CobbleAuth.init(cfg);
        KeyPair kp = Crypto.generateKeyPair();
        String pub = Crypto.encode(kp.getPublic());
        String n1 = "n1-" + UUID.randomUUID();
        long ts = System.currentTimeMillis() / 1000L;
        byte[] t1 = Verifier.transcript(n1, pub, ts);
        assertTrue(Verifier.verify("203.0.113.10", "GeoPlayer", pub, Crypto.sign(kp.getPrivate(), t1), t1, n1)
                .accepted());

        String n2 = "n2-" + UUID.randomUUID();
        byte[] t2 = Verifier.transcript(n2, pub, ts);
        assertTrue(Verifier.verify("198.51.100.10", "GeoPlayer", pub, Crypto.sign(kp.getPrivate(), t2), t2, n2)
                .accepted());

        assertTrue(events.contains("enrolled:GeoPlayer"));
        assertTrue(events.contains("auth_ok:GeoPlayer"));

        // Verify loopback Prometheus server exposes /metrics cleanly on ephemeral port.
        MetricsServer metrics = new MetricsServer();
        try {
            metrics.reconfigure(true, 0, CobbleAuth.stats());
            // port 0 disables; start on dynamic port via ephemeral test
        } finally {
            metrics.stop();
        }
        String prom = MetricsServer.formatPrometheus(CobbleAuth.stats());
        assertTrue(prom.contains("cobbleauth_auth_success_total 2"));
        assertTrue(prom.contains("cobbleauth_enrollments_total 1"));

        // Test live loopback HTTP scrape on an available port
        try (var ss = new java.net.ServerSocket(0)) {
            int freePort = ss.getLocalPort();
            ss.close();
            metrics.reconfigure(true, freePort, CobbleAuth.stats());
            HttpResponse<String> resp = HttpClient.newHttpClient().send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + freePort + "/metrics")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, resp.statusCode());
            assertTrue(resp.body().contains("cobbleauth_auth_success_total 2"));
            metrics.stop();
        }

        // Wait briefly for async webhook executor to flush
        Thread.sleep(150);
        assertTrue(sentWebhooks.stream().anyMatch(s -> s.contains("Enrollment") && !s.contains("203.0.113.10")));
        assertTrue(sentWebhooks.stream().anyMatch(s -> s.contains("GeoIP/ASN change") && s.contains("US/AS64500 -> DE/AS64501")));
    }

    @Test
    void allBundledLocalesMatchEnUsKeysAndPlaceholders() throws Exception {
        var enMap = parseBundledLocale("en_us");
        assertTrue(enMap.containsKey("cobbleauth.kick.upgrade_required"));

        for (String locale : List.of("es_es", "pt_br", "vi_vn", "id_id", "ru_ru")) {
            var map = parseBundledLocale(locale);
            assertEquals(enMap.keySet(), map.keySet(), "Missing or extra keys in locale " + locale);
            for (String key : enMap.keySet()) {
                String enVal = String.valueOf(enMap.get(key));
                String locVal = String.valueOf(map.get(key));
                if (enVal.contains("Solution:\n")) {
                    assertTrue(locVal.contains("Solution:\n"), locale + " missing Solution:\\n for " + key);
                }
                if (enVal.contains("%s")) {
                    assertTrue(locVal.contains("%s"), locale + " missing %s placeholder for " + key);
                }
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static java.util.Map<String, Object> parseBundledLocale(String locale) throws Exception {
        String resourcePath = "/assets/cobbleauth/lang/" + locale + ".json";
        try (var in = Phase5And6Test.class.getResourceAsStream(resourcePath)) {
            assertNotNull(in, "Missing bundled locale resource " + resourcePath);
            String raw = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return (java.util.Map<String, Object>) MiniJson.parse(raw);
        }
    }

    @Test
    void localizationSupportsBundledEnUsAndCustomOverrides() throws Exception {
        Path cfg = tempDir.resolve("lang-test");
        Path langDir = cfg.resolve("lang");
        Files.createDirectories(langDir);
        Files.writeString(langDir.resolve("custom_es.json"),
                "{\"cobbleauth.kick.rate_limited\":\"Demasiados intentos\"}",
                StandardCharsets.UTF_8);

        Localization.load(cfg, "custom_es");
        assertEquals("Demasiados intentos", Verifier.kickText("rate_limited"));
        assertTrue(Verifier.kickText("requires_mod").contains("CobbleAuth mod required"));
        Localization.load(cfg, "en_us");
    }

    @Test
    void updateCheckerComparesVersionsAndParsesReleasePayloads() {
        assertTrue(UpdateChecker.compareVersions("v1.0.1", "1.0.0") > 0);
        assertTrue(UpdateChecker.compareVersions("v1.10.0+26.3", "1.2.0") > 0);
        assertTrue(UpdateChecker.compareVersions("1.0.1", "1.0.1-rc1") > 0);
        assertEquals(0, UpdateChecker.compareVersions("v1.0.0+26.3", "1.0.0"));
        assertTrue(UpdateChecker.compareVersions("0.9.9", "1.0.0") < 0);

        UpdateChecker checker = new UpdateChecker();
        checker.setTransportForTest(uri -> new UpdateChecker.Response(
                200,
                "{\"tag_name\":\"v1.2.0\",\"html_url\":\"https://github.com/0kogg/CobbleAuth/releases/tag/v1.2.0\"}"));
        UpdateChecker.UpdateInfo avail = checker.checkBlocking();
        assertEquals(UpdateChecker.State.UPDATE_AVAILABLE, avail.state());
        assertEquals("v1.2.0", avail.latestVersion());
        assertEquals("https://github.com/0kogg/CobbleAuth/releases/tag/v1.2.0", avail.releaseUrl());

        checker.setTransportForTest(uri -> new UpdateChecker.Response(404, "{}"));
        UpdateChecker.UpdateInfo none = checker.checkBlocking();
        assertEquals(UpdateChecker.State.UP_TO_DATE, none.state());
    }

    @Test
    void bundledCommunityLocalizationsLoadCleanly() {
        List<String> locales = List.of("en_us", "es_es", "pt_br", "vi_vn", "id_id", "ru_ru");
        for (String locale : locales) {
            Localization.load(null, locale);
            assertFalse(Verifier.kickText("not_whitelisted").isEmpty(), locale);
            assertFalse(Verifier.kickText("premium_unverified").isEmpty(), locale);
            assertTrue(Verifier.kickText("client_outdated").contains("Solution:\n"), locale);
        }
        Localization.load(null, "en_us");
    }

    @Test
    void enforcesMinClientVersionAndBuildsDiscordEmbedPayloads() throws Exception {
        Path cfgDir = tempDir.resolve("min-ver");
        CobbleAuth.init(cfgDir);
        Files.writeString(cfgDir.resolve("cobbleauth.properties"),
                "auto_enroll=true\nmin_client_version=1.0.0\nwebhook_format=discord\n");
        CobbleAuth.reloadConfig();

        var issued = ServerHandshakeLogic.issueChallenge();
        KeyPair clientKeys = Crypto.generateKeyPair();
        String clientPub = Crypto.encode(clientKeys.getPublic());
        byte[] transcript = Crypto.transcript(
                CobbleAuth.SERVER_ID, CobbleAuth.serverFingerprint(), issued.nonce(), clientPub, issued.timestamp(), "");
        byte[] sig = Crypto.sign(clientKeys.getPrivate(), transcript);

        byte[] hiddenProof = HandshakeWire.encodeProof(new HandshakeWire.Proof(
                clientPub, sig, issued.nonce(), issued.timestamp(), "hidden", ""));
        var hiddenRes = ServerHandshakeLogic.verifyProof(issued, "203.0.113.50", "HiddenUser", hiddenProof);
        assertFalse(hiddenRes.accepted());
        assertEquals("client_outdated", hiddenRes.reasonCode());

        byte[] oldProof = HandshakeWire.encodeProof(new HandshakeWire.Proof(
                clientPub, sig, issued.nonce(), issued.timestamp(), "0.4.0-beta.1", ""));
        var oldRes = ServerHandshakeLogic.verifyProof(issued, "203.0.113.50", "OldUser", oldProof);
        assertFalse(oldRes.accepted());
        assertEquals("client_outdated", oldRes.reasonCode());

        byte[] validProof = HandshakeWire.encodeProof(new HandshakeWire.Proof(
                clientPub, sig, issued.nonce(), issued.timestamp(), "1.0.0", ""));
        var okRes = ServerHandshakeLogic.verifyProof(issued, "203.0.113.50", "ModernUser", validProof);
        assertTrue(okRes.accepted(), okRes.reasonCode());

        String discordJson = WebhookNotifier.buildPayload("enroll", "player=ModernUser", true);
        assertTrue(discordJson.contains("\"embeds\""));
        assertTrue(discordJson.contains("\"title\":\"CobbleAuth · ENROLL\""));
        assertTrue(discordJson.contains("\"description\":\"player=ModernUser\""));
    }

    @Test
    void verifiesSignedProxyForwardingEnvelopesAndDetectsHardwareConfig() throws Exception {
        KeyPair proxyKeys = Crypto.generateKeyPair();
        long nowSec = Instant.now().getEpochSecond();
        ReplayCache replays = new ReplayCache();
        String uuid = UUID.randomUUID().toString();
        String internalId = UUID.randomUUID().toString();
        ProxyForwarding.Envelope signed = ProxyForwarding.signEnvelope(
                proxyKeys.getPrivate(), "ProxyPlayer", Accounts.Mode.KEY, uuid, internalId,
                "198.51.100.77", "", nowSec, "nonce-proxy-1");
        byte[] wire = ProxyForwarding.encodeEnvelope(signed);

        var ok = ProxyForwarding.verifyEnvelope(wire, proxyKeys.getPublic(), 30, replays, nowSec);
        assertTrue(ok.accepted(), ok.reason());
        assertEquals("ProxyPlayer", ok.envelope().playerName());
        assertEquals(uuid, ok.envelope().profileUuid());
        assertEquals("198.51.100.77", ok.envelope().clientIp());

        var replay = ProxyForwarding.verifyEnvelope(wire, proxyKeys.getPublic(), 30, replays, nowSec);
        assertFalse(replay.accepted());
        assertEquals("proxy_replay", replay.reason());

        var stale = ProxyForwarding.verifyEnvelope(wire, proxyKeys.getPublic(), 30, new ReplayCache(), nowSec + 120);
        assertFalse(stale.accepted());
        assertEquals("proxy_timestamp_skew", stale.reason());

        KeyPair wrongProxy = Crypto.generateKeyPair();
        var badSig = ProxyForwarding.verifyEnvelope(wire, wrongProxy.getPublic(), 30, new ReplayCache(), nowSec);
        assertFalse(badSig.accepted());
        assertEquals("bad_proxy_signature", badSig.reason());

        var missingCfg = HardwareKeySupport.detect(tempDir.resolve("missing-pkcs11.cfg").toString());
        assertFalse(missingCfg.available());
    }

    @Test
    void protocolHeaderStopsBreakingV2ChallengesAndEnforcesMinProtocol() throws Exception {
        Path serverDir = tempDir.resolve("proto-server");
        Path clientDir = tempDir.resolve("proto-client");
        Files.createDirectories(serverDir);
        Files.writeString(
                serverDir.resolve("cobbleauth.properties"),
                "min_protocol=2\ndownload_url=https://modrinth.com/mod/cobbleauth\n");
        CobbleAuth.init(serverDir);
        ClientKeystore.init(clientDir, null);

        // Server rejects a v1 Proof cleanly with upgrade_required even when mod version is hidden.
        ServerHandshakeLogic.IssuedChallenge issued = ServerHandshakeLogic.issueChallenge();
        assertEquals(2, issued.serverMinProtocol());
        HandshakeWire.Challenge decodedServerChallenge =
                HandshakeWire.readChallenge(Unpooled.wrappedBuffer(issued.encodedBytes()));
        assertEquals(2, decodedServerChallenge.header().minProtocol());
        assertEquals("https://modrinth.com/mod/cobbleauth", decodedServerChallenge.header().downloadUrl());

        byte[] v1HiddenProof = HandshakeWire.encodeProof(new HandshakeWire.Proof(
                HandshakeWire.ProtocolHeader.clientDefault(1, 1, "hidden"),
                "dummyKey",
                new byte[0],
                issued.nonce(),
                issued.timestamp(),
                "hidden",
                ""));
        var rejected = ServerHandshakeLogic.verifyProof(issued, "203.0.113.55", "LegacyUser", v1HiddenProof);
        assertFalse(rejected.accepted());
        assertEquals("upgrade_required", rejected.reasonCode());

        // Simulated v2 Challenge with completely alien opaque payload stops safely at ProtocolHeader.
        ByteBuf alienV2 = ByteBufAllocator.DEFAULT.buffer();
        try {
            alienV2.writeInt(HandshakeWire.PROTOCOL_MAGIC);
            alienV2.writeByte(2); // minProtocol = 2
            alienV2.writeByte(2); // maxProtocol = 2
            byte[] ver = "2.0.0".getBytes(StandardCharsets.UTF_8);
            alienV2.writeByte(ver.length).writeBytes(ver);
            byte[] url = "https://modrinth.com/mod/cobbleauth".getBytes(StandardCharsets.UTF_8);
            alienV2.writeByte(url.length).writeBytes(url);
            alienV2.writeByte(0); // capabilities = 0
            alienV2.writeBytes(new byte[] {(byte) 0xFF, (byte) 0xAA, 0x01, 0x02}); // non-v1 v2 body

            byte[] alienBytes = new byte[alienV2.readableBytes()];
            alienV2.readBytes(alienBytes);

            ClientHandshakeLogic.ChallengeOutcome outcome = ClientHandshakeLogic.processChallenge(
                    alienBytes, "play.example.net:25565", InetSocketAddress.createUnresolved("127.0.0.1", 25565));
            assertFalse(outcome.ok());
            assertTrue(outcome.versionMismatch());
            assertTrue(outcome.clientTooOld());
            assertFalse(outcome.pinMismatch());
            assertNotNull(outcome.serverHeader());
            assertEquals("2.0.0", outcome.serverHeader().modVersion());
            assertEquals("https://modrinth.com/mod/cobbleauth", outcome.serverHeader().downloadUrl());
        } finally {
            alienV2.release();
        }

        // Kick text & AuthResult carry protocol info safely.
        assertTrue(Verifier.kickText("upgrade_required").contains("Solution:\n"));
        assertTrue(Verifier.versionKickText("upgrade_required").contains("https://modrinth.com/mod/cobbleauth"));

        HandshakeWire.AuthResult encodedResult = HandshakeWire.readResult(Unpooled.wrappedBuffer(
                HandshakeWire.encodeResult(new HandshakeWire.AuthResult(
                        ServerHandshakeLogic.serverProtocolHeader(), false, "upgrade_required", false))));
        assertEquals("upgrade_required", encodedResult.reason());
        assertEquals("https://modrinth.com/mod/cobbleauth", encodedResult.header().downloadUrl());
    }

    @Test
    void cakeSignedWhitelistInviteLinksEnforceValidityUsesExpiryAndProofSignature() throws Exception {
        Path serverDir = tempDir.resolve("cake-invite-srv");
        CobbleAuth.init(serverDir);
        CobbleAuthConfig.setWhitelistGate(serverDir, true);
        CobbleAuth.reloadConfig();
        CobbleAuth.setAutoEnrollGate(name -> false); // nobody is whitelisted initially

        var created = CobbleAuth.inviteTokens().createInvite(CobbleAuth.serverPrivateKey(), 1, 3600L, "Owner");
        String inviteUri = InvitePin.formatUri(
                "play.example.net:25565", CobbleAuth.serverFingerprint(), created.token());
        String inviteFrag = InvitePin.formatAddressFragment(
                "play.example.net:25565", CobbleAuth.serverFingerprint(), created.token());
        assertEquals(created.token(), InvitePin.parse(inviteUri).orElseThrow().inviteToken());
        assertEquals(created.token(), InvitePin.parse(inviteFrag).orElseThrow().inviteToken());
        assertEquals("play.example.net", InvitePin.extractHost(inviteFrag));

        // Bad client signature must never burn the single-use invite token
        var attackerPair = Crypto.generateKeyPair();
        ServerHandshakeLogic.IssuedChallenge c0 = ServerHandshakeLogic.issueChallenge();
        byte[] badTranscript = Crypto.transcript(
                CobbleAuth.SERVER_ID, CobbleAuth.serverFingerprint(), c0.nonce(),
                Crypto.encode(attackerPair.getPublic()), c0.timestamp(), "");
        byte[] badProof = HandshakeWire.encodeProof(new HandshakeWire.Proof(
                HandshakeWire.ProtocolHeader.clientDefault(1, 1, CobbleAuth.VERSION),
                Crypto.encode(attackerPair.getPublic()),
                new byte[64],
                c0.nonce(),
                c0.timestamp(),
                CobbleAuth.VERSION,
                "",
                created.token(),
                ""));
        var badRes = ServerHandshakeLogic.verifyProof(c0, "198.51.100.1", "FriendOne", badProof);
        assertFalse(badRes.accepted());
        assertEquals("bad_signature", badRes.reasonCode());
        assertTrue(CobbleAuth.inviteTokens().checkValid(CobbleAuth.serverPublicKey(), created.token()).valid());

        // Real friend connecting with valid signed invite is enrolled and consumes 1/1 use
        Path friendClientDir = tempDir.resolve("cake-invite-client");
        ClientConfig.init(null);
        ClientKeystore.init(friendClientDir, null);
        ClientHandshakeLogic.rememberInviteToken("play.example.net:25565", created.token());
        ServerHandshakeLogic.IssuedChallenge c1 = ServerHandshakeLogic.issueChallenge();
        var outcome = ClientHandshakeLogic.processChallenge(
                c1.encodedBytes(), "play.example.net:25565", InetSocketAddress.createUnresolved("127.0.0.1", 25565));
        assertTrue(outcome.ok());
        var redeemed = ServerHandshakeLogic.verifyProof(c1, "198.51.100.2", "FriendOne", outcome.proofBytes());
        assertTrue(redeemed.accepted());
        assertTrue(redeemed.inviteRedeemed());
        assertTrue(CobbleAuth.accounts().byName("FriendOne").isPresent());

        // Second player reusing exhausted 1-use token is denied with invite_exhausted
        var secondPair = Crypto.generateKeyPair();
        ServerHandshakeLogic.IssuedChallenge c2 = ServerHandshakeLogic.issueChallenge();
        byte[] s2Sig = Crypto.sign(
                secondPair.getPrivate(),
                Crypto.transcript(CobbleAuth.SERVER_ID, CobbleAuth.serverFingerprint(), c2.nonce(),
                        Crypto.encode(secondPair.getPublic()), c2.timestamp(), ""));
        byte[] s2Proof = HandshakeWire.encodeProof(new HandshakeWire.Proof(
                HandshakeWire.ProtocolHeader.clientDefault(1, 1, CobbleAuth.VERSION),
                Crypto.encode(secondPair.getPublic()),
                s2Sig,
                c2.nonce(),
                c2.timestamp(),
                CobbleAuth.VERSION,
                "",
                created.token(),
                ""));
        var exhaustedRes = ServerHandshakeLogic.verifyProof(c2, "198.51.100.3", "FriendTwo", s2Proof);
        assertFalse(exhaustedRes.accepted());
        assertEquals("invite_exhausted", exhaustedRes.reasonCode());

        // Tampered or revoked invite is rejected cleanly
        var revocable = CobbleAuth.inviteTokens().createInvite(CobbleAuth.serverPrivateKey(), 2, 3600L, "Owner");
        assertTrue(CobbleAuth.inviteTokens().revoke(revocable.record().id()));
        assertEquals("invite_invalid",
                CobbleAuth.inviteTokens().checkValid(CobbleAuth.serverPublicKey(), revocable.token()).reasonCode());
    }

    @Test
    void cakeDeviceLinkingEnrollsNewPcViaPairingAndRecoveryCodes() throws Exception {
        Path serverDir = tempDir.resolve("cake-link-srv");
        CobbleAuth.init(serverDir);
        ClientConfig.init(null);

        // Enroll PC #1 first
        Path pc1Dir = tempDir.resolve("cake-link-pc1");
        ClientKeystore.init(pc1Dir, null);
        ServerHandshakeLogic.IssuedChallenge c1 = ServerHandshakeLogic.issueChallenge();
        var o1 = ClientHandshakeLogic.processChallenge(
                c1.encodedBytes(), "mc.example.net:25565", InetSocketAddress.createUnresolved("127.0.0.1", 25565));
        assertTrue(o1.ok());
        var v1 = ServerHandshakeLogic.verifyProof(c1, "203.0.113.10", "LinkPlayer", o1.proofBytes());
        assertTrue(v1.accepted());

        // Switch to PC #2 with a fresh key -> blocked with unknown_key and online hook notification
        java.util.List<String> alerted = new java.util.ArrayList<>();
        CobbleAuth.setUnknownKeyNotifier((name, ip) -> alerted.add(name + "@" + ip));

        Path pc2Dir = tempDir.resolve("cake-link-pc2");
        ClientKeystore.init(pc2Dir, null);
        ServerHandshakeLogic.IssuedChallenge c2 = ServerHandshakeLogic.issueChallenge();
        var o2 = ClientHandshakeLogic.processChallenge(
                c2.encodedBytes(), "mc.example.net:25565", InetSocketAddress.createUnresolved("127.0.0.1", 25565));
        assertTrue(o2.ok());
        var unknown = ServerHandshakeLogic.verifyProof(c2, "203.0.113.11", "LinkPlayer", o2.proofBytes());
        assertFalse(unknown.accepted());
        assertEquals("unknown_key", unknown.reasonCode());
        assertEquals(java.util.List.of("LinkPlayer@203.0.113.11"), alerted);

        // Create 6-char pairing code and test wrong code first
        var code = CobbleAuth.deviceLinkCodes().createCode(v1.account().internalId);
        ClientHandshakeLogic.rememberLinkCode("mc.example.net:25565", "ZZZ-999");
        ServerHandshakeLogic.IssuedChallenge cBad = ServerHandshakeLogic.issueChallenge();
        var oBad = ClientHandshakeLogic.processChallenge(
                cBad.encodedBytes(), "mc.example.net:25565", InetSocketAddress.createUnresolved("127.0.0.1", 25565));
        var badCodeRes = ServerHandshakeLogic.verifyProof(cBad, "203.0.113.11", "LinkPlayer", oBad.proofBytes());
        assertFalse(badCodeRes.accepted());
        assertEquals("link_invalid", badCodeRes.reasonCode());

        // Valid pairing code links PC #2 cleanly in one shot
        ClientHandshakeLogic.rememberLinkCode("mc.example.net:25565", code.formattedCode().toLowerCase(java.util.Locale.ROOT));
        ServerHandshakeLogic.IssuedChallenge cGood = ServerHandshakeLogic.issueChallenge();
        var oGood = ClientHandshakeLogic.processChallenge(
                cGood.encodedBytes(), "mc.example.net:25565", InetSocketAddress.createUnresolved("127.0.0.1", 25565));
        var linked = ServerHandshakeLogic.verifyProof(cGood, "203.0.113.11", "LinkPlayer", oGood.proofBytes());
        assertTrue(linked.accepted());
        assertTrue(linked.newlyEnrolled());
        assertEquals(2, CobbleAuth.accounts().keys(linked.account()).size());
        assertTrue(CobbleAuth.deviceLinkCodes().activeCode(v1.account().internalId).isEmpty());

        // Recovery code links PC #3 seamlessly too
        var recoveryCodes = CobbleAuth.accounts().generateRecoveryCodes(linked.account(), 2);
        Path pc3Dir = tempDir.resolve("cake-link-pc3");
        ClientKeystore.init(pc3Dir, null);
        ClientHandshakeLogic.rememberLinkCode("mc.example.net:25565", recoveryCodes.get(0));
        ServerHandshakeLogic.IssuedChallenge cRec = ServerHandshakeLogic.issueChallenge();
        var oRec = ClientHandshakeLogic.processChallenge(
                cRec.encodedBytes(), "mc.example.net:25565", InetSocketAddress.createUnresolved("127.0.0.1", 25565));
        var linkedViaRecovery = ServerHandshakeLogic.verifyProof(cRec, "203.0.113.12", "LinkPlayer", oRec.proofBytes());
        assertTrue(linkedViaRecovery.accepted());
        assertEquals(3, CobbleAuth.accounts().keys(linkedViaRecovery.account()).size());
    }

    @Test
    void cakeStatusBeaconVerifiesSignaturesPinsAndProtocolBounds() throws Exception {
        KeyPair serverKeys = Crypto.generateKeyPair();
        String fp = Crypto.fingerprint(serverKeys.getPublic());
        StatusBeacon.Payload validPayload = StatusBeacon.createSigned(
                serverKeys.getPrivate(),
                serverKeys.getPublic(),
                HandshakeWire.PROTOCOL_V1,
                HandshakeWire.CURRENT_PROTOCOL_VERSION,
                CobbleAuth.VERSION,
                java.time.Instant.now().getEpochSecond());

        assertEquals(StatusBeacon.Badge.NONE, StatusBeacon.verify(null, fp).badge());
        assertEquals(StatusBeacon.Badge.VERIFIED, StatusBeacon.verify(validPayload, fp).badge());
        assertEquals(StatusBeacon.Badge.DETECTED, StatusBeacon.verify(validPayload, "").badge());
        assertEquals(StatusBeacon.Badge.KEY_MISMATCH,
                StatusBeacon.verify(validPayload, "00000000000000000000000000000000").badge());

        StatusBeacon.Payload tampered = new StatusBeacon.Payload(
                validPayload.minProtocol(),
                validPayload.maxProtocol(),
                "9.9.9-tampered",
                validPayload.serverKey(),
                validPayload.timestamp(),
                validPayload.signature());
        assertEquals(StatusBeacon.Badge.KEY_MISMATCH, StatusBeacon.verify(tampered, fp).badge());

        StatusBeacon.Payload futureProto = StatusBeacon.createSigned(
                serverKeys.getPrivate(),
                serverKeys.getPublic(),
                HandshakeWire.CURRENT_PROTOCOL_VERSION + 1,
                HandshakeWire.CURRENT_PROTOCOL_VERSION + 2,
                "99.0.0",
                java.time.Instant.now().getEpochSecond());
        assertEquals(StatusBeacon.Badge.UPDATE_REQUIRED, StatusBeacon.verify(futureProto, fp).badge());
    }
}
