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
        assertTrue(clientChannel.writeOutbound(Unpooled.wrappedBuffer(payload)));
        ByteBuf wireC2S = clientChannel.readOutbound();
        assertTrue(serverChannel.writeInbound(wireC2S));
        ByteBuf decodedAtServer = serverChannel.readInbound();
        byte[] gotServer = new byte[decodedAtServer.readableBytes()];
        decodedAtServer.readBytes(gotServer);
        assertArrayEquals(payload, gotServer);
        decodedAtServer.release();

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
    void experimentalEncryptedChatRoundTripsAndRejectsTampering() throws Exception {
        KeyPair aliceEd = Crypto.generateKeyPair();
        KeyPair bobX25519 = TransportCrypto.generateEphemeralKeyPair();

        ExperimentalEncryptedChat registry = new ExperimentalEncryptedChat();
        String bobXPub = TransportCrypto.encodePublicKey(bobX25519.getPublic());
        KeyPair bobEd = Crypto.generateKeyPair();
        byte[] keySig = Crypto.sign(bobEd.getPrivate(),
                ("cobbleauth-e2e-chat-v1|key|" + bobXPub).getBytes(StandardCharsets.UTF_8));
        registry.registerVerifiedChatKey("Bob", bobEd.getPublic(), bobXPub, keySig);

        ExperimentalEncryptedChat.EncryptedEnvelope env = ExperimentalEncryptedChat.encryptForRecipient(
                aliceEd.getPrivate(),
                aliceEd.getPublic(),
                TransportCrypto.decodePublicKey(registry.getChatKey("Bob")),
                "meet at spawn base");
        String wire = env.serialize();
        assertTrue(wire.startsWith("CBCHAT1:"));

        ExperimentalEncryptedChat.EncryptedEnvelope parsed = ExperimentalEncryptedChat.EncryptedEnvelope.parse(wire);
        String plaintext = ExperimentalEncryptedChat.decryptFromSender(
                bobX25519.getPrivate(), aliceEd.getPublic(), parsed);
        assertEquals("meet at spawn base", plaintext);

        // Wrong sender Ed25519 key must fail verification.
        assertThrows(Exception.class, () -> ExperimentalEncryptedChat.decryptFromSender(
                bobX25519.getPrivate(), bobEd.getPublic(), parsed));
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
}
