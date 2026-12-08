package dev.cobbleauth.common;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import java.net.SocketAddress;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Shared client-side login challenge verification, pin checking, optional X25519 key exchange,
 * and proof signing used by both Fabric and NeoForge adapters.
 */
public final class ClientHandshakeLogic {
    private static final Map<String, String> PENDING_INVITE_TOKENS = new ConcurrentHashMap<>();
    private static final Map<String, String> PENDING_LINK_CODES = new ConcurrentHashMap<>();
    public record ChallengeOutcome(
            boolean ok,
            byte[] proofBytes,
            TransportCrypto.SessionKeys pendingTransportKeys,
            boolean pinMismatch,
            String pinKey,
            String expectedPin,
            String receivedPin,
            boolean versionMismatch,
            boolean clientTooOld,
            HandshakeWire.ProtocolHeader serverHeader,
            String errorMessage) {

        static ChallengeOutcome success(byte[] proofBytes, TransportCrypto.SessionKeys transportKeys) {
            return new ChallengeOutcome(
                    true, proofBytes, transportKeys, false, null, null, null, false, false, null, null);
        }

        static ChallengeOutcome mismatch(String pinKey, String expected, String received) {
            return new ChallengeOutcome(
                    false,
                    null,
                    null,
                    true,
                    pinKey,
                    expected,
                    received,
                    false,
                    false,
                    null,
                    "[CobbleAuth] Server fingerprint mismatch for " + pinKey);
        }

        static ChallengeOutcome versionMismatch(boolean clientTooOld, HandshakeWire.ProtocolHeader serverHeader) {
            String serverVer = (serverHeader.modVersion() == null || serverHeader.modVersion().isBlank())
                    ? "protocol v" + serverHeader.minProtocol() + "+"
                    : "v" + serverHeader.modVersion() + " (protocol v" + serverHeader.minProtocol() + "+)";
            String msg = clientTooOld
                    ? "[CobbleAuth] Server requires newer CobbleAuth (" + serverVer + "); you have v" + CobbleAuth.VERSION
                    : "[CobbleAuth] Server runs an older incompatible CobbleAuth (max protocol v"
                            + serverHeader.maxProtocol() + ")";
            return new ChallengeOutcome(
                    false, null, null, false, null, null, null, true, clientTooOld, serverHeader, msg);
        }

        static ChallengeOutcome fail(String errorMessage) {
            return new ChallengeOutcome(
                    false, null, null, false, null, null, null, false, false, null, errorMessage);
        }
    }

    private ClientHandshakeLogic() {
    }

    public static void rememberInviteToken(String pinKey, String inviteToken) {
        if (pinKey != null && !pinKey.isBlank() && inviteToken != null && !inviteToken.isBlank()) {
            PENDING_INVITE_TOKENS.put(pinKey.trim().toLowerCase(java.util.Locale.ROOT), inviteToken.trim());
        }
    }

    public static String consumeInviteToken(String pinKey) {
        if (pinKey == null || pinKey.isBlank()) {
            return "";
        }
        String removed = PENDING_INVITE_TOKENS.remove(pinKey.trim().toLowerCase(java.util.Locale.ROOT));
        return removed == null ? "" : removed;
    }

    public static void rememberLinkCode(String pinKey, String linkCode) {
        if (pinKey != null && !pinKey.isBlank() && linkCode != null && !linkCode.isBlank()) {
            PENDING_LINK_CODES.put(pinKey.trim().toLowerCase(java.util.Locale.ROOT), linkCode.trim());
        }
    }

    public static String consumeLinkCode(String pinKey) {
        if (pinKey == null || pinKey.isBlank()) {
            return "";
        }
        String removed = PENDING_LINK_CODES.remove(pinKey.trim().toLowerCase(java.util.Locale.ROOT));
        return removed == null ? "" : removed;
    }

    public static ChallengeOutcome processChallenge(
            byte[] challengeData, String serverDataIp, SocketAddress remoteAddr) {
        if (challengeData == null || challengeData.length == 0) {
            return ChallengeOutcome.fail("[CobbleAuth] Server sent an empty login challenge");
        }
        ByteBuf in = Unpooled.wrappedBuffer(challengeData);
        try {
            return processChallenge(in, serverDataIp, remoteAddr);
        } finally {
            in.release();
        }
    }

    public static ChallengeOutcome processChallenge(
            ByteBuf buf, String serverDataIp, SocketAddress remoteAddr) {
        HandshakeWire.Challenge challenge;
        try {
            challenge = HandshakeWire.readChallenge(buf);
        } catch (RuntimeException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Server sent a malformed login challenge");
            return ChallengeOutcome.fail("[CobbleAuth] Server sent a malformed login challenge");
        }

        HandshakeWire.ProtocolHeader serverHeader = challenge.header();
        if (!serverHeader.isCompatibleWithLocal()) {
            boolean clientTooOld = serverHeader.minProtocol() > HandshakeWire.CURRENT_PROTOCOL_VERSION;
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                    "CobbleAuth protocol mismatch: server requires " + serverHeader.minProtocol() + ".."
                            + serverHeader.maxProtocol() + ", client supports "
                            + HandshakeWire.MIN_SUPPORTED_PROTOCOL + ".." + HandshakeWire.CURRENT_PROTOCOL_VERSION);
            return ChallengeOutcome.versionMismatch(clientTooOld, serverHeader);
        }

        PublicKey serverKey;
        try {
            serverKey = Crypto.decodePublicKey(challenge.encodedServerKey());
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Server sent an invalid identity key");
            return ChallengeOutcome.fail("[CobbleAuth] Server sent an invalid identity key");
        }

        String fingerprint = Crypto.fingerprint(serverKey);
        String pinKey = InvitePin.normalizePinKey(serverDataIp, remoteAddr, challenge.serverId());
        String legacyKey = InvitePin.legacyHostKey(remoteAddr);

        if (!ClientKeystore.checkPin(pinKey, legacyKey, fingerprint, ClientConfig.values().strictPinning())) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR,
                    "Aborting login: server fingerprint mismatch for " + pinKey);
            String expected = ClientKeystore.getPin(pinKey, legacyKey);
            return ChallengeOutcome.mismatch(pinKey, expected, fingerprint);
        }

        byte[] expectedSig = Crypto.challengeTranscript(
                challenge.serverId(),
                fingerprint,
                challenge.nonce(),
                challenge.timestamp(),
                challenge.serverX25519Public());
        if (!Crypto.verify(serverKey, expectedSig, challenge.serverSignature())) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Server failed to prove its identity");
            return ChallengeOutcome.fail("[CobbleAuth] Server failed to prove its identity");
        }

        if (ClientKeystore.isLocked() || ClientKeystore.privateKey() == null) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Client keystore is locked");
            return ChallengeOutcome.fail("[CobbleAuth] Client keystore is locked; unlock before connecting");
        }

        String clientX25519Pub = "";
        TransportCrypto.SessionKeys sessionKeys = null;
        boolean hasServerTransportKey =
                challenge.serverX25519Public() != null && !challenge.serverX25519Public().isEmpty();
        if (ClientConfig.values().requireTransportEncryption() && !hasServerTransportKey) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                    "Aborting login: server did not offer transport encryption");
            return ChallengeOutcome.fail(
                    "[CobbleAuth] Server does not support transport encryption (required by client config)");
        }
        if (hasServerTransportKey) {
            try {
                PublicKey serverX25519 = TransportCrypto.decodePublicKey(challenge.serverX25519Public());
                KeyPair eph = TransportCrypto.generateEphemeralKeyPair();
                clientX25519Pub = TransportCrypto.encodePublicKey(eph.getPublic());
                sessionKeys = TransportCrypto.deriveSessionKeys(
                        eph.getPrivate(), serverX25519, fingerprint, challenge.nonce(), false);
            } catch (GeneralSecurityException | IllegalArgumentException e) {
                CobbleAuth.LOGGER.log(System.Logger.Level.WARNING, "Invalid server transport key", e);
                return ChallengeOutcome.fail("[CobbleAuth] Server sent an invalid transport key");
            }
        }

        String clientKey = ClientKeystore.publicKey();
        byte[] transcript = Crypto.transcript(
                challenge.serverId(),
                fingerprint,
                challenge.nonce(),
                clientKey,
                challenge.timestamp(),
                clientX25519Pub);
        byte[] proof;
        try {
            proof = Crypto.sign(ClientKeystore.privateKey(), transcript);
        } catch (GeneralSecurityException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to sign login proof", e);
            return ChallengeOutcome.fail("[CobbleAuth] Failed to sign login proof");
        }

        String inviteToken = consumeInviteToken(pinKey);
        String linkCode = consumeLinkCode(pinKey);
        String clientVersion = ClientConfig.values().sendClientVersion() ? CobbleAuth.VERSION : "hidden";
        HandshakeWire.ProtocolHeader clientHeader = HandshakeWire.ProtocolHeader.clientDefault(
                HandshakeWire.MIN_SUPPORTED_PROTOCOL, HandshakeWire.CURRENT_PROTOCOL_VERSION, clientVersion);
        byte[] proofBytes = HandshakeWire.encodeProof(new HandshakeWire.Proof(
                clientHeader,
                clientKey,
                proof,
                challenge.nonce(),
                challenge.timestamp(),
                clientVersion,
                clientX25519Pub,
                inviteToken,
                linkCode));
        return ChallengeOutcome.success(proofBytes, sessionKeys);
    }
}
