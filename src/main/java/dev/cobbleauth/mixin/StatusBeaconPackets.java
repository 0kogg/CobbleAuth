package dev.cobbleauth.mixin;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import dev.cobbleauth.common.CobbleAuth;
import dev.cobbleauth.common.HandshakeWire;
import dev.cobbleauth.common.StatusBeacon;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import net.minecraft.network.protocol.status.ClientboundStatusResponsePacket;

/** Shared status-beacon JSON codec and packet-correlation store used by status packet mixins. */
public final class StatusBeaconPackets {
    public static final String JSON_KEY = "cobbleauth";
    private static final ThreadLocal<StatusBeacon.Payload> PENDING_DECODED = new ThreadLocal<>();
    private static final Map<ClientboundStatusResponsePacket, StatusBeacon.Payload> BY_PACKET =
            Collections.synchronizedMap(new WeakHashMap<>());

    private StatusBeaconPackets() {
    }

    public static void clearThreadDecoded() {
        PENDING_DECODED.remove();
    }

    public static void captureDecodedJson(JsonElement root) {
        PENDING_DECODED.remove();
        if (root instanceof JsonObject obj && obj.has(JSON_KEY)) {
            StatusBeacon.Payload payload = fromJson(obj.get(JSON_KEY));
            if (payload != null) {
                PENDING_DECODED.set(payload);
            }
        }
    }

    public static void attachDecoded(ClientboundStatusResponsePacket packet) {
        StatusBeacon.Payload payload = PENDING_DECODED.get();
        PENDING_DECODED.remove();
        if (packet != null && payload != null) {
            BY_PACKET.put(packet, payload);
        }
    }

    public static StatusBeacon.Payload take(ClientboundStatusResponsePacket packet) {
        return packet == null ? null : BY_PACKET.remove(packet);
    }

    public static void injectOutboundJson(JsonElement root) {
        if (!(root instanceof JsonObject obj)) {
            return;
        }
        if (!CobbleAuth.statusBeaconEnabled()
                || CobbleAuth.serverPrivateKey() == null
                || CobbleAuth.serverPublicKey() == null) {
            return;
        }
        try {
            int minProto = CobbleAuth.minProtocol();
            int maxProto = Math.max(minProto, HandshakeWire.CURRENT_PROTOCOL_VERSION);
            StatusBeacon.Payload payload = StatusBeacon.createSigned(
                    CobbleAuth.serverPrivateKey(),
                    CobbleAuth.serverPublicKey(),
                    minProto,
                    maxProto,
                    CobbleAuth.VERSION,
                    Instant.now().getEpochSecond());
            obj.add(JSON_KEY, toJson(payload));
        } catch (GeneralSecurityException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.WARNING,
                    "Failed signing status beacon: " + e.getMessage());
        }
    }

    private static JsonObject toJson(StatusBeacon.Payload payload) {
        JsonObject json = new JsonObject();
        json.addProperty("minProto", payload.minProtocol());
        json.addProperty("maxProto", payload.maxProtocol());
        json.addProperty("version", payload.modVersion());
        json.addProperty("key", payload.serverKey());
        json.addProperty("ts", payload.timestamp());
        json.addProperty("sig", StatusBeacon.encodeSignature(payload.signature()));
        return json;
    }

    private static StatusBeacon.Payload fromJson(JsonElement element) {
        if (!(element instanceof JsonObject json)) {
            return null;
        }
        try {
            int minProto = json.has("minProto") ? json.get("minProto").getAsInt() : 0;
            int maxProto = json.has("maxProto") ? json.get("maxProto").getAsInt() : 0;
            String version = json.has("version") ? json.get("version").getAsString() : "";
            String key = json.has("key") ? json.get("key").getAsString() : "";
            long ts = json.has("ts") ? json.get("ts").getAsLong() : 0L;
            byte[] sig = json.has("sig") ? StatusBeacon.decodeSignature(json.get("sig").getAsString()) : new byte[0];
            return new StatusBeacon.Payload(minProto, maxProto, version, key, ts, sig);
        } catch (RuntimeException e) {
            return null;
        }
    }
}
