package dev.cobbleauth.neoforge;

//? if neoforge {
/*import dev.cobbleauth.common.CobbleAuth;
import java.util.concurrent.atomic.AtomicInteger;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.protocol.login.custom.CustomQueryAnswerPayload;
import net.minecraft.network.protocol.login.custom.CustomQueryPayload;
import net.minecraft.resources.Identifier;

// Raw login-phase custom query payloads shared by the NeoForge server and client login mixins.
public final class LoginPayloads {
    public static final Identifier CHALLENGE = Identifier.fromNamespaceAndPath(CobbleAuth.NAMESPACE, "challenge");
    public static final Identifier RESULT = Identifier.fromNamespaceAndPath(CobbleAuth.NAMESPACE, "result");

    public static final int MAGIC_TX_PREFIX = 0x43410000;
    public static final int MAGIC_TX_MASK = 0xFFFF0000;
    public static final int MAX_PAYLOAD_SIZE = 1048576;

    private static final AtomicInteger TX_COUNTER = new AtomicInteger(1);

    private LoginPayloads() {
    }

    public static int nextTransactionId() {
        return MAGIC_TX_PREFIX | (TX_COUNTER.getAndIncrement() & 0xFFFF);
    }

    public static boolean isCobbleAuthTransaction(int transactionId) {
        return (transactionId & MAGIC_TX_MASK) == MAGIC_TX_PREFIX;
    }

    public static boolean isCobbleAuthChannel(Identifier id) {
        return CHALLENGE.equals(id) || RESULT.equals(id);
    }

    public record RawQueryPayload(Identifier id, byte[] data) implements CustomQueryPayload {
        @Override
        public void write(FriendlyByteBuf buf) {
            buf.writeBytes(data);
        }
    }

    public record RawQueryAnswerPayload(byte[] data) implements CustomQueryAnswerPayload {
        @Override
        public void write(FriendlyByteBuf buf) {
            buf.writeBytes(data);
        }
    }
}
*///?}
