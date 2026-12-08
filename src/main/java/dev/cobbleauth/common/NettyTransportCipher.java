package dev.cobbleauth.common;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelPipeline;
import io.netty.handler.codec.ByteToMessageDecoder;
import io.netty.handler.codec.DecoderException;
import io.netty.handler.codec.MessageToByteEncoder;
import java.security.GeneralSecurityException;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;

/**
 * Netty AES-256-GCM frame encoder/decoder installed after any PROXY handler (before
 * Minecraft's {@code splitter}/{@code decrypt} and {@code prepender}/{@code encrypt}).
 */
public final class NettyTransportCipher {
    public static final String DECRYPT_HANDLER = "cobbleauth_decrypt";
    public static final String ENCRYPT_HANDLER = "cobbleauth_encrypt";
    public static final int MAX_FRAME_BYTES = 8 * 1024 * 1024;

    private NettyTransportCipher() {
    }

    public static void installDecoder(ChannelPipeline pipeline, TransportCrypto.SessionKeys keys) {
        if (pipeline == null || keys == null || pipeline.get(DECRYPT_HANDLER) != null) {
            return;
        }
        Decoder decoder = new Decoder(keys.rxKey(), keys.rxIvPrefix());
        if (pipeline.get("decrypt") != null) {
            pipeline.addBefore("decrypt", DECRYPT_HANDLER, decoder);
        } else if (pipeline.get("splitter") != null) {
            pipeline.addBefore("splitter", DECRYPT_HANDLER, decoder);
        } else {
            pipeline.addFirst(DECRYPT_HANDLER, decoder);
        }
    }

    public static void installEncoder(ChannelPipeline pipeline, TransportCrypto.SessionKeys keys) {
        if (pipeline == null || keys == null || pipeline.get(ENCRYPT_HANDLER) != null) {
            return;
        }
        Encoder encoder = new Encoder(keys.txKey(), keys.txIvPrefix());
        if (pipeline.get("encrypt") != null) {
            pipeline.addBefore("encrypt", ENCRYPT_HANDLER, encoder);
        } else if (pipeline.get("prepender") != null) {
            pipeline.addBefore("prepender", ENCRYPT_HANDLER, encoder);
        } else {
            pipeline.addFirst(ENCRYPT_HANDLER, encoder);
        }
    }

    public static void installBoth(ChannelPipeline pipeline, TransportCrypto.SessionKeys keys) {
        installDecoder(pipeline, keys);
        installEncoder(pipeline, keys);
    }

    public static final class Encoder extends MessageToByteEncoder<ByteBuf> {
        private final SecretKey key;
        private final byte[] ivPrefix;
        private final Cipher cipher;
        private long sequence = 0L;

        public Encoder(SecretKey key, byte[] ivPrefix) {
            this.key = key;
            this.ivPrefix = ivPrefix.clone();
            this.cipher = initCipher();
        }

        @Override
        protected void encode(ChannelHandlerContext ctx, ByteBuf msg, ByteBuf out) throws Exception {
            int len = msg.readableBytes();
            if (len == 0) {
                return;
            }
            byte[] plain = new byte[len];
            msg.readBytes(plain);
            byte[] sealed = TransportCrypto.sealFrame(cipher, key, ivPrefix, sequence++, plain);
            out.writeInt(sealed.length);
            out.writeBytes(sealed);
        }
    }

    public static final class Decoder extends ByteToMessageDecoder {
        private final SecretKey key;
        private final byte[] ivPrefix;
        private final Cipher cipher;
        private long sequence = 0L;

        public Decoder(SecretKey key, byte[] ivPrefix) {
            this.key = key;
            this.ivPrefix = ivPrefix.clone();
            this.cipher = initCipher();
        }

        @Override
        protected void decode(ChannelHandlerContext ctx, ByteBuf in, List<Object> out) throws Exception {
            if (in.readableBytes() < Integer.BYTES) {
                return;
            }
            in.markReaderIndex();
            int frameLen = in.readInt();
            if (frameLen <= 0 || frameLen > MAX_FRAME_BYTES) {
                throw new DecoderException("Invalid CobbleAuth encrypted frame length: " + frameLen);
            }
            if (in.readableBytes() < frameLen) {
                in.resetReaderIndex();
                return;
            }
            byte[] sealed = new byte[frameLen];
            in.readBytes(sealed);
            byte[] plain;
            try {
                plain = TransportCrypto.openFrame(cipher, key, ivPrefix, sequence++, sealed);
            } catch (GeneralSecurityException e) {
                throw new DecoderException("CobbleAuth encrypted frame authentication failed", e);
            }
            ByteBuf buf = ctx.alloc().buffer(plain.length);
            buf.writeBytes(plain);
            out.add(buf);
        }
    }

    private static Cipher initCipher() {
        try {
            return TransportCrypto.newAesGcmCipher();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES/GCM/NoPadding cipher unavailable", e);
        }
    }
}
