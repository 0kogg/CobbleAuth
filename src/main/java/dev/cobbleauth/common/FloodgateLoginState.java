package dev.cobbleauth.common;

/** Duck interface exposed by {@code PremiumLoginMixin} so handshake adapters detect Floodgate verification. */
public interface FloodgateLoginState {
    boolean cobbleauth$isFloodgateVerified();
}
