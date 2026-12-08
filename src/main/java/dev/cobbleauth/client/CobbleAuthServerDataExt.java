package dev.cobbleauth.client;

import dev.cobbleauth.common.StatusBeacon;

/** Duck interface attached to {@code ServerData} for CAKE status beacon verification state. */
public interface CobbleAuthServerDataExt {
    StatusBeacon.VerificationResult cobbleauth$getVerificationResult();

    void cobbleauth$setVerificationResult(StatusBeacon.VerificationResult result);
}
