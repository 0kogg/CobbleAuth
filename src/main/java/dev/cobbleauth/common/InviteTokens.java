package dev.cobbleauth.common;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

/**
 * Signed single- or multi-use CAKE whitelist invite tokens stored in {@code config/invites.properties}.
 *
 * <p>Token format: {@code <id>.<expiresAtEpochSec>.<ed25519SigBase64Url>}.
 * Every token is signed by the server's Ed25519 identity key, verified inside the login challenge-response
 * handshake over port 25565, and redeemed only after the connecting player's own proof signature passes.
 */
public final class InviteTokens {
    private static final String FILE_NAME = "invites.properties";
    private static final String KEY_PREFIX = "invite.";
    private static final SecureRandom RANDOM = new SecureRandom();

    public record InviteRecord(
            String id,
            int maxUses,
            int usedCount,
            long expiresAtEpochSec,
            String createdBy,
            boolean revoked,
            long createdAtEpochSec) {

        public boolean isExpired(long nowEpochSec) {
            return this.expiresAtEpochSec > 0 && nowEpochSec > this.expiresAtEpochSec;
        }

        public boolean isExhausted() {
            return this.maxUses > 0 && this.usedCount >= this.maxUses;
        }

        public boolean isActive(long nowEpochSec) {
            return !this.revoked && !isExpired(nowEpochSec) && !isExhausted();
        }
    }

    public record CreatedInvite(InviteRecord record, String token) {
    }

    public record ValidationResult(boolean valid, String reasonCode, InviteRecord record) {
        static ValidationResult ok(InviteRecord record) {
            return new ValidationResult(true, "ok", record);
        }

        static ValidationResult fail(String reasonCode, InviteRecord record) {
            return new ValidationResult(false, reasonCode, record);
        }
    }

    private final Path file;
    private final Map<String, InviteRecord> invites = new LinkedHashMap<>();

    private InviteTokens(Path file) {
        this.file = file;
    }

    public static InviteTokens load(Path configDir) throws IOException {
        InviteTokens store = new InviteTokens(configDir.resolve(FILE_NAME));
        store.reload();
        return store;
    }

    public synchronized void reload() throws IOException {
        this.invites.clear();
        if (!Files.exists(this.file)) {
            return;
        }
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(this.file)) {
            props.load(in);
        }
        for (String key : props.stringPropertyNames()) {
            if (!key.startsWith(KEY_PREFIX)) {
                continue;
            }
            String id = key.substring(KEY_PREFIX.length()).trim().toLowerCase(Locale.ROOT);
            InviteRecord rec = parseRecord(id, props.getProperty(key));
            if (rec != null) {
                this.invites.put(id, rec);
            }
        }
    }

    /** Creates, signs, and persists a new whitelist invite token. */
    public synchronized CreatedInvite createInvite(
            PrivateKey serverPrivateKey, int maxUses, long ttlSeconds, String createdBy)
            throws IOException, GeneralSecurityException {
        if (serverPrivateKey == null) {
            throw new IllegalStateException("Server signing key is unavailable");
        }
        int clampedUses = Math.max(1, maxUses);
        long now = Instant.now().getEpochSecond();
        long effectiveTtl = ttlSeconds > 0 ? ttlSeconds : 86400L;
        long expiresAt = now + effectiveTtl;
        String id = randomInviteId();
        while (this.invites.containsKey(id)) {
            id = randomInviteId();
        }
        byte[] sig = Crypto.sign(serverPrivateKey, signingTranscript(id, expiresAt));
        String sigEncoded = Base64.getUrlEncoder().withoutPadding().encodeToString(sig);
        String creator = (createdBy == null || createdBy.isBlank()) ? "server" : sanitizeField(createdBy);
        InviteRecord record = new InviteRecord(id, clampedUses, 0, expiresAt, creator, false, now);
        this.invites.put(id, record);
        save();
        return new CreatedInvite(record, id + "." + expiresAt + "." + sigEncoded);
    }

    /** Validates an invite token without consuming a use. */
    public synchronized ValidationResult checkValid(PublicKey serverPublicKey, String token) {
        return evaluate(serverPublicKey, token, Instant.now().getEpochSecond(), false);
    }

    /** Validates an invite token and atomically consumes one use on success. */
    public synchronized ValidationResult redeem(PublicKey serverPublicKey, String token) {
        return evaluate(serverPublicKey, token, Instant.now().getEpochSecond(), true);
    }

    public synchronized boolean revoke(String rawId) throws IOException {
        if (rawId == null || rawId.isBlank()) {
            return false;
        }
        String id = rawId.trim().toLowerCase(Locale.ROOT);
        InviteRecord existing = this.invites.get(id);
        if (existing == null || existing.revoked()) {
            return false;
        }
        this.invites.put(id, new InviteRecord(
                existing.id(),
                existing.maxUses(),
                existing.usedCount(),
                existing.expiresAtEpochSec(),
                existing.createdBy(),
                true,
                existing.createdAtEpochSec()));
        save();
        return true;
    }

    public synchronized List<InviteRecord> listAll() {
        List<InviteRecord> out = new ArrayList<>(this.invites.values());
        out.sort(Comparator.comparingLong(InviteRecord::createdAtEpochSec).reversed());
        return out;
    }

    public synchronized List<InviteRecord> listActive() {
        long now = Instant.now().getEpochSecond();
        List<InviteRecord> out = new ArrayList<>();
        for (InviteRecord rec : this.invites.values()) {
            if (rec.isActive(now)) {
                out.add(rec);
            }
        }
        out.sort(Comparator.comparingLong(InviteRecord::createdAtEpochSec).reversed());
        return out;
    }

    private ValidationResult evaluate(
            PublicKey serverPublicKey, String rawToken, long nowEpochSec, boolean consume) {
        if (serverPublicKey == null || rawToken == null || rawToken.isBlank()) {
            return ValidationResult.fail("invite_invalid", null);
        }
        String trimmed = rawToken.trim();
        String[] parts = trimmed.split("\\.");
        if (parts.length != 3) {
            return ValidationResult.fail("invite_invalid", null);
        }
        String id = parts[0].toLowerCase(Locale.ROOT);
        long tokenExpiresAt;
        byte[] sig;
        try {
            tokenExpiresAt = Long.parseLong(parts[1]);
            sig = Base64.getUrlDecoder().decode(parts[2]);
        } catch (IllegalArgumentException e) {
            return ValidationResult.fail("invite_invalid", null);
        }

        if (!Crypto.verify(serverPublicKey, signingTranscript(id, tokenExpiresAt), sig)) {
            return ValidationResult.fail("invite_invalid", null);
        }
        InviteRecord rec = this.invites.get(id);
        if (rec == null || rec.revoked() || rec.expiresAtEpochSec() != tokenExpiresAt) {
            return ValidationResult.fail("invite_invalid", rec);
        }
        if (rec.isExpired(nowEpochSec)) {
            return ValidationResult.fail("invite_expired", rec);
        }
        if (rec.isExhausted()) {
            return ValidationResult.fail("invite_exhausted", rec);
        }
        if (!consume) {
            return ValidationResult.ok(rec);
        }
        InviteRecord updated = new InviteRecord(
                rec.id(),
                rec.maxUses(),
                rec.usedCount() + 1,
                rec.expiresAtEpochSec(),
                rec.createdBy(),
                rec.revoked(),
                rec.createdAtEpochSec());
        this.invites.put(id, updated);
        try {
            save();
        } catch (IOException e) {
            CobbleAuth.LOGGER.log(System.Logger.Level.ERROR, "Failed to persist invite redemption", e);
        }
        return ValidationResult.ok(updated);
    }

    private void save() throws IOException {
        Properties props = new Properties();
        for (InviteRecord rec : this.invites.values()) {
            props.setProperty(KEY_PREFIX + rec.id(), serializeRecord(rec));
        }
        StorageFiles.storePropertiesAtomic(this.file, props, "CobbleAuth signed CAKE whitelist invites");
    }

    private static byte[] signingTranscript(String id, long expiresAtEpochSec) {
        return ("cobbleauth-invite:" + id + ":" + expiresAtEpochSec).getBytes(StandardCharsets.UTF_8);
    }

    private static String randomInviteId() {
        byte[] bytes = new byte[4];
        RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    private static String serializeRecord(InviteRecord rec) {
        return rec.maxUses()
                + "|" + rec.usedCount()
                + "|" + rec.expiresAtEpochSec()
                + "|" + sanitizeField(rec.createdBy())
                + "|" + rec.revoked()
                + "|" + rec.createdAtEpochSec();
    }

    private static InviteRecord parseRecord(String id, String raw) {
        if (id.isEmpty() || raw == null || raw.isBlank()) {
            return null;
        }
        String[] parts = raw.split("\\|", -1);
        if (parts.length < 6) {
            return null;
        }
        try {
            int maxUses = Integer.parseInt(parts[0].trim());
            int usedCount = Integer.parseInt(parts[1].trim());
            long expiresAt = Long.parseLong(parts[2].trim());
            String createdBy = parts[3].trim();
            boolean revoked = Boolean.parseBoolean(parts[4].trim());
            long createdAt = Long.parseLong(parts[5].trim());
            return new InviteRecord(id, maxUses, usedCount, expiresAt, createdBy, revoked, createdAt);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String sanitizeField(String raw) {
        return raw == null ? "server" : raw.replace('|', '_').replace('\n', ' ').replace('\r', ' ').trim();
    }
}
