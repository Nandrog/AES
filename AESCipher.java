import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

/**
 * AES encryption/decryption logic, kept separate from the GUI.
 *
 * Algorithm: AES in GCM mode (AES/GCM/NoPadding).
 *  - GCM gives confidentiality AND integrity: if the ciphertext or key is
 *    wrong/tampered, decryption fails instead of returning garbage.
 *  - A fresh random 12-byte IV (nonce) is generated for every encryption.
 *
 * Ciphertext package (Base64 encoded):
 *   Raw-key mode:     [ IV (12 bytes) | ciphertext + 16-byte auth tag ]
 *   Passphrase mode:  [ salt (16 bytes) | IV (12 bytes) | ciphertext + tag ]
 *
 * No key is ever hard-coded: keys come from the user (hex input or a
 * passphrase) or are generated at runtime with a secure random generator.
 */
public final class AESCipher {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH = 12;          // bytes, recommended for GCM
    private static final int TAG_LENGTH_BITS = 128;   // GCM authentication tag size
    private static final int SALT_LENGTH = 16;        // bytes, for PBKDF2
    private static final int PBKDF2_ITERATIONS = 310_000;

    private static final SecureRandom RANDOM = new SecureRandom();

    private AESCipher() { }

    // ------------------------------------------------------------------
    // Key handling
    // ------------------------------------------------------------------

    /**
     * Generates a brand-new random AES key of the given size (128/192/256)
     * using KeyGenerator, and returns it as a hex string for display.
     */
    public static String generateKeyHex(int bits) throws GeneralSecurityException {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(bits, RANDOM);
        SecretKey key = kg.generateKey();
        return HexFormat.of().formatHex(key.getEncoded());
    }

    /**
     * Turns a user-supplied hex string into an AES key.
     * Accepts 32, 48 or 64 hex characters = 128, 192 or 256-bit keys.
     */
    public static SecretKey keyFromHex(String hex) {
        String clean = hex.replaceAll("\\s", "");
        byte[] bytes;
        try {
            bytes = HexFormat.of().parseHex(clean);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Key must contain only hex characters (0-9, a-f).");
        }
        if (bytes.length != 16 && bytes.length != 24 && bytes.length != 32) {
            throw new IllegalArgumentException("Key must be 128, 192 or 256 bits (32, 48 or 64 hex characters). "
                    + "You entered " + (bytes.length * 8) + " bits.");
        }
        return new SecretKeySpec(bytes, "AES");
    }

    /**
     * Derives a 256-bit AES key from a passphrase using PBKDF2-HMAC-SHA256.
     * The salt makes the same passphrase produce different keys each time,
     * and the high iteration count slows down brute-force guessing.
     */
    public static SecretKey keyFromPassphrase(char[] passphrase, byte[] salt) throws GeneralSecurityException {
        if (passphrase.length < 8) {
            throw new IllegalArgumentException("Passphrase must be at least 8 characters.");
        }
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, PBKDF2_ITERATIONS, 256);
        try {
            SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = f.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    // ------------------------------------------------------------------
    // Encrypt / decrypt with a raw key
    // ------------------------------------------------------------------

    /** Encrypts plaintext with the given key; returns Base64(IV | ciphertext+tag). */
    public static String encrypt(String plaintext, SecretKey key) throws GeneralSecurityException {
        byte[] iv = new byte[IV_LENGTH];
        RANDOM.nextBytes(iv);                                   // fresh nonce every time

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
        byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

        byte[] out = ByteBuffer.allocate(iv.length + ct.length).put(iv).put(ct).array();
        return Base64.getEncoder().encodeToString(out);
    }

    /** Decrypts Base64(IV | ciphertext+tag) with the given key; returns the plaintext. */
    public static String decrypt(String base64, SecretKey key) throws GeneralSecurityException {
        byte[] data = decodeBase64(base64);
        if (data.length < IV_LENGTH + TAG_LENGTH_BITS / 8) {
            throw new IllegalArgumentException("Ciphertext is too short to be valid.");
        }
        byte[] iv = Arrays.copyOfRange(data, 0, IV_LENGTH);
        byte[] ct = Arrays.copyOfRange(data, IV_LENGTH, data.length);

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
        byte[] pt = cipher.doFinal(ct);                          // throws AEADBadTagException if wrong key/tampered
        return new String(pt, StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------
    // Encrypt / decrypt with a passphrase (salt is stored with the ciphertext)
    // ------------------------------------------------------------------

    /** Encrypts with a passphrase-derived key; returns Base64(salt | IV | ciphertext+tag). */
    public static String encryptWithPassphrase(String plaintext, char[] passphrase) throws GeneralSecurityException {
        byte[] salt = new byte[SALT_LENGTH];
        RANDOM.nextBytes(salt);
        SecretKey key = keyFromPassphrase(passphrase, salt);

        byte[] ivAndCt = Base64.getDecoder().decode(encrypt(plaintext, key));
        byte[] out = ByteBuffer.allocate(salt.length + ivAndCt.length).put(salt).put(ivAndCt).array();
        return Base64.getEncoder().encodeToString(out);
    }

    /** Decrypts Base64(salt | IV | ciphertext+tag) using the passphrase. */
    public static String decryptWithPassphrase(String base64, char[] passphrase) throws GeneralSecurityException {
        byte[] data = decodeBase64(base64);
        if (data.length < SALT_LENGTH + IV_LENGTH + TAG_LENGTH_BITS / 8) {
            throw new IllegalArgumentException("Ciphertext is too short to be valid.");
        }
        byte[] salt = Arrays.copyOfRange(data, 0, SALT_LENGTH);
        byte[] rest = Arrays.copyOfRange(data, SALT_LENGTH, data.length);
        SecretKey key = keyFromPassphrase(passphrase, salt);
        return decrypt(Base64.getEncoder().encodeToString(rest), key);
    }

    private static byte[] decodeBase64(String s) {
        try {
            return Base64.getDecoder().decode(s.replaceAll("\\s", ""));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Ciphertext is not valid Base64.");
        }
    }
}
