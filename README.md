# AES Encryption / Decryption with a Graphical Interface (Java)

## 1. Overview

This program encrypts and decrypts text with **AES (Advanced Encryption Standard)** through a Java Swing window. It uses only the **Java Cryptography Architecture (JCA)**, the standard crypto API built into the JDK, so no extra libraries are needed.

| File | Purpose |
|------|---------|
| `AESCipher.java` | All the cryptography: key handling, encryption and decryption |
| `AESGui.java`    | The graphical user interface (Swing) |

### How to run
```
javac AESCipher.java AESGui.java
java AESGui
```
Requires JDK 17 or newer (`HexFormat` was added in Java 17).

### How it meets each requirement

| Requirement | How it is met |
|---|---|
| Graphical interface | Swing window (`AESGui`) |
| Accept a plaintext message | "Plaintext message" text area |
| Accept a secret key (128-bit minimum) | A key field that accepts a 128/192/256-bit hex key, or a passphrase that is turned into a 256-bit key. Keys shorter than 128 bits are rejected. |
| Encrypt using AES | **Encrypt** button: AES-GCM, output shown as Base64 |
| Decrypt and display the original | **Decrypt** button: the original message appears in "Decrypted message" |
| Standard library, each function explained | JCA (`javax.crypto`, `java.security`), explained in Section 3 |
| No hard-coded keys | The code contains no key. Keys are typed by the user or generated at runtime with `SecureRandom`. |

---

## 2. Using the program

1. **Choose the key type**
   - *Raw AES key (hex)*: type 32, 48 or 64 hex characters (128, 192 or 256 bits), or click **Generate random key**.
   - *Passphrase*: type any passphrase of 8 or more characters. A 256-bit key is derived from it.
2. Type a message in **Plaintext message** and click **Encrypt**. The Base64 ciphertext appears below it.
3. Click **Decrypt**. The original message appears in **Decrypted message**.
4. With a wrong key, or with ciphertext that has been changed, decryption fails with a clear error message instead of showing garbage.

You can also paste ciphertext from another session into box 3 and decrypt it with the same key.

---

## 3. Explanation of each cryptographic function used

### 3.1 `KeyGenerator` (`javax.crypto.KeyGenerator`)
```java
KeyGenerator kg = KeyGenerator.getInstance("AES");
kg.init(bits, RANDOM);
SecretKey key = kg.generateKey();
```
- `getInstance("AES")` returns a generator that makes AES keys.
- `init(bits, random)` sets the key length (128, 192 or 256) and the source of randomness.
- `generateKey()` creates a new random secret key.
- Used in `generateKeyHex()`, which is called by the **Generate random key** button. The key is created at runtime, so it is never hard-coded.

### 3.2 `SecureRandom` (`java.security.SecureRandom`)
```java
private static final SecureRandom RANDOM = new SecureRandom();
RANDOM.nextBytes(iv);
```
- A cryptographically strong random number generator. Ordinary `java.util.Random` is predictable and must not be used for cryptography.
- `nextBytes(array)` fills the array with random bytes. It is used for the **IV** (nonce), the **salt** and key generation.

### 3.3 `SecretKeySpec` (`javax.crypto.spec.SecretKeySpec`)
```java
new SecretKeySpec(bytes, "AES");
```
- Wraps raw key bytes as a `SecretKey` that the `Cipher` can use.
- Used in `keyFromHex()`. That method first checks that the key is exactly 16, 24 or 32 bytes (128/192/256 bits). This check enforces the 128-bit minimum.

### 3.4 `HexFormat` (`java.util.HexFormat`)
- `formatHex(bytes)` turns key bytes into readable hex text, for display.
- `parseHex(text)` turns the hex the user typed back into bytes.

### 3.5 `PBEKeySpec` and `SecretKeyFactory` (PBKDF2)
```java
PBEKeySpec spec = new PBEKeySpec(passphrase, salt, 310_000, 256);
SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
byte[] keyBytes = f.generateSecret(spec).getEncoded();
```
- People cannot easily remember a 256-bit key, so the program can **derive** one from a passphrase.
- `PBEKeySpec` holds the passphrase, a random **salt**, an **iteration count** (310,000) and the output key length (256 bits).
- `SecretKeyFactory` with **PBKDF2-HMAC-SHA256** runs HMAC-SHA256 310,000 times. This makes each password guess slow for an attacker.
- The **salt** (16 random bytes) means the same passphrase gives a different key each time. This defeats precomputed "rainbow table" attacks. The salt is not secret, so it is stored at the start of the ciphertext.
- `spec.clearPassword()` erases the passphrase from memory afterwards.

### 3.6 `Cipher` (`javax.crypto.Cipher`): the AES engine
```java
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
byte[] ciphertext = cipher.doFinal(plaintextBytes);
```
- `getInstance("AES/GCM/NoPadding")` selects:
  - **AES**: the block cipher. It works on 128-bit blocks and uses 10, 12 or 14 rounds of SubBytes, ShiftRows, MixColumns and AddRoundKey, depending on key size.
  - **GCM (Galois/Counter Mode)**: turns AES into a stream cipher (counter mode) and adds a 128-bit **authentication tag**. This gives both *confidentiality* (nobody can read the message) and *integrity* (nobody can change it unnoticed).
  - **NoPadding**: GCM works like a stream cipher, so no padding is needed.
- `init(mode, key, params)` prepares the cipher for `ENCRYPT_MODE` or `DECRYPT_MODE` with the key and IV.
- `doFinal(data)` processes all the data at once:
  - When encrypting, it returns the ciphertext with the 16-byte tag appended.
  - When decrypting, it checks the tag first. If the key is wrong or the data was changed, it throws `AEADBadTagException`. The GUI catches this and shows "wrong key, or the ciphertext was modified".

### 3.7 `GCMParameterSpec` (`javax.crypto.spec.GCMParameterSpec`)
- Carries the GCM settings: the **tag length** (128 bits) and the **IV/nonce** (12 random bytes).
- A new random IV is made for **every** encryption. Encrypting the same message twice with the same key therefore gives different ciphertexts. Reusing an IV with the same key would break GCM's security.
- The IV is not secret, so it is stored in front of the ciphertext. Decryption reads it back from there.

### 3.8 `Base64` (`java.util.Base64`)
- Ciphertext is raw binary and cannot be shown in a text box. `Base64.getEncoder().encodeToString()` turns it into printable text.
- `Base64.getDecoder().decode()` turns the text back into bytes before decryption.

### 3.9 `StandardCharsets.UTF_8`
- Turns the message text into bytes (`getBytes(UTF_8)`) and back (`new String(bytes, UTF_8)`). This means non-English characters and emoji survive encryption and decryption unchanged.

---

## 4. Format of the ciphertext

```
Raw-key mode:     Base64( IV[12] | ciphertext | tag[16] )
Passphrase mode:  Base64( salt[16] | IV[12] | ciphertext | tag[16] )
```
Everything needed to decrypt is stored in the ciphertext **except the key**, which only the user knows.

---

## 5. Methods in `AESCipher.java`

| Method | What it does |
|---|---|
| `generateKeyHex(int bits)` | Makes a random AES key (128/192/256) with `KeyGenerator` and returns it as hex |
| `keyFromHex(String hex)` | Checks the hex key (must be 128/192/256 bits) and wraps it in `SecretKeySpec` |
| `keyFromPassphrase(char[], byte[] salt)` | Derives a 256-bit key with PBKDF2-HMAC-SHA256 |
| `encrypt(String, SecretKey)` | Makes a random IV, encrypts with AES-GCM, returns Base64(IV + ciphertext + tag) |
| `decrypt(String, SecretKey)` | Splits off the IV, decrypts and checks the tag, returns the plaintext |
| `encryptWithPassphrase(String, char[])` | Makes a random salt, derives the key, encrypts, and puts the salt in front |
| `decryptWithPassphrase(String, char[])` | Reads the salt, derives the same key, decrypts |

## 6. Methods in `AESGui.java`

| Method | What it does |
|---|---|
| `buildKeyPanel()` | Key-type selector, key field (masked, with a **Show** box), key size, **Generate** button |
| `buildTextPanel()` | Plaintext, ciphertext and decrypted-text areas with **Encrypt**, **Decrypt**, **Copy** and **Clear** buttons |
| `onEncrypt()` | Reads the message and key, calls `AESCipher`, shows the Base64 ciphertext |
| `onDecrypt()` | Reads the ciphertext and key, calls `AESCipher`, shows the original message, or an error for a wrong key or changed data |
| `setStatus()` | Shows success (green) or error (red) messages at the bottom |
| `main()` | Starts the GUI on the Swing event thread |

## 7. Security notes
- **No hard-coded keys**: keys come from user input or `SecureRandom` at runtime.
- The key field uses `JPasswordField`, which returns a `char[]`. The program wipes it with `Arrays.fill(..., '\0')` after use, so the key does not stay in memory as an unchangeable `String`.
- **Authenticated encryption** (GCM) means changed ciphertext is detected, not silently decrypted to garbage.
- A **fresh IV for each message** and a **random salt for each passphrase encryption** follow NIST SP 800-38D and SP 800-132 guidance.
