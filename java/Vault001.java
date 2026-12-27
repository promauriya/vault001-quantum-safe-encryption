// Vault001 for Java 11+. Standard library only. Format: see SPEC.md
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.security.*;
import java.util.*;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class Vault001 {
    private static final byte[] MAGIC = "VAULT001".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] INFO = "vault.mjs v1".getBytes(StandardCharsets.US_ASCII);
    private static final int TAG = 16, CHUNK = 1048576, HEADER = 72;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Wrong key, altered data, or input that is not a Vault001 file. */
    public static final class VaultException extends IOException {
        VaultException(String message) { super(message); }
    }

    private interface Job { void run(String key, InputStream in, OutputStream out) throws IOException, GeneralSecurityException; }
    private interface BlockFn { void accept(byte[] block, long index, boolean last) throws IOException, GeneralSecurityException; }

    private Vault001() {}

    /** Returns a new random key as text. Store it safely: it cannot be recovered. */
    public static String generateKey() {
        StringBuilder s = new StringBuilder("vault-key-1:");
        for (byte b : random(32)) s.append(String.format("%02x", b));
        return s.toString();
    }

    /** Encrypts data held in memory. */
    public static byte[] encrypt(String key, byte[] data) throws IOException, GeneralSecurityException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        encryptStream(key, new ByteArrayInputStream(data), out);
        return out.toByteArray();
    }

    /** Decrypts data held in memory. Throws VaultException if the key is wrong or the data was altered. */
    public static byte[] decrypt(String key, byte[] data) throws IOException, GeneralSecurityException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        decryptStream(key, new ByteArrayInputStream(data), out);
        return out.toByteArray();
    }

    /** Encrypts a file of any size in constant memory. Never overwrites. */
    public static void encryptFile(String key, Path input, Path output) throws IOException, GeneralSecurityException {
        onFiles(Vault001::encryptStream, key, input, output);
    }

    /** Decrypts a file. The output appears only if every check passes. */
    public static void decryptFile(String key, Path input, Path output) throws IOException, GeneralSecurityException {
        onFiles(Vault001::decryptStream, key, input, output);
    }

    private static byte[] random(int size) {
        byte[] b = new byte[size];
        RANDOM.nextBytes(b);
        return b;
    }

    private static byte[] parseKey(String text) throws VaultException {
        text = text.trim();
        if (!text.matches("vault-key-1:[0-9a-f]{64}")) throw new VaultException("This is not a valid key.");
        byte[] raw = new byte[32];
        for (int i = 0; i < 32; i++) raw[i] = (byte) Integer.parseInt(text.substring(12 + 2 * i, 14 + 2 * i), 16);
        return raw;
    }

    // HKDF-SHA-512 (RFC 5869). One 64-byte output block is all we need.
    private static byte[] derive(byte[] master, byte[] salt) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA512");
        mac.init(new SecretKeySpec(salt, "HmacSHA512"));
        byte[] prk = mac.doFinal(master);
        mac.init(new SecretKeySpec(prk, "HmacSHA512"));
        mac.update(INFO);
        return mac.doFinal(new byte[] {1});
    }

    private static Cipher cipher(int mode, SecretKeySpec key, long index, boolean last, byte[] header)
            throws IOException, GeneralSecurityException {
        if (index > 0xFFFFFFFFL) throw new VaultException("The file is too large.");
        byte[] nonce = ByteBuffer.allocate(12).putInt(7, (int) index).put(11, (byte) (last ? 1 : 0)).array();
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, key, new GCMParameterSpec(TAG * 8, nonce));
        c.updateAAD(header);
        return c;
    }

    // Empty input still produces one (empty) block, marked as the last.
    private static void eachBlock(InputStream in, int size, BlockFn fn) throws IOException, GeneralSecurityException {
        byte[] current = in.readNBytes(size);
        for (long i = 0; ; i++) {
            byte[] next = current.length == size ? in.readNBytes(size) : new byte[0];
            fn.accept(current, i, next.length == 0);
            if (next.length == 0) return;
            current = next;
        }
    }

    private static void encryptStream(String key, InputStream in, OutputStream out) throws IOException, GeneralSecurityException {
        byte[] master = parseKey(key), salt = random(32), okm = derive(master, salt);
        SecretKeySpec fileKey = new SecretKeySpec(okm, 0, 32, "AES");
        byte[] header = ByteBuffer.allocate(HEADER).put(MAGIC).put(salt).put(okm, 32, 32).array();
        out.write(header);
        eachBlock(in, CHUNK, (block, i, last) ->
            out.write(cipher(Cipher.ENCRYPT_MODE, fileKey, i, last, header).doFinal(block)));
    }

    private static void decryptStream(String key, InputStream in, OutputStream out) throws IOException, GeneralSecurityException {
        byte[] master = parseKey(key), header = in.readNBytes(HEADER);
        if (header.length < HEADER || !Arrays.equals(Arrays.copyOf(header, 8), MAGIC))
            throw new VaultException("This is not a Vault001 file.");
        byte[] okm = derive(master, Arrays.copyOfRange(header, 8, 40));
        if (!MessageDigest.isEqual(Arrays.copyOfRange(okm, 32, 64), Arrays.copyOfRange(header, 40, 72)))
            throw new VaultException("Wrong key, or the file is damaged.");
        SecretKeySpec fileKey = new SecretKeySpec(okm, 0, 32, "AES");
        eachBlock(in, CHUNK + TAG, (block, i, last) -> {
            if (block.length < TAG) throw new VaultException("The file was damaged or altered.");
            byte[] plain;
            try {
                plain = cipher(Cipher.DECRYPT_MODE, fileKey, i, last, header).doFinal(block);
            } catch (AEADBadTagException e) {
                throw new VaultException("The file was damaged or altered.");
            }
            out.write(plain);
        });
    }

    private static FileChannel createPrivate(Path path) throws IOException {
        Set<OpenOption> options = Set.of(StandardOpenOption.WRITE, StandardOpenOption.CREATE_NEW);
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix"))
            return FileChannel.open(path, options, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        return FileChannel.open(path, options);
    }

    // The output gets its real name only after everything has succeeded.
    private static void onFiles(Job job, String key, Path input, Path output) throws IOException, GeneralSecurityException {
        if (Files.exists(output)) throw new VaultException(output + " already exists.");
        StringBuilder suffix = new StringBuilder();
        for (byte b : random(6)) suffix.append(String.format("%02x", b));
        Path temp = output.resolveSibling(output.getFileName() + "." + suffix + ".tmp");
        try (InputStream in = Files.newInputStream(input)) {
            try (FileChannel channel = createPrivate(temp)) {
                OutputStream out = Channels.newOutputStream(channel);
                job.run(key, in, out);
                channel.force(true);
            }
            Files.move(temp, output);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    public static void main(String[] a) {
        try {
            if (a.length == 2 && a[0].equals("keygen")) {
                try (FileChannel channel = createPrivate(Path.of(a[1]))) {
                    Channels.newOutputStream(channel).write((generateKey() + "\n").getBytes(StandardCharsets.US_ASCII));
                }
                System.out.println("Key saved to " + a[1] + ". Back it up: without it, your files cannot be recovered.");
            } else if ((a.length == 3 || a.length == 4) && a[0].equals("encrypt")) {
                encryptFile(Files.readString(Path.of(a[1])), Path.of(a[2]), Path.of(a.length == 4 ? a[3] : a[2] + ".vault"));
            } else if ((a.length == 3 || a.length == 4) && a[0].equals("decrypt")) {
                String fallback = a[2].endsWith(".vault") ? a[2].substring(0, a[2].length() - 6) : a[2] + ".decrypted";
                decryptFile(Files.readString(Path.of(a[1])), Path.of(a[2]), Path.of(a.length == 4 ? a[3] : fallback));
            } else {
                throw new VaultException("Usage: vault001 keygen KEYFILE | encrypt KEYFILE FILE [OUTPUT] | decrypt KEYFILE FILE [OUTPUT]");
            }
        } catch (IOException | GeneralSecurityException e) {
            System.err.println("Error: " + (e instanceof VaultException ? e.getMessage() : e.toString()));
            System.exit(1);
        }
    }
}
