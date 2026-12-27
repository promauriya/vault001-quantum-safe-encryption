// Vault001 for .NET 8+. Standard library only. Format: see SPEC.md
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

/// <summary>Wrong key, altered data, or input that is not a Vault001 file.</summary>
public sealed class VaultException : Exception
{
    public VaultException(string message) : base(message) { }
}

public static class Vault001
{
    private static readonly byte[] Magic = "VAULT001"u8.ToArray();
    private static readonly byte[] Info = "vault.mjs v1"u8.ToArray();
    private const int Tag = 16, Chunk = 1048576, HeaderSize = 72;

    /// <summary>Returns a new random key as text. Store it safely: it cannot be recovered.</summary>
    public static string GenerateKey() => "vault-key-1:" + Hex(RandomNumberGenerator.GetBytes(32));

    /// <summary>Encrypts data held in memory.</summary>
    public static byte[] Encrypt(string key, byte[] data) => InMemory(EncryptStream, key, data);

    /// <summary>Decrypts data. Throws VaultException if the key is wrong or the data was altered.</summary>
    public static byte[] Decrypt(string key, byte[] data) => InMemory(DecryptStream, key, data);

    /// <summary>Encrypts a file of any size in constant memory. Never overwrites.</summary>
    public static void EncryptFile(string key, string input, string output) => OnFiles(EncryptStream, key, input, output);

    /// <summary>Decrypts a file. The output appears only if every check passes.</summary>
    public static void DecryptFile(string key, string input, string output) => OnFiles(DecryptStream, key, input, output);

    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    private static byte[] ParseKey(string text)
    {
        text = text.Trim();
        if (!Regex.IsMatch(text, @"\Avault-key-1:[0-9a-f]{64}\z")) throw new VaultException("This is not a valid key.");
        return Convert.FromHexString(text[12..]);
    }

    private static (byte[] FileKey, byte[] Check) Derive(byte[] master, byte[] salt)
    {
        var o = HKDF.DeriveKey(HashAlgorithmName.SHA512, master, 64, salt, Info);
        return (o[..32], o[32..]);
    }

    private static byte[] Nonce(long index, bool last)
    {
        if (index > uint.MaxValue) throw new VaultException("The file is too large.");
        var n = new byte[12];
        BinaryPrimitives.WriteUInt32BigEndian(n.AsSpan(7), (uint)index);
        n[11] = last ? (byte)1 : (byte)0;
        return n;
    }

    private static byte[] Read(Stream s, int size)
    {
        var buf = new byte[size];
        int got = s.ReadAtLeast(buf, size, throwOnEndOfStream: false);
        return got == size ? buf : buf[..got];
    }

    // Empty input still yields one (empty) block, marked as the last.
    private static IEnumerable<(byte[] Block, long Index, bool Last)> Blocks(Stream s, int size)
    {
        var current = Read(s, size);
        for (long i = 0; ; i++)
        {
            var next = current.Length == size ? Read(s, size) : Array.Empty<byte>();
            yield return (current, i, next.Length == 0);
            if (next.Length == 0) yield break;
            current = next;
        }
    }

    private static void EncryptStream(string key, Stream input, Stream output)
    {
        var master = ParseKey(key);
        var salt = RandomNumberGenerator.GetBytes(32);
        var (fileKey, check) = Derive(master, salt);
        byte[] header = [.. Magic, .. salt, .. check];
        output.Write(header);
        using var aes = new AesGcm(fileKey, Tag);
        var tag = new byte[Tag];
        foreach (var (block, i, last) in Blocks(input, Chunk))
        {
            var data = new byte[block.Length];
            aes.Encrypt(Nonce(i, last), block, data, tag, header);
            output.Write(data);
            output.Write(tag);
        }
    }

    private static void DecryptStream(string key, Stream input, Stream output)
    {
        var master = ParseKey(key);
        var header = Read(input, HeaderSize);
        if (header.Length < HeaderSize || !header.AsSpan(0, 8).SequenceEqual(Magic))
            throw new VaultException("This is not a Vault001 file.");
        var (fileKey, check) = Derive(master, header[8..40]);
        if (!CryptographicOperations.FixedTimeEquals(check, header.AsSpan(40)))
            throw new VaultException("Wrong key, or the file is damaged.");
        using var aes = new AesGcm(fileKey, Tag);
        foreach (var (block, i, last) in Blocks(input, Chunk + Tag))
        {
            if (block.Length < Tag) throw new VaultException("The file was damaged or altered.");
            var plain = new byte[block.Length - Tag];
            try { aes.Decrypt(Nonce(i, last), block.AsSpan(0, plain.Length), block.AsSpan(plain.Length), plain, header); }
            catch (CryptographicException) { throw new VaultException("The file was damaged or altered."); }
            output.Write(plain);
        }
    }

    private static byte[] InMemory(Action<string, Stream, Stream> run, string key, byte[] data)
    {
        using var output = new MemoryStream();
        run(key, new MemoryStream(data), output);
        return output.ToArray();
    }

    private static FileStream CreatePrivate(string path)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return new FileStream(path, options);
    }

    // The output gets its real name only after everything has succeeded.
    private static void OnFiles(Action<string, Stream, Stream> run, string key, string input, string output)
    {
        if (File.Exists(output)) throw new VaultException($"{output} already exists.");
        var temp = $"{output}.{Hex(RandomNumberGenerator.GetBytes(6))}.tmp";
        try
        {
            using (var src = File.OpenRead(input))
            using (var dst = CreatePrivate(temp))
            {
                run(key, src, dst);
                dst.Flush(flushToDisk: true);
            }
            File.Move(temp, output);
        }
        finally { File.Delete(temp); }
    }

    public static int Main(string[] a)
    {
        try
        {
            switch (a)
            {
                case ["keygen", var path]:
                    using (var f = CreatePrivate(path)) f.Write(Encoding.ASCII.GetBytes(GenerateKey() + "\n"));
                    Console.WriteLine($"Key saved to {path}. Back it up: without it, your files cannot be recovered.");
                    return 0;
                case ["encrypt", var key, var input, .. var rest] when rest.Length < 2:
                    EncryptFile(File.ReadAllText(key), input, rest.Length == 1 ? rest[0] : input + ".vault");
                    return 0;
                case ["decrypt", var key, var input, .. var rest] when rest.Length < 2:
                    DecryptFile(File.ReadAllText(key), input, rest.Length == 1 ? rest[0]
                        : input.EndsWith(".vault", StringComparison.Ordinal) ? input[..^6] : input + ".decrypted");
                    return 0;
                default:
                    throw new VaultException("Usage: vault001 keygen KEYFILE | encrypt KEYFILE FILE [OUTPUT] | decrypt KEYFILE FILE [OUTPUT]");
            }
        }
        catch (Exception e) when (e is VaultException or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Error: {e.Message}");
            return 1;
        }
    }
}
