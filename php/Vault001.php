<?php
// Vault001 for PHP 8.0+ (64-bit) with the openssl extension. Format: see SPEC.md
declare(strict_types=1);

final class Vault001
{
    private const MAGIC = 'VAULT001';
    private const INFO = 'vault.mjs v1';
    private const TAG = 16;
    private const CHUNK = 1048576;
    private const HEADER = 72;

    /** Returns a new random key as text. Store it safely: it cannot be recovered. */
    public static function generateKey(): string
    {
        return 'vault-key-1:' . bin2hex(random_bytes(32));
    }

    /** Encrypts a string held in memory. */
    public static function encrypt(string $key, string $data): string
    {
        return self::inMemory('encryptStream', $key, $data);
    }

    /** Decrypts a string. Throws RuntimeException if the key is wrong or the data was altered. */
    public static function decrypt(string $key, string $data): string
    {
        return self::inMemory('decryptStream', $key, $data);
    }

    /** Encrypts a file of any size in constant memory. Never overwrites. */
    public static function encryptFile(string $key, string $input, string $output): void
    {
        self::onFiles('encryptStream', $key, $input, $output);
    }

    /** Decrypts a file. The output appears only if every check passes. */
    public static function decryptFile(string $key, string $input, string $output): void
    {
        self::onFiles('decryptStream', $key, $input, $output);
    }

    private static function parseKey(string $text): string
    {
        if (!preg_match('/^vault-key-1:([0-9a-f]{64})$/D', trim($text), $m)) {
            throw new RuntimeException('This is not a valid key.');
        }
        return hex2bin($m[1]);
    }

    private static function derive(string $master, string $salt): array
    {
        $out = hash_hkdf('sha512', $master, 64, self::INFO, $salt);
        return [substr($out, 0, 32), substr($out, 32)];
    }

    private static function nonce(int $index, bool $last): string
    {
        if ($index > 0xFFFFFFFF) {
            throw new RuntimeException('The file is too large.');
        }
        return str_repeat("\0", 7) . pack('N', $index) . ($last ? "\1" : "\0");
    }

    private static function read($stream, int $size): string
    {
        $data = '';
        while (strlen($data) < $size && !feof($stream)) {
            $part = fread($stream, $size - strlen($data));
            if ($part === false) {
                throw new RuntimeException('Could not read the input.');
            }
            $data .= $part;
        }
        return $data;
    }

    private static function write($stream, string $data): void
    {
        for ($done = 0; $done < strlen($data); $done += $n) {
            $n = fwrite($stream, $done === 0 ? $data : substr($data, $done));
            if ($n === false || $n === 0) {
                throw new RuntimeException('Could not write the output.');
            }
        }
    }

    /** Yields [block, index, isLast]. Empty input yields one empty block. */
    private static function blocks($stream, int $size): Generator
    {
        $current = self::read($stream, $size);
        for ($i = 0; ; $i++) {
            $next = strlen($current) === $size ? self::read($stream, $size) : '';
            yield [$current, $i, $next === ''];
            if ($next === '') {
                return;
            }
            $current = $next;
        }
    }

    private static function encryptStream(string $key, $in, $out): void
    {
        $master = self::parseKey($key);
        $salt = random_bytes(32);
        [$fileKey, $check] = self::derive($master, $salt);
        $header = self::MAGIC . $salt . $check;
        self::write($out, $header);
        foreach (self::blocks($in, self::CHUNK) as [$block, $i, $last]) {
            $tag = '';
            $data = openssl_encrypt($block, 'aes-256-gcm', $fileKey, OPENSSL_RAW_DATA,
                self::nonce($i, $last), $tag, $header, self::TAG);
            if ($data === false) {
                throw new RuntimeException('Encryption failed.');
            }
            self::write($out, $data . $tag);
        }
    }

    private static function decryptStream(string $key, $in, $out): void
    {
        $master = self::parseKey($key);
        $header = self::read($in, self::HEADER);
        if (strlen($header) < self::HEADER || substr($header, 0, 8) !== self::MAGIC) {
            throw new RuntimeException('This is not a Vault001 file.');
        }
        [$fileKey, $check] = self::derive($master, substr($header, 8, 32));
        if (!hash_equals($check, substr($header, 40))) {
            throw new RuntimeException('Wrong key, or the file is damaged.');
        }
        foreach (self::blocks($in, self::CHUNK + self::TAG) as [$block, $i, $last]) {
            $size = strlen($block) - self::TAG;
            $plain = $size < 0 ? false : openssl_decrypt(substr($block, 0, $size), 'aes-256-gcm', $fileKey,
                OPENSSL_RAW_DATA, self::nonce($i, $last), substr($block, $size), $header);
            if ($plain === false) {
                throw new RuntimeException('The file was damaged or altered.');
            }
            self::write($out, $plain);
        }
    }

    private static function inMemory(string $run, string $key, string $data): string
    {
        $in = fopen('php://memory', 'w+b');
        $out = fopen('php://memory', 'w+b');
        self::write($in, $data);
        rewind($in);
        self::$run($key, $in, $out);
        rewind($out);
        return stream_get_contents($out);
    }

    // The output gets its real name only after everything has succeeded.
    private static function onFiles(string $run, string $key, string $input, string $output): void
    {
        if (file_exists($output)) {
            throw new RuntimeException("$output already exists.");
        }
        $in = @fopen($input, 'rb');
        if (!$in) {
            throw new RuntimeException("Could not open $input.");
        }
        $temp = $output . '.' . bin2hex(random_bytes(6)) . '.tmp';
        $out = self::createPrivate($temp);
        try {
            self::$run($key, $in, $out);
            if (!fflush($out) || (function_exists('fsync') && !fsync($out))) {
                throw new RuntimeException('Could not write the output.');
            }
            fclose($out);
            $out = null;
            if (!rename($temp, $output)) {
                throw new RuntimeException("Could not create $output.");
            }
        } finally {
            fclose($in);
            if ($out) {
                fclose($out);
            }
            if (file_exists($temp)) {
                unlink($temp);
            }
        }
    }

    private static function createPrivate(string $path)
    {
        $old = umask(0077);
        $file = @fopen($path, 'xb');
        umask($old);
        if (!$file) {
            throw new RuntimeException("Could not create $path.");
        }
        return $file;
    }

    public static function main(array $a): void
    {
        $n = count($a);
        $command = $a[0] ?? '';
        if ($command === 'keygen' && $n === 2) {
            $file = self::createPrivate($a[1]);
            self::write($file, self::generateKey() . "\n");
            fclose($file);
            echo "Key saved to {$a[1]}. Back it up: without it, your files cannot be recovered.\n";
        } elseif (($command === 'encrypt' || $command === 'decrypt') && ($n === 3 || $n === 4)) {
            $key = @file_get_contents($a[1]);
            if ($key === false) {
                throw new RuntimeException("Could not open {$a[1]}.");
            }
            if ($command === 'encrypt') {
                self::encryptFile($key, $a[2], $a[3] ?? $a[2] . '.vault');
            } else {
                $default = str_ends_with($a[2], '.vault') ? substr($a[2], 0, -6) : $a[2] . '.decrypted';
                self::decryptFile($key, $a[2], $a[3] ?? $default);
            }
        } else {
            throw new RuntimeException('Usage: vault001 keygen KEYFILE | encrypt KEYFILE FILE [OUTPUT] | decrypt KEYFILE FILE [OUTPUT]');
        }
    }
}

if (PHP_SAPI === 'cli' && isset($argv[0]) && realpath($argv[0]) === __FILE__) {
    try {
        Vault001::main(array_slice($argv, 1));
    } catch (Throwable $e) {
        fwrite(STDERR, "Error: {$e->getMessage()}\n");
        exit(1);
    }
}
