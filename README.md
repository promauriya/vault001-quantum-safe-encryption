# Vault001: quantum-resistant file encryption for any programming language

**Vault001 is a free, open-source file encryption format and toolkit that uses AES-256-GCM and a random 256-bit key. With the best attack publicly known today (Grover's algorithm), one million quantum computers, each testing one billion keys per second, would need about 8.5 × 10¹⁸ years to find the key.** That is over 600 million times the age of the universe.

It has nine compatible implementations: **Node.js, browser JavaScript, Python, Go, PHP, Java, Rust, Ruby and C# (.NET)**. A file encrypted in one language opens in all the others. Any other language can use it through the command line or the short [format specification](SPEC.md).

> **Status:** version 1.0. The implementations are tested against each other, but the project has not had an independent security audit. Read [Limits](#what-does-vault001-not-protect-against) before using it for important data.

## How long would a quantum computer need to break it?

| Quantum computers | Keys tested per second, by each | Time to find one AES-256 key |
|---|---|---|
| 1 | 1 million | 8.5 × 10²⁴ years |
| 1 | 1 billion | 8.5 × 10²¹ years |
| 1 million | 1 billion | 8.5 × 10¹⁸ years |
| 1 billion | 1 trillion | 2.7 × 10¹⁴ years (270 trillion years) |
| 1 trillion | 1 trillion | 8.5 × 10¹² years (8.5 trillion years) |

For comparison, the universe is about 1.4 × 10¹⁰ years old.

**The conditions behind these numbers**

- The attacker uses Grover's algorithm, the best generic quantum attack known against AES-256. It needs about (π/4) × 2¹²⁸ steps, one after another.
- "Keys tested per second" means complete AES-256 key tests in sequence on one error-corrected machine. It is not a number of qubits. No machine today comes close to these speeds.
- Grover's algorithm shares work badly: 100 times more machines finish only 10 times sooner.
- Formula: `years = (π/4 × 2^128) / (tests per second × √machines) / 31,557,600`
- To finish within one billion years, a single machine would need about 8.5 × 10²¹ sequential key tests per second.

**What this does not claim:** nobody can prove that a better attack will never be found, and these figures don't cover stolen keys, malware or software bugs. Vault001 is quantum-*resistant*, not "unbreakable".

## Quick start

Every version has the same three commands:

```sh
node node/vault001.mjs keygen  my.key
node node/vault001.mjs encrypt my.key photo.jpg         # creates photo.jpg.vault
node node/vault001.mjs decrypt my.key photo.jpg.vault   # creates photo.jpg
```

An optional last argument sets the output name. Existing files are never overwritten.

> **Back up your key.** Without it, nobody can recover your files. Keep it away from the encrypted files, and never commit it to Git.

## Which languages are supported?

| Language | File to copy | Needs |
|---|---|---|
| Node.js | [`node/vault001.mjs`](node/vault001.mjs) | Node 18+, no packages |
| Browser, Deno, Bun, Workers | [`browser/vault001-browser.mjs`](browser/vault001-browser.mjs) | Web Crypto, no packages |
| Python | [`python/vault001.py`](python/vault001.py) | Python 3.8+, `pip install cryptography` |
| Go | [`go/vault001.go`](go/vault001.go) | Go 1.24+, no packages |
| PHP | [`php/Vault001.php`](php/Vault001.php) | PHP 8.0+ (64-bit), `openssl` extension |
| Java | [`java/Vault001.java`](java/Vault001.java) | Java 11+, no packages |
| Rust | [`rust/`](rust) | Cargo |
| Ruby | [`ruby/vault001.rb`](ruby/vault001.rb) | Ruby 3.0+, no packages |
| C# / .NET | [`csharp/Vault001.cs`](csharp/Vault001.cs) | .NET 8+, no packages |

### Node.js

```js
import { generateKey, encrypt, decrypt, encryptFile, decryptFile } from './vault001.mjs';

const key = generateKey();               // save this somewhere safe
const sealed = encrypt(key, 'secret');   // Buffer
decrypt(key, sealed).toString();         // 'secret'
encryptFile(key, 'photo.jpg', 'photo.jpg.vault');
```

Or install from GitHub: `npm install github:promauriya/vault001-quantum-safe-encryption`

### Browser

```js
import { generateKey, encrypt, decrypt } from './vault001-browser.mjs';

const key = generateKey();
const sealed = await encrypt(key, new Uint8Array(await file.arrayBuffer()));
const plain = await decrypt(key, sealed);
```

### Python

```python
import vault001

key = vault001.generate_key()
sealed = vault001.encrypt(key, b"secret")
assert vault001.decrypt(key, sealed) == b"secret"
vault001.encrypt_file(key, "photo.jpg", "photo.jpg.vault")
```

### PHP

```php
require 'Vault001.php';

$key = Vault001::generateKey();
$sealed = Vault001::encrypt($key, 'secret');
echo Vault001::decrypt($key, $sealed);
```

### Go

```go
import vault001 "github.com/promauriya/vault001-quantum-safe-encryption/go"

key, err := vault001.GenerateKey()
sealed, err := vault001.Encrypt(key, []byte("secret"))
plain, err := vault001.Decrypt(key, sealed)
```

### Java, Rust, Ruby and C#

```java
byte[] sealed = Vault001.encrypt(key, data);          // Java
```
```rust
let sealed = vault001::encrypt(&key, data)?;          // Rust
```
```ruby
sealed = Vault001.encrypt(key, data)                  # Ruby
```
```csharp
byte[] sealed = Vault001.Encrypt(key, data);          // C#
```

### Bash, PowerShell, C, Swift, Kotlin, R or anything else

Build one small program and call it from any script:

```sh
cd go && go build -o vault001 ./cmd/vault001
./vault001 encrypt my.key backup.tar || echo "encryption failed"
```

The exit code is 0 on success and 1 on any error. To write a native version instead, follow [SPEC.md](SPEC.md) and check it with the ready-made [test vectors](test-vectors/vectors.json).

## How does Vault001 work?

1. Your key is 256 random bits from the operating system.
2. Each file gets a new random 256-bit salt. HKDF-SHA-512 turns your key and that salt into a separate key for that file.
3. The file is encrypted in 1 MiB chunks with AES-256-GCM, so huge files need little memory.
4. Each chunk carries its position and a "last chunk" mark. Changed, moved, missing or cut-off data is detected.
5. A decrypted file appears under its real name only after every check has passed.

There is no public-key step, so Shor's algorithm, which breaks RSA and elliptic curves, has nothing to attack.

## Frequently asked questions

### Can a quantum computer break AES-256?

Not with any publicly known attack. Grover's algorithm reduces the search from 2²⁵⁶ to about 2¹²⁸ steps, which is still far out of reach. The [UK National Cyber Security Centre's study of Grover's algorithm](https://csrc.nist.gov/csrc/media/Events/2024/fifth-pqc-standardization-conference/documents/papers/on-practical-cost-of-grover.pdf) looks at the practical cost.

### Which encryption can quantum computers break?

A large, error-corrected quantum computer running Shor's algorithm would break RSA, Diffie-Hellman and elliptic-curve cryptography. Vault001 uses none of them.

### Does Vault001 use post-quantum algorithms such as ML-KEM?

No. ML-KEM is for sharing keys with other people. Vault001 uses one secret key, so it doesn't need a key exchange.

### How do I send an encrypted file to someone?

Give them the key in person or through a channel you already trust, then send the `.vault` file any way you like. If you need public-key encryption, use a tool made for it, such as [age](https://github.com/FiloSottile/age).

### Can I use a password instead of a key file?

No. Passwords are usually far easier to guess than a random key. You can keep the key file in a password manager.

### What happens if I lose the key?

The files are gone for good. There is no back door and no recovery.

### Is Vault001 related to HashiCorp Vault?

No. HashiCorp Vault is a secrets-management server. Vault001 is a file encryption format.

### Is it free for commercial use?

Yes, under the [MIT License](LICENSE).

## What does Vault001 not protect against?

- Someone who steals your key, or malware on your device
- The original file, which stays on your disk until you delete it
- File names, file sizes and the fact that a file is encrypted, which stay visible
- Someone replacing a `.vault` file with an older one made with the same key
- Future mathematical breakthroughs or undiscovered bugs

## How is it tested?

`python3 tests/cross_test.py` encrypts files in every installed language and opens them in every other one. It also checks that wrong keys and altered, reordered or shortened files are rejected.

## Contributing

Ports, bug reports and security reviews are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
