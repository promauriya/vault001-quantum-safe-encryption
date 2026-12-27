# VAULT001 file format specification

Version 1. This page is all you need to write a compatible version in any language.

## Key

The master key is 32 random bytes from a cryptographically secure generator. As text it is `vault-key-1:` followed by 64 lowercase hexadecimal characters. Ignore whitespace around it when reading, and reject anything else.

## File layout

| Offset | Size | Content |
|---|---|---|
| 0 | 8 | ASCII `VAULT001` |
| 8 | 32 | Salt: random, new for every file |
| 40 | 32 | Key check |
| 72 | rest | Chunks: ciphertext followed by a 16-byte tag |

The first 72 bytes are the header.

## Key derivation

```
okm       = HKDF-SHA-512(ikm = master key, salt = salt, info = "vault.mjs v1", length = 64)
file key  = okm[0..32]
key check = okm[32..64]
```

HKDF is defined in RFC 5869. The info text is ASCII and is a fixed part of the format.

## Chunks

Split the plaintext into chunks of 1,048,576 bytes. The last chunk may be shorter. An empty file has exactly one empty chunk. Never add an empty chunk to a file that isn't empty.

Encrypt each chunk with AES-256-GCM:

- **Key:** the file key
- **Nonce (12 bytes):** 7 zero bytes, then the chunk number as a 4-byte big-endian integer starting at 0, then one byte: `01` for the last chunk, `00` otherwise
- **Additional data:** the whole 72-byte header
- **Tag:** 16 bytes, written after the ciphertext

A file can have at most 2^32 chunks (4 PiB).

## Decryption rules

1. Reject the file if it is shorter than 72 bytes or doesn't start with `VAULT001`.
2. Derive the keys, and compare the key check in constant time. Reject on a mismatch.
3. Read encrypted chunks of 1,048,592 bytes. A chunk is the last one when no bytes follow it.
4. Reject the file if any chunk is shorter than 16 bytes or fails authentication.
5. Don't present the output as complete until the last chunk has been verified. For files, write to a temporary name and rename it at the end.

## Encoder rules

- Always create a new random salt. Reusing a salt with the same key reuses nonces, which breaks AES-GCM.
- Use your platform's cryptography library. Don't write your own AES.

## Checking your version

[`test-vectors/vectors.json`](test-vectors/vectors.json) lists valid files with their derived keys and plaintext SHA-256 values, plus altered files that must be rejected. The key is in `test-vectors/test.key`. It is public, so never use it for real data.

## Security notes

- The best known generic quantum attack is Grover's algorithm, at about (π/4) × 2^128 sequential AES evaluations.
- Every file has its own key, derived with a random 256-bit salt, so nonces never repeat under one key.
- The key check is a one-way output of HKDF and commits the file to its key.
- Not hidden: file size, and the fact that the file uses this format.
