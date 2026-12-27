#!/usr/bin/env python3
"""Vault001 for Python 3.8+. Needs: pip install cryptography. Format: see SPEC.md"""
import hmac
import io
import os
import re
import secrets
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__all__ = ["VaultError", "generate_key", "encrypt", "decrypt", "encrypt_file", "decrypt_file"]
MAGIC, INFO = b"VAULT001", b"vault.mjs v1"
TAG, CHUNK, HEADER = 16, 1048576, 72


class VaultError(Exception):
    pass


def generate_key():
    """Return a new random key as text. Store it safely: it cannot be recovered."""
    return "vault-key-1:" + secrets.token_hex(32)


def _parse_key(text):
    text = text.strip()
    if not re.fullmatch(r"vault-key-1:[0-9a-f]{64}", text):
        raise VaultError("This is not a valid key.")
    return bytes.fromhex(text[12:])


def _derive(master, salt):
    out = HKDF(algorithm=hashes.SHA512(), length=64, salt=salt, info=INFO).derive(master)
    return AESGCM(out[:32]), out[32:]


def _nonce(index, last):
    if index > 0xFFFFFFFF:
        raise VaultError("The file is too large.")
    return bytes(7) + index.to_bytes(4, "big") + bytes([last])


def _read(source, size):
    parts, need = [], size
    while need:
        part = source.read(need)
        if not part:
            break
        parts.append(part)
        need -= len(part)
    return b"".join(parts)


def _blocks(source, size):
    """Yield (block, index, is_last). Empty input yields one empty block."""
    current, index = _read(source, size), 0
    while True:
        following = _read(source, size) if len(current) == size else b""
        yield current, index, not following
        if not following:
            return
        current, index = following, index + 1


def _encrypt_stream(key, source, sink, salt=None):
    # salt is a parameter only so that test vectors can be generated.
    master = _parse_key(key)
    salt = salt or secrets.token_bytes(32)
    aead, check = _derive(master, salt)
    header = MAGIC + salt + check
    sink.write(header)
    for block, index, last in _blocks(source, CHUNK):
        sink.write(aead.encrypt(_nonce(index, last), block, header))


def _decrypt_stream(key, source, sink):
    master = _parse_key(key)
    header = _read(source, HEADER)
    if len(header) < HEADER or header[:8] != MAGIC:
        raise VaultError("This is not a Vault001 file.")
    aead, check = _derive(master, header[8:40])
    if not hmac.compare_digest(check, header[40:]):
        raise VaultError("Wrong key, or the file is damaged.")
    for block, index, last in _blocks(source, CHUNK + TAG):
        try:
            if len(block) < TAG:
                raise InvalidTag
            sink.write(aead.decrypt(_nonce(index, last), block, header))
        except InvalidTag:
            raise VaultError("The file was damaged or altered.") from None


def encrypt(key, data):
    """Encrypt bytes. Returns bytes."""
    out = io.BytesIO()
    _encrypt_stream(key, io.BytesIO(data), out)
    return out.getvalue()


def decrypt(key, data):
    """Decrypt bytes. Raises VaultError if the key is wrong or the data was altered."""
    out = io.BytesIO()
    _decrypt_stream(key, io.BytesIO(data), out)
    return out.getvalue()


def _on_files(run, key, source, target):
    # The output gets its real name only after everything has succeeded.
    if os.path.exists(target):
        raise VaultError("%s already exists." % target)
    temp = "%s.%s.tmp" % (target, secrets.token_hex(6))
    try:
        with open(source, "rb") as src:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            with os.fdopen(os.open(temp, flags, 0o600), "wb") as dst:
                run(key, src, dst)
                dst.flush()
                os.fsync(dst.fileno())
        os.replace(temp, target)
    finally:
        if os.path.exists(temp):
            os.remove(temp)


def encrypt_file(key, source, target):
    """Encrypt a file of any size in constant memory. Never overwrites."""
    _on_files(_encrypt_stream, key, source, target)


def decrypt_file(key, source, target):
    """Decrypt a file. The output appears only if every check passes."""
    _on_files(_decrypt_stream, key, source, target)


def _read_text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def main():
    a = sys.argv[1:]
    try:
        if len(a) == 2 and a[0] == "keygen":
            with os.fdopen(os.open(a[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                f.write(generate_key() + "\n")
            print("Key saved to %s. Back it up: without it, your files cannot be recovered." % a[1])
        elif len(a) in (3, 4) and a[0] == "encrypt":
            encrypt_file(_read_text(a[1]), a[2], a[3] if len(a) == 4 else a[2] + ".vault")
        elif len(a) in (3, 4) and a[0] == "decrypt":
            default = a[2][:-6] if a[2].endswith(".vault") else a[2] + ".decrypted"
            decrypt_file(_read_text(a[1]), a[2], a[3] if len(a) == 4 else default)
        else:
            raise VaultError("Usage: vault001 keygen KEYFILE | encrypt KEYFILE FILE [OUTPUT] | decrypt KEYFILE FILE [OUTPUT]")
    except (VaultError, OSError, UnicodeDecodeError) as e:
        sys.exit("Error: %s" % e)


if __name__ == "__main__":
    main()
