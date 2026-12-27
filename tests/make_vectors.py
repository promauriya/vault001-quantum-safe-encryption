"""Rebuilds test-vectors/. Deterministic: fixed key and salts, never use them for real data."""
import hashlib, io, json, pathlib, sys
root = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / "python"))
import vault001 as v

out = root / "test-vectors"
key = "vault-key-1:" + bytes(range(32)).hex()
(out / "test.key").write_text(key + "\n")

def seal(plain, n):
    buf = io.BytesIO()
    v._encrypt_stream(key, io.BytesIO(plain), buf, salt=bytes([n]) * 32)
    return buf.getvalue()

pattern = lambda size: bytes(i * 31 % 251 for i in range(size))
valid, invalid = [], []
for n, (name, plain) in enumerate([("empty", b""), ("one-byte", b"\0"), ("hello", b"Hello, quantum world!\n"),
                                   ("exact-chunk", pattern(1048576)), ("two-chunks", pattern(1048577))], 1):
    data = seal(plain, n)
    (out / f"{name}.vault").write_bytes(data)
    okm = v.HKDF(algorithm=v.hashes.SHA512(), length=64, salt=bytes([n]) * 32, info=v.INFO).derive(bytes(range(32)))
    valid.append({"file": f"{name}.vault", "plaintext_size": len(plain), "plaintext_sha256": hashlib.sha256(plain).hexdigest(),
                  "salt_hex": bytes([n]).hex() * 32, "file_key_hex": okm[:32].hex(), "key_check_hex": okm[32:].hex()})
hello = seal(b"Hello, quantum world!\n", 3)
flip = lambda i: hello[:i] + bytes([hello[i] ^ 1]) + hello[i + 1:]
for name, data in [("bad-magic", flip(0)), ("bad-salt", flip(8)), ("bad-key-check", flip(40)), ("bad-data", flip(72)),
                   ("bad-tag", flip(len(hello) - 1)), ("cut-short", hello[:-1]), ("header-only", hello[:72]), ("extra-byte", hello + b"x")]:
    (out / f"invalid-{name}.vault").write_bytes(data)
    invalid.append(f"invalid-{name}.vault")
(out / "vectors.json").write_text(json.dumps({"format": "VAULT001", "key": key, "valid": valid, "invalid": invalid}, indent=2) + "\n")
