// Vault001 for browsers, Deno, Bun, Cloudflare Workers and Node 20+ (Web Crypto).
// No dependencies. Works in memory. Browsers require HTTPS or localhost. Format: see SPEC.md
const MAGIC = new TextEncoder().encode('VAULT001');
const INFO = new TextEncoder().encode('vault.mjs v1');
const TAG = 16, CHUNK = 1048576, HEADER = 72;
const subtle = globalThis.crypto.subtle;

/** Returns a new random key as text. Store it safely: it cannot be recovered. */
export function generateKey() {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  return 'vault-key-1:' + Array.from(raw, (b) => b.toString(16).padStart(2, '0')).join('');
}

function parseKey(text) {
  text = String(text).trim();
  if (!/^vault-key-1:[0-9a-f]{64}$/.test(text)) throw new Error('This is not a valid key.');
  return Uint8Array.from(text.slice(12).match(/../g), (h) => parseInt(h, 16));
}

async function derive(master, salt, usage) {
  const base = await subtle.importKey('raw', master, 'HKDF', false, ['deriveBits']);
  const out = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-512', salt, info: INFO }, base, 512));
  const fileKey = await subtle.importKey('raw', out.slice(0, 32), 'AES-GCM', false, [usage]);
  return [fileKey, out.slice(32)];
}

function params(index, last, header) {
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setUint32(7, index);
  iv[11] = last ? 1 : 0;
  return { name: 'AES-GCM', iv, additionalData: header, tagLength: 128 };
}

function join(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let pos = 0;
  for (const p of parts) { out.set(p, pos); pos += p.length; }
  return out;
}

/** Encrypts a Uint8Array. Resolves to a Uint8Array. */
export async function encrypt(key, data) {
  const master = parseKey(key);
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const [fileKey, check] = await derive(master, salt, 'encrypt');
  const header = join([MAGIC, salt, check]);
  const parts = [header];
  const count = Math.max(1, Math.ceil(data.length / CHUNK));
  for (let i = 0; i < count; i++) {
    const block = data.subarray(i * CHUNK, (i + 1) * CHUNK);
    parts.push(new Uint8Array(await subtle.encrypt(params(i, i === count - 1, header), fileKey, block)));
  }
  return join(parts);
}

/** Decrypts to a Uint8Array. Rejects if the key is wrong or the data was altered. */
export async function decrypt(key, data) {
  const master = parseKey(key);
  if (data.length < HEADER || MAGIC.some((b, i) => data[i] !== b)) throw new Error('This is not a Vault001 file.');
  const header = data.slice(0, HEADER);
  const [fileKey, check] = await derive(master, header.slice(8, 40), 'decrypt');
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= check[i] ^ header[40 + i];
  if (diff) throw new Error('Wrong key, or the file is damaged.');
  const body = data.subarray(HEADER);
  const count = Math.max(1, Math.ceil(body.length / (CHUNK + TAG)));
  const parts = [];
  for (let i = 0; i < count; i++) {
    const block = body.subarray(i * (CHUNK + TAG), (i + 1) * (CHUNK + TAG));
    try { parts.push(new Uint8Array(await subtle.decrypt(params(i, i === count - 1, header), fileKey, block))); }
    catch { throw new Error('The file was damaged or altered.'); }
  }
  return join(parts);
}
