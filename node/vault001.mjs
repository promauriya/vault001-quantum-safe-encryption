#!/usr/bin/env node
// Vault001 for Node.js 18+. No dependencies. Format: see SPEC.md
import crypto from 'node:crypto';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const MAGIC = Buffer.from('VAULT001');
const INFO = 'vault.mjs v1';
const TAG = 16, CHUNK = 1048576, HEADER = 72;

function fail(message) { throw new Error(message); }

/** Returns a new random key as text. Store it safely: it cannot be recovered. */
export function generateKey() { return 'vault-key-1:' + crypto.randomBytes(32).toString('hex'); }

function parseKey(text) {
  text = String(text).trim();
  if (!/^vault-key-1:[0-9a-f]{64}$/.test(text)) fail('This is not a valid key.');
  return Buffer.from(text.slice(12), 'hex');
}

function derive(master, salt) {
  const out = Buffer.from(crypto.hkdfSync('sha512', master, salt, INFO, 64));
  return [out.subarray(0, 32), out.subarray(32)];
}

function nonce(index, last) {
  if (index > 0xffffffff) fail('The file is too large.');
  const n = Buffer.alloc(12);
  n.writeUInt32BE(index, 7);
  n[11] = last ? 1 : 0;
  return n;
}

// Empty input still produces one (empty) block, marked as the last.
function eachBlock(read, size, fn) {
  let current = read(size);
  for (let i = 0; ; i++) {
    const next = current.length === size ? read(size) : Buffer.alloc(0);
    const last = next.length === 0;
    fn(current, i, last);
    if (last) return;
    current = next;
  }
}

function encryptStream(key, read, write) {
  const master = parseKey(key);
  const salt = crypto.randomBytes(32);
  const [fileKey, check] = derive(master, salt);
  const header = Buffer.concat([MAGIC, salt, check]);
  write(header);
  eachBlock(read, CHUNK, (block, i, last) => {
    const c = crypto.createCipheriv('aes-256-gcm', fileKey, nonce(i, last), { authTagLength: TAG });
    c.setAAD(header);
    write(Buffer.concat([c.update(block), c.final(), c.getAuthTag()]));
  });
}

function decryptStream(key, read, write) {
  const master = parseKey(key);
  const header = read(HEADER);
  if (header.length < HEADER || !header.subarray(0, 8).equals(MAGIC)) fail('This is not a Vault001 file.');
  const [fileKey, check] = derive(master, header.subarray(8, 40));
  if (!crypto.timingSafeEqual(check, header.subarray(40))) fail('Wrong key, or the file is damaged.');
  eachBlock(read, CHUNK + TAG, (block, i, last) => {
    if (block.length < TAG) fail('The file was damaged or altered.');
    const d = crypto.createDecipheriv('aes-256-gcm', fileKey, nonce(i, last), { authTagLength: TAG });
    d.setAAD(header);
    d.setAuthTag(block.subarray(block.length - TAG));
    let plain;
    try { plain = Buffer.concat([d.update(block.subarray(0, block.length - TAG)), d.final()]); }
    catch { fail('The file was damaged or altered.'); }
    write(plain);
  });
}

function inMemory(run, key, data) {
  const input = Buffer.from(data);
  const parts = [];
  let pos = 0;
  run(key, (n) => input.subarray(pos, (pos = Math.min(pos + n, input.length))), (b) => parts.push(b));
  return Buffer.concat(parts);
}

/** Encrypts a Buffer, Uint8Array or string. Returns a Buffer. */
export function encrypt(key, data) { return inMemory(encryptStream, key, data); }
/** Decrypts to a Buffer. Throws if the key is wrong or the data was altered. */
export function decrypt(key, data) { return inMemory(decryptStream, key, data); }

// The output gets its real name only after everything has succeeded.
function onFiles(run, key, input, output) {
  if (fs.existsSync(output)) fail(`${output} already exists.`);
  const temp = `${output}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const inFd = fs.openSync(input, 'r');
  let outFd;
  try {
    outFd = fs.openSync(temp, 'wx', 0o600);
    run(key, (size) => {
      const buf = Buffer.alloc(size);
      let got = 0, n;
      while (got < size && (n = fs.readSync(inFd, buf, got, size - got, null)) > 0) got += n;
      return buf.subarray(0, got);
    }, (buf) => {
      for (let done = 0; done < buf.length;) done += fs.writeSync(outFd, buf, done);
    });
    fs.fsyncSync(outFd);
    fs.closeSync(outFd);
    outFd = undefined;
    fs.renameSync(temp, output);
  } finally {
    fs.closeSync(inFd);
    if (outFd !== undefined) fs.closeSync(outFd);
    fs.rmSync(temp, { force: true });
  }
}

/** Encrypts a file of any size in constant memory. Never overwrites. */
export function encryptFile(key, input, output) { onFiles(encryptStream, key, input, output); }
/** Decrypts a file in constant memory. The output appears only if every check passes. */
export function decryptFile(key, input, output) { onFiles(decryptStream, key, input, output); }

function main([command, keyPath, input, outArg]) {
  if (command === 'keygen' && keyPath) {
    fs.writeFileSync(keyPath, generateKey() + '\n', { flag: 'wx', mode: 0o600 });
    console.log(`Key saved to ${keyPath}. Back it up: without it, your files cannot be recovered.`);
  } else if (command === 'encrypt' && input) {
    encryptFile(fs.readFileSync(keyPath, 'utf8'), input, outArg ?? `${input}.vault`);
  } else if (command === 'decrypt' && input) {
    decryptFile(fs.readFileSync(keyPath, 'utf8'), input,
      outArg ?? (input.endsWith('.vault') ? input.slice(0, -6) : `${input}.decrypted`));
  } else {
    fail('Usage: vault001 keygen KEYFILE | encrypt KEYFILE FILE [OUTPUT] | decrypt KEYFILE FILE [OUTPUT]');
  }
}

if (process.argv[1] && fs.existsSync(process.argv[1]) &&
    fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { main(process.argv.slice(2)); }
  catch (e) { console.error(`Error: ${e.message}`); process.exitCode = 1; }
}
