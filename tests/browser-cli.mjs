// Test helper: gives the Web Crypto version the same command line as the others.
import fs from 'node:fs';
import * as v from '../browser/vault001-browser.mjs';
const [command, keyPath, input, output] = process.argv.slice(2);
try {
  if (command === 'keygen') fs.writeFileSync(keyPath, v.generateKey() + '\n', { flag: 'wx' });
  else fs.writeFileSync(output, await v[command](fs.readFileSync(keyPath, 'utf8'), new Uint8Array(fs.readFileSync(input))), { flag: 'wx' });
} catch (e) { console.error(`Error: ${e.message}`); process.exitCode = 1; }
