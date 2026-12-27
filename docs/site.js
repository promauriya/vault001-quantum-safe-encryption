import { generateKey, encrypt, decrypt } from './vault001-browser.mjs';
const $ = (id) => document.getElementById(id);

function showYears() {
  const log = Math.log10(Math.PI / 4) + 128 * Math.log10(2) - $('rate').value - $('machines').value / 2 - Math.log10(31557600);
  const power = Math.floor(log);
  $('years').textContent = `About ${(10 ** (log - power)).toFixed(1)} × 10^${power} years`;
}
$('machines').onchange = $('rate').onchange = showYears;
showYears();

function save(data, name) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([data]));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}
$('make').onclick = () => { $('key').value = generateKey(); $('status').textContent = 'New key made. Save it before you encrypt anything.'; };
$('savekey').onclick = () => { if ($('key').value) save($('key').value.trim() + '\n', 'my.key'); };

async function run(work, rename) {
  const file = $('file').files[0];
  if (!file) { $('status').textContent = 'Choose a file first.'; return; }
  if (file.size > 210e6) { $('status').textContent = 'That file is too big for this page. Use the command line.'; return; }
  $('status').textContent = 'Working…';
  try {
    save(await work($('key').value, new Uint8Array(await file.arrayBuffer())), rename(file.name));
    $('status').textContent = 'Done. Check your downloads.';
  } catch (e) { $('status').textContent = e.message; }
}
$('enc').onclick = () => run(encrypt, (n) => n + '.vault');
$('dec').onclick = () => run(decrypt, (n) => (n.endsWith('.vault') ? n.slice(0, -6) : n + '.decrypted'));
