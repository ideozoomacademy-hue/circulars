// Adds a new batch ("part") of locked documents without needing the old data key.
// Each part gets its own fresh data key, sealed to the owner's public key (keys/owner.json),
// so only the site password can open it. The key is never written to disk.
// Usage: node tools/add-part.mjs <rows.json> <partName>
//   rows.json: [{y,n,d,s,t,c,o, sm (short note shown under the title), file:"/path/to/file", m:"mime", x:"ext", replaces:true (hides an older row with the same subject, number and date)}]
// Writes f/<part>-key.json, f/<part>-list.bin, f/<part>-0001.bin ... and adds <part> to f/parts.json.
import { webcrypto as c, randomBytes } from 'node:crypto'; import fs from 'node:fs';
const [rowsPath, part] = process.argv.slice(2);
if (!rowsPath || !/^p\d+$/.test(part || '')) { console.error('usage: add-part.mjs rows.json pN'); process.exit(1); }
const b = u => Buffer.from(u).toString('base64');
const owner = JSON.parse(fs.readFileSync('keys/owner.json', 'utf8'));
const ownerPub = await c.subtle.importKey('spki', Buffer.from(owner.pub, 'base64'), {name:'ECDH', namedCurve:'P-256'}, false, []);
const raw = randomBytes(32);
const K = await c.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
const eph = await c.subtle.generateKey({name:'ECDH', namedCurve:'P-256'}, true, ['deriveBits']);
const bits = await c.subtle.deriveBits({name:'ECDH', public: ownerPub}, eph.privateKey, 256);
const hk = await c.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
const a = await c.subtle.deriveKey({name:'HKDF', hash:'SHA-256', salt:new Uint8Array(32), info:new TextEncoder().encode('circulars-data-key')}, hk, {name:'AES-GCM', length:256}, false, ['encrypt']);
const siv = randomBytes(12);
const sealed = {eph: b(await c.subtle.exportKey('spki', eph.publicKey)), iv: b(siv), ct: b(await c.subtle.encrypt({name:'AES-GCM', iv: siv}, a, raw))};
raw.fill(0);
async function enc(buf) { const iv = randomBytes(12); return Buffer.concat([iv, Buffer.from(await c.subtle.encrypt({name:'AES-GCM', iv}, K, buf))]); }
const rows = JSON.parse(fs.readFileSync(rowsPath, 'utf8')); const out = []; let n = 0;
for (const r of rows) {
  if (r.a) { out.push({a: 1, k: r.k, sm: r.sm}); continue; } // a note only, added to an older row whose key matches
  const o = {y: r.y || '', n: r.n || '', d: r.d || '', s: r.s || '', t: r.t || '', c: r.c, o: r.o || ''};
  if (r.sm) o.sm = r.sm;
  if (r.replaces) o.r = 1;
  if (r.file) { n++; const id = `${part}-${String(n).padStart(4, '0')}`; fs.writeFileSync(`f/${id}.bin`, await enc(fs.readFileSync(r.file))); o.f = id; o.m = r.m; o.x = r.x; }
  out.push(o);
}
fs.writeFileSync(`f/${part}-list.bin`, await enc(Buffer.from(JSON.stringify(out))));
fs.writeFileSync(`f/${part}-key.json`, JSON.stringify(sealed));
const pj = fs.existsSync('f/parts.json') ? JSON.parse(fs.readFileSync('f/parts.json', 'utf8')) : [];
if (!pj.includes(part)) pj.push(part);
fs.writeFileSync('f/parts.json', JSON.stringify(pj));
console.log(`${part}: ${out.length} rows, ${n} files`);
