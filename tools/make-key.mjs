// Runs in GitHub Actions: wraps the data key with the owner's SITE_PASSWORD secret.
import { webcrypto as c, randomBytes } from 'node:crypto'; import fs from 'node:fs';
const pw = process.env.SITE_PASSWORD, key = process.env.DATA_KEY;
if (!pw || pw.length < 8) { console.error('SITE_PASSWORD secret missing or shorter than 8 characters'); process.exit(1); }
if (!key) { console.error('DATA_KEY secret missing'); process.exit(1); }
const salt = randomBytes(16), iv = randomBytes(12), iter = 600000;
const base = await c.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
const w = await c.subtle.deriveKey({name:'PBKDF2', salt, iterations: iter, hash:'SHA-256'}, base, {name:'AES-GCM', length:256}, false, ['encrypt']);
const wrapped = new Uint8Array(await c.subtle.encrypt({name:'AES-GCM', iv}, w, Buffer.from(key, 'base64')));
const b = u => Buffer.from(u).toString('base64');
fs.writeFileSync(process.argv[2], JSON.stringify({salt: b(salt), iv: b(iv), iter, wrapped: b(wrapped)}));
console.log('key.json written');
