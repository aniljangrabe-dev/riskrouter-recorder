#!/usr/bin/env node
/**
 * shamir: split a recorder's salt secret among trustees, and get lost salts back from enough of
 * them (docs/salt-recovery.md).
 *
 * With a salt secret, the recorder derives each record's salt from the secret and the record
 * itself instead of drawing it at random. A firm that loses its journal but still holds a record
 * (in its own database, a file, a printout) and enough shares of the secret rebuilds the salt, the
 * digest, and through the log the receipt. The secret is split with Shamir's scheme over GF(2^8):
 * any `threshold` shares give it back, fewer give nothing about it.
 *
 * Frozen (spec-vectors.json, `salt_recovery`):
 *   salt        the first 16 bytes of HMAC-SHA256(secret, UTF-8("riskrouter-salt|1|" || canonical record)), hex
 *   share       riskrouter-share|1|<secret_id>|<threshold>|<x>|<y, hex>|<check>
 *   secret_id   the first 16 hex of SHA-256(UTF-8("riskrouter-share-secret|1|") || secret)
 *   check       the first 8 hex of SHA-256 of the share's text before "|<check>"
 *   field       GF(2^8) with the polynomial x^8 + x^4 + x^3 + x + 1 (0x11b); y_i = f_byte(x) for each secret byte,
 *               f_byte of degree threshold − 1 with the byte as its constant term; x from 1 to 255
 *
 *   node shamir.mjs split -k 3 -n 5 [--out dir]     the secret from RISKROUTER_SALT_SECRET; one share per line or file
 *   node shamir.mjs combine share-1.txt share-2.txt share-3.txt   prints the secret, after checking its id
 *   node shamir.mjs rebuild record.json --shares share-1.txt,share-2.txt,share-3.txt [--api URL] > bundle.json
 *                                                   with RISKROUTER_API_KEY: the record's receipt, from the log
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { canonicalRecord, recordDigest, BUNDLE_FORMAT } from './recorder.mjs';

export const SHARE_FORMAT = 'riskrouter-share|1';
export const SALT_PREFIX = 'riskrouter-salt|1|';
const SECRET_PREFIX = 'riskrouter-share-secret|1|';
const SECRET_HEX = /^(?:[0-9a-f]{2}){16,64}$/;

/** A record's salt under a salt secret (hex). The same record always gets the same salt. */
export function deriveSalt(secretHex, record) {
  if (!SECRET_HEX.test(secretHex)) throw new Error('the salt secret is 16 to 64 bytes written as lowercase hex');
  return crypto.createHmac('sha256', Buffer.from(secretHex, 'hex')).update(SALT_PREFIX + canonicalRecord(record), 'utf8').digest().subarray(0, 16).toString('hex');
}

/* ----------------------------------------------------------- GF(2^8) */

const EXP = new Uint8Array(510), LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x; LOG[x] = i;
    x ^= (x << 1) ^ ((x & 0x80) ? 0x11b : 0);   // multiply by 3
    x &= 0xff;
  }
  for (let i = 255; i < 510; i++) EXP[i] = EXP[i - 255];
})();
const gmul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
const gdiv = (a, b) => { if (!b) throw new Error('division by zero'); return a ? EXP[LOG[a] + 255 - LOG[b]] : 0; };

export const secretId = (secret) => crypto.createHash('sha256').update(Buffer.concat([Buffer.from(SECRET_PREFIX, 'utf8'), secret])).digest('hex').slice(0, 16);
const checkOf = (text) => crypto.createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 8);

/** Split a secret (bytes) into n shares, any `threshold` of which give it back. random(len) only for test vectors. */
export function split(secret, threshold, n, { random = (len) => crypto.randomBytes(len) } = {}) {
  secret = Buffer.from(secret);
  if (!Number.isInteger(threshold) || !Number.isInteger(n) || threshold < 2 || n < threshold || n > 255) throw new Error('need 2 ≤ threshold ≤ n ≤ 255');
  if (secret.length < 16 || secret.length > 64) throw new Error('the secret is 16 to 64 bytes');
  const coeffs = Array.from({ length: secret.length }, (_, b) => [secret[b], ...random(threshold - 1)]);
  const id = secretId(secret);
  const shares = [];
  for (let x = 1; x <= n; x++) {
    const y = Buffer.alloc(secret.length);
    for (let b = 0; b < secret.length; b++) {
      let acc = 0;
      for (let d = threshold - 1; d >= 0; d--) acc = gmul(acc, x) ^ coeffs[b][d];   // Horner
      y[b] = acc;
    }
    const body = `${SHARE_FORMAT}|${id}|${threshold}|${x}|${y.toString('hex')}`;
    shares.push(`${body}|${checkOf(body)}`);
  }
  return shares;
}

/** Read one share's text; throws on a mistyped or damaged share. */
export function parseShare(text) {
  const t = String(text).trim();
  const m = t.match(/^riskrouter-share\|1\|([0-9a-f]{16})\|(\d{1,3})\|(\d{1,3})\|((?:[0-9a-f]{2}){16,64})\|([0-9a-f]{8})$/);
  if (!m) throw new Error('not a riskrouter-share|1 share');
  if (checkOf(t.slice(0, t.lastIndexOf('|'))) !== m[5]) throw new Error('the share is damaged or mistyped: its check does not match');
  const threshold = Number(m[2]), x = Number(m[3]);
  if (threshold < 2 || x < 1 || x > 255) throw new Error('the share is malformed');
  return { secret_id: m[1], threshold, x, y: Buffer.from(m[4], 'hex') };
}

/** Combine shares (texts) into the secret. Refuses mixed secrets, repeats, too few, and a result whose id does not match. */
export function combine(texts) {
  const shares = texts.map(parseShare);
  if (!shares.length) throw new Error('no share given');
  const { secret_id, threshold } = shares[0];
  if (shares.some((s) => s.secret_id !== secret_id)) throw new Error('the shares belong to different secrets');
  if (shares.some((s) => s.threshold !== threshold || s.y.length !== shares[0].y.length)) throw new Error('the shares disagree on the threshold or the length');
  const xs = new Set(shares.map((s) => s.x));
  if (xs.size !== shares.length) throw new Error('the same share was given twice');
  if (shares.length < threshold) throw new Error(`${threshold} shares are needed, ${shares.length} given`);
  const use = shares.slice(0, threshold);
  const secret = Buffer.alloc(use[0].y.length);
  for (let b = 0; b < secret.length; b++) {
    let acc = 0;
    for (const si of use) {
      let num = 1, den = 1;     // Lagrange basis at 0: prod x_j / (x_j − x_i), subtraction is xor
      for (const sj of use) if (sj !== si) { num = gmul(num, sj.x); den = gmul(den, sj.x ^ si.x); }
      acc ^= gmul(si.y[b], gdiv(num, den));
    }
    secret[b] = acc;
  }
  if (secretId(secret) !== secret_id) throw new Error('the shares do not give back the secret they name: one is from another split, or altered');
  return secret;
}

/** Rebuild a record's receipt: salt from the shares, digest, and the log's proof found by digest. */
export async function rebuild(record, shareTexts, { api = 'https://api.riskrouter.eu', apiKey, fetchImpl = globalThis.fetch } = {}) {
  const secret = combine(shareTexts).toString('hex');
  const salt_hex = deriveSalt(secret, record);
  const record_digest = recordDigest(salt_hex, record);
  if (!apiKey) return { record_digest, salt_hex, bundle: null };
  const r = await fetchImpl(`${api.replace(/\/+$/, '')}/api/v2/evidence/proof?record_digest=${record_digest}`,
    { headers: { Accept: 'application/json', Authorization: `Bearer ${apiKey}` }, signal: AbortSignal.timeout(20000) });
  if (r.status === 404) throw new Error(`the log holds no entry with digest ${record_digest} under this key: the record is not as it was sealed, it was sealed without the salt secret, or with another key`);
  if (r.status !== 200) throw new Error(`the proof answered ${r.status}`);
  return { record_digest, salt_hex, bundle: { format: BUNDLE_FORMAT, record, salt_hex, proof: await r.json() } };
}

/* ----------------------------------------------------------------- cli */

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  const [cmd, ...argv] = process.argv.slice(2);
  const opt = (name) => { const i = argv.indexOf(name); return i === -1 ? undefined : argv[i + 1]; };
  const positional = argv.filter((a, i) => !a.startsWith('-') && !(i > 0 && argv[i - 1].startsWith('-')));
  try {
    if (cmd === 'split') {
      const secret = process.env.RISKROUTER_SALT_SECRET;
      if (!secret || !SECRET_HEX.test(secret)) throw new Error('set RISKROUTER_SALT_SECRET (16 to 64 bytes, lowercase hex)');
      const shares = split(Buffer.from(secret, 'hex'), Number(opt('-k')), Number(opt('-n')));
      const out = opt('--out');
      if (out) {
        fs.mkdirSync(out, { recursive: true, mode: 0o700 });
        shares.forEach((s, i) => fs.writeFileSync(`${out}/share-${i + 1}.txt`, s + '\n', { mode: 0o600, flag: 'wx' }));
        console.error(`Wrote ${shares.length} shares to ${out}. Give one to each trustee, then delete the folder.`);
      } else for (const s of shares) console.log(s);
    } else if (cmd === 'combine') {
      if (!positional.length) throw new Error('usage: node shamir.mjs combine <share file>...');
      console.log(combine(positional.map((f) => fs.readFileSync(f, 'utf8'))).toString('hex'));
    } else if (cmd === 'rebuild') {
      const files = String(opt('--shares') || '').split(',').filter(Boolean);
      if (positional.length !== 1 || !files.length) throw new Error('usage: node shamir.mjs rebuild <record.json> --shares a.txt,b.txt,c.txt [--api URL]');
      const record = JSON.parse(fs.readFileSync(positional[0], 'utf8'));
      const r = await rebuild(record, files.map((f) => fs.readFileSync(f, 'utf8')), { api: opt('--api'), apiKey: process.env.RISKROUTER_API_KEY });
      if (r.bundle) console.log(JSON.stringify(r.bundle, null, 2));
      else console.log(JSON.stringify({ record_digest: r.record_digest, salt_hex: r.salt_hex, note: 'no RISKROUTER_API_KEY: the digest and salt only; set the key to fetch the receipt' }, null, 2));
    } else {
      console.error('usage: node shamir.mjs split -k K -n N [--out dir] | combine <share>... | rebuild <record.json> --shares a,b,c [--api URL]');
      process.exit(2);
    }
  } catch (e) {
    console.error(`FAIL  ${e.message}`);
    process.exit(1);
  }
}
