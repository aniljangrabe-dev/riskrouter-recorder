#!/usr/bin/env node
/**
 * c2pa-verify: check a C2PA manifest store's signatures, certificates, assertions and binding to the file
 * (docs/c2pa-validation.md).
 *
 * recorders/js/c2pa.mjs seals a file and its manifest store, and says it does not check the manifest. This does, for
 * the checks C2PA's own validation is built from, with no dependencies:
 *
 *   - every manifest's claim signature: a COSE_Sign1 (tag 18) over the claim's CBOR as a detached payload, with
 *     ES256/384/512, PS256/384/512 or EdDSA, by the first certificate of its x5chain (header 33);
 *   - the certificate chain: each certificate issued and signed by the next, the last by a trust anchor the checker
 *     supplies, every one valid at the time asked (default: now);
 *   - every assertion the claim lists: the hash of its JUMBF box's contents equals the hash in the claim;
 *   - the active manifest's hard binding (c2pa.hash.data): SHA-256 over the file with the exclusion ranges left out.
 *
 * Not checked, and said so: revocation (OCSP/CRL), the time-stamp tokens in sigTst, C2PA trust lists (the checker
 * supplies its own anchors), BMFF and box hashes, and whether an assertion is true. One implementation; the reference
 * is the C2PA SDK (c2patool), and the tests hold this one to that SDK's own sample files.
 *
 *   node c2pa-verify.mjs check <file> --trust <anchors.pem> [--sidecar <file.c2pa>] [--at <ISO time>]
 */
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import crypto from 'node:crypto';

const C2PA_UUID = '6332706100110010800000aa00389b71';
const sha = (alg, b) => crypto.createHash(alg).update(b).digest('hex');
const HASH_ALGS = { sha256: 'sha256', sha384: 'sha384', sha512: 'sha512' };

/* ----------------------------------------------------------------- CBOR */

const BREAK = Symbol('break');

/** CBOR as C2PA writes it: definite and indefinite lengths, floats, tags as { tag, value }. Byte strings are Buffers. */
export function cborDecode(bytes) {
  const b = Buffer.from(bytes);
  let o = 0;
  const need = (n) => { if (o + n > b.length) throw new Error('CBOR ends early'); };
  const arg = (info) => {
    if (info < 24) return info;
    if (info === 31) return -1;
    const n = { 24: 1, 25: 2, 26: 4, 27: 8 }[info];
    if (!n) throw new Error('reserved CBOR value');
    need(n);
    let v = 0n;
    for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(b[o + i]);
    o += n;
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('a CBOR number beyond 2^53');
    return Number(v);
  };
  const item = (depth) => {
    if (depth > 64) throw new Error('CBOR nested too deep');
    need(1);
    const ib = b[o++]; const mj = ib >> 5; const info = ib & 31;
    if (mj === 7) {
      if (info === 20) return false; if (info === 21) return true; if (info === 22) return null; if (info === 23) return undefined;
      if (info === 31) return BREAK;
      if (info === 25) { need(2); const h = b.readUInt16BE(o); o += 2; const e = (h >> 10) & 31, m = h & 1023; const s = h >> 15 ? -1 : 1;
        return s * (e === 0 ? m * 2 ** -24 : e === 31 ? (m ? NaN : Infinity) : (m + 1024) * 2 ** (e - 25)); }
      if (info === 26) { need(4); const v = b.readFloatBE(o); o += 4; return v; }
      if (info === 27) { need(8); const v = b.readDoubleBE(o); o += 8; return v; }
      throw new Error(`CBOR simple value ${info}`);
    }
    const n = arg(info);
    if (mj === 0) return n;
    if (mj === 1) return -1 - n;
    if (mj === 2 || mj === 3) {
      if (n === -1) { const parts = []; for (;;) { const p = item(depth + 1); if (p === BREAK) break; parts.push(p); } return mj === 2 ? Buffer.concat(parts) : parts.join(''); }
      need(n); const v = b.subarray(o, o + n); o += n; return mj === 2 ? Buffer.from(v) : v.toString('utf8');
    }
    if (mj === 4) { const a = []; if (n === -1) for (;;) { const x = item(depth + 1); if (x === BREAK) break; a.push(x); } else for (let i = 0; i < n; i++) a.push(item(depth + 1)); return a; }
    if (mj === 5) { const m = new Map(); if (n === -1) for (;;) { const k = item(depth + 1); if (k === BREAK) break; m.set(k, item(depth + 1)); } else for (let i = 0; i < n; i++) { const k = item(depth + 1); m.set(k, item(depth + 1)); } return m; }
    if (mj === 6) return { tag: n, value: item(depth + 1) };
    throw new Error('unknown CBOR major type');
  };
  const v = item(0);
  if (v === BREAK) throw new Error('a CBOR break where an item belongs');
  return v;
}

function cborHead(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
  if (n < 0x10000) { const h = Buffer.alloc(3); h[0] = (major << 5) | 25; h.writeUInt16BE(n, 1); return h; }
  const h = Buffer.alloc(5); h[0] = (major << 5) | 26; h.writeUInt32BE(n, 1); return h;
}
const cborBytes = (b) => Buffer.concat([cborHead(2, b.length), b]);

/** RFC 9052 §4.4 Sig_structure for COSE_Sign1 with an empty external AAD. */
export const sigStructure = (protectedBytes, payload) => Buffer.concat([Buffer.from([0x84]), cborHead(3, 10), Buffer.from('Signature1'),
  cborBytes(Buffer.from(protectedBytes)), cborBytes(Buffer.alloc(0)), cborBytes(Buffer.from(payload))]);

/* ----------------------------------------------------------------- JUMBF */

function boxes(b) {
  const out = [];
  for (let o = 0; o + 8 <= b.length;) {
    let len = b.readUInt32BE(o); let h = 8;
    if (len === 1) { len = Number(b.readBigUInt64BE(o + 8)); h = 16; }
    if (len === 0) len = b.length - o;
    if (len < h || o + len > b.length) throw new Error('a JUMBF box runs past its parent');
    out.push({ type: b.toString('latin1', o + 4, o + 8), body: b.subarray(o + h, o + len) });
    o += len;
  }
  return out;
}

/** A superbox: its description (uuid, label) and its content boxes. */
function superbox(body) {
  const [d, ...content] = boxes(body);
  if (!d || d.type !== 'jumd') throw new Error('a JUMBF superbox without its description box');
  const toggles = d.body[16];
  const label = toggles & 2 ? d.body.toString('utf8', 17, d.body.indexOf(0, 17)) : '';
  return { uuid: d.body.subarray(0, 16).toString('hex'), label, content };
}

/** The manifests of a store, in order (the last is the active one). */
export function parseStore(store) {
  const [top] = boxes(Buffer.from(store));
  if (!top || top.type !== 'jumb') throw new Error('not a JUMBF superbox');
  const s = superbox(top.body);
  if (s.uuid !== C2PA_UUID || s.label !== 'c2pa') throw new Error('not a C2PA manifest store');
  return s.content.filter((c) => c.type === 'jumb').map((c) => {
    const m = superbox(c.body);
    const parts = new Map(m.content.filter((x) => x.type === 'jumb').map((x) => { const sb = superbox(x.body); return [sb.label, { ...sb, body: x.body }]; }));
    const claimBox = parts.get('c2pa.claim.v2') || parts.get('c2pa.claim');
    const sigBox = parts.get('c2pa.signature');
    if (!claimBox || !sigBox) throw new Error(`manifest ${m.label} has no claim or no claim signature`);
    const assertions = new Map();
    for (const x of (parts.get('c2pa.assertions')?.content || []).filter((y) => y.type === 'jumb')) {
      const a = superbox(x.body);
      assertions.set(a.label, { body: x.body, content: a.content });
    }
    const claimBytes = claimBox.content.find((x) => x.type === 'cbor')?.body;
    const signatureBytes = sigBox.content.find((x) => x.type === 'cbor')?.body;
    if (!claimBytes || !signatureBytes) throw new Error(`manifest ${m.label}: the claim or its signature is not CBOR`);
    return { label: m.label, claimVersion: claimBox.label === 'c2pa.claim.v2' ? 2 : 1, claimBytes, claim: cborDecode(claimBytes), signatureBytes, assertions };
  });
}

/* ------------------------------------------------------------ signatures */

const COSE_ALGS = {
  [-7]: { name: 'ES256', hash: 'sha256', kind: 'ec' }, [-35]: { name: 'ES384', hash: 'sha384', kind: 'ec' }, [-36]: { name: 'ES512', hash: 'sha512', kind: 'ec' },
  [-37]: { name: 'PS256', hash: 'sha256', kind: 'pss', salt: 32 }, [-38]: { name: 'PS384', hash: 'sha384', kind: 'pss', salt: 48 },
  [-39]: { name: 'PS512', hash: 'sha512', kind: 'pss', salt: 64 }, [-8]: { name: 'EdDSA', hash: null, kind: 'ed' }
};

function verifyWith(alg, key, data, sig) {
  try {
    if (alg.kind === 'ed') return crypto.verify(null, data, key, sig);
    if (alg.kind === 'ec') return crypto.verify(alg.hash, data, { key, dsaEncoding: 'ieee-p1363' }, sig);
    return crypto.verify(alg.hash, data, { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: alg.salt }, sig);
  } catch { return false; }
}

const cn = (c) => (c.subject.split('\n').find((l) => l.startsWith('CN=')) || c.subject).replace(/^CN=/, '');
const org = (c) => (c.subject.split('\n').find((l) => l.startsWith('O=')) || '').replace(/^O=/, '');

/** Read trust anchors: PEM text (one or many), DER buffers or X509Certificates. */
export function readAnchors(input) {
  const list = Array.isArray(input) ? input : [input];
  const out = [];
  for (const x of list) {
    if (!x) continue;
    if (x instanceof crypto.X509Certificate) out.push(x);
    else if (Buffer.isBuffer(x) && x[0] === 0x30) out.push(new crypto.X509Certificate(x));
    else for (const pem of String(x).match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || []) out.push(new crypto.X509Certificate(pem));
  }
  return out;
}

/** The claim signature and its chain. Lines; and the signer when it verifies. */
function checkSignature(m, anchors, at) {
  let cose;
  try { cose = cborDecode(m.signatureBytes); } catch (e) { return [{ failed: `${m.label}: the claim signature is not CBOR (${e.message})` }]; }
  if (cose?.tag !== 18 || !Array.isArray(cose.value) || cose.value.length !== 4) return [{ failed: `${m.label}: the claim signature is not a COSE_Sign1` }];
  const [prot, unprot, payload, sig] = cose.value;
  const ph = Buffer.isBuffer(prot) && prot.length ? cborDecode(prot) : new Map();
  const alg = COSE_ALGS[ph.get(1)];
  if (!alg) return [{ failed: `${m.label}: signature algorithm ${ph.get(1)} is not one C2PA allows` }];
  const x5 = ph.get(33) ?? (unprot instanceof Map ? unprot.get(33) : undefined);
  const ders = Array.isArray(x5) ? x5 : x5 ? [x5] : [];
  if (!ders.length) return [{ failed: `${m.label}: the signature carries no certificate (x5chain)` }];
  let certs;
  try { certs = ders.map((d) => new crypto.X509Certificate(d)); } catch { return [{ failed: `${m.label}: a certificate in the x5chain does not parse` }]; }
  if (payload !== null && payload !== undefined && !(Buffer.isBuffer(payload) && payload.equals(m.claimBytes))) return [{ failed: `${m.label}: the signature carries a payload that is not the claim` }];
  if (!verifyWith(alg, certs[0].publicKey, sigStructure(prot, m.claimBytes), sig)) return [{ failed: `${m.label}: the claim signature (${alg.name}) does not verify: the claim was changed, or signed by another key` }];
  const lines = [{ ok: `${m.label}: claim signed (${alg.name}) by ${cn(certs[0])}${org(certs[0]) ? `, ${org(certs[0])}` : ''}` }];
  for (const [i, c] of certs.entries()) {
    const issuer = certs[i + 1];
    if (issuer && !(c.checkIssued(issuer) && c.verify(issuer.publicKey))) return [...lines, { failed: `${m.label}: certificate ${i} (${cn(c)}) is not signed by the next in the chain` }];
    if (at < Date.parse(c.validFrom) || at > Date.parse(c.validTo)) return [...lines, { failed: `${m.label}: certificate ${cn(c)} is not valid at ${new Date(at).toISOString()} (${c.validFrom} to ${c.validTo})` }];
  }
  const last = certs.at(-1);
  const anchor = anchors.find((a) => a.fingerprint256 === last.fingerprint256) || anchors.find((a) => last.checkIssued(a) && last.verify(a.publicKey));
  if (!anchors.length) lines.push({ skipped: `${m.label}: the chain to a trust anchor: no anchors supplied (--trust)` });
  else if (!anchor) lines.push({ failed: `${m.label}: the chain (${certs.map(cn).join(' <- ')}) ends at no trust anchor supplied` });
  else if (at < Date.parse(anchor.validFrom) || at > Date.parse(anchor.validTo)) lines.push({ failed: `${m.label}: the trust anchor ${cn(anchor)} is not valid at ${new Date(at).toISOString()}` });
  else lines.push({ ok: `${m.label}: chain ${certs.map(cn).join(' <- ')} <- ${cn(anchor)} (trust anchor), valid at ${new Date(at).toISOString()}` });
  return lines;
}

/** Each assertion the claim lists, against the hash in the claim. */
function checkAssertions(m) {
  const claimAlg = HASH_ALGS[m.claim.get('alg') || 'sha256'];
  const listed = [...(m.claim.get('assertions') || []), ...(m.claim.get('created_assertions') || []), ...(m.claim.get('gathered_assertions') || [])];
  if (!listed.length) return [{ failed: `${m.label}: the claim lists no assertions` }];
  for (const a of listed) {
    const url = a.get('url');
    const label = String(url).split('/').pop();
    const box = String(url).includes('c2pa.assertions/') ? m.assertions.get(label) : null;
    if (!box) return [{ failed: `${m.label}: the claim lists ${url}, which this manifest does not hold` }];
    const alg = HASH_ALGS[a.get('alg') || ''] || claimAlg;
    if (!alg) return [{ failed: `${m.label}: ${label} uses a hash algorithm C2PA does not allow` }];
    if (sha(alg, box.body) !== Buffer.from(a.get('hash')).toString('hex')) return [{ failed: `${m.label}: the assertion ${label} was changed after signing` }];
  }
  return [{ ok: `${m.label}: ${listed.length} assertion${listed.length === 1 ? '' : 's'}, each as signed` }];
}

/** The active manifest's c2pa.hash.data against the file. */
function checkHardBinding(m, asset) {
  const hd = [...m.assertions].find(([l]) => l === 'c2pa.hash.data' || l.startsWith('c2pa.hash.data__'));
  if (!hd) {
    const other = [...m.assertions.keys()].find((l) => l.startsWith('c2pa.hash.'));
    return [other ? { skipped: `${m.label}: the binding to the file is ${other}, which this tool does not check` } : { failed: `${m.label}: no hard binding to the file (c2pa.hash.data)` }];
  }
  const cb = hd[1].content.find((x) => x.type === 'cbor');
  const d = cborDecode(cb.body);
  const alg = HASH_ALGS[d.get('alg') || m.claim.get('alg') || 'sha256'];
  const h = crypto.createHash(alg);
  let pos = 0;
  const ranges = (d.get('exclusions') || []).map((e) => [e.get('start'), e.get('length')]).sort((x, y) => x[0] - y[0]);
  for (const [start, length] of ranges) {
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(length) || start < pos || start + length > asset.length) return [{ failed: `${m.label}: the exclusion ranges of c2pa.hash.data do not fit the file` }];
    h.update(asset.subarray(pos, start));
    pos = start + length;
  }
  h.update(asset.subarray(pos));
  return h.digest('hex') === Buffer.from(d.get('hash')).toString('hex')
    ? [{ ok: `${m.label}: the file's bytes are the ones signed (c2pa.hash.data, ${ranges.length} exclusion${ranges.length === 1 ? '' : 's'})` }]
    : [{ failed: `${m.label}: the file's bytes are not the ones signed: changed after signing (c2pa.hash.data)` }];
}

/**
 * Validate the C2PA manifest store of a file (or its sidecar). asset: the file's bytes. trust: anchors (readAnchors).
 * at: the time to check certificates at (ms). Returns [{ ok } | { failed } | { skipped }].
 */
export async function validateC2pa({ asset, sidecar = null, trust = [], at = Date.now() }) {
  const { extractManifestStore } = await import('./c2pa.mjs');
  const found = extractManifestStore(sidecar ?? asset);
  if (!found) return [{ failed: 'no C2PA manifest store in the file (JPEG APP11, PNG caBX) or the sidecar' }];
  let manifests;
  try { manifests = parseStore(found.store); } catch (e) { return [{ failed: `the manifest store does not parse: ${e.message}` }]; }
  if (!manifests.length) return [{ failed: 'the manifest store holds no manifest' }];
  const anchors = readAnchors(trust);
  const lines = [];
  for (const m of manifests) {
    lines.push(...checkSignature(m, anchors, at));
    lines.push(...checkAssertions(m));
  }
  lines.push(...checkHardBinding(manifests.at(-1), Buffer.from(asset)));
  lines.push({ skipped: 'revocation (OCSP, CRL) and the time-stamp tokens (sigTst): not checked; certificates are checked at the time given' });
  lines.push({ skipped: 'whether what the assertions say is true: a valid manifest shows who signed it, not that it is accurate' });
  return lines;
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) (async () => {
  const [cmd, ...rest] = process.argv.slice(2);
  const opt = (n) => { const i = rest.indexOf(n); return i >= 0 ? rest[i + 1] : null; };
  const file = rest.find((a, i) => !a.startsWith('--') && (i === 0 || !rest[i - 1].startsWith('--')));
  if (cmd !== 'check' || !file) { console.error('usage: node c2pa-verify.mjs check <file> --trust <anchors.pem> [--sidecar <file.c2pa>] [--at <ISO time>]'); process.exit(2); }
  try {
    const lines = await validateC2pa({ asset: fs.readFileSync(file), sidecar: opt('--sidecar') ? fs.readFileSync(opt('--sidecar')) : null,
      trust: opt('--trust') ? fs.readFileSync(opt('--trust'), 'utf8') : [], at: opt('--at') ? Date.parse(opt('--at')) : Date.now() });
    for (const l of lines) console.log(l.ok ? `OK    ${l.ok}` : l.failed ? `FAIL  ${l.failed}` : `SKIP  ${l.skipped}`);
    process.exit(lines.some((l) => l.failed) ? 1 : 0);
  } catch (e) { console.error(`FAIL  ${e.message}`); process.exit(1); }
})();
