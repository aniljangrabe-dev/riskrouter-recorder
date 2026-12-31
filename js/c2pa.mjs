#!/usr/bin/env node
/**
 * c2pa: seal generated content with its C2PA manifest (pack ai-act, kind ai.content-credential).
 *
 * A C2PA manifest store says who made a file and how, signed by its maker. It travels inside the file and can be
 * stripped, replaced or re-signed later. Sealing the file's digest and the manifest store's digest fixes, in a log
 * nobody can edit, that this file with this manifest existed then, so a later version cannot be passed off as the
 * original, and a manifest added afterwards is visibly later.
 *
 * The manifest store is found without dependencies: in a JPEG, the APP11 segments of JPEG XT box instance carrying
 * a JUMBF superbox labelled "c2pa" (continuation segments repeat the box header, which is dropped); in a PNG, the
 * caBX chunk; or a sidecar .c2pa file, which is the store itself.
 *
 * It fixes when the file and the manifest existed, not that the manifest is true. The manifest's signature, certificate
 * chain, assertions and binding to the file are checked by c2pa-verify.mjs, beside this file.
 *
 *   node c2pa.mjs inspect image.jpg
 *   RISKROUTER_API_KEY=... node c2pa.mjs seal image.jpg --system-ref image-studio [--sidecar image.c2pa]
 *   node c2pa.mjs check record.json image.jpg
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import crypto from 'node:crypto';

export const KIND = 'ai.content-credential';
const C2PA_UUID = '6332706100110010800000aa00389b71';   // the JUMBF type of a C2PA manifest store
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

/** The labels of a JUMBF superbox's children, and its own, if it is a C2PA manifest store. */
function readStore(store) {
  if (store.length < 8 + 8 + 17 || store.readUInt32BE(0) !== store.length || store.toString('latin1', 4, 8) !== 'jumb') return null;
  const d = 8;
  const dl = store.readUInt32BE(d);
  if (store.toString('latin1', d + 4, d + 8) !== 'jumd' || store.subarray(d + 8, d + 24).toString('hex') !== C2PA_UUID) return null;
  const end = store.indexOf(0, d + 25);
  const label = store.toString('utf8', d + 25, end);
  if (label !== 'c2pa') return null;
  const manifests = [];
  for (let o = d + dl; o + 8 <= store.length;) {
    const len = store.readUInt32BE(o);
    if (len < 8 || o + len > store.length) return null;
    if (store.toString('latin1', o + 4, o + 8) === 'jumb' && store.toString('latin1', o + 12, o + 16) === 'jumd') {
      const lEnd = store.indexOf(0, o + 8 + 25);
      manifests.push(store.toString('utf8', o + 8 + 25, lEnd));
    }
    o += len;
  }
  return { label, manifests };
}

/** Find the C2PA manifest store in a file's bytes: { container, store (Buffer), manifests } or null. */
export function extractManifestStore(bytes) {
  const b = Buffer.from(bytes);
  if (b[0] === 0xff && b[1] === 0xd8) {
    const parts = new Map();   // box instance -> [ [seq, payload] ]
    for (let i = 2; i + 4 <= b.length && b[i] === 0xff;) {
      const m = b[i + 1];
      if (m === 0xda || m === 0xd9) break;            // start of scan: no more metadata
      if (m >= 0xd0 && m <= 0xd7) { i += 2; continue; }
      const len = b.readUInt16BE(i + 2);
      if (m === 0xeb && len >= 2 + 8 + 8 && b[i + 4] === 0x4a && b[i + 5] === 0x50) {   // "JP": a JPEG XT box segment
        const en = b.readUInt16BE(i + 6), seq = b.readUInt32BE(i + 8);
        const payload = b.subarray(i + 12, i + 2 + len);
        if (!parts.has(en)) parts.set(en, []);
        parts.get(en).push([seq, payload]);
      }
      i += 2 + len;
    }
    for (const segs of parts.values()) {
      segs.sort((x, y) => x[0] - y[0]);
      if (segs.some(([s], k) => s !== k + 1)) continue;   // a missing or repeated part: not a whole box
      const store = Buffer.concat(segs.map(([, p], k) => (k === 0 ? p : p.subarray(8))));
      const info = readStore(store);
      if (info) return { container: 'jpeg', store, manifests: info.manifests };
    }
    return null;
  }
  if (b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    for (let i = 8; i + 12 <= b.length;) {
      const len = b.readUInt32BE(i), type = b.toString('latin1', i + 4, i + 8);
      if (type === 'caBX') {
        const store = b.subarray(i + 8, i + 8 + len);
        const info = readStore(store);
        return info ? { container: 'png', store, manifests: info.manifests } : null;
      }
      if (type === 'IEND') break;
      i += 12 + len;
    }
    return null;
  }
  const info = readStore(b);
  return info ? { container: 'sidecar', store: b, manifests: info.manifests } : null;
}

/** An ai.content-credential record for a file and its manifest (embedded, or in a sidecar). */
export function credentialRecord({ bytes, sidecar = null, systemRef, recordId, generatedAt = new Date() }) {
  if (!systemRef) throw new Error('systemRef is required');
  const found = extractManifestStore(sidecar ?? bytes);
  if (!found) throw new Error(sidecar ? 'the sidecar is not a C2PA manifest store' : 'no C2PA manifest store in this file (JPEG APP11 or PNG caBX); pass the sidecar if it travels apart');
  return {
    record: {
      pack: 'ai-act', pack_version: 1, kind: KIND, record_id: recordId || `cred-${sha256(Buffer.from(bytes)).slice(0, 16)}`,
      system_ref: systemRef, content_digest: sha256(Buffer.from(bytes)), marking: 'c2pa-manifest',
      marking_digest: sha256(found.store), generated_at: new Date(generatedAt).toISOString().replace(/\.\d{3}Z$/, 'Z')
    },
    manifests: found.manifests, container: found.container
  };
}

/** Check a record against a file someone shows. Lines of { ok | failed | skipped }. */
export function checkCredential(record, { bytes, sidecar = null }) {
  const lines = [];
  if (record?.kind !== KIND) return [{ failed: `not an ${KIND} record` }];
  lines.push(sha256(Buffer.from(bytes)) === record.content_digest ? { ok: 'the file is the one sealed, byte for byte' } : { failed: 'the file is not the one sealed' });
  const found = extractManifestStore(sidecar ?? bytes);
  if (!found) lines.push({ failed: 'the file shown carries no C2PA manifest store (it may have been stripped)' });
  else lines.push(sha256(found.store) === record.marking_digest
    ? { ok: `its C2PA manifest store (${found.manifests.length} manifest${found.manifests.length === 1 ? '' : 's'}) is the one sealed` }
    : { failed: 'its C2PA manifest store is not the one sealed: replaced or re-signed since' });
  lines.push({ skipped: 'the manifest\'s signature, certificates and assertions: check them with c2pa-verify.mjs, beside this file, or c2patool' });
  return lines;
}

/* ----------------------------------------------------------------- cli */

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  const [cmd, ...argv] = process.argv.slice(2);
  const opt = (n) => { const i = argv.indexOf(n); return i === -1 ? undefined : argv[i + 1]; };
  const files = argv.filter((a, i) => !a.startsWith('--') && !(i > 0 && argv[i - 1].startsWith('--')));
  const show = (l) => l.ok ? `OK    ${l.ok}` : l.failed ? `FAIL  ${l.failed}` : `SKIP  ${l.skipped}`;
  try {
    if (cmd === 'inspect' && files.length === 1) {
      const f = extractManifestStore(fs.readFileSync(files[0]));
      if (!f) { console.log('no C2PA manifest store found'); process.exit(1); }
      console.log(JSON.stringify({ container: f.container, store_bytes: f.store.length, marking_digest: sha256(f.store), manifests: f.manifests }, null, 2));
    } else if (cmd === 'seal' && files.length === 1) {
      const { createRecorder } = await import('./recorder.mjs');
      const { record, manifests } = credentialRecord({ bytes: fs.readFileSync(files[0]), sidecar: opt('--sidecar') ? fs.readFileSync(opt('--sidecar')) : null, systemRef: opt('--system-ref') });
      const recorder = createRecorder({ journal: opt('--journal') || 'evidence-journal.jsonl' });
      const kept = recorder.record(record, { kind: KIND });
      const sent = await recorder.flush();
      await recorder.close();
      console.log(JSON.stringify({ record_digest: kept.record_digest, manifests, sent }, null, 2));
    } else if (cmd === 'check' && files.length === 2) {
      const lines = checkCredential(JSON.parse(fs.readFileSync(files[0], 'utf8')).record ?? JSON.parse(fs.readFileSync(files[0], 'utf8')),
        { bytes: fs.readFileSync(files[1]), sidecar: opt('--sidecar') ? fs.readFileSync(opt('--sidecar')) : null });
      for (const l of lines) console.log(show(l));
      process.exit(lines.some((l) => l.failed) ? 1 : 0);
    } else {
      console.error('usage: node c2pa.mjs inspect <file> | seal <file> --system-ref REF [--sidecar f.c2pa] | check <record.json|bundle.json> <file> [--sidecar f]');
      process.exit(2);
    }
  } catch (e) {
    console.error(`FAIL  ${e.message}`);
    process.exit(1);
  }
}
