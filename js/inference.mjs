#!/usr/bin/env node
/**
 * inference: commit to a model call now, prove it later (docs/verifiable-inference.md).
 *
 * At each call worth accounting for, take three hashes (the model's weights,
 * the exact input, the exact output) and seal an `ai.inference` record (pack
 * ai-act) through the recorder. Taking the hashes costs microseconds, so it
 * runs inside a real-time agent. The weights, the prompt and the answer never
 * leave you; only the record's salted digest is sent.
 *
 * The proof can follow, in any of three ways, each checked by `check` below:
 *   re-execution   someone you let hold the weights runs the same input with
 *                  the same decoding and gets the same output digest;
 *   attestation    a confidential-computing GPU or CPU attestation requested
 *                  with this call's nonce (riskrouter-inference-nonce|1), so it
 *                  is tied to this model and input and cannot be reused;
 *   a proof        the digest of a zero-knowledge (or other) proof produced by
 *                  a proof system of your choice, checked by that system.
 *
 *   node inference.mjs model <weight files...>                  the model digest
 *   node inference.mjs nonce <model_digest> <input file>         the attestation nonce
 *   node inference.mjs check <bundle.json> --input f --output f [--model-digest hex]
 *                            [--attestation token-file [--jwks vendor-keys.json]] [--proof proof-file]
 *
 * What it does not do: it does not make a model's answer right. It checks an
 * attestation's signature only against a key set you took from the vendor
 * (--jwks); whether the hardware itself is honest rests on the vendor's keys. The log shows when the commitment was made and that it was
 * never changed.
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const KIND = 'ai.inference';
const PACK = 'ai-act';
const PACK_VERSION = 1;
export const MODEL_FORMAT = 'riskrouter-inference-model|1';
export const NONCE_FORMAT = 'riskrouter-inference-nonce|1';
export const ATTESTATION_KINDS = ['none', 'nvidia-cc-gpu', 'amd-sev-snp', 'intel-tdx', 'other'];
const DIGEST = /^[0-9a-f]{64}$/;

const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');
const bytes = (v) => (typeof v === 'string' ? Buffer.from(v, 'utf8') : Buffer.from(v));

function fileDigest(file) {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.allocUnsafe(1 << 20);
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) h.update(buf.subarray(0, n));
  } finally { fs.closeSync(fd); }
  return h.digest('hex');
}

/**
 * The model digest (frozen): SHA-256 of UTF-8 of
 *   "riskrouter-inference-model|1\n" followed, for each weight file sorted by the
 *   UTF-8 bytes of its name, by "<sha256 of the file> <name>\n"
 * where the name is the file's path relative to `root` with "/" separators.
 * Computed once per model version; the order the files are given in does not matter.
 */
export function modelDigest(files, root = null) {
  if (!files.length) throw new Error('name at least one weight file');
  const base = root || path.dirname(path.resolve(files[0]));
  const lines = files.map((f) => {
    const name = path.relative(base, path.resolve(f)).split(path.sep).join('/');
    if (!name || name.startsWith('..')) throw new Error(`${f} is not under ${base}`);
    if (/[\n\r]/.test(name)) throw new Error('a file name may not hold a line break');
    return [name, `${fileDigest(f)} ${name}\n`];
  }).sort((a, b) => Buffer.compare(Buffer.from(a[0], 'utf8'), Buffer.from(b[0], 'utf8')));
  return sha256(Buffer.from(`${MODEL_FORMAT}\n` + lines.map((l) => l[1]).join(''), 'utf8'));
}

/** The nonce to request an attestation with (frozen): SHA-256(UTF-8("riskrouter-inference-nonce|1|" + model_digest + "|" + input_digest)). */
export function inferenceNonce(modelDigestHex, inputDigestHex) {
  if (!DIGEST.test(modelDigestHex) || !DIGEST.test(inputDigestHex)) throw new Error('the model and input digests are 64 lowercase hex characters');
  return sha256(Buffer.from(`${NONCE_FORMAT}|${modelDigestHex}|${inputDigestHex}`, 'utf8'));
}

/**
 * The ai.inference record for one call. Only hashes are taken here, so this is the
 * part that runs on the agent's path; the journal write and the send follow in the recorder.
 */
export function inferenceRecord({ recordId, systemRef, modelDigest: model, input, output, decoding,
  attestation = null, proof = null, answeredAt = new Date() }) {
  if (!DIGEST.test(model || '')) throw new Error('modelDigest is the 64-hex digest from modelDigest()');
  if (!systemRef || !decoding) throw new Error('systemRef and decoding are required');
  const inputDigest = sha256(bytes(input));
  const record = {
    pack: PACK, pack_version: PACK_VERSION, kind: KIND,
    record_id: recordId || `inf-${crypto.randomUUID()}`,
    system_ref: systemRef, model_digest: model, input_digest: inputDigest, output_digest: sha256(bytes(output)),
    decoding: String(decoding).slice(0, 200),
    attestation_kind: attestation ? attestation.kind : 'none',
    answered_at: new Date(answeredAt).toISOString().replace(/\.\d{3}Z$/, 'Z')
  };
  if (attestation) {
    if (!ATTESTATION_KINDS.includes(attestation.kind) || attestation.kind === 'none') throw new Error(`attestation.kind is one of ${ATTESTATION_KINDS.slice(1).join(', ')}`);
    if (attestation.token == null) throw new Error('attestation.token is the report or token exactly as the verifier returned it');
    record.attestation_nonce = inferenceNonce(model, inputDigest);
    record.attestation_digest = sha256(bytes(attestation.token));
  }
  if (proof) {
    if (!proof.system || proof.bytes == null) throw new Error('proof needs system and bytes');
    record.proof_system = String(proof.system).slice(0, 80);
    record.proof_digest = sha256(bytes(proof.bytes));
  }
  return record;
}

/** Commit a call through a recorder (createRecorder): returns the record and how long the hashing took, in microseconds. */
export function commitInference(recorder, call) {
  const t0 = process.hrtime.bigint();
  const record = inferenceRecord(call);
  const micros = Number(process.hrtime.bigint() - t0) / 1000;
  const kept = recorder.record(record, { kind: KIND });
  return { record, micros, kept };
}

/** The nonce an EAT (RFC 9711) token in JWT form carries, or null when the token is not one. Its signature is not checked here. */
export function eatNonce(token) {
  const parts = overallJwt(token).split('.');
  if (parts.length !== 3) return null;
  try {
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    const n = claims.eat_nonce;
    return Array.isArray(n) ? n.map(String) : n == null ? null : [String(n)];
  } catch { return null; }
}

/**
 * The token to read claims from. A JWT is itself; NVIDIA's attestation service (NRAS) answers with a JSON array,
 * [["JWT", <overall token>], { <GPU id>: <per-GPU token>, ... }], whose first entry is the overall result.
 */
export function nrasParts(token) {
  const text = String(Buffer.isBuffer(token) ? token.toString('utf8') : token).trim();
  if (!text.startsWith('[')) return { overall: text, gpus: [] };
  try {
    const doc = JSON.parse(text);
    const overall = Array.isArray(doc[0]) ? String(doc[0][1]) : String(doc[0]);
    const gpus = doc[1] && typeof doc[1] === 'object' ? Object.entries(doc[1]).map(([id, t]) => [id, String(t)]) : [];
    return { overall, gpus };
  } catch { return { overall: text, gpus: [] }; }
}
const overallJwt = (token) => nrasParts(token).overall;

/**
 * Verify a JWT's signature against a JSON Web Key Set the checker saved from the vendor (for NVIDIA's attestation
 * service, its published key set). ES256 and ES384 on P-256 and P-384. Offline: the key set is a file, never fetched here.
 * Returns { ok, kid, claims } or { ok: false, reason }.
 */
export function verifyJwt(jwt, jwks) {
  const parts = String(jwt).trim().split('.');
  if (parts.length !== 3) return { ok: false, reason: 'not a JWT' };
  let header, claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch { return { ok: false, reason: 'the JWT\'s header or claims are not JSON' }; }
  const hash = { ES256: 'sha256', ES384: 'sha384' }[header.alg];
  if (!hash) return { ok: false, reason: `algorithm ${header.alg} is not accepted (ES256 or ES384 only)` };
  const keys = (jwks?.keys || []).filter((k) => k.kty === 'EC' && (!header.kid || k.kid === header.kid));
  if (!keys.length) return { ok: false, reason: `no key ${header.kid ? `with kid ${header.kid} ` : ''}in the key set` };
  const input = Buffer.from(`${parts[0]}.${parts[1]}`, 'ascii');
  const sig = Buffer.from(parts[2], 'base64url');
  for (const k of keys) {
    try {
      const key = crypto.createPublicKey({ key: { kty: 'EC', crv: k.crv, x: k.x, y: k.y }, format: 'jwk' });
      if (crypto.verify(hash, input, { key, dsaEncoding: 'ieee-p1363' }, sig)) return { ok: true, kid: k.kid || null, claims };
    } catch { /* a key of another curve: try the next */ }
  }
  return { ok: false, reason: 'the signature does not verify against the key set' };
}

/**
 * Check an ai.inference record against what is shown: the input and output (or a re-run's
 * output), the model digest, the attestation token and the proof file. Each line is
 * { ok }, { failed } or { skipped }, like the verifiers'.
 */
export function checkInference(record, { input, output, modelDigest: model, attestationToken, jwks, proofBytes, now = new Date() } = {}) {
  const lines = [];
  const same = (what, want, got) => lines.push(want === got ? { ok: `${what} matches the record` } : { failed: `${what} does not match the record` });
  if (record?.kind !== KIND) return [{ failed: `not an ${KIND} record` }];
  if (input != null) same('input', record.input_digest, sha256(bytes(input))); else lines.push({ skipped: 'input: not shown' });
  if (output != null) same('output', record.output_digest, sha256(bytes(output))); else lines.push({ skipped: 'output: not shown' });
  if (model != null) same('model', record.model_digest, model); else lines.push({ skipped: 'model: not shown' });
  if (record.attestation_digest) {
    const nonce = inferenceNonce(record.model_digest, record.input_digest);
    lines.push(record.attestation_nonce === nonce ? { ok: 'attestation nonce: derived from this model and input' } : { failed: 'attestation nonce: not the one this model and input give' });
    if (attestationToken != null) {
      same('attestation token', record.attestation_digest, sha256(bytes(attestationToken)));
      const carried = eatNonce(attestationToken);
      if (carried) lines.push(carried.includes(nonce) ? { ok: 'attestation: the token carries this call\'s nonce (eat_nonce)' } : { failed: 'attestation: the token was issued for another nonce' });
      else lines.push({ skipped: 'attestation: not an EAT token in JWT form; check its nonce with the vendor\'s tools' });
      if (jwks) {
        const { overall, gpus } = nrasParts(attestationToken);
        const v = verifyJwt(overall, jwks);
        if (!v.ok) lines.push({ failed: `attestation signature: ${v.reason}` });
        else {
          lines.push({ ok: `attestation signature: verifies against key ${v.kid || '(no kid)'} of the key set you supplied` });
          const result = v.claims['x-nvidia-overall-att-result'];
          if (result === true) lines.push({ ok: 'attestation: the vendor\'s overall result is a pass (x-nvidia-overall-att-result)' });
          else if (result === false) lines.push({ failed: 'attestation: the vendor\'s overall result is a failure (x-nvidia-overall-att-result)' });
          if (typeof v.claims.iat === 'number') lines.push({ ok: `attestation: issued at ${new Date(v.claims.iat * 1000).toISOString()}` });
          if (typeof v.claims.exp === 'number' && v.claims.exp * 1000 < new Date(now).getTime()) {
            lines.push({ skipped: 'attestation: the token has expired since; that is expected for an old record, and its signature still shows what the vendor said then' });
          }
          for (const [id, t] of gpus) {
            const g = verifyJwt(t, jwks);
            lines.push(g.ok ? { ok: `attestation: the token for ${id} verifies too` } : { failed: `attestation: the token for ${id}: ${g.reason}` });
          }
        }
        lines.push({ skipped: 'attestation: the key set is yours to have taken from the vendor; whether the hardware itself is honest rests on the vendor\'s keys' });
      } else {
        lines.push({ skipped: 'attestation signature: pass the vendor\'s key set (--jwks) to check it here, or use the vendor\'s verifier' });
      }
    } else lines.push({ skipped: 'attestation token: not shown' });
  }
  if (record.proof_digest) {
    if (proofBytes != null) same('proof file', record.proof_digest, sha256(bytes(proofBytes))); else lines.push({ skipped: 'proof file: not shown' });
    lines.push({ skipped: `proof: check it with ${record.proof_system || 'its proof system'}'s own verifier` });
  }
  return lines;
}

/* -------------------------------------------------------------------- cli */

function opt(args, name) {
  const i = args.indexOf(name);
  return i === -1 ? { value: undefined, rest: args } : { value: args[i + 1], rest: [...args.slice(0, i), ...args.slice(i + 2)] };
}

function main() {
  const [mode, ...argv] = process.argv.slice(2);
  try {
    if (mode === 'model') {
      console.log(modelDigest(argv));
    } else if (mode === 'nonce') {
      const [model, file] = argv;
      console.log(inferenceNonce(model, fileDigest(file)));
    } else if (mode === 'check') {
      const o = ['--input', '--output', '--model-digest', '--attestation', '--jwks', '--proof'].reduce((acc, n) => {
        const r = opt(acc.rest, n); acc[n] = r.value; acc.rest = r.rest; return acc;
      }, { rest: argv });
      const doc = JSON.parse(fs.readFileSync(o.rest[0], 'utf8'));
      const read = (f) => (f ? fs.readFileSync(f) : undefined);
      const lines = checkInference(doc.record || doc, { input: read(o['--input']), output: read(o['--output']),
        modelDigest: o['--model-digest'], attestationToken: read(o['--attestation']),
        jwks: o['--jwks'] ? JSON.parse(fs.readFileSync(o['--jwks'], 'utf8')) : undefined, proofBytes: read(o['--proof']) });
      for (const l of lines) console.log(l.ok ? `OK    ${l.ok}` : l.failed ? `FAIL  ${l.failed}` : `SKIP  ${l.skipped}`);
      console.log('The log proof of the record itself: node tools/records.mjs check <bundle.json>');
      process.exit(lines.some((l) => l.failed) ? 1 : 0);
    } else {
      console.error('usage: node inference.mjs model <files...> | nonce <model_digest> <input file> | check <bundle.json> --input f --output f [--model-digest hex] [--attestation f] [--proof f]');
      process.exit(2);
    }
  } catch (e) {
    console.error(`FAIL  ${e.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) main();

/* --------------------------------------------------------- retrieval (RAG) */

/**
 * Frozen (spec-vectors.json, `retrieval`): the digest of what a retrieval step handed the model, in rank order:
 *   SHA-256(UTF-8("riskrouter-retrieval|1\n" || for each passage, its SHA-256 in hex || "\n"))
 * The corpus is fixed the same way as a model's weights, by modelDigest() over the index's files.
 */
export const RETRIEVAL_KIND = 'ai.retrieval';
export const RETRIEVAL_FORMAT = 'riskrouter-retrieval|1';

export function retrievedDigest(passages) {
  if (!Array.isArray(passages)) throw new Error('passages is the list of passages retrieved, in rank order');
  return sha256(Buffer.from(`${RETRIEVAL_FORMAT}\n${passages.map((p) => `${sha256(bytes(p))}\n`).join('')}`, 'utf8'));
}

/** An ai.retrieval record: the corpus, the query and the passages, by digest only. */
export function retrievalRecord({ recordId, systemRef, corpusDigest, query, passages, inferenceRecordId = null, retrievedAt = new Date() }) {
  if (!DIGEST.test(corpusDigest || '')) throw new Error('corpusDigest is the 64-hex digest from modelDigest() over the index\'s files');
  if (!systemRef) throw new Error('systemRef is required');
  return {
    pack: PACK, pack_version: PACK_VERSION, kind: RETRIEVAL_KIND,
    record_id: recordId || `ret-${crypto.randomUUID()}`,
    system_ref: systemRef, corpus_digest: corpusDigest, query_digest: sha256(bytes(query)),
    retrieved_digest: retrievedDigest(passages), retrieved_count: passages.length,
    ...(inferenceRecordId ? { inference_record_id: inferenceRecordId } : {}),
    retrieved_at: new Date(retrievedAt).toISOString().replace(/\.\d{3}Z$/, 'Z')
  };
}

export function commitRetrieval(recorder, r) {
  const record = retrievalRecord(r);
  return { record, kept: recorder.record(record, { kind: RETRIEVAL_KIND }) };
}

/** Check a retrieval record against the query and passages someone shows. Lines of { ok | failed | skipped }. */
export function checkRetrieval(record, { query, passages, corpusDigest } = {}) {
  const lines = [];
  if (record?.kind !== RETRIEVAL_KIND) return [{ failed: `not an ${RETRIEVAL_KIND} record` }];
  if (query !== undefined) lines.push(sha256(bytes(query)) === record.query_digest ? { ok: 'the query is the one sealed' } : { failed: 'the query is not the one sealed' });
  else lines.push({ skipped: 'the query: none shown' });
  if (passages !== undefined) {
    lines.push(retrievedDigest(passages) === record.retrieved_digest && passages.length === record.retrieved_count
      ? { ok: `the ${passages.length} passages, in this order, are the ones the model was handed` }
      : { failed: 'the passages shown are not the ones sealed, or not in the same order' });
  } else lines.push({ skipped: 'the passages: none shown' });
  if (corpusDigest !== undefined) lines.push(corpusDigest === record.corpus_digest ? { ok: 'the corpus is the one sealed' } : { failed: 'the corpus is not the one sealed' });
  lines.push({ skipped: 'that the passages were in the corpus, or that the model used them: a digest shows what was handed over, not what was read' });
  return lines;
}
