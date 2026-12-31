/**
 * riskrouter-recorder: evidence from where decisions are already made.
 * docs/recorders.md in the RiskRouter repository; https://riskrouter.eu/integrate#recorders
 *
 *   const recorder = createRecorder({ apiKey: process.env.RISKROUTER_API_KEY, journal: './evidence.jsonl' });
 *   recorder.record({ kind: 'ai.decision', record_id: 'dec-2291', model: 'credit-v4', outcome: 'refer' });
 *   await recorder.close();                         // on shutdown: sends what is pending
 *
 * The record and its salt stay here, in your journal. Only SHA-256(salt ||
 * RFC 8785 of the record) and the kind are sent, in batches, to any log that
 * speaks the RiskRouter evidence API: ours, your own instance, or none (with
 * no key, the journal is kept and nothing leaves this process).
 *
 * A record is written to the journal, and synced to disk, before its digest
 * is sent, so a crash or an outage never loses one: the next flush sends it.
 * If a confirmation is lost in transit, a digest may be sent twice and
 * becomes two leaves; either one proves the record.
 *
 * Node 20 or later. No dependencies: the OpenTelemetry span processor below
 * implements the interface by shape.
 */
import fs from 'node:fs';
import crypto from 'node:crypto';

export const JOURNAL_FORMAT = 'riskrouter-evidence-journal|2';
/** Journals written before the chain (no n, no prev): still read and appended to, never chained. */
export const JOURNAL_FORMAT_V1 = 'riskrouter-evidence-journal|1';
export const JOURNAL_LINE_PREFIX = 'riskrouter-journal-line|1|';
export const CHECKPOINT_KIND = 'journal.checkpoint';
export const BUNDLE_FORMAT = 'riskrouter-record-bundle|1';
export const KIND = /^[a-z0-9][a-z0-9.-]{0,39}$/;
// A salt as every recorder writes it. Checked, because reading hex loosely would let one salt be written many ways.
const SALT = { test: (v) => typeof v === 'string' && /^(?:[0-9a-f]{2})+$/.test(v) };
const RECORD_KEY = /^[a-z][a-z0-9_]{0,63}$/;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const BATCH_MAX = 500;

export class RecordError extends Error {}

/* ------------------------------------------------ the canonical record */

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) &&
  (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);

function serialise(value, depth, where) {
  if (depth > 32) throw new RecordError(`${where}: nested more than 32 deep`);
  if (value === null) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new RecordError(`${where}: numbers must be whole and within ±(2^53 − 1); write money as integer cents`);
    return String(value);
  }
  if (typeof value === 'string') {
    if (LONE_SURROGATE.test(value)) throw new RecordError(`${where}: the string is not valid Unicode`);
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((v, i) => serialise(v, depth + 1, `${where}[${i}]`)).join(',')}]`;
  if (isObject(value)) {
    const keys = Object.keys(value);
    for (const k of keys) if (!RECORD_KEY.test(k)) throw new RecordError(`${where}: key ${JSON.stringify(k)} is not lower-case a-z, 0-9 and _ starting with a letter`);
    return `{${keys.sort().map((k) => `${JSON.stringify(k)}:${serialise(value[k], depth + 1, `${where}.${k}`)}`).join(',')}}`;
  }
  throw new RecordError(`${where}: ${typeof value} is not a JSON value a record may hold`);
}

/** RFC 8785 of a record, under the profile the specification fixes (https://riskrouter.eu/spec#records). */
export function canonicalRecord(record) {
  if (!isObject(record)) throw new RecordError('a record is a JSON object');
  return serialise(record, 1, '$');
}

/** SHA-256(salt || UTF-8(canonical)), lowercase hex. */
export function recordDigest(saltHex, record) {
  return crypto.createHash('sha256').update(Buffer.concat([Buffer.from(saltHex, 'hex'), Buffer.from(canonicalRecord(record), 'utf8')])).digest('hex');
}

/*
 * Field sealing (docs/selective-disclosure.md, frozen as riskrouter-disclosable|1), identical to tools/records.mjs:
 *   field salt   HMAC-SHA256(secret, "riskrouter-disclosable|1|" + name)
 *   commitment   SHA-256(field salt || UTF-8(canonical({name: value})))
 *   sealed       {"format": "riskrouter-disclosable|1", "kind": kind, "fields": {name: commitment}}
 */
export const DISCLOSABLE_FORMAT = 'riskrouter-disclosable|1';
export const DISCLOSURE_BUNDLE_FORMAT = 'riskrouter-disclosure-bundle|1';
export const fieldSalt = (secretHex, name) => crypto.createHmac('sha256', Buffer.from(secretHex, 'hex')).update(`${DISCLOSABLE_FORMAT}|${name}`, 'utf8').digest('hex');
export const fieldCommitment = (saltHex, name, value) => crypto.createHash('sha256').update(Buffer.concat([Buffer.from(saltHex, 'hex'), Buffer.from(canonicalRecord({ [name]: value }), 'utf8')])).digest('hex');
export function sealedRecord(record, secretHex) {
  canonicalRecord(record);
  const fields = {};
  for (const name of Object.keys(record).sort()) fields[name] = fieldCommitment(fieldSalt(secretHex, name), name, record[name]);
  return { format: DISCLOSABLE_FORMAT, ...(typeof record.kind === 'string' ? { kind: record.kind } : {}), fields };
}

/**
 * SHA-256 of a file, read as a stream, for a record that names a file it does
 * not contain: a call recording (mifid.call-recording), an invoice, a release.
 * The file stays where it is; only its digest goes in the record.
 */
export function digestFile(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(file).on('data', (c) => h.update(c)).on('error', reject).on('end', () => resolve(h.digest('hex')));
  });
}

/* -------------------------------------------------------------- signing */

/**
 * An optional signer for v3 leaves: your own P-256 key, registered once with
 * POST /api/v2/evidence/keys. The signature goes inside the leaf.
 */
export async function createSigner(pkcs8B64) {
  const der = Buffer.from(pkcs8B64, 'base64');
  const P256 = { name: 'ECDSA', namedCurve: 'P-256' };
  const jwk = await crypto.webcrypto.subtle.exportKey('jwk', await crypto.webcrypto.subtle.importKey('pkcs8', der, P256, true, ['sign']));
  const key = await crypto.webcrypto.subtle.importKey('pkcs8', der, P256, false, ['sign']);
  const public_key = { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
  const key_id = crypto.createHash('sha256').update(JSON.stringify([jwk.x, jwk.y])).digest('hex').slice(0, 16);
  return {
    public_key, key_id,
    async signClaim(kind, record_digest) {
      const iso = new Date().toISOString();
      const claimed_at = `${iso.slice(0, 23)}${String(process.hrtime.bigint() % 1000n).padStart(3, '0')}Z`;
      const payload = ['riskrouter-evidence-claim', 'v3', kind, record_digest, key_id, claimed_at].join('|');
      const sig = await crypto.webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(payload));
      return { signer_key_id: key_id, claimed_at, client_signature: Buffer.from(sig).toString('base64') };
    }
  };
}

/* ------------------------------------------------------------- journal */

/**
 * A line's hash: SHA-256(UTF-8("riskrouter-journal-line|1|" || RFC 8785 of the line without
 * `record` and `salt_hex`)). The record stays bound through record_digest, which the verifier
 * recomputes, so a record can be erased from its line without breaking the chain.
 */
export function journalLineHash(line) {
  const { record, salt_hex, ...rest } = line;
  return crypto.createHash('sha256').update(JOURNAL_LINE_PREFIX + canonicalRecord(rest), 'utf8').digest('hex');
}

function openJournal(file) {
  if (!fs.existsSync(file)) {
    const header = { format: JOURNAL_FORMAT, journal_id: crypto.randomBytes(16).toString('hex'), n: 0 };
    fs.writeFileSync(file, JSON.stringify(header) + '\n', { mode: 0o600, flag: 'wx' });
  }
  const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l, i) => {
    try { return JSON.parse(l); } catch { throw new Error(`${file}: line ${i + 1} is not JSON`); }
  });
  const chained = lines[0]?.format === JOURNAL_FORMAT;
  if (!chained && lines[0]?.format !== JOURNAL_FORMAT_V1) throw new Error(`${file} is not a ${JOURNAL_FORMAT} journal`);
  const entries = new Map();
  const chains = new Map();   // chain_tag -> { seq, digest } of the last record journalled in it
  let sinceCheckpoint = 0;    // records journalled since the last checkpoint
  for (const l of lines.slice(1)) {
    if (l.type === 'pending') sinceCheckpoint = l.kind === CHECKPOINT_KIND ? 0 : sinceCheckpoint + 1;
    const e = entries.get(l.record_digest) || {};
    if (l.type === 'pending' && l.chain_tag) {
      Object.assign(e, { chain_tag: l.chain_tag, chain_seq: l.chain_seq });
      if (!chains.has(l.chain_tag) || chains.get(l.chain_tag).seq < l.chain_seq) chains.set(l.chain_tag, { seq: l.chain_seq, digest: l.record_digest });
    }
    if (l.type === 'pending') Object.assign(e, { state: e.state || 'pending', kind: l.kind, salt_hex: l.salt_hex, record: l.record, at: l.at, ...(l.seal ? { seal: l.seal } : {}) });
    else if (l.type === 'recorded') Object.assign(e, { state: 'recorded', leaf_index: l.leaf_index, created_at: l.created_at });
    else if (l.type === 'refused') Object.assign(e, { state: 'refused', code: l.code, reason: l.reason });
    entries.set(l.record_digest, e);
  }
  const last = lines[lines.length - 1];
  const head = { journal_id: chained ? lines[0].journal_id : null, n: chained ? last.n : null, hash: chained ? journalLineHash(last) : null };
  if (chained && last.n !== lines.length - 1) throw new Error(`${file}: the journal's lines are not numbered in turn; check it with verifyJournal before writing to it`);
  const fd = fs.openSync(file, 'a', 0o600);
  return {
    entries,
    chains,
    head,
    chained,
    get sinceCheckpoint() { return sinceCheckpoint; },
    append(line) {
      const full = { ...line, at: new Date().toISOString() };
      if (chained) Object.assign(full, { n: head.n + 1, prev: head.hash });
      const hash = chained ? journalLineHash(full) : null;   // before writing: a line that cannot be hashed is never written
      fs.writeSync(fd, JSON.stringify(full) + '\n');
      fs.fsyncSync(fd);
      if (chained) Object.assign(head, { n: full.n, hash });
      if (line.type === 'pending') sinceCheckpoint = line.kind === CHECKPOINT_KIND ? 0 : sinceCheckpoint + 1;
    },
    close() { fs.closeSync(fd); }
  };
}

/**
 * Check a journal (its text, or a file's path): every line numbered in turn and linked to the one
 * before, every record still giving the digest it was journalled under, and every checkpoint
 * sealed in the log naming a line this journal still has. Lines of { ok }, { failed }, { skipped }.
 */
export function verifyJournal(input, { checkpoints: receipts = [], disclosureSecret = null } = {}) {
  const text = input.includes('\n') || input.startsWith('{') ? input : fs.readFileSync(input, 'utf8');
  const out = [];
  const fail = (m) => { out.push({ failed: m }); return { lines: out }; };
  const raw = text.split('\n');
  if (raw[raw.length - 1] !== '') return fail('the last line is cut short (no newline): the journal was truncated or is still being written');
  let lines;
  try { lines = raw.slice(0, -1).map((l) => JSON.parse(l)); } catch { return fail('a line is not JSON'); }
  const hdr = lines[0] || {};
  const chained = hdr.format === JOURNAL_FORMAT;
  if (!chained && hdr.format !== JOURNAL_FORMAT_V1) return fail(`not a ${JOURNAL_FORMAT} journal`);
  if (chained && (!/^[0-9a-f]{32}$/.test(hdr.journal_id || '') || hdr.n !== 0)) return fail('the journal header is malformed');
  const hashes = [];
  const pendingAt = new Map();
  let erased = 0;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (!l || typeof l !== 'object' || Array.isArray(l)) return fail(`line ${i + 1} is not an object`);
    if (chained) {
      if (l.n !== i) return fail(`line ${i + 1} is numbered ${l.n}, not ${i}: a line was removed, added or moved`);
      if (i > 0 && l.prev !== hashes[i - 1]) return fail(`line ${i + 1} does not follow from line ${i}: a line before it was changed`);
      let h;
      try { h = journalLineHash(l); } catch (e) { return fail(`line ${i + 1}: ${e.message}`); }
      hashes.push(h);
    }
    if (i === 0) continue;
    if (l.type === 'pending') {
      if (!/^[0-9a-f]{64}$/.test(l.record_digest || '')) return fail(`line ${i + 1} has no record digest`);
      if (pendingAt.has(l.record_digest)) return fail(`line ${i + 1} journals a record already journalled at line ${pendingAt.get(l.record_digest) + 1}`);
      pendingAt.set(l.record_digest, i);
      const hasRecord = 'record' in l, hasSalt = 'salt_hex' in l;
      if (!hasRecord && !hasSalt) { erased++; continue; }
      if (hasRecord !== hasSalt) return fail(`line ${i + 1} keeps a record without its salt, or a salt without its record`);
      if (!SALT.test(l.salt_hex)) return fail(`line ${i + 1}: the salt is not whole bytes in lowercase hex`);
      let d;
      if (l.seal === 'fields' && !disclosureSecret) return fail(`line ${i + 1} is field-sealed: give the disclosure secret to check it`);
      try { d = recordDigest(l.salt_hex, l.seal === 'fields' ? sealedRecord(l.record, disclosureSecret) : l.record); } catch (e) { return fail(`line ${i + 1}: ${e.message}`); }
      if (d !== l.record_digest) return fail(`line ${i + 1}: the record no longer gives the digest it was journalled under; it was changed`);
    } else if (l.type === 'recorded' || l.type === 'refused') {
      if (!pendingAt.has(l.record_digest)) return fail(`line ${i + 1} reports an outcome for a record no earlier line journals`);
    } else return fail(`line ${i + 1} is of no known type`);
  }
  const records = pendingAt.size;
  out.push({ ok: `${records} record${records === 1 ? '' : 's'} each still give${records === 1 ? 's' : ''} the digest ${records === 1 ? 'it was' : 'they were'} journalled under${erased ? ` (${erased} erased: digest kept, record and salt gone)` : ''}` });
  if (!chained) {
    out.push({ skipped: `a ${JOURNAL_FORMAT_V1} journal is not chained: a removed or reordered line cannot be detected; start a new journal to get the chain` });
    return { lines: out, chained: false };
  }
  const head = { journal_id: hdr.journal_id, n: lines.length - 1, hash: hashes[hashes.length - 1] };
  out.push({ ok: `${lines.length} lines numbered 0 to ${head.n}, each linked to the one before; head ${head.hash}` });
  // Checkpoints: records of kind journal.checkpoint naming this journal, a line and its hash.
  const outcomes = new Map();
  for (const l of lines) if (l.type === 'recorded') outcomes.set(l.record_digest, l);
  const checkpoints = [];
  for (const [digest, i] of pendingAt) {
    const l = lines[i];
    if (l.kind !== CHECKPOINT_KIND) continue;
    const r = l.record;
    if (!r) continue;
    if (r.journal_id !== hdr.journal_id) return fail(`line ${i + 1} is a checkpoint of another journal`);
    if (!Number.isSafeInteger(r.n) || r.n < 0 || r.n >= i) return fail(`line ${i + 1} is a checkpoint of a line that does not come before it`);
    if (r.head !== hashes[r.n]) return fail(`the checkpoint at line ${i + 1} names a head for line ${r.n + 1} this journal no longer has: lines up to it were changed`);
    const got = outcomes.get(digest);
    checkpoints.push({ line: i, n: r.n, head: r.head, record_digest: digest, ...(got ? { leaf_index: got.leaf_index, created_at: got.created_at } : {}) });
  }
  const sealed = checkpoints.filter((c) => c.leaf_index !== undefined);
  if (!checkpoints.length) out.push({ skipped: 'no checkpoint: nothing outside this file fixes it, so a journal rewritten from the start, or cut short, would still read as intact. Call checkpoint(), or set checkpointEvery' });
  else if (!sealed.length) out.push({ skipped: `${checkpoints.length} checkpoint${checkpoints.length === 1 ? '' : 's'} journalled, none recorded in the log yet` });
  else {
    const c = sealed[sealed.length - 1];
    out.push({ ok: `lines 0 to ${c.n} match checkpoint ${c.record_digest.slice(0, 16)}…, recorded in the log as leaf ${c.leaf_index} at ${c.created_at}` });
    const after = head.n - c.n;
    if (after) out.push({ skipped: `${after} line${after === 1 ? '' : 's'} after line ${c.n} ${after === 1 ? 'is' : 'are'} chained but not yet under a checkpoint in the log: if the journal were cut short after line ${c.n}, nothing would show it` });
  }
  // Receipts: the bundles of checkpoints as the log holds them. Each must name a line this journal has.
  for (const b of receipts) {
    const r = b?.record;
    if (b?.format !== BUNDLE_FORMAT || r?.kind !== undefined && r.kind !== CHECKPOINT_KIND) return fail('a checkpoint receipt is not a record bundle of a checkpoint');
    let d;
    if (!SALT.test(b.salt_hex)) return fail('a checkpoint receipt: the salt is not whole bytes in lowercase hex');
    try { d = recordDigest(b.salt_hex, r); } catch (e) { return fail(`a checkpoint receipt: ${e.message}`); }
    if (r.journal_id !== hdr.journal_id) return fail('a checkpoint receipt names another journal');
    if (!Number.isSafeInteger(r.n) || r.n < 0 || r.n > head.n || r.head !== hashes[r.n]) return fail(`the checkpoint sealed as ${d.slice(0, 16)}… names line ${r.n}, and this journal's line ${r.n} is not that one: the journal was rewritten or cut short`);
    if (!pendingAt.has(d)) return fail(`the checkpoint sealed as ${d.slice(0, 16)}… is not in this journal: its line was removed or rewritten`);
    out.push({ ok: `lines 0 to ${r.n} are the ones sealed by the checkpoint receipt ${d.slice(0, 16)}… (leaf ${b.proof?.entry?.leaf_index ?? b.proof?.leaf_index ?? '?'})` });
  }
  if (receipts.length) out.push({ skipped: 'that each receipt\'s proof holds against the log\'s signed head: records.mjs check on each bundle' });
  else if (sealed.length) out.push({ skipped: 'that the checkpoint\'s digest is in the log as written here: pass its receipt (bundle()), and check it with records.mjs check' });
  return { lines: out, chained: true, head, checkpoints };
}

/* ------------------------------------------------------------ recorder */

/**
 * @param {object} o
 * @param {string} [o.apiKey]    your key; without one, nothing is sent (RISKROUTER_API_KEY)
 * @param {string} [o.api]       the log's base URL (RISKROUTER_BASE, default https://api.riskrouter.eu)
 * @param {string} [o.journal]   where records, salts and outcomes are kept (default ./evidence-journal.jsonl)
 * @param {string} [o.chainSecret]  hex; with it, records go in numbered completeness chains (docs/completeness.md)
 * @param {string} [o.chain]     the chain a record goes in when record() names none
 * @param {string} [o.saltSecret]  hex; with it, each salt is derived from the secret and the record, so a lost
 *                               journal's salts can be rebuilt from the record and the secret (docs/salt-recovery.md)
 * @param {number} [o.checkpointEvery]  with a key: before a flush, seal the journal's head once this many
 *                               records have been journalled since the last checkpoint (0, the default: only checkpoint())
 */
export function createRecorder({
  apiKey = process.env.RISKROUTER_API_KEY || null,
  api = process.env.RISKROUTER_BASE || 'https://api.riskrouter.eu',
  journal = 'evidence-journal.jsonl',
  batchSize = BATCH_MAX,
  flushIntervalMs = 5000,
  signer = null,
  chainSecret = process.env.RISKROUTER_CHAIN_SECRET || null,
  chain: defaultChain = null,
  checkpointEvery = 0,
  saltSecret = process.env.RISKROUTER_SALT_SECRET || null,
  disclosureSecret = process.env.RISKROUTER_DISCLOSURE_SECRET || null,
  fetchImpl = globalThis.fetch,
  onError = (e) => console.error(`riskrouter-recorder: ${e.message}`)
} = {}) {
  const base = String(api).replace(/\/+$/, '');
  const j = openJournal(journal);
  const size = Math.max(1, Math.min(BATCH_MAX, batchSize));
  let flushing = null;
  let lastError = null;
  let closed = false;

  const pending = () => [...j.entries].filter(([, e]) => e.state === 'pending').map(([record_digest, e]) => ({ record_digest, ...e }));

  async function call(method, path, body) {
    const r = await fetchImpl(base + path, {
      method,
      headers: { Accept: 'application/json', Authorization: `Bearer ${apiKey}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(20000)
    });
    let json = null;
    try { json = await r.json(); } catch { json = null; }
    return { status: r.status, body: json };
  }

  async function send(batch) {
    const entries = [];
    for (const e of batch) {
      entries.push({ record_digest: e.record_digest, kind: e.kind, ...(e.chain_tag ? { chain_tag: e.chain_tag, chain_seq: e.chain_seq } : {}),
        ...(signer ? await signer.signClaim(e.kind, e.record_digest) : {}) });
    }
    const r = await call('POST', '/api/v2/evidence/batch', { entries });
    if (r.status === 201 && Array.isArray(r.body?.entries) && r.body.entries.length === batch.length) {
      r.body.entries.forEach((got, i) => {
        if (got.record_digest !== batch[i].record_digest) throw new Error('the log answered for a different digest than was sent');
        j.append({ type: 'recorded', record_digest: got.record_digest, leaf_index: got.leaf_index, created_at: got.created_at, leaf_version: got.leaf_version ?? 2 });
        Object.assign(j.entries.get(got.record_digest), { state: 'recorded', leaf_index: got.leaf_index, created_at: got.created_at });
      });
      return { recorded: batch.length };
    }
    const code = r.body?.error?.code || `HTTP_${r.status}`;
    const message = r.body?.error?.message || '';
    if (r.status === 400) {
      // One entry the log will never accept: mark it, and keep the rest pending.
      const named = message.match(/^Entry (\d+):/);
      const bad = named ? batch[Number(named[1])] : batch.length === 1 ? batch[0] : null;
      if (bad) {
        j.append({ type: 'refused', record_digest: bad.record_digest, code, reason: [...message].slice(0, 300).join('') });
        Object.assign(j.entries.get(bad.record_digest), { state: 'refused', code, reason: message });
        return { refused: 1, retry: batch.length > 1 };
      }
      return { split: true };
    }
    throw Object.assign(new Error(`the log answered ${r.status} ${code}${message ? `: ${message}` : ''}; ${batch.length} entr${batch.length === 1 ? 'y stays' : 'ies stay'} pending`), { status: r.status, code });
  }

  async function flushOnce() {
    if (!apiKey) return { sent: 0, local_only: true, pending: pending().length };
    if (checkpointEvery > 0 && j.chained && j.sinceCheckpoint >= checkpointEvery) recorder.checkpoint();
    let recorded = 0;
    let refused = 0;
    let queue = pending();
    let width = size;
    while (queue.length) {
      const batch = queue.slice(0, width);
      const r = await send(batch);
      if (r.split) { width = 1; continue; }
      recorded += r.recorded || 0;
      refused += r.refused || 0;
      queue = pending();
    }
    lastError = null;
    return { sent: recorded + refused, recorded, refused, pending: 0 };
  }

  if (saltSecret !== null && !/^(?:[0-9a-f]{2}){16,64}$/.test(saltSecret)) throw new Error('saltSecret is 16 to 64 bytes written as lowercase hex');
  if (disclosureSecret !== null && !/^(?:[0-9a-f]{2}){16,64}$/.test(disclosureSecret)) throw new Error('disclosureSecret is 16 to 64 bytes written as lowercase hex');
  if (chainSecret !== null && !/^(?:[0-9a-f]{2}){16,64}$/.test(chainSecret)) throw new Error('chainSecret is 16 to 64 bytes written as lowercase hex');
  const tagOf = (name) => crypto.createHmac('sha256', Buffer.from(chainSecret, 'hex')).update(`riskrouter-chain-tag|1|${name}`, 'utf8').digest('hex');

  const recorder = {
    /**
     * Keep a record; returns its digest and salt at once. The digest is sent at the next flush.
     * With a chain secret, the record goes in a completeness chain (`chain`, or the recorder's default):
     * chain_tag, chain_seq and chain_prev are added to it, so a record later left out is a gap.
     * One recorder process writes a given chain.
     */
    record(record, { kind, chain } = {}) {
      if (closed) throw new Error('the recorder is closed');
      const k = kind ?? record?.kind;
      if (typeof k !== 'string' || !KIND.test(k)) throw new RecordError('a record needs a kind: lower-case letters, digits, dots and hyphens, up to 40 characters');
      const chainName = chain === false ? null : chain ?? defaultChain;
      let link = null;
      if (chainName != null) {
        if (!chainSecret) throw new RecordError('a chain needs the recorder\'s chainSecret (RISKROUTER_CHAIN_SECRET)');
        if (['chain_tag', 'chain_seq', 'chain_prev'].some((f) => f in (record || {}))) throw new RecordError('the recorder sets chain_tag, chain_seq and chain_prev itself');
        const chain_tag = tagOf(String(chainName));
        const last = j.chains.get(chain_tag);
        link = { chain_tag, chain_seq: (last?.seq ?? 0) + 1, chain_prev: last?.digest ?? '0'.repeat(64) };
        record = { ...record, ...link };
      }
      // With a salt secret: HMAC-SHA256(secret, "riskrouter-salt|1|" || canonical record), first 16 bytes (shamir.mjs).
      const salt_hex = saltSecret
        ? crypto.createHmac('sha256', Buffer.from(saltSecret, 'hex')).update('riskrouter-salt|1|' + canonicalRecord(record), 'utf8').digest().subarray(0, 16).toString('hex')
        : crypto.randomBytes(16).toString('hex');
      // With a disclosure secret, what is sealed is the field-committed record, so any field can be shown alone later.
      const record_digest = recordDigest(salt_hex, disclosureSecret ? sealedRecord(record, disclosureSecret) : record);
      if (j.entries.has(record_digest)) throw new RecordError('this exact record is already journalled: with a salt secret, identical records give identical digests, so give each a record_id');
      // A copy: what the caller changes afterwards is not what was digested.
      record = JSON.parse(canonicalRecord(record));
      const chained = link ? { chain_tag: link.chain_tag, chain_seq: link.chain_seq } : {};
      const seal = disclosureSecret ? { seal: 'fields' } : {};
      j.append({ type: 'pending', record_digest, kind: k, salt_hex, record, ...chained, ...seal });
      j.entries.set(record_digest, { state: 'pending', kind: k, salt_hex, record, ...chained, ...seal });
      if (link) j.chains.set(link.chain_tag, { seq: link.chain_seq, digest: record_digest });
      return { record_digest, kind: k, salt_hex, ...chained };
    },

    /**
     * Seal the journal's head: journal a journal.checkpoint record naming this journal, its last
     * line and that line's hash, sent at the next flush like any record. Once it is in the log,
     * the lines up to it cannot be changed, removed or reordered without verifyJournal saying so.
     */
    checkpoint() {
      if (!j.chained) throw new Error(`a ${JOURNAL_FORMAT_V1} journal has no chain to checkpoint; start a new journal`);
      // With a chain secret, checkpoints go in their own completeness chain, so the log shows how many there are.
      return recorder.record({ kind: CHECKPOINT_KIND, journal_id: j.head.journal_id, n: j.head.n, head: j.head.hash },
        { kind: CHECKPOINT_KIND, chain: chainSecret ? `journal:${j.head.journal_id}` : false });
    },

    /** The journal's id, its last line's number and that line's hash (null for an unchained journal). */
    journalHead() {
      return j.chained ? { ...j.head } : null;
    },

    /** The chain_tag of a named chain, to give an auditor so they can ask the log about it. */
    chainTag(name = defaultChain) {
      if (!chainSecret || name == null) throw new Error('no chain: the recorder needs a chainSecret and a chain name');
      return tagOf(String(name));
    },

    /**
     * What you hand an auditor to show a chain is complete: the log's signed statement of the
     * chain and every record in it from this journal (riskrouter-completeness-bundle|1).
     */
    async completeness(name = defaultChain) {
      const tag = recorder.chainTag(name);
      const pages = [];
      let path = `/api/v2/evidence/chain?chain_tag=${tag}`;
      while (path) {
        const r = await call('GET', path);
        if (r.status !== 200) throw new Error(`the chain statement answered ${r.status}`);
        pages.push(r.body);
        path = r.body.next || null;
      }
      const records = [...j.entries.values()].filter((e) => e.chain_tag === tag).map((e) => ({ record: e.record, salt_hex: e.salt_hex }));
      return { format: 'riskrouter-completeness-bundle|1', chain: pages, records };
    },

    /**
     * The same, without showing where or when each record sits in the log: the log's blind statement of the chain and
     * every record in it (riskrouter-blind-completeness|1; docs/completeness.md, "Without positions").
     */
    async blindCompleteness(name = defaultChain) {
      const tag = recorder.chainTag(name);
      const r = await call('GET', `/api/v2/evidence/chain?chain_tag=${tag}&blind=1`);
      if (r.status !== 200) throw new Error(`the blind chain statement answered ${r.status}`);
      const { ok: _ok, how_to_verify: _how, ...statement } = r.body;
      const records = [...j.entries.values()].filter((e) => e.chain_tag === tag).map((e) => ({ record: e.record, salt_hex: e.salt_hex }));
      return { format: 'riskrouter-blind-completeness|1', statement, records };
    },

    /** Send every pending digest. Never throws: a failure leaves entries pending and is returned. */
    async flush() {
      if (flushing) return flushing;
      flushing = flushOnce().catch((e) => { lastError = e; onError(e); return { error: e.message, pending: pending().length }; })
        .finally(() => { flushing = null; });
      return flushing;
    },

    /** What you hand a supervisor: the record, its salt and the proof. Both verifiers check it offline. */
    async bundle(record_digest) {
      const e = j.entries.get(record_digest);
      if (!e) throw new Error('no such record in this journal');
      if (e.state !== 'recorded') throw new Error(`that record is ${e.state}, not recorded yet`);
      const r = await call('GET', `/api/v2/evidence/proof?leaf_index=${e.leaf_index}`);
      if (r.status !== 200) throw new Error(`the proof answered ${r.status}`);
      return { format: BUNDLE_FORMAT, record: e.seal === 'fields' ? sealedRecord(e.record, disclosureSecret) : e.record, salt_hex: e.salt_hex, proof: r.body };
    },

    /**
     * A field-sealed record with only the named fields shown (riskrouter-disclosure-bundle|1); the others stay
     * commitments. Needs the record to have been kept with this recorder's disclosureSecret.
     */
    async disclose(record_digest, names) {
      const e = j.entries.get(record_digest);
      if (!e) throw new Error('no such record in this journal');
      if (e.seal !== 'fields' || !disclosureSecret) throw new Error('that record was not field-sealed: keep records with a disclosureSecret to show fields alone');
      if (e.state !== 'recorded') throw new Error(`that record is ${e.state}, not recorded yet`);
      const r = await call('GET', `/api/v2/evidence/proof?leaf_index=${e.leaf_index}`);
      if (r.status !== 200) throw new Error(`the proof answered ${r.status}`);
      const disclosed = {};
      for (const n of names) if (n in e.record) disclosed[n] = { value: e.record[n], field_salt_hex: fieldSalt(disclosureSecret, n) };
      return { format: DISCLOSURE_BUNDLE_FORMAT, record: sealedRecord(e.record, disclosureSecret), salt_hex: e.salt_hex, proof: r.body, disclosed };
    },

    /** Where one record stands, without the record or its salt. */
    lookup(record_digest) {
      const e = j.entries.get(record_digest);
      if (!e) return null;
      return { record_digest, kind: e.kind, state: e.state, ...(e.state === 'recorded' ? { leaf_index: e.leaf_index, created_at: e.created_at } : {}),
        ...(e.state === 'refused' ? { code: e.code } : {}) };
    },

    status() {
      const counts = { pending: 0, recorded: 0, refused: 0 };
      for (const e of j.entries.values()) counts[e.state]++;
      return { ...counts, local_only: !apiKey, last_error: lastError?.message || null };
    },

    async close() {
      if (closed) return;
      closed = true;
      clearInterval(timer);
      await recorder.flush();
      j.close();
    }
  };

  const timer = setInterval(() => { if (pending().length) recorder.flush(); }, flushIntervalMs);
  timer.unref?.();
  return recorder;
}

/* ------------------------------------------------- drop-in: a function */

const digestOf = (value) => {
  try { return { form: 'rfc8785', digest: crypto.createHash('sha256').update(canonicalRecord({ value })).digest('hex') }; } catch {
    return { form: 'json', digest: crypto.createHash('sha256').update(JSON.stringify(value) ?? 'undefined').digest('hex') };
  }
};

/**
 * Wrap a function that makes a decision. By default the record holds digests
 * of its arguments and result, not the values: pass `build` to record the
 * fields a regime pack asks for. Recording never throws into the caller.
 */
export function withEvidence(recorder, fn, { kind, build, onError = (e) => console.error(`riskrouter-recorder: ${e.message}`) } = {}) {
  const keep = (args, result) => {
    try {
      const record = build ? build({ args, result }) : {
        kind, decision: fn.name || 'anonymous', decided_at: new Date().toISOString(),
        input_digest: digestOf(args).digest, output_digest: digestOf(result).digest
      };
      recorder.record(record, { kind });
    } catch (e) { onError(e); }
  };
  return function evidenced(...args) {
    const result = fn.apply(this, args);
    if (result && typeof result.then === 'function') return result.then((v) => { keep(args, v); return v; });
    keep(args, result);
    return result;
  };
}

/* ----------------------------------------- drop-in: OpenTelemetry spans */

const recordKey = (name) => {
  const k = name.toLowerCase().replace(/[^a-z0-9_]/g, '_').replace(/^[^a-z]+/, '').slice(0, 64);
  return RECORD_KEY.test(k) ? k : null;
};
const recordValue = (v) => (typeof v === 'number' && !Number.isSafeInteger(v) ? String(v)
  : Array.isArray(v) ? v.map(recordValue) : v);
const hrToIso = (t) => (Array.isArray(t) ? new Date(t[0] * 1000 + t[1] / 1e6).toISOString() : null);

/**
 * An OpenTelemetry span processor (onStart, onEnd, forceFlush, shutdown). A
 * span with the attribute `evidence.kind` becomes a record: its name, trace
 * and span ids, times, status, and every other `evidence.*` attribute. Other
 * attributes are not recorded.
 *
 *   provider.addSpanProcessor(new EvidenceSpanProcessor(recorder));
 *   span.setAttributes({ 'evidence.kind': 'ai.decision', 'evidence.model': 'credit-v4', 'evidence.outcome': 'refer' });
 */
export class EvidenceSpanProcessor {
  constructor(recorder, { onError = (e) => console.error(`riskrouter-recorder: ${e.message}`) } = {}) {
    this.recorder = recorder;
    this.onError = onError;
  }

  onStart() {}

  onEnd(span) {
    try {
      const attrs = span.attributes || {};
      const kind = attrs['evidence.kind'];
      if (!kind) return;
      const fields = {};
      for (const [name, value] of Object.entries(attrs)) {
        if (!name.startsWith('evidence.') || name === 'evidence.kind') continue;
        const key = recordKey(name.slice('evidence.'.length));
        if (key) fields[key] = recordValue(value);
      }
      const ctx = span.spanContext();
      this.recorder.record({
        kind, name: span.name, trace_id: ctx.traceId, span_id: ctx.spanId,
        started_at: hrToIso(span.startTime), ended_at: hrToIso(span.endTime),
        status: span.status?.code ?? 0, fields
      }, { kind });
    } catch (e) { this.onError(e); }
  }

  forceFlush() { return this.recorder.flush().then(() => undefined); }

  shutdown() { return this.recorder.close(); }
}
