#!/usr/bin/env node
/**
 * ringbuffer: keep readings on a device with little storage and an intermittent link, and seal them in batches when
 * the link is up (docs/telemetry.md, "On the device").
 *
 * A preallocated file of fixed-size slots, written in place and synced on every write, so a power cut loses at most the
 * write in progress. Each slot holds a sequence number, the payload's length and SHA-256, and the payload. seal() takes
 * every slot not yet sealed, writes their payloads once to an archive, and seals one `telemetry.ring-batch` record: the
 * source, the first and last sequence numbers, the count, and the SHA-256 over the lines `seq|sha256\n`. Only after the
 * log has confirmed the record is the ring told those slots are sealed and may be reused.
 *
 * When the ring is full of unsealed readings, it never drops one silently. By default it refuses the write (RingFull):
 * the device keeps the reading elsewhere, or stops. With overwrite: true it reuses the oldest slot, and the overwritten
 * sequence numbers are counted and named in the next batch's record (dropped_count, dropped_first_seq,
 * dropped_last_seq), so a loss is on the record from the day it happened.
 *
 * What it does not do: show that a reading was true when taken, or protect readings on a device already taken over.
 * Only the record's salted digest reaches the log. No dependencies. Apache-2.0, like the rest of recorders/.
 *
 *   node ringbuffer.mjs status <ring file>
 */
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const KIND = 'telemetry.ring-batch';
const MAGIC = 'RRRING01';
const HEAD = 64;
const SLOT_HEAD = 8 + 4 + 32;
export class RingFull extends Error { constructor(m) { super(m); this.name = 'RingFull'; } }

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
/** The batch digest: SHA-256 over "seq|sha256\n" for each entry, in order. */
export const batchDigest = (entries) => sha(Buffer.from(entries.map((e) => `${e.seq}|${e.sha256}\n`).join(''), 'utf8'));

/** Open (or create) a ring file. slots and slotSize are fixed when the file is made. */
export function openRing(file, { slots = 1024, slotSize = 512, overwrite = false } = {}) {
  if (!fs.existsSync(file)) {
    if (!Number.isSafeInteger(slots) || slots < 2 || !Number.isSafeInteger(slotSize) || slotSize <= SLOT_HEAD) throw new Error('slots must be at least 2 and slotSize more than 44 bytes');
    fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
    const h = Buffer.alloc(HEAD);
    h.write(MAGIC, 0, 'latin1'); h.writeUInt32BE(slotSize, 8); h.writeUInt32BE(slots, 12);
    h.writeBigUInt64BE(1n, 16);   // next sequence number
    fs.writeFileSync(file, Buffer.concat([h, Buffer.alloc(slots * slotSize)]), { flag: 'wx', mode: 0o600 });
  }
  const fd = fs.openSync(file, 'r+');
  const h = Buffer.alloc(HEAD);
  fs.readSync(fd, h, 0, HEAD, 0);
  if (h.toString('latin1', 0, 8) !== MAGIC) { fs.closeSync(fd); throw new Error(`${file} is not a ring file`); }
  const size = h.readUInt32BE(8), count = h.readUInt32BE(12);
  const state = {
    next: Number(h.readBigUInt64BE(16)), sealed: Number(h.readBigUInt64BE(24)),
    dropped: Number(h.readBigUInt64BE(32)), droppedFirst: Number(h.readBigUInt64BE(40)), droppedLast: Number(h.readBigUInt64BE(48))
  };
  const saveHead = () => {
    const b = Buffer.alloc(HEAD);
    b.write(MAGIC, 0, 'latin1'); b.writeUInt32BE(size, 8); b.writeUInt32BE(count, 12);
    b.writeBigUInt64BE(BigInt(state.next), 16); b.writeBigUInt64BE(BigInt(state.sealed), 24);
    b.writeBigUInt64BE(BigInt(state.dropped), 32); b.writeBigUInt64BE(BigInt(state.droppedFirst), 40); b.writeBigUInt64BE(BigInt(state.droppedLast), 48);
    fs.writeSync(fd, b, 0, HEAD, 0);
  };
  const slotAt = (seq) => HEAD + ((seq - 1) % count) * size;
  const readSlot = (seq) => {
    const b = Buffer.alloc(size);
    fs.readSync(fd, b, 0, size, slotAt(seq));
    const got = Number(b.readBigUInt64BE(0)), len = b.readUInt32BE(8), digest = b.subarray(12, 44).toString('hex');
    if (got !== seq || len > size - SLOT_HEAD) return null;
    const payload = Buffer.from(b.subarray(SLOT_HEAD, SLOT_HEAD + len));
    return sha(payload) === digest ? { seq, sha256: digest, payload } : null;
  };
  const ring = {
    file, slots: count, slotSize: size,
    get state() { return { ...state, unsealed: state.next - 1 - state.sealed } },

    /** Keep one reading. Returns its sequence number; throws RingFull when full and not overwriting. */
    write(payload) {
      const p = Buffer.from(payload);
      if (p.length > size - SLOT_HEAD) throw new Error(`a reading is at most ${size - SLOT_HEAD} bytes in this ring`);
      const seq = state.next;
      const oldest = seq - count;   // the reading this slot holds now
      if (oldest > state.sealed) {
        if (!overwrite) throw new RingFull(`the ring is full: ${count} readings not yet sealed; seal them, or keep this reading elsewhere`);
        state.dropped += 1;
        if (!state.droppedFirst) state.droppedFirst = oldest;
        state.droppedLast = oldest;
        state.sealed = oldest;   // that reading is gone, and named in the next batch
      }
      const b = Buffer.alloc(size);
      b.writeBigUInt64BE(BigInt(seq), 0); b.writeUInt32BE(p.length, 8); Buffer.from(sha(p), 'hex').copy(b, 12); p.copy(b, SLOT_HEAD);
      fs.writeSync(fd, b, 0, size, slotAt(seq));
      state.next = seq + 1;
      saveHead();
      fs.fsyncSync(fd);
      return seq;
    },

    /** The readings not yet sealed, oldest first. A slot that does not read back whole is reported, never skipped. */
    unsealed() {
      const out = [];
      for (let seq = state.sealed + 1; seq < state.next; seq++) {
        const e = readSlot(seq);
        if (!e) throw new Error(`slot for reading ${seq} does not read back whole (a write cut short, or the file was changed)`);
        out.push(e);
      }
      return out;
    },

    /**
     * Archive and seal every unsealed reading as one batch. The slots are released only when the log confirms the
     * record. Returns { record, file, state } or { nothing: true }.
     */
    async seal(recorder, { sourceRef, archive, recordId }) {
      if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(sourceRef || '')) throw new Error('sourceRef is a reference, never a name');
      const entries = ring.unsealed();
      if (!entries.length && !state.dropped) return { nothing: true };
      const first = entries[0]?.seq ?? state.next, last = entries.at(-1)?.seq ?? state.next - 1;
      const record = {
        kind: KIND, record_id: recordId || `ring-${sourceRef}-${first}-${last}`, source_ref: sourceRef,
        first_seq: first, last_seq: last, entries: entries.length, batch_digest: batchDigest(entries),
        dropped_count: state.dropped, ...(state.dropped ? { dropped_first_seq: state.droppedFirst, dropped_last_seq: state.droppedLast } : {})
      };
      fs.mkdirSync(archive, { recursive: true });
      const out = path.join(archive, `${record.record_id.replace(/[^A-Za-z0-9._-]/g, '_')}.jsonl`);
      fs.writeFileSync(out, entries.map((e) => JSON.stringify({ seq: e.seq, sha256: e.sha256, payload_b64: e.payload.toString('base64') })).join('\n') + '\n', { flag: 'wx', mode: 0o440 });
      const kept = recorder.record(record, { kind: KIND });
      await recorder.flush();
      if (recorder.lookup(kept.record_digest)?.state !== 'recorded') return { record, file: out, record_digest: kept.record_digest, released: false, state: ring.state };
      state.sealed = last; state.dropped = 0; state.droppedFirst = 0; state.droppedLast = 0;
      saveHead();
      fs.fsyncSync(fd);
      return { record, file: out, record_digest: kept.record_digest, released: true, state: ring.state };
    },

    close() { fs.closeSync(fd); }
  };
  return ring;
}

/** Check an archived batch (the .jsonl seal() wrote) against its sealed record. Lines of { ok | failed }. */
export function checkBatch(record, archived) {
  if (record?.kind !== KIND) return [{ failed: `not a ${KIND} record` }];
  const entries = String(archived).split('\n').filter(Boolean).map((l) => JSON.parse(l));
  for (const e of entries) if (sha(Buffer.from(e.payload_b64, 'base64')) !== e.sha256) return [{ failed: `reading ${e.seq} is not the one kept: its payload was changed` }];
  if (entries.length !== record.entries || entries.some((e, i) => e.seq !== record.first_seq + i)) return [{ failed: 'the archive does not hold the readings the record names, in order' }];
  if (batchDigest(entries) !== record.batch_digest) return [{ failed: 'the archive is not the batch sealed' }];
  return [{ ok: `readings ${record.first_seq} to ${record.last_seq} are the ones sealed (${record.entries})` },
    record.dropped_count ? { ok: `${record.dropped_count} reading(s) overwritten before they could be sealed, ${record.dropped_first_seq} to ${record.dropped_last_seq}, on the record since this batch` } : { ok: 'no reading was overwritten before this batch' }];
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  const [cmd, file] = process.argv.slice(2);
  if (cmd !== 'status' || !file) { console.error('usage: node ringbuffer.mjs status <ring file>'); process.exit(2); }
  const r = openRing(file);
  console.log(JSON.stringify({ slots: r.slots, slot_size: r.slotSize, ...r.state }, null, 2));
  r.close();
}
