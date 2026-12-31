#!/usr/bin/env node
/**
 * journal: check a recorder journal (docs/journal.md).
 *
 *   node journal.mjs verify evidence-journal.jsonl [--receipt checkpoint-bundle.json ...]
 *
 * Every line numbered in turn and linked to the one before, every record still giving the digest
 * it was journalled under, every checkpoint naming a line the journal still has, and each receipt
 * passed (the bundle of a checkpoint as the log holds it) naming a line this journal has. Exits 0
 * when nothing failed. Check each receipt's proof against the log with records.mjs check.
 *
 * Apache-2.0, like the rest of recorders/.
 */
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import { verifyJournal } from './recorder.mjs';

export { verifyJournal };

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  const [cmd, file, ...rest] = process.argv.slice(2);
  if (cmd !== 'verify' || !file) {
    console.error('usage: node journal.mjs verify <journal.jsonl> [--receipt <bundle.json> ...]');
    process.exit(2);
  }
  const receipts = [];
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === '--receipt' && rest[i + 1]) receipts.push(JSON.parse(fs.readFileSync(rest[++i], 'utf8')));
    else { console.error(`unknown argument ${rest[i]}`); process.exit(2); }
  }
  // Read strictly: a byte that is not UTF-8 is a fault in the file, never quietly replaced.
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(fs.readFileSync(file)); } catch (e) {
    if (e.code !== 'ERR_ENCODING_INVALID_ENCODED_DATA') throw e;
    console.log('FAIL  the journal is not valid UTF-8');
    process.exit(1);
  }
  const { lines } = text ? verifyJournal(text, { checkpoints: receipts }) : { lines: [{ failed: 'the journal is empty' }] };
  for (const l of lines) console.log(l.failed ? `FAIL  ${l.failed}` : l.ok ? `OK    ${l.ok}` : `SKIP  ${l.skipped}`);
  process.exit(lines.some((l) => l.failed) ? 1 : 0);
}
