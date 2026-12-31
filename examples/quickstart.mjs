/**
 * Five minutes, no account, nothing installed, nothing sent:
 *
 *   node examples/quickstart.mjs [folder]
 *
 * An agent's decisions go in a journal. Then we try to change them, and the check says what happened, including
 * the one attack a file on its own cannot show. SPDX-License-Identifier: Apache-2.0
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRecorder, verifyJournal, journalLineHash, recordDigest } from '../js/recorder.mjs';

const dir = process.argv[2] || fs.mkdtempSync(path.join(os.tmpdir(), 'evidence-'));
const journal = path.join(dir, 'evidence.jsonl');
if (fs.existsSync(journal)) { console.error(`${journal} is already there; choose an empty folder`); process.exit(2); }
const show = (title, result) => {
  console.log(`\n${title}`);
  for (const l of result.lines) console.log(l.failed ? `  FAIL  ${l.failed}` : l.ok ? `  OK    ${l.ok}` : `  NOTE  ${l.skipped}`);
  return !result.lines.some((l) => l.failed);
};

// 1. Record what the agent decided. apiKey: '' means nothing leaves this machine, whatever your environment holds.
const recorder = createRecorder({ apiKey: '', journal });
for (const [ref, outcome] of [['req-1', 'refund'], ['req-2', 'refuse'], ['req-3', 'refer to a person']]) {
  recorder.record({ kind: 'ai.decision', record_id: ref, model: 'support-agent-v1', outcome });
}
// A receipt for the journal as it stands: keep it somewhere the person who can edit the journal cannot reach.
const mark = recorder.checkpoint();
await recorder.close();
const text = fs.readFileSync(journal, 'utf8');
const lines = text.trimEnd().split('\n').map((l) => JSON.parse(l));
const receipt = { format: 'riskrouter-record-bundle|1', record: lines.find((l) => l.record_digest === mark.record_digest).record, salt_hex: mark.salt_hex };
const write = (ls) => `${ls.map((l) => JSON.stringify(l)).join('\n')}\n`;
const ok = [];
ok.push(show('1. The journal as written', verifyJournal(text)));

// 2. Somebody edits one decision.
const edited = structuredClone(lines);
edited[2].record.outcome = 'refund';
ok.push(!show('2. One decision edited: "refuse" became "refund"', verifyJournal(write(edited))));

// 3. Somebody removes one.
ok.push(!show('3. One decision removed', verifyJournal(write(lines.filter((_, i) => i !== 2)))));

// 4. Somebody who knows the format edits it and rebuilds every hash after it. The file alone cannot show this.
const rebuilt = structuredClone(edited);
rebuilt[2].record_digest = recordDigest(rebuilt[2].salt_hex, rebuilt[2].record);
for (let i = 1; i < rebuilt.length; i++) {
  rebuilt[i].prev = journalLineHash(rebuilt[i - 1]);
  if (rebuilt[i].record.kind === 'journal.checkpoint') {
    rebuilt[i].record.head = rebuilt[i].prev;
    rebuilt[i].record_digest = recordDigest(rebuilt[i].salt_hex, rebuilt[i].record);
  }
}
ok.push(show('4. The same edit, with the whole journal rebuilt around it: the file alone looks fine', verifyJournal(write(rebuilt))));

// 5. With the receipt, it shows.
ok.push(!show('5. The rebuilt journal, checked against the receipt kept elsewhere', verifyJournal(write(rebuilt), { checkpoints: [receipt] })));

fs.writeFileSync(path.join(dir, 'receipt.json'), `${JSON.stringify(receipt, null, 2)}\n`);
console.log(`
Your journal: ${journal}
Check it yourself: node js/journal.mjs verify ${journal} --receipt ${path.join(dir, 'receipt.json')}

Step 4 is why the receipt matters. If you hold the journal and the receipt, others still have to trust you. Sealing the
checkpoint in a log you do not control removes that: https://riskrouter.eu/integrate?src=gh-recorder#get-a-key`);
if (!ok.every(Boolean)) { console.error('\nThis run did not go as described above. Please open an issue.'); process.exit(1); }
