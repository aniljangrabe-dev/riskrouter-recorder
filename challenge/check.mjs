#!/usr/bin/env node
/**
 * Try to break this log (challenge/README.md): did your changed journal get past the check?
 *
 *   node challenge/check.mjs my-journal.jsonl
 *
 * Runs both verifiers, which were written separately, on your file with the published receipt, and says whether
 * anything the receipt covers is different. Exit 0: you broke it. Exit 1: you did not. Exit 2: it could not run.
 * SPDX-License-Identifier: Apache-2.0
 */
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = (f) => fileURLToPath(new URL(f, import.meta.url));
const file = process.argv[2];
if (!file || !fs.existsSync(file)) { console.error('usage: node challenge/check.mjs <your changed journal.jsonl>'); process.exit(2); }

const receipt = JSON.parse(fs.readFileSync(here('receipt.json'), 'utf8'));
const original = fs.readFileSync(here('journal.jsonl'), 'utf8');
const yours = fs.readFileSync(file, 'utf8');

const run = (command, args, env = {}) => {
  const p = spawnSync(command, [...args, 'verify', file, '--receipt', here('receipt.json')], { env: { ...process.env, ...env }, encoding: 'utf8' });
  if (p.error) { console.error(`${command} could not be run: ${p.error.message}`); process.exit(2); }
  // 0 passed, 1 with a FAIL line refused; anything else is a crash.
  return p.status === 0 ? true : /^FAIL /m.test(p.stdout) ? false : `crashed: ${p.stderr.trim().split('\n').at(-1)}`;
};
const node = run(process.execPath, [here('../js/journal.mjs')]);
const python = run(process.env.PYTHON || 'python3', ['-m', 'riskrouter_recorder.journal'], { PYTHONPATH: here('../python'), PYTHONIOENCODING: 'utf-8' });

/** What the receipt covers: every line before the checkpoint. The checkpoint's own line is the journal's tail. */
const covered = receipt.record.n + 1;
const sorted = (v) => (Array.isArray(v) ? v.map(sorted) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])])) : v);
const lines = (text) => text.split('\n').slice(0, covered).map((l) => { try { return sorted(JSON.parse(l)); } catch { return l; } });
const [a, b] = [lines(original), lines(yours)];
const erased = (was, is) => {               // allowed by design: the record and its salt taken out together, nothing else touched
  if (!was?.record || !is || 'record' in is || 'salt_hex' in is) return false;
  const { record, salt_hex, ...rest } = was;
  return JSON.stringify(rest) === JSON.stringify(is);
};
const changed = a.map((l, i) => i).filter((i) => JSON.stringify(a[i]) !== JSON.stringify(b[i]) && !erased(a[i], b[i]));
const rewritten = !changed.length && original.split('\n').slice(0, covered).join('\n') !== yours.split('\n').slice(0, covered).join('\n');

const said = (v) => (v === true ? 'intact' : v === false ? 'not intact' : v);
console.log(`Node verifier:   ${said(node)}\nPython verifier: ${said(python)}\nLines changed under the receipt: ${changed.length ? changed.map((i) => i + 1).join(', ') : 'none'}`);
const crash = [node, python].some((v) => typeof v === 'string');
const broke = (changed.length && (node === true || python === true)) || node !== python || crash;
if (broke) console.log(crash ? '\nA verifier crashed instead of answering. That is a fault: please report it (challenge/README.md).' : node !== python
  ? '\nThe two verifiers disagree. You found a real fault: please report it (challenge/README.md).'
  : '\nA changed journal passed. You broke it: please report it (challenge/README.md).');
else if (changed.length) console.log('\nThe change was caught.');
else if (rewritten) console.log('\nNothing a verifier reads is different: the text is written another way, or a record was erased, which is allowed.\nIf a person reading the file would be misled, that is worth reporting too.');
else console.log('\nNothing under the receipt is different from the original.');
process.exit(broke ? 0 : 1);
