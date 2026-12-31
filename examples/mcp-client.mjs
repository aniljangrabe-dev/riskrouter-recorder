/**
 * MCP: what a client such as Claude or an IDE does with the local server, written out. No account, no packages,
 * nothing sent. The server records the agent's own statement of what it decided, and marks it so.
 *
 *   node examples/mcp-client.mjs [folder]
 *
 * SPDX-License-Identifier: Apache-2.0
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { verifyJournal } from '../js/recorder.mjs';

const journal = path.join(process.argv[2] || fs.mkdtempSync(path.join(os.tmpdir(), 'evidence-')), 'mcp.jsonl');
const env = { ...process.env, RISKROUTER_JOURNAL: journal };
delete env.RISKROUTER_API_KEY;                               // with a key, each record's digest would be sent
const server = spawn(process.execPath, [fileURLToPath(new URL('../js/mcp-server.mjs', import.meta.url))], { env, stdio: ['pipe', 'pipe', 'inherit'] });
const answers = readline.createInterface({ input: server.stdout })[Symbol.asyncIterator]();
let id = 0;
async function ask(method, params) {
  server.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params })}\n`);
  const { value, done } = await answers.next();
  if (done) throw new Error('the server stopped');
  const m = JSON.parse(value);
  if (m.error || m.result?.isError) throw new Error(m.error?.message || m.result.content[0].text);
  return m.result;
}

await ask('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'example', version: '1.0' } });
server.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
console.log('Tools:', (await ask('tools/list')).tools.map((t) => t.name).join(', '));
const kept = await ask('tools/call', { name: 'record_decision', arguments: { record: { record_id: 'ord-7', outcome: 'refund', reason: 'within 14 days of delivery' } } });
console.log('The agent gets back:', JSON.stringify(kept.structuredContent));
const gone = once(server, 'exit');
server.stdin.end();
await gone;

const text = fs.readFileSync(journal, 'utf8');
const { record } = JSON.parse(text.split('\n')[1]);
console.log('The journal holds:', JSON.stringify(record));
const intact = !verifyJournal(text).lines.some((l) => l.failed);
console.log(`Journal intact: ${intact}\nJournal: ${journal}`);
process.exit(intact && record.source === 'mcp.agent-statement' ? 0 : 1);
