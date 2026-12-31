#!/usr/bin/env node
/**
 * gate-proxy: seal before act at a network boundary (docs/seal-before-act.md, "At a network boundary").
 *
 * gate.mjs gates a function call inside an agent's own code. This puts the same gate in front of a service: a reverse
 * proxy that the agent (or anything else) calls instead of the service. A request that changes something (POST, PUT,
 * PATCH, DELETE by default) is sealed first as an `ai.action-intent` record (the service and the method as the tool,
 * the SHA-256 of the method, the path with its query, the content type and the body as the arguments) and is
 * forwarded only once the log has confirmed it. The service's answer is sealed as the `ai.action-outcome`: its status
 * and the SHA-256 of its body. If the log cannot confirm the intent, the request is answered 503 and never reaches the
 * service: the gate fails closed. Reads (GET, HEAD, OPTIONS) pass straight through unless every method is gated.
 *
 * Each answer carries the intent's and the outcome's digests (riskrouter-intent, riskrouter-outcome headers), and
 * gateEvidence() in gate.mjs turns them into a riskrouter-gate|1 file both verifiers check.
 *
 * What it does not do: gate traffic that does not pass through it. Make it the only route: point the agent's tool at
 * it and block the service's address from the agent's network (a firewall or egress rule, which is yours to set). Only
 * digests reach the log; the request and the answer stay between the agent, the proxy and the service.
 *
 *   RISKROUTER_API_KEY=... node gate-proxy.mjs --upstream https://payments.internal.example --port 8089 \
 *     --system-ref payments-agent [--tool payments-api] [--journal gate-journal.jsonl] [--gate-all]
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import http from 'node:http';
import crypto from 'node:crypto';
import { sealBeforeAct, GateClosed } from './gate.mjs';

const HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length']);
const READS = new Set(['GET', 'HEAD', 'OPTIONS']);
const MAX_BODY = 16 * 1024 * 1024;
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

function readBody(req) {
  return new Promise((resolve, reject) => {
    const parts = []; let n = 0;
    req.on('data', (c) => { n += c.length; if (n > MAX_BODY) { reject(Object.assign(new Error('the request body is larger than the gate takes (16 MiB)'), { status: 413 })); req.destroy(); } else parts.push(c); });
    req.on('end', () => resolve(Buffer.concat(parts)));
    req.on('error', reject);
  });
}

/**
 * A gate in front of `upstream`. Returns an http.Server (not yet listening).
 * recorder: from createRecorder, with a key. gateAll: gate reads too. fetchImpl: how the service is called.
 */
export function createGateProxy({ recorder, upstream, systemRef, tool = null, gateAll = false, fetchImpl = fetch, actionId = () => `act-${crypto.randomUUID()}` }) {
  if (!recorder || !upstream || !systemRef) throw new Error('recorder, upstream and systemRef are required');
  const base = new URL(upstream);
  // The tool is a reference of yours (pack ai-act): the service's host by default. The path is not in it, since a path
  // can hold a name or an identifier; it is in the arguments' digest with the query and the body.
  tool = String(tool || `http:${base.host}`).replace(/[^A-Za-z0-9._:/-]/g, '-').slice(0, 120);
  const forward = async (req, body) => {
    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k.toLowerCase())) headers[k] = v;
    const url = new URL(req.url, base);
    if (url.origin !== base.origin) throw Object.assign(new Error('the request names another host'), { status: 400 });
    const r = await fetchImpl(url, { method: req.method, headers, body: READS.has(req.method) ? undefined : body, redirect: 'manual' });
    return { status: r.status, headers: r.headers, body: Buffer.from(await r.arrayBuffer()) };
  };
  const send = (res, answer, extra = {}) => {
    const headers = {};
    answer.headers?.forEach?.((v, k) => { if (!HOP.has(k) && k !== 'content-encoding') headers[k] = v; });
    res.writeHead(answer.status, { ...headers, ...extra, 'content-length': answer.body.length });
    res.end(answer.body);
  };
  return http.createServer(async (req, res) => {
    let body;
    try { body = await readBody(req); } catch (e) { res.writeHead(e.status || 400, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: e.message })); return; }
    try {
      if (READS.has(req.method) && !gateAll) { send(res, await forward(req, body)); return; }
      const args = { method: req.method, path_and_query: req.url, content_type: req.headers['content-type'] || null, body_sha256: sha(body) };
      let answer = null;
      const out = await sealBeforeAct(recorder, {
        systemRef, actionId: actionId(req), tool: `${tool}.${req.method.toLowerCase()}`, args,
        act: async () => { answer = await forward(req, body); return { status: answer.status, body_sha256: sha(answer.body) }; }
      });
      send(res, answer, { 'riskrouter-intent': out.intent, 'riskrouter-outcome': out.outcome });
    } catch (e) {
      if (e instanceof GateClosed) {
        res.writeHead(503, { 'content-type': 'application/json', 'riskrouter-intent': e.intent_digest || '' });
        res.end(JSON.stringify({ error: 'gate closed', message: e.message, forwarded: false }));
        return;
      }
      if (!res.headersSent) { res.writeHead(e.status || 502, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: e.status ? e.message : 'the service could not be reached', forwarded: !e.status })); }
    }
  });
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  const argv = process.argv.slice(2);
  const opt = (n) => { const i = argv.indexOf(n); return i === -1 ? undefined : argv[i + 1]; };
  if (!opt('--upstream') || !opt('--system-ref')) {
    console.error('usage: RISKROUTER_API_KEY=... node gate-proxy.mjs --upstream <url> --system-ref <ref> [--port 8089] [--journal f.jsonl] [--gate-all]');
    process.exit(2);
  }
  const { createRecorder } = await import('./recorder.mjs');
  const recorder = createRecorder({ journal: opt('--journal') || 'gate-journal.jsonl', flushIntervalMs: 3600e3, onError: (e) => console.error(`recorder: ${e.message}`) });
  const port = Number(opt('--port') || 8089);
  createGateProxy({ recorder, upstream: opt('--upstream'), systemRef: opt('--system-ref'), tool: opt('--tool'), gateAll: argv.includes('--gate-all') })
    .listen(port, '127.0.0.1', () => console.log(`gate in front of ${opt('--upstream')} on http://127.0.0.1:${port}; changes are sealed before they are forwarded`));
}
