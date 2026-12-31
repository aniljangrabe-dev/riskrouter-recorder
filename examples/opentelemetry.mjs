/**
 * OpenTelemetry: a span that carries evidence.kind becomes a record; every other span is left alone. Nothing is sent.
 *
 *   npm install @opentelemetry/sdk-trace-base
 *   node examples/opentelemetry.mjs [folder]
 *
 * SPDX-License-Identifier: Apache-2.0
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { BasicTracerProvider } from '@opentelemetry/sdk-trace-base';
import { createRecorder, EvidenceSpanProcessor, verifyJournal } from '../js/recorder.mjs';

const journal = path.join(process.argv[2] || fs.mkdtempSync(path.join(os.tmpdir(), 'evidence-')), 'opentelemetry.jsonl');
const recorder = createRecorder({ apiKey: '', journal });   // a key here, or RISKROUTER_API_KEY without this option, sends digests
const provider = new BasicTracerProvider({ spanProcessors: [new EvidenceSpanProcessor(recorder)] });
const tracer = provider.getTracer('refunds');

tracer.startSpan('http GET /orders/ord-7').end();           // an ordinary span: not evidence
const span = tracer.startSpan('refund_decision');
span.setAttributes({ 'evidence.kind': 'ai.decision', 'evidence.record_id': 'ord-7', 'evidence.outcome': 'refund' });
span.end();
await provider.shutdown();
await recorder.close();

const text = fs.readFileSync(journal, 'utf8');
const records = text.trimEnd().split('\n').slice(1).map((l) => JSON.parse(l).record);
console.log('Two spans, one of them a decision. The record:');
console.log(JSON.stringify(records[0], null, 2));
const intact = !verifyJournal(text).lines.some((l) => l.failed);
console.log(`Journal intact: ${intact}\nJournal: ${journal}`);
process.exit(intact && records.length === 1 && records[0].fields.outcome === 'refund' ? 0 : 1);
