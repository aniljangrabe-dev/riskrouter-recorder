# riskrouter-recorder (Node)

Evidence from where decisions are already made. Each record stays in your own journal; only
SHA-256(salt || RFC 8785 of the record) and its kind are sent, in batches, to a log that speaks the
RiskRouter evidence API (https://riskrouter.eu/spec), or to none. Node 20 or later, no dependencies.

    npm install riskrouter-recorder

The same files are published at https://riskrouter.eu/kit/recorder/js/ if you would rather copy them into
your project: import them by path (`./recorder.mjs`) and run the tools as `node <file>.mjs`.

The command-line tools are run with the package named: `npx -p riskrouter-recorder riskrouter-logseal`.
A bare `npx riskrouter-logseal` would look for a different package called `riskrouter-logseal`, which is
not ours.

```js
import { createRecorder, withEvidence, EvidenceSpanProcessor } from 'riskrouter-recorder';

const recorder = createRecorder({ apiKey: process.env.RISKROUTER_API_KEY, journal: './evidence.jsonl' });

// 1. Directly
recorder.record({ kind: 'ai.decision', record_id: 'dec-2291', model: 'credit-v4', outcome: 'refer' });

// 2. Around a function that decides (digests of arguments and result by default)
const decide = withEvidence(recorder, scoreApplication, { kind: 'ai.decision' });

// 3. From OpenTelemetry: spans with evidence.kind become records
provider.addSpanProcessor(new EvidenceSpanProcessor(recorder));
span.setAttributes({ 'evidence.kind': 'ai.decision', 'evidence.outcome': 'refer' });

// Later: what a supervisor checks offline, with either RiskRouter verifier
const bundle = await recorder.bundle(record_digest);
await recorder.close();   // sends what is pending
```

## The journal shows if anyone changed it (0.3.0)

With no key, nothing is sent, and the journal is still a log you can check: every line is numbered and linked to the
one before. Edit, remove, add or move a line and the check says which.

```js
const recorder = createRecorder({ journal: './evidence.jsonl' });
recorder.record({ kind: 'ai.decision', record_id: 'req-1', outcome: 'refund' });
recorder.checkpoint();        // fixes everything before it; its receipt belongs somewhere else
```

    npx -p riskrouter-recorder riskrouter-journal verify evidence.jsonl [--receipt checkpoint.json]

A journal rebuilt from scratch looks intact on its own. A checkpoint's receipt kept elsewhere, or the checkpoint sealed
in a log you do not control, is what shows it. Nothing here shows that what was written was true. Examples for
LangChain, the OpenAI Agents SDK, OpenTelemetry and MCP, and a challenge to break it:
https://github.com/aniljangrabe-dev/riskrouter-recorder.

## Files you keep elsewhere

A record can name a file it does not contain, such as a call recording (`mifid.call-recording`), an
invoice or a release: `await digestFile(path)` streams its SHA-256, and the file stays where it is.

## Completeness chains

With a chain secret, every record goes in a numbered chain, so a record later left out is a gap an
auditor sees (https://riskrouter.eu/spec#chains). The recorder adds `chain_tag`, `chain_seq` and
`chain_prev` itself, and carries on from its journal after a restart. One process writes a given chain.

```js
const recorder = createRecorder({ chainSecret: process.env.RISKROUTER_CHAIN_SECRET, chain: 'advice-desk' });
recorder.record({ kind: 'mifid.suitability', record_id: 'stmt-4411', advice: '...' });
const bundle = await recorder.completeness();   // the log's signed statement and every record of the chain
```

## Sealing at the OpenTelemetry Collector: `otlp-sealer`

No recorder library inside the application: the Collector exports to the sealer like to any OTLP/HTTP
backend, and spans and log records with the attribute `evidence.kind` become records. Everything else is
acknowledged and dropped.

```sh
RISKROUTER_API_KEY=... npx -p riskrouter-recorder riskrouter-otlp-sealer --port 4319 --journal /var/lib/evidence/journal.jsonl [--chain otel]
```

```yaml
exporters:
  otlphttp/riskrouter: { endpoint: http://127.0.0.1:4319, encoding: json, compression: none }
```

A batch is answered only after it is journalled, so the Collector retries what was not kept. Set
`RISKROUTER_SEALER_TOKEN` to require a bearer token. JSON encoding only.

## Agents: LangChain.js, LangGraph.js, the OpenAI Agents SDK, and MCP

Each agent run becomes one record, with its tool calls, model calls, handoffs, guardrails and graph
nodes as steps. Steps keep content digests (SHA-256 of the text), never the text, unless you pass
`includeContent: true`, which keeps the text in your journal; it is still never sent. No framework is a
dependency. More: https://riskrouter.eu/integrate#recorders.

```js
import { evidenceCallbackHandler, EvidenceTracingProcessor } from 'riskrouter-recorder/agents';
const fields = { system_ref: 'claims-agent', system_version: '2.3' };

await graph.invoke(state, { callbacks: [evidenceCallbackHandler(recorder, { fields })] });   // LangChain.js / LangGraph.js
addTraceProcessor(new EvidenceTracingProcessor(recorder, { fields }));                       // @openai/agents
```

In LangChain.js a nested call is part of the run only when it is given the run's config, as LangChain
asks: `RunnableLambda.from(async (input, config) => tool.invoke(args, config))`.

**MCP.** `riskrouter-recorder-mcp` (`mcp-server.mjs`) gives any MCP client (Claude, an IDE, an agent framework) a
`record_decision` tool. What it records is the agent's own statement of what it decided, and each record
says so (`source: "mcp.agent-statement"`); the framework adapters above record what the agent did. It
never returns a record or a salt to the agent.

```json
{ "mcpServers": { "evidence": { "command": "npx", "args": ["-y", "-p", "riskrouter-recorder", "riskrouter-recorder-mcp"],
  "env": { "RISKROUTER_API_KEY": "...", "RISKROUTER_JOURNAL": "/var/lib/agent/evidence.jsonl", "RISKROUTER_KINDS": "ai.decision" } } } }
```

- **Nothing is lost.** A record is written to the journal, and synced, before its digest is sent; an
  outage leaves it pending and the next flush sends it. A digest whose confirmation was lost in
  transit may be sent twice; both leaves prove the record.
- **Nothing is claimed.** `recorded` is written only from the log's answer, with its leaf index.
- **No lock-in.** Any compatible log (`api`, or `RISKROUTER_BASE`), including your own instance; with
  no key, nothing is sent and the journal keeps everything.
- **Your journal is yours.** It holds your records (mode 0600): keep it, back it up, and erase from it
  what data-protection law requires you to erase. It is not the append-only log.

Source: https://github.com/aniljangrabe-dev/riskrouter-recorder. Licence: Apache-2.0 (`LICENSE`), like the verifiers,
the conformance suite and the integration kit (https://github.com/aniljangrabe-dev/riskrouter-verify); the service itself is not licensed.

## Sealed security logs: `logseal`

Seal any log stream segment by segment, so that after an incident you can show that no sealed segment was
changed, removed or added. Each segment is written once to your own archive; only the salted digest of its
`security.log-segment` record (pack `nis2`) is sent. The log lines never leave your storage.

    journalctl -f -o short-iso | npx -p riskrouter-recorder riskrouter-logseal --source auth-server --archive /var/lib/logseal --lines 1000 --seconds 60
    npx -p riskrouter-recorder riskrouter-logseal verify --archive /var/lib/logseal --journal evidence-journal.jsonl

For an investigator, export a range: the segments, each segment's bundle with the log's proof, and a
manifest of every file's SHA-256, whose own digest is sealed so the handover is evidence too.

    npx -p riskrouter-recorder riskrouter-logseal export --source auth-server --archive /var/lib/logseal --from 240 --to 260 --out ./export-sec-0007 --by soc-analyst-4
    npx -p riskrouter-recorder riskrouter-logseal verify-export ./export-sec-0007

It detects nothing and names no attacker, and it cannot protect lines a machine writes after it has been
taken over: run it on a log collector the watched systems cannot reach. https://riskrouter.eu/security-logs

## Rows in your database: `dbseal`

Seal the rows of a PostgreSQL table as they are written, with no integration code. `install` prints SQL you read
and apply yourself: a queue in a schema `riskrouter`, and a trigger that copies each inserted, updated or deleted
row (as `to_jsonb(row)::text`) into it in the same transaction. `run` seals each queued row as a `db.row` record:
the table, the row's key, the operation and the SHA-256 of the row's text. The row stays in your database; only
the record's salted digest is sent, and a row is marked sealed in `riskrouter.seal_done` only once the log has
recorded it. It talks to the database through `psql`; no driver.

    npx -p riskrouter-recorder riskrouter-dbseal install --table public.suitability_reports --key id | psql "$DATABASE_URL"
    RISKROUTER_API_KEY=rr_... npx -p riskrouter-recorder riskrouter-dbseal run --db "$DATABASE_URL" --chain
    npx -p riskrouter-recorder riskrouter-dbseal verify --db "$DATABASE_URL" --table public.suitability_reports

`verify` checks that every sealed row's text still gives its sealed SHA-256, that no queued row was skipped, and
that each row of the table as it is now is the row as last sealed (one that differs was changed with the trigger
switched off). With `--chain` and `RISKROUTER_CHAIN_SECRET`, each table is a completeness chain.

## Files as they land in a folder: `folderseal`

Watch a folder (a shared drive, a synced SharePoint or OneDrive library, a scanner's output) and seal each new or
changed file once it has settled, with the record `/seal` makes: its SHA-256, size and path. A receipt is written
to `.riskrouter-receipts` only once the log has recorded the seal; https://riskrouter.eu/check and the verifiers
check it offline. Nothing is uploaded, and the files are never touched. A changed file is sealed again, naming
the version before.

    RISKROUTER_API_KEY=rr_... npx -p riskrouter-recorder riskrouter-folderseal --folder ./advice-files --chain
    RISKROUTER_API_KEY=rr_... npx -p riskrouter-recorder riskrouter-folderseal --folder ./advice-files --once   # from a scheduled task
    npx -p riskrouter-recorder riskrouter-folderseal verify --folder ./advice-files

## The inspector's file: `inspector`

Everything a journal sealed in a period, from any of these tools, as one new folder anyone can check without us:
a receipt per record, a completeness statement per chain, the log's public key, an `index.html` that lists every
record and says how to check it (it runs no script and makes no request), and a manifest of every file's SHA-256,
whose own digest is sealed so the handover is evidence too. It holds your records and salts: hand it only to whom
you would show the records.

Each record also gets a page of its own in `records/`, an evidence dossier for a person rather than a verifier: what
the receipt shows (this record, exactly as shown, was sealed at that time and has not changed since), which article
each field relates to according to the record's regime pack, whether every field the pack lists as required is
present, and, as plainly, what it does not show: that the content is true, that any law was complied with, or that a
court will accept it. The pack used is kept in `packs/`, fetched from https://riskrouter.eu/packs, or read from a
folder you name with `--packs` (the copies in the public verifier repository work offline).

    RISKROUTER_API_KEY=rr_... npx -p riskrouter-recorder riskrouter-inspector --journal ./advice-files/.riskrouter-receipts/evidence-journal.jsonl \
      --from 2026-10-01 --to 2026-10-31 --chain folder:advice-files --title "Advice files, October 2026" --out ./inspector-2026-10
    npx -p riskrouter-recorder riskrouter-inspector verify ./inspector-2026-10

## Further reading

- How to prove a log was not altered (salted hashes, RFC 6962 Merkle trees, witnesses, time stamps, and their limits): https://riskrouter.eu/guide-prove-log-not-altered
- Database log or tamper-evident ledger: https://riskrouter.eu/guide-database-log-vs-ledger
- What the AI Act asks of your logs: https://riskrouter.eu/guide-ai-act-logs
- DORA incident records: https://riskrouter.eu/guide-dora-incident-records
- How long to keep AML records: https://riskrouter.eu/guide-aml-record-retention
