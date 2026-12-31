# LangChain: a record of each agent run

`EvidenceMiddleware` keeps one record per run of an agent made with `create_agent`, in a journal on your own machine
that shows if anyone changed it. No account, and nothing is sent unless you give a key.

```sh
pip install langchain "riskrouter-recorder>=0.4.0"
# if pip finds no 0.4.0 yet:
pip install langchain "git+https://github.com/aniljangrabe-dev/riskrouter-recorder#subdirectory=python"
```

```python
from langchain.agents import create_agent
from riskrouter_recorder import Recorder
from riskrouter_recorder.langchain import EvidenceMiddleware

recorder = Recorder(journal="evidence.jsonl")
evidence = EvidenceMiddleware(recorder, fields={"system_ref": "refund-agent", "system_version": "1.0"})
agent = create_agent(model, tools, middleware=[evidence])     # first in the list
```

Check the journal at any time:

```sh
python -m riskrouter_recorder.journal verify evidence.jsonl
```

A runnable example with a scripted model: [`examples/langchain_middleware.py`](../examples/langchain_middleware.py).

## What a record holds

The run's id, times and outcome, and a step for each model call and tool call: its name, times, and SHA-256 digests of
what went in and came out. Prompts, arguments and answers are not kept, with one exception: **when a run fails, the
error's message is kept as text**, up to 300 characters. `include_content=True` keeps all the text in your journal.
Neither is ever sent.

| Outcome | When |
| --- | --- |
| `completed` | The agent finished |
| `error` | A model or tool call failed and nothing recovered it |
| `unfinished` | It was paused for a person and not resumed within `idle_seconds` (an hour), or the process ended first |

A run resumed after it was recorded as unfinished, or in another process, has a second record with the same `run_id`
and `resumed: true`.

## Good to know

- **Put it first in `middleware`.** Then a call that a retry middleware saved is a completed step, not a failed run.
- A fault in the recorder is logged and never reaches the agent. It changes nothing the agent does.
- A process that is killed records nothing for the runs it had open.
- One process per journal: its lines are linked, so it has one writer.
- With `RISKROUTER_API_KEY` set, the salted digest of each record is sent to an evidence log. Entries there are
  permanent, and a free sandbox key takes 50 a day.
- LangGraph without `create_agent`, or LangChain.js: use the callback handler
  ([Python](../examples/langchain_agent.py), [`js/README.md`](../js/README.md)).

It does not show that a decision was right, or that an agent ran only where this was installed.
