# Hermes Agent: a log of what it did that shows if it was changed

```sh
hermes plugins install aniljangrabe-dev/riskrouter-recorder --enable
hermes evidence
```

The first line installs this repository as a plugin (restart the gateway if you run one). From then on each turn is one
record in a journal in `~/.hermes/evidence/`. The second checks every journal and exits 1 if one was changed.

No account is needed, and nothing leaves your machine.

## What it does

It only listens, through Hermes's own hooks: it blocks no tool, changes no prompt and adds no tool for the model. A
fault in it is logged and never reaches the agent. Each record holds the turn's times, model, outcome (`completed`,
`interrupted` or `unfinished`) and one step per tool call: its name, status, duration, and SHA-256 digests of the
arguments and the result, not the text.

| Setting | |
| --- | --- |
| `RISKROUTER_HERMES_DIR` | Keep the journals somewhere else |
| `RISKROUTER_HERMES_CONTENT=1` | Keep the text of arguments, results and tool errors in the journal too |
| `RISKROUTER_API_KEY` | Also send each record's salted digest to an evidence log, where entries are permanent. A free sandbox key takes 50 a day |

## What it does not show

- **An agent with a terminal can reach these files.** A changed line shows. A journal deleted, or rebuilt whole, does
  not, unless its digest was sealed outside the machine (`RISKROUTER_API_KEY`) or you keep copies elsewhere.
- It records what Hermes reports about its tools, not what a command then did on your system.
- With a key, a digest that could not be sent before Hermes closed stays in its journal and is not sent later.
- A Hermes that is killed records nothing for the turn it was in.

Tested by hand with Hermes Agent 0.19.0 from PyPI: installed with the command above, one real turn with a terminal
command, and the check. This is not a Nous Research product and they have not reviewed it.
