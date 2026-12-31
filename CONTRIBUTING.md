# Contributing

Bug reports, questions and pull requests are welcome, and so is "I tried this and got stuck here".

**Somewhere to start:** the issues marked
[good first issue](https://github.com/aniljangrabe-dev/riskrouter-recorder/labels/good%20first%20issue). Each says which file
to look at and how to know it is done. Say in the issue that you are on it, so that two people do not do the same work.

## How a change lands

This repository is a copy of one folder of RiskRouter's private repository. We read your pull request here, run it
against the full tests, apply it at the source with you as co-author (`Co-authored-by`), and it comes back here with
the next copy. Your pull request is then closed, not merged, with a link to the commit that carries it.

Much of the upkeep here is done with an AI assistant, Claude, and what it writes says so. A person,
Anil Jangra, is responsible for the project.

## Before you send it

```sh
node examples/quickstart.mjs && python3 examples/quickstart.py
node examples/mcp-client.mjs
node challenge/check.mjs challenge/journal.jsonl     # "Nothing under the receipt is different" (it exits 1)
```

- **No dependencies** in the recorders: Python's standard library and Node's built-in modules only. Frameworks are
  used by shape, never imported.
- **Both languages, or say which one.** The Python and Node recorders write the same journal. If a change to the format
  is needed, open an issue first: the format is frozen, because journals written today must be checkable years from now.
- **A failure never reaches the agent,** and nothing is reported as recorded unless the log confirmed it.
- **A record never leaves the machine.** Only its salted digest and its kind do.
- One change per pull request, with the case that failed before it.

Contributions are under the Apache License 2.0, like the rest of this repository. Security problems in the hosted
service go to https://riskrouter.eu/security, not in an issue.
