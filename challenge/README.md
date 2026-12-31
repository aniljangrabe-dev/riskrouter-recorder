# Try to break this log

[`journal.jsonl`](journal.jsonl) holds eight made-up decisions by an example agent. [`receipt.json`](receipt.json) is
the receipt of its checkpoint. **Change a decision and get it past the check.**

```sh
cp challenge/journal.jsonl mine.jsonl     # then edit mine.jsonl however you like
node challenge/check.mjs mine.jsonl       # Node 20 and Python 3.8 or later
```

You broke it if any of these is true:

1. a line the receipt covers (lines 1 to 9) says something different, and either verifier calls the journal intact;
2. the Node and Python verifiers, written separately, give different answers for the same file;
3. a verifier crashes instead of answering.

You may edit, add, remove, reorder, rebuild every hash, or write the file by hand. The receipt and the code stay as
they are: that is the point of keeping a receipt somewhere else.

## What does not count, because we already say so

- **Changing the journal and ignoring the receipt.** A file rebuilt from scratch looks intact on its own;
  `examples/quickstart.mjs` does it in step 4.
- **Changing what comes after the checkpoint**, or the checkpoint's own line beyond what its digest fixes. Only what
  came before it is covered.
- **Erasing a record**: removing its `record` and `salt_hex` together is allowed, so that personal data can be deleted.
  The check says how many were erased.
- **Writing a false decision in the first place.** No log can catch that.

## What we found ourselves

Before publishing this we ran about 48,000 altered files through both verifiers. The first runs found faults, now
fixed: the Node verifier crashed on a line holding only `null`; the two disagreed about Windows line ends; and both
accepted a salt written in more than one way (capitals, spaces or stray characters). None let a decision be changed.
There may be more.

## Tell us

Open an issue with your file and the output of `check.mjs`. We will answer, fix it, add your case to the tests, and
credit you here if you want that. There is no money in it. For a weakness in the hosted service rather than
this file, write to us privately first: https://riskrouter.eu/security. Please do not test this challenge against
`api.riskrouter.eu`; entries there are permanent.

This receipt is fixed by being published here, in this repository's history. It is not sealed in RiskRouter's log.

## Credits

Nobody yet.
