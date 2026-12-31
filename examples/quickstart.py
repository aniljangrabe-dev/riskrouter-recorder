"""The same five minutes in Python: no account, nothing installed, nothing sent.

    python3 examples/quickstart.py [folder]

SPDX-License-Identifier: Apache-2.0"""
import copy
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from riskrouter_recorder import Recorder, journal_line_hash, record_digest, verify_journal  # noqa: E402

folder = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="evidence-")
journal = os.path.join(folder, "evidence.jsonl")
if os.path.exists(journal):
    sys.exit("%s is already there; choose an empty folder" % journal)


def show(title, result):
    print("\n" + title)
    for status, message in result[1]:
        print("  %-5s %s" % ("NOTE" if status == "SKIP" else status, message))
    return result[0]


def write(ls):
    return "".join(json.dumps(l, ensure_ascii=False) + "\n" for l in ls)


# 1. Record what the agent decided. api_key="" means nothing leaves this machine, whatever your environment holds.
recorder = Recorder(api_key="", journal=journal)
for ref, outcome in (("req-1", "refund"), ("req-2", "refuse"), ("req-3", "refer to a person")):
    recorder.record({"kind": "ai.decision", "record_id": ref, "model": "support-agent-v1", "outcome": outcome})
# A receipt for the journal as it stands: keep it somewhere the person who can edit the journal cannot reach.
mark = recorder.checkpoint()
recorder.close()
with open(journal, encoding="utf-8") as fh:
    text = fh.read()
lines = [json.loads(l) for l in text.splitlines()]
receipt = {"format": "riskrouter-record-bundle|1", "salt_hex": mark["salt_hex"],
           "record": next(l["record"] for l in lines if l.get("record_digest") == mark["record_digest"])}
ok = [show("1. The journal as written", verify_journal(text))]

# 2. Somebody edits one decision.
edited = copy.deepcopy(lines)
edited[2]["record"]["outcome"] = "refund"
ok.append(not show('2. One decision edited: "refuse" became "refund"', verify_journal(write(edited))))

# 3. Somebody removes one.
ok.append(not show("3. One decision removed", verify_journal(write(lines[:2] + lines[3:]))))

# 4. Somebody who knows the format edits it and rebuilds every hash after it. The file alone cannot show this.
rebuilt = copy.deepcopy(edited)
rebuilt[2]["record_digest"] = record_digest(rebuilt[2]["salt_hex"], rebuilt[2]["record"])
for i in range(1, len(rebuilt)):
    line = rebuilt[i]
    line["prev"] = journal_line_hash(rebuilt[i - 1])
    if line["record"]["kind"] == "journal.checkpoint":
        line["record"]["head"] = line["prev"]
        line["record_digest"] = record_digest(line["salt_hex"], line["record"])
ok.append(show("4. The same edit, with the whole journal rebuilt around it: the file alone looks fine", verify_journal(write(rebuilt))))

# 5. With the receipt, it shows.
ok.append(not show("5. The rebuilt journal, checked against the receipt kept elsewhere", verify_journal(write(rebuilt), [receipt])))

with open(os.path.join(folder, "receipt.json"), "w", encoding="utf-8") as fh:
    json.dump(receipt, fh, indent=2)
print("""
Your journal: %s
Check it yourself: PYTHONPATH=python python3 -m riskrouter_recorder.journal verify %s --receipt %s

Step 4 is why the receipt matters. If you hold the journal and the receipt, others still have to trust you. Sealing the
checkpoint in a log you do not control removes that: https://riskrouter.eu/integrate?src=gh-recorder#get-a-key"""
      % (journal, journal, os.path.join(folder, "receipt.json")))
if not all(ok):
    sys.exit("\nThis run did not go as described above. Please open an issue.")
