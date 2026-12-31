"""LangChain: one agent run, one record, nothing sent. The model answers from a script, so no model key is needed.

    pip install langchain-core
    python3 examples/langchain_agent.py [folder]

SPDX-License-Identifier: Apache-2.0"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from langchain_core.language_models.fake_chat_models import FakeListChatModel  # noqa: E402
from langchain_core.runnables import RunnableLambda  # noqa: E402
from langchain_core.tools import tool  # noqa: E402
from riskrouter_recorder import Recorder, verify_journal  # noqa: E402
from riskrouter_recorder.agents import EvidenceCallbackHandler  # noqa: E402

journal = os.path.join(sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="evidence-"), "langchain.jsonl")


@tool
def order_status(ref: str) -> str:
    """Look up an order by reference."""
    return "order %s: delivered, 9 days ago" % ref


model = FakeListChatModel(responses=["Refund: within 14 days of delivery."])  # put your own chat model here


def decide(ref):
    return model.invoke("May we refund this? " + order_status.invoke({"ref": ref})).content


recorder = Recorder(api_key="", journal=journal)  # a key here, or RISKROUTER_API_KEY without this argument, sends digests
handler = EvidenceCallbackHandler(recorder, fields={"system_ref": "refund-agent", "system_version": "1.0"})
print("The agent said:", RunnableLambda(decide, name="refund_decision").invoke("ord-7", config={"callbacks": [handler]}))
recorder.close()

with open(journal, encoding="utf-8") as fh:
    text = fh.read()
record = json.loads(text.splitlines()[1])["record"]
print("The record of that run (digests of the text, never the text):")
print(json.dumps(record, indent=2))
ok, lines = verify_journal(text)
print("Journal intact:", ok, "\nJournal:", journal)
sys.exit(0 if ok and [s["type"] for s in record["steps"]] == ["tool", "generation"] else 1)
