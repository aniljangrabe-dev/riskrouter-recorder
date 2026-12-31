"""LangChain middleware: an agent's whole run, one record, nothing sent. The model answers from a script.

    pip install langchain
    python3 examples/langchain_middleware.py [folder]

SPDX-License-Identifier: Apache-2.0"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from langchain.agents import create_agent  # noqa: E402
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel  # noqa: E402
from langchain_core.messages import AIMessage  # noqa: E402
from langchain_core.tools import tool  # noqa: E402
from riskrouter_recorder import Recorder, verify_journal  # noqa: E402
from riskrouter_recorder.langchain import EvidenceMiddleware  # noqa: E402

journal = os.path.join(sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="evidence-"), "langchain-middleware.jsonl")


@tool
def order_status(ref: str) -> str:
    """Look up an order by reference."""
    return "order %s: delivered, 9 days ago" % ref


class Scripted(GenericFakeChatModel):  # put your own chat model here
    def bind_tools(self, tools, **kwargs):
        return self


model = Scripted(messages=iter([
    AIMessage(content="", tool_calls=[{"name": "order_status", "args": {"ref": "ord-7"}, "id": "call-1"}]),
    AIMessage(content="Refund: within 14 days of delivery.")]))

recorder = Recorder(api_key="", journal=journal)  # a key here, or RISKROUTER_API_KEY without this argument, sends digests
evidence = EvidenceMiddleware(recorder, fields={"system_ref": "refund-agent", "system_version": "1.0"})
agent = create_agent(model, [order_status], middleware=[evidence])  # first in the list
print("The agent said:", agent.invoke({"messages": [("user", "May we refund ord-7?")]})["messages"][-1].text)
evidence.close()
recorder.close()

with open(journal, encoding="utf-8") as fh:
    text = fh.read()
record = json.loads(text.splitlines()[1])["record"]
print("The record of that run (digests of the text, never the text):")
print(json.dumps(record, indent=2))
ok, lines = verify_journal(text)
print("Journal intact:", ok, "\nJournal:", journal)
sys.exit(0 if ok and [s["type"] for s in record["steps"]] == ["generation", "tool", "generation"] else 1)
