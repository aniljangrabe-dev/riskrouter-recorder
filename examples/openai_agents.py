"""OpenAI Agents SDK: one run, one record, nothing sent to us or to OpenAI. The model answers from a script, so no
model key is needed.

    pip install openai-agents
    python3 examples/openai_agents.py [folder]

SPDX-License-Identifier: Apache-2.0"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from agents import Agent, Model, ModelResponse, Runner, Usage, function_tool, set_trace_processors  # noqa: E402
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText  # noqa: E402
from riskrouter_recorder import Recorder, verify_journal  # noqa: E402
from riskrouter_recorder.agents import EvidenceTracingProcessor  # noqa: E402

journal = os.path.join(sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="evidence-"), "openai-agents.jsonl")


@function_tool
def order_status(ref: str) -> str:
    """Look up an order by reference."""
    return "order %s: delivered, 9 days ago" % ref


class Scripted(Model):
    """Stands in for a model. Delete it, and leave model= out below, to use a real one."""

    def __init__(self):
        self.turns = [
            ResponseFunctionToolCall(type="function_call", call_id="c1", name="order_status", arguments='{"ref": "ord-7"}'),
            ResponseOutputMessage(id="m1", type="message", role="assistant", status="completed",
                                  content=[ResponseOutputText(type="output_text", text="Refund: within 14 days of delivery.", annotations=[])]),
        ]

    async def get_response(self, *args, **kwargs):
        return ModelResponse(output=[self.turns.pop(0)], usage=Usage(), response_id=None)

    def stream_response(self, *args, **kwargs):
        raise NotImplementedError


recorder = Recorder(api_key="", journal=journal)  # a key here, or RISKROUTER_API_KEY without this argument, sends digests
# set_trace_processors replaces the SDK's own exporter, which sends traces to OpenAI; add_trace_processor keeps it.
set_trace_processors([EvidenceTracingProcessor(recorder, fields={"system_ref": "refund-agent", "system_version": "1.0"})])
agent = Agent(name="refund_agent", instructions="Decide refunds.", tools=[order_status], model=Scripted())
print("The agent said:", Runner.run_sync(agent, "May we refund ord-7?").final_output)
recorder.close()

with open(journal, encoding="utf-8") as fh:
    text = fh.read()
record = json.loads(text.splitlines()[1])["record"]
print("The record of that run (digests of the text, never the text):")
print(json.dumps(record, indent=2))
ok, lines = verify_journal(text)
print("Journal intact:", ok, "\nJournal:", journal)
sys.exit(0 if ok and "tool" in [s["type"] for s in record["steps"]] else 1)
