"""
The LangChain middleware, against the real create_agent, and the Hermes plugin, called as Hermes 0.19.0
calls it (docs/agent-adapters.md). Nothing here needs a log: tests/agents.test.mjs runs it, and
REQUIRE_AGENTS (CI) refuses a skip.
"""
import asyncio
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from riskrouter_recorder import Recorder, verify_journal  # noqa: E402
from riskrouter_recorder.agents import content_digest  # noqa: E402

try:
    from langchain.agents import create_agent
    from langchain.agents.middleware import HumanInTheLoopMiddleware, ToolRetryMiddleware
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
    from langchain_core.messages import AIMessage
    from langchain_core.tools import tool
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.types import Command
    from riskrouter_recorder.langchain import EvidenceMiddleware
except ImportError:
    create_agent = None
SECRET = "applicant-SECRET-4471"
ASK = {"messages": [("user", "Refund %s?" % SECRET)]}
THREAD = {"configurable": {"thread_id": "1"}}


def read(folder):
    out = []
    for name in sorted(os.listdir(folder)):
        with open(os.path.join(folder, name), encoding="utf-8") as fh:
            text = fh.read()
        assert verify_journal(text)[0], text
        out += [json.loads(l)["record"] for l in text.splitlines()[1:] if json.loads(l)["type"] == "pending"]
    return out


@unittest.skipUnless(create_agent, "langchain not installed")
class LangChainMiddleware(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="rr-mw-")
        self.recorder = Recorder(api_key="", journal=os.path.join(self.dir, "j.jsonl"), start_thread=False)
        self.evidence = EvidenceMiddleware(self.recorder, fields={"system_ref": "claims"})
        self.failures = 0

    def agent(self, *others, **kw):
        test = self

        class Scripted(GenericFakeChatModel):
            def bind_tools(self, tools, **k):
                return self

        @tool
        def look_up(ref: str) -> str:
            """Look up."""
            if test.failures:
                test.failures -= 1
                raise ValueError("the register is down")
            return "found %s" % ref
        script = [AIMessage(content="", tool_calls=[{"name": "look_up", "args": {"ref": SECRET}, "id": "c1"}]), AIMessage(content="Refund.")]
        return create_agent(Scripted(messages=iter(script)), [look_up], system_prompt="Be fair.", middleware=[self.evidence, *others], **kw)

    def records(self):
        self.evidence.close()
        self.recorder.close()
        return read(self.dir)

    def types(self, record):
        return [s["type"] for s in record["steps"]]

    def test_a_run_becomes_one_record_of_digests(self):
        out = self.agent().invoke(ASK)
        self.assertNotIn("evidence_run_id", out)
        [r] = self.records()
        self.assertEqual((r["outcome"], r["framework"], r["system_ref"], self.types(r)), ("completed", "langchain", "claims", ["generation", "tool", "generation"]))
        self.assertEqual(r["input_digest"], content_digest("Refund %s?" % SECRET))
        self.assertEqual(r["output_digest"], content_digest("Refund."))
        self.assertEqual(r["steps"][0]["input_digest"], content_digest([["Be fair.", "Refund %s?" % SECRET]]))
        self.assertEqual(r["steps"][1]["input_digest"], content_digest({"ref": SECRET}))
        self.assertEqual(r["steps"][1]["output_digest"], content_digest("found " + SECRET))
        self.assertNotIn(SECRET, json.dumps(r))

    def test_async(self):
        asyncio.run(self.agent().ainvoke(ASK))
        [r] = self.records()
        self.assertEqual((r["outcome"], self.types(r)), ("completed", ["generation", "tool", "generation"]))

    def test_a_failed_run_is_an_error_and_still_reaches_the_caller(self):
        self.failures = 1
        with self.assertRaisesRegex(ValueError, "register is down"):
            self.agent().invoke(ASK)
        [r] = self.records()
        self.assertEqual((r["outcome"], r["error"]), ("error", "ValueError: the register is down"))

    def test_a_call_another_middleware_saved_is_not_a_failure(self):
        self.failures = 1
        self.agent(ToolRetryMiddleware(max_retries=2, initial_delay=0)).invoke(ASK)
        [r] = self.records()
        self.assertEqual((r["outcome"], self.types(r)), ("completed", ["generation", "tool", "generation"]))

    def test_a_run_paused_for_a_person_is_one_record_once_it_ends(self):
        agent = self.agent(HumanInTheLoopMiddleware(interrupt_on={"look_up": True}), checkpointer=InMemorySaver())
        self.assertIn("__interrupt__", agent.invoke(ASK, THREAD))
        self.assertEqual(read(self.dir), [])
        agent.invoke(Command(resume={"decisions": [{"type": "approve"}]}), THREAD)
        [r] = self.records()
        self.assertEqual((r["outcome"], self.types(r)), ("completed", ["generation", "tool", "generation"]))

    def test_a_paused_run_is_never_lost_and_never_called_completed(self):
        agent = self.agent(HumanInTheLoopMiddleware(interrupt_on={"look_up": True}), checkpointer=InMemorySaver())
        agent.invoke(ASK, THREAD)
        self.evidence.close()
        agent.invoke(Command(resume={"decisions": [{"type": "approve"}]}), THREAD)
        first, rest = self.records()
        self.assertEqual((first["outcome"], rest["outcome"], rest["resumed"]), ("unfinished", "completed", True))
        self.assertEqual(first["run_id"], rest["run_id"])

    def test_a_fault_never_reaches_the_agent(self):
        def full(*a, **k):
            raise OSError("disk full")
        self.recorder.record = full
        self.assertEqual(self.agent().invoke(ASK)["messages"][-1].text, "Refund.")


class HermesPlugin(unittest.TestCase):
    """Loaded from the repository's root the way Hermes loads a plugin folder, with the arguments it passes."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="rr-hermes-")
        os.environ["RISKROUTER_HERMES_DIR"] = self.dir
        self.key = os.environ.pop("RISKROUTER_API_KEY", None)
        root = os.path.dirname(os.path.dirname(HERE))
        spec = importlib.util.spec_from_file_location("hermes_plugins.riskrouter_recorder", os.path.join(root, "__init__.py"), submodule_search_locations=[root])
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.hooks, self.commands = {}, {}
        before = list(sys.path)
        self.listener = module.register(SimpleNamespace(
            register_hook=self.hooks.__setitem__,
            register_cli_command=lambda name, help, setup_fn, handler_fn=None: self.commands.__setitem__(name, handler_fn)))
        self.assertEqual(sys.path, before)
        with open(os.path.join(root, "plugin.yaml"), encoding="utf-8") as fh:
            self.manifest = fh.read()

    def tearDown(self):
        self.listener.close()
        del os.environ["RISKROUTER_HERMES_DIR"]
        if self.key is not None:
            os.environ["RISKROUTER_API_KEY"] = self.key

    def fire(self, hook, **kw):
        self.assertIsNone(self.hooks[hook](telemetry_schema_version=1, **kw), "a hook that returns something changes the agent")

    def turn(self, turn="t1", status="ok", **end):
        at = {"session_id": "s1", "turn_id": turn, "task_id": "k"}
        self.fire("pre_llm_call", user_message=SECRET, conversation_history=[], is_first_turn=True, model="m", platform="cli", sender_id="", **at)
        self.fire("post_tool_call", tool_name="terminal", args={"command": SECRET}, result=SECRET, tool_call_id="c", api_request_id="", duration_ms=4,
                  status=status, error_type=None, error_message=None if status == "ok" else SECRET, middleware_trace=[], **at)
        if end:
            self.fire("post_llm_call", user_message=SECRET, assistant_response="Done.", conversation_history=[], model="m", platform="cli", **at)
            self.fire("on_session_end", model="m", platform="cli", **at, **end)

    def evidence(self, *files):
        out = io.StringIO()
        with redirect_stdout(out):
            try:
                code = self.commands["evidence"](SimpleNamespace(file=list(files)))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue()

    def test_the_manifest_names_the_hooks_it_registers(self):
        self.assertEqual(sorted(l.strip("- ") for l in self.manifest.split("provides_hooks:")[1].split()if l != "-"), sorted(self.hooks))
        with open(os.path.join(os.path.dirname(HERE), "pyproject.toml"), encoding="utf-8") as fh:
            self.assertIn('version = "%s"' % self.manifest.split("\nversion: ")[1].split("\n")[0], fh.read())

    def test_nothing_is_written_before_the_first_turn(self):
        self.assertEqual(os.listdir(self.dir), [])
        self.assertEqual(self.evidence()[0], 0)

    def test_a_turn_becomes_one_record_of_digests(self):
        self.turn(completed=True, interrupted=False)
        self.turn("t2", status="error", completed=False, interrupted=True)
        one, two = read(self.dir)
        self.assertEqual((one["outcome"], one["framework"], one["session_id"], one["model"]), ("completed", "hermes-agent", "s1", "m"))
        self.assertEqual(one["steps"][0]["input_digest"], content_digest({"command": SECRET}))
        self.assertEqual(one["output_digest"], content_digest("Done."))
        self.assertEqual((two["outcome"], two["steps"][0]["status"]), ("interrupted", "error"))
        self.assertNotIn(SECRET, json.dumps([one, two]))

    def test_a_turn_cut_short_is_never_called_completed(self):
        self.turn()
        self.fire("on_session_end", session_id="s1", completed=False, interrupted=True, model="m", platform="cli", reason="shutdown")
        self.turn("t2")
        self.fire("on_session_finalize", session_id="s1", platform="cli", reason="shutdown")
        self.turn("t3")
        self.listener.close()
        self.assertEqual([r["outcome"] for r in read(self.dir)], ["interrupted", "unfinished", "unfinished"])

    def test_the_check_says_when_a_journal_was_changed(self):
        self.turn(completed=True, interrupted=False)
        self.assertEqual(self.evidence()[0], 0)
        path = os.path.join(self.dir, os.listdir(self.dir)[0])
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace('"terminal"', '"read_file"'))
        code, out = self.evidence()
        self.assertEqual(code, 1)
        self.assertIn("CHANGED", out)

    def test_a_fault_never_reaches_hermes(self):
        os.environ["RISKROUTER_HERMES_DIR"] = "/dev/null/nowhere"
        self.turn(completed=True, interrupted=False)


if __name__ == "__main__":
    unittest.main()
