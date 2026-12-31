"""
LangChain agent middleware: each run of an agent made with create_agent becomes one evidence record
(docs/agent-adapters.md).

    from langchain.agents import create_agent
    from riskrouter_recorder import Recorder
    from riskrouter_recorder.langchain import EvidenceMiddleware

    recorder = Recorder(journal="evidence.jsonl")
    agent = create_agent(model, tools, middleware=[EvidenceMiddleware(recorder, fields={"system_ref": "claims-agent"})])

Put it first in the list, so that it sees what the others let through: a call another middleware
retried and saved is then a completed step, not a failed run.

One record per run, with a step for each model call and tool call, holding SHA-256 digests of the text,
never the text (include_content=True keeps it in your journal; it is still never sent). A failed call's
error message is kept, up to 300 characters. A fault here
never reaches the agent, and nothing the agent does is changed.

A run paused for a person stays open and is recorded when it ends. If it is not resumed within
idle_seconds, or the process ends first, it is recorded as "unfinished"; resumed after that, or in another
process, the rest of it is a second record with the same run_id and resumed: true. A process that is
killed records nothing for the runs it had open.
"""
import atexit
import threading
import time
import uuid
import weakref

from .agents import RUN_KIND, _Runs, _error_text, _now, _quietly, _text, content_digest

try:  # the framework's own base when it is installed; never required to import this file
    from typing import Annotated
    from langchain.agents.middleware import AgentMiddleware as _Base
    from langchain.agents.middleware.types import AgentState as _AgentState, PrivateStateAttr as _Private
    from langgraph.errors import GraphBubbleUp as _Pause
    from typing_extensions import NotRequired

    class _State(_AgentState):
        evidence_run_id: NotRequired[Annotated[str, _Private]]
except ImportError:  # pragma: no cover
    _Base, _State = object, None

    class _Pause(Exception):
        """Stands in for LangGraph's pause when LangGraph is not installed."""

__all__ = ["EvidenceMiddleware"]


def _get(state, name):
    return state.get(name) if isinstance(state, dict) else getattr(state, name, None)


def _said(message):
    text = getattr(message, "text", None)
    return str(text) if isinstance(text, str) else _text(message)


class EvidenceMiddleware(_Base):
    """Records each run of a LangChain agent. Synchronous and asynchronous agents alike."""

    if _State is not None:
        state_schema = _State

    def __init__(self, recorder, kind=RUN_KIND, fields=None, build=None, include_content=False, max_steps=500, name=None,
                 idle_seconds=3600):
        super().__init__()
        self._runs = _Runs(recorder, "langchain", kind, fields, build, include_content, max_steps)
        self._agent_name, self._idle = name or "agent", idle_seconds
        self._open = {}  # run id -> {"seen": when last heard of, "input_digest", "resumed"}
        self._lock = threading.Lock()
        ref = weakref.ref(self)
        atexit.register(lambda: ref() and ref().close())

    # -- a run

    def _begin(self, run_id, input_digest=None, resumed=None):
        with self._lock:
            self._open[run_id] = {"seen": time.monotonic(), "input_digest": input_digest, "resumed": resumed}
        self._runs.start(run_id, self._agent_name)

    def _end(self, run_id, **how):
        with self._lock:
            known = self._open.pop(run_id, None)
        if known is not None:
            self._runs.finish(run_id, input_digest=known["input_digest"], resumed=known["resumed"], **how)

    def _sweep(self, idle):
        now = time.monotonic()
        with self._lock:
            left = [r for r, k in self._open.items() if now - k["seen"] >= idle]
        for run_id in left:
            self._end(run_id, outcome="unfinished")

    def _run_of(self, state):
        """The run a call belongs to. One this process does not know was paused, or failed, and went on."""
        run_id = _get(state, "evidence_run_id")
        if not run_id:
            return None
        with self._lock:
            known = self._open.get(run_id)
            if known is not None:
                known["seen"] = time.monotonic()
        if known is None:
            self._begin(run_id, resumed=True)
        return run_id

    @_quietly
    def close(self):
        """Record every run still open as unfinished. Called when the process ends; call it before recorder.close()."""
        self._sweep(0)

    @_quietly
    def _start(self, state):
        self._sweep(self._idle)
        run_id = str(uuid.uuid4())
        messages = _get(state, "messages") or []
        self._begin(run_id, content_digest(messages[-1]) if messages else None)
        return {"evidence_run_id": run_id}

    @_quietly
    def _finish(self, state):
        run_id = self._run_of(state)
        if run_id:
            messages = _get(state, "messages") or []
            self._end(run_id, output_digest=content_digest(_said(messages[-1])) if messages else None)

    def before_agent(self, state, runtime):
        return self._start(state)

    async def abefore_agent(self, state, runtime):
        return self._start(state)

    def after_agent(self, state, runtime):
        self._finish(state)

    async def aafter_agent(self, state, runtime):
        self._finish(state)

    # -- its steps

    @_quietly
    def _step(self, state, step, given):
        run_id = self._run_of(state)
        if run_id:
            step["started_at"] = _now()
            self._runs.content(step, "input", given())
        return run_id

    @_quietly
    def _stepped(self, run_id, step, output=None, error=None):
        if not run_id or isinstance(error, _Pause):  # paused for a person: this call is made again when it resumes
            return
        step["ended_at"] = _now()
        if error is not None:
            step["error"] = _error_text(error)
        else:
            value = output()
            if getattr(value, "status", None) == "error":  # a tool that failed and told the model so
                step["error"] = _error_text(_text(value)) if self._runs.include_content else "the tool returned an error"
            self._runs.content(step, "output", value)
        self._runs.step(run_id, step)
        if error is not None:
            self._end(run_id, error=error)

    @staticmethod
    def _model_step(request):
        model = getattr(request, "model", None)
        name = getattr(model, "model_name", None) or getattr(model, "model", None)
        return {"type": "generation", "name": type(model).__name__, "model": name if isinstance(name, str) else None}

    @staticmethod
    def _asked(request):
        system = getattr(request, "system_message", None)
        return [[_text(m) for m in ([system] if system is not None else []) + list(request.messages)]]

    @staticmethod
    def _answered(response):
        response = getattr(response, "model_response", response)
        messages = getattr(response, "result", None) or [response]
        return _said(messages[0]) if len(messages) == 1 else [_said(m) for m in messages]

    def wrap_model_call(self, request, handler):
        step = self._model_step(request)
        run_id = self._step(request.state, step, lambda: self._asked(request))
        try:
            response = handler(request)
        except BaseException as e:
            self._stepped(run_id, step, error=e)
            raise
        self._stepped(run_id, step, lambda: self._answered(response))
        return response

    async def awrap_model_call(self, request, handler):
        step = self._model_step(request)
        run_id = self._step(request.state, step, lambda: self._asked(request))
        try:
            response = await handler(request)
        except BaseException as e:
            self._stepped(run_id, step, error=e)
            raise
        self._stepped(run_id, step, lambda: self._answered(response))
        return response

    def wrap_tool_call(self, request, handler):
        step = {"type": "tool", "name": request.tool_call.get("name")}
        run_id = self._step(request.state, step, lambda: request.tool_call.get("args"))
        try:
            result = handler(request)
        except BaseException as e:
            self._stepped(run_id, step, error=e)
            raise
        self._stepped(run_id, step, lambda: result)
        return result

    async def awrap_tool_call(self, request, handler):
        step = {"type": "tool", "name": request.tool_call.get("name")}
        run_id = self._step(request.state, step, lambda: request.tool_call.get("args"))
        try:
            result = await handler(request)
        except BaseException as e:
            self._stepped(run_id, step, error=e)
            raise
        self._stepped(run_id, step, lambda: result)
        return result
