"""
A Hermes Agent plugin: each turn becomes one record in a journal that shows if anyone changed it
(docs/agent-adapters.md).

    hermes plugins install aniljangrabe-dev/riskrouter-recorder --enable
    hermes evidence

It only listens. It blocks nothing, changes no prompt, adds no tool, and a fault in it never reaches the
agent. One record per turn, with a step for each tool call holding SHA-256 digests of its arguments and
result, never the text. Nothing leaves the machine unless RISKROUTER_API_KEY is set; then the salted
digest of each record is sent, and entries there are permanent.

    RISKROUTER_HERMES_DIR       where journals are kept (default: evidence/ in the Hermes home)
    RISKROUTER_HERMES_CONTENT   1 keeps the text of messages, arguments and results in the journal too

Each Hermes process writes its own journal, because a journal's lines are linked and have one writer.
An agent with a terminal can reach these files like any other: a changed journal shows, a deleted or
wholly rebuilt one does not, unless its checkpoint's receipt is kept, or its digest sealed, elsewhere.
"""
import atexit
import os
import threading
import time

from . import Recorder, verify_journal
from .agents import _Runs, _error_text, _now, _quietly, content_digest, RUN_KIND

__all__ = ["register"]


def _folder():
    folder = os.environ.get("RISKROUTER_HERMES_DIR")
    if not folder:
        try:
            from hermes_constants import get_hermes_home
            home = str(get_hermes_home())
        except ImportError:
            home = os.path.join(os.path.expanduser("~"), ".hermes")
        folder = os.path.join(home, "evidence")
    return folder


class _Listener:
    def __init__(self):
        self._lock = threading.RLock()
        self._pid = self._recorder = self._runs = None
        self._turns = {}   # turn -> {"session", "input_digest", "model", "platform", "output_digest"}
        atexit.register(self.close)

    def _ready(self):
        """The journal is made at the first turn, not when Hermes starts; a forked process makes its own."""
        with self._lock:
            if self._pid != os.getpid():
                folder = _folder()
                os.makedirs(folder, mode=0o700, exist_ok=True)
                name = "%s-%d.jsonl" % (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), os.getpid())
                self._recorder = Recorder(journal=os.path.join(folder, name), timeout=5)
                content = os.environ.get("RISKROUTER_HERMES_CONTENT") == "1"
                self._runs = _Runs(self._recorder, "hermes-agent", RUN_KIND, None, None, content, 500)
                self._turns, self._pid = {}, os.getpid()
            return self._runs

    def _turn(self, session_id, turn_id, **about):
        runs = self._ready()
        key = turn_id or "session:%s" % (session_id or "")
        with self._lock:
            if key not in self._turns:
                self._turns[key] = {"session": session_id or ""}
                runs.start(key, "hermes")
            self._turns[key].update({k: v for k, v in about.items() if v})
        return key

    def _finish(self, key, outcome):
        with self._lock:
            turn = self._turns.pop(key, None)
        if turn is not None:
            self._runs.finish(key, outcome=outcome, session_id=turn.pop("session") or None, **turn)

    @_quietly
    def before(self, session_id="", turn_id="", user_message=None, model=None, platform=None, **_):
        self._turn(session_id, turn_id, model=model, platform=platform,
                   input_digest=None if user_message is None else content_digest(user_message))

    @_quietly
    def tool(self, tool_name="", args=None, result=None, session_id="", turn_id="", status=None,
             error_message=None, duration_ms=None, **_):
        key = self._turn(session_id, turn_id)
        step = {"type": "tool", "name": tool_name, "ended_at": _now(), "status": status or None}
        if isinstance(duration_ms, (int, float)):
            step["duration_ms"] = int(duration_ms)
        self._runs.content(step, "input", args)
        self._runs.content(step, "output", result)
        if status not in (None, "", "ok", "success"):
            # The message can quote what the tool was given, so by default only its digest is kept.
            self._runs.content(step, "error", error_message or None)
            if "error" in step:
                step["error"] = _error_text(step["error"])
        self._runs.step(key, step)

    @_quietly
    def answered(self, session_id="", turn_id="", assistant_response=None, **_):
        if assistant_response is not None:
            self._turn(session_id, turn_id, output_digest=content_digest(assistant_response))

    @_quietly
    def after(self, session_id="", turn_id="", completed=None, interrupted=None, **_):
        """Hermes says this at the end of every turn, and again, without the turn, when it is stopped in one."""
        outcome = "interrupted" if interrupted else "completed" if completed else "unfinished"
        with self._lock:
            keys = [turn_id] if turn_id else [k for k, t in self._turns.items() if t["session"] == (session_id or "")]
        for key in keys:
            self._finish(key, outcome)

    @_quietly
    def session_over(self, session_id="", **_):
        with self._lock:
            keys = [k for k, t in self._turns.items() if t["session"] == (session_id or "")]
        for key in keys:
            self._finish(key, "unfinished")

    @_quietly
    def close(self):
        if self._recorder is None or self._pid != os.getpid():
            return
        for key in list(self._turns):
            self._finish(key, "unfinished")
        if self._recorder.api_key:
            self._recorder.checkpoint()   # so the log also fixes the order of the journal's lines
        self._recorder.close()
        self._recorder = self._pid = None


def _evidence(args):
    """hermes evidence [file ...]: check this Hermes's journals, or the ones named."""
    files = list(getattr(args, "file", None) or [])
    folder = _folder()
    if not files and os.path.isdir(folder):
        files = [os.path.join(folder, f) for f in sorted(os.listdir(folder)) if f.endswith(".jsonl")]
    if not files:
        print("No journal yet in %s: one is made at the first turn after the plugin is enabled." % folder)
        return 0
    bad = 0
    for path in files:
        try:
            with open(path, "r", encoding="utf-8", newline="") as fh:
                text = fh.read()
            ok, lines = verify_journal(text) if text else (False, [("FAIL", "the journal is empty")])
        except (OSError, UnicodeDecodeError) as e:
            ok, lines = False, [("FAIL", "it could not be read: %s" % e)]
        bad += not ok
        print("%s  %s" % ("intact  " if ok else "CHANGED ", path))
        for status, message in lines:
            if status == "FAIL":
                print("          %s" % message)
    print("%d of %d intact. A journal deleted or rebuilt from scratch is not noticed here." % (len(files) - bad, len(files)))
    if bad:
        raise SystemExit(1)
    return 0


def register(ctx):
    """What Hermes calls when the plugin is enabled."""
    listener = _Listener()
    for hook, callback in (("pre_llm_call", listener.before), ("post_tool_call", listener.tool), ("post_llm_call", listener.answered),
                           ("on_session_end", listener.after), ("on_session_finalize", listener.session_over)):
        ctx.register_hook(hook, callback)
    ctx.register_cli_command("evidence", help="Check the evidence journals of this Hermes",
                             setup_fn=lambda parser: parser.add_argument("file", nargs="*", help="a journal (default: all of them)"),
                             handler_fn=_evidence)
    return listener
