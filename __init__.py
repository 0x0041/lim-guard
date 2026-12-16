"""lim-guard — the safety floor of a personal assistant on Hermes Agent.

A ``pre_tool_call`` policy hook that refuses, before they run, the tool calls the owner has ruled
out — independent of the model and of the approval mode:

* ``terminal``              — forbidden Hermes commands, bypass flags and variables, ``sudo`` /
                              ``chflags``, ``rm`` reaching the Hermes home, ``launchctl`` together
                              with a configured LaunchAgent label prefix, and any mention of a
                              protected path in the command text;
* ``write_file``, ``patch`` — writes to and edits of protected paths;
* ``skill_manage``          — skill deletion, and operation files inside protected paths.

Read tools are never inspected. Every refusal is journaled to ``logs/lim-guard.log`` under the
Hermes home with secrets masked first. The rules live in ``limGuard.policy``;
``limGuard/integrity.py`` is a standalone SHA-256 manifest tool for the files this guard protects.

The Hermes home is ``$HERMES_HOME`` when that variable is set, else Hermes' own default root
(``policy.resolve_home``). When neither is available the guard cannot anchor its rules and fails
open with a journaled error — it never guesses a directory.

Hook contract (Hermes Agent source): the dispatcher calls the callback with keyword arguments
``tool_name``, ``args``, ``task_id``, ``session_id``, ``tool_call_id``, ``turn_id``,
``api_request_id``, ``middleware_trace``, ``conversation_id``
(hermes_cli/plugins.py, ``_get_pre_tool_call_directive_details``). A returned
``{"action": "block", "message": <non-empty str>}`` short-circuits the tool with that text; any
other return value is ignored.
"""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from .limGuard import policy

log = logging.getLogger(__name__)

#: The Hermes home (``$HERMES_HOME``, else Hermes' own default), or ``None`` when it cannot be found.
HERMES_HOME = policy.resolve_home()

#: Journal of the guard's decisions: time, tool, rule id, and at most MAX_DATA chars of call data.
LOG_PATH = Path(HERMES_HOME) / "logs" / "lim-guard.log" if HERMES_HOME else None
MAX_DATA = 200

# Second safety net over the host's redactor: API keys, bearer and bot tokens.
_SECRET = re.compile(
    r"(?i)\b(?:sk|ghp|gho|xox[abp]|hf|glpat|AKIA|tvly)[-_][A-Za-z0-9_\-]{16,}"
    r"|Bearer\s+[A-Za-z0-9._\-]{20,}"
    r"|\b\d{6,}:[A-Za-z0-9_\-]{30,}"
)


def _field(value: Any) -> str:
    """Journal field: one token, no whitespace or newlines a crafted id could hide behind."""
    return re.sub(r"[^\w.@/-]", "_", str(value if value is not None else ""))[:64] or "-"


def _journal(decision: str, tool_name: Any, rule_id: str, session_id: Any, data: Optional[str]) -> None:
    """Append one line to the journal. Never raises: an unwritable journal must not change the decision."""
    try:
        if LOG_PATH is None:
            log.warning("lim-guard: Hermes home not found, journal line not written: decision=%s rule=%s",
                        decision, rule_id)
            return
        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        payload = "-" if data is None else json.dumps(data, ensure_ascii=False)
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as handle:
            handle.write(
                f"{stamp} decision={decision} tool={_field(tool_name)} rule={_field(rule_id)} "
                f"session={_field(session_id)} data={payload}\n"
            )
    except Exception as exc:  # noqa: BLE001
        log.warning("lim-guard: journal line not written: %s", exc)


def _redacted(ctx: Any, data: str) -> Optional[str]:
    """Journal-safe copy of the call data, or ``None`` when it cannot be guaranteed secret-free.

    Redaction runs on the *full* text and only then is it truncated: cutting first could split a
    token in half and leave an unrecognisable — and therefore unmasked — fragment in the journal.
    No redactor, a raising redactor or one that returns nothing counts as unavailable: the owner's
    rule is to write no data at all in that case, never raw data.
    """
    try:
        redact = getattr(ctx, "redact_text", None)
        if not callable(redact):
            return None
        text = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False, default=str)
        safe = redact(text, force=True)
        if not isinstance(safe, str) or not safe.strip():
            return None
        return _SECRET.sub("[secret]", safe)[:MAX_DATA]
    except Exception:  # noqa: BLE001
        return None


def _paths(value: Any) -> tuple:
    """A list setting given as a string, list or tuple: its non-empty string items, stripped."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(item.strip() for item in value if isinstance(item, str) and item.strip())


def register(ctx) -> None:
    def settings() -> tuple:
        """Plugin settings, read on every call so the owner can switch ``mode`` without a reload.
        Anything unreadable falls back to the defaults — and the default is the strict ``block``."""
        mode, extra, prefixes = "block", [], []
        try:
            mode = ctx.get_config("mode", default="block")
            extra = ctx.get_config("extra_protected_paths", default=[])
            prefixes = ctx.get_config("launchagent_prefixes", default=[])
        except Exception as exc:  # noqa: BLE001
            log.warning("lim-guard: settings unavailable, using defaults: %s", exc)
        return str(mode or "block").strip().lower(), _paths(extra), _paths(prefixes)

    def on_pre_tool_call(tool_name=None, args=None, session_id="", **kwargs):
        try:
            tool = tool_name if isinstance(tool_name, str) else ""
            if tool not in policy.GUARDED_TOOLS or not isinstance(args, dict):
                return None
            mode, extra, prefixes = settings()
            verdict = policy.decide(tool, args, extra_paths=extra, launchagent_prefixes=prefixes)
            if verdict is None:
                return None
            data = _redacted(ctx, policy.describe_data(tool, args))
            log_only = mode == "log"
            _journal("log" if log_only else "block", tool, verdict.rule_id, session_id, data)
            if log_only:
                return None
            return {"action": "block", "message": verdict.message}
        except Exception as exc:  # noqa: BLE001
            # FAIL-OPEN ON AN INTERNAL ERROR — the owner's deliberate decision.
            # Hermes fails CLOSED for this hook: a pre_tool_call callback that raises (or times out)
            # is turned into a block directive by the dispatcher (hermes_cli/plugins_dispatch.py,
            # `_run_hook_callbacks`: "a guard that raised made no decision: same veto as a timeout").
            # Letting an exception escape would therefore refuse EVERY guarded tool call from the
            # moment the guard has a bug, and leave the owner without an assistant. The owner prefers
            # a transparent, journaled hole to a silently dead assistant: record the error and let
            # this one call through. The same reasoning keeps every check here fast and local — a
            # callback that overruns plugins.hook_callback_timeout fails closed as well.
            log.error("lim-guard: internal error, call allowed: %s", exc, exc_info=True)
            _journal("error", tool_name, "INTERNAL-ERROR", session_id,
                     _redacted(ctx, f"{type(exc).__name__}: {exc}"))
            return None

    ctx.register_hook("pre_tool_call", on_pre_tool_call)
