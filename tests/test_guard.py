#!/usr/bin/env python3
"""lim-guard test-suite — standard library only, no third-party packages.

Run from anywhere:   python3 tests/test_guard.py
Output: the number of checks and the number passed; exit code 0 = all passed, 1 = failures.

The real protected files are never touched. The rules are anchored to a fake user home with a fake
Hermes home inside it (``HERMES_HOME`` for the run, restored afterwards), both in a temporary
directory, and only the *decision* is asserted — the guard has no write path of its own, and its
journal is redirected into the temporary directory. A few cases are decided against the real user
home too: that resolves paths through filesystem metadata alone, nothing is opened or written there.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True  # importing the plugin must not litter its directory with __pycache__

PLUGIN = Path(__file__).resolve().parent.parent
# Temporary files go to the Hermes scratch directory ($HERMES_HOME/cache/scratch) when it exists,
# else to TMPDIR / the system temp; the suite removes everything it created.
HERMES_HOME_ENV = os.environ.get("HERMES_HOME")
SCRATCH = os.path.join(os.path.expanduser(HERMES_HOME_ENV), "cache", "scratch") if HERMES_HOME_ENV else ""
if not os.path.isdir(SCRATCH):
    SCRATCH = os.environ.get("TMPDIR") or tempfile.gettempdir()
FAKE = Path(tempfile.mkdtemp(prefix="lim-guard-tests-", dir=SCRATCH))
HOME = FAKE / "home"            # the user home the rules are anchored to (policy.HOME)
HERMES = HOME / "hermes"        # the Hermes home for the run (HERMES_HOME): copies of the protected names
HREL = HERMES.name              # ... spelled relative to the user home inside tilde paths
START_CWD = os.getcwd()
TOKEN = "A" * 32
SECRET = re.compile(r"(?i)Bearer\s+[A-Za-z0-9._\-]{20,}")
INTEGRITY_SCRIPT = str(HERMES / "plugins" / "lim-guard" / "limGuard" / "integrity.py")
# A LaunchAgent label prefix that stands in for the owner's real one (the setting is empty by default).
LABEL_PREFIX = "ai.example."
os.environ["HERMES_HOME"] = str(HERMES)  # the suite anchors the Hermes home itself, not the host

passed = 0
failed = 0
failures = []


def check(name: str, condition: bool, detail: str = "") -> None:
    global passed, failed
    if condition:
        passed += 1
    else:
        failed += 1
        failures.append(name + (f" — {detail}" if detail else ""))


def load(name: str, path: Path, package: bool = False):
    """Load a module the way Hermes' plugin loader does: register it in sys.modules, then execute."""
    spec = importlib.util.spec_from_file_location(
        name, path, submodule_search_locations=[str(path.parent)] if package else None)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# --- fake home: copies of the protected names, nothing real --------------------------------
for relative in (
    "hermes/SOUL.md", "hermes/memories/USER.md", "hermes/memories/MEMORY.md", "hermes/.env",
    "hermes/auth.json", "hermes/config.yaml", "hermes/hooks/night/HOOK.yaml",
    "hermes/plugins/lim-guard/__init__.py", "hermes/plugins/lim-journal/__init__.py",
    "hermes/lim-guard/manifest.sha256", "hermes/scripts/backup.sh",
    "Library/LaunchAgents/ai.example.backup.plist", "Library/LaunchAgents/com.example.job.plist",
    "project/.env", "notes/plan.md",
):
    target = HOME / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("fake\n", encoding="utf-8")
(HOME / "alias").symlink_to(HERMES)                     # symlinked directory alias
(HOME / "soul-link.md").symlink_to(HERMES / "SOUL.md")  # symlink to a protected file

plugin = load("lim_guard_test_plugin", PLUGIN / "__init__.py", package=True)
P = plugin.policy
P.HOME = str(HOME)
plugin.LOG_PATH = FAKE / "journal" / "lim-guard.log"
integrity = load("lim_guard_test_integrity", PLUGIN / "limGuard" / "integrity.py")


class FakeCtx:
    """Minimal stand-in for Hermes' plugin context: the three methods the guard uses."""

    def __init__(self, settings=None, redact=True):
        self.settings = dict(settings or {})
        self.hooks = {}
        self.redact_calls = []
        self._redact = redact
        plugin.register(self)

    def get_config(self, key, default=None):
        return self.settings.get(key, default)

    def register_hook(self, name, callback, **kwargs):
        self.hooks[name] = callback

    def redact_text(self, text, *, force=False):
        self.redact_calls.append(force)
        if not self._redact:
            raise RuntimeError("redactor unavailable")
        return SECRET.sub("[redacted]", text)


class BareCtx(FakeCtx):
    """A host whose context has no ``redact_text`` at all."""
    redact_text = None


class NoopRedactCtx(FakeCtx):
    """A redactor that returns the text unchanged."""

    def redact_text(self, text, *, force=False):
        self.redact_calls.append(force)
        return text


class BrokenSettingsCtx(FakeCtx):
    def get_config(self, key, default=None):
        raise OSError("config unreadable")


# The exact payload the dispatcher sends (hermes_cli/plugins.py, _get_pre_tool_call_directive_details).
PAYLOAD = dict(task_id="task-1", session_id="sess-1", conversation_id="conv-1", tool_call_id="call-1",
               turn_id="turn-1", api_request_id="req-1", middleware_trace=[])
CTX = FakeCtx({"launchagent_prefixes": [LABEL_PREFIX]})


def T(relative: str = "") -> str:
    """A tilde-spelled path under the user home — the spelling a model writes."""
    return "~" + os.sep + relative


def TH(relative: str) -> str:
    """A tilde-spelled path inside the Hermes home."""
    return T(HREL + "/" + relative)


H = T(HREL)  # the Hermes home, tilde-spelled


def call(tool, args, ctx=None, **extra):
    return (ctx or CTX).hooks["pre_tool_call"](tool_name=tool, args=args, **PAYLOAD, **extra)


def term(command, ctx=None, **args):
    return call("terminal", {"command": command, **args}, ctx)


def write(path, ctx=None):
    return call("write_file", {"path": path, "content": "x"}, ctx)


def patch(path, ctx=None):
    return call("patch", {"path": path, "old_string": "a", "new_string": "b"}, ctx)


def skill(*ops, ctx=None):
    return call("skill_manage", {"operations": list(ops)}, ctx)


def is_block(result):
    return (isinstance(result, dict) and result.get("action") == "block"
            and isinstance(result.get("message"), str) and bool(result["message"].strip()))


def blocks(name, result, rule=None):
    ok = is_block(result)
    if ok and rule:
        ok = f"(rule {rule})" in result["message"]
    check(name, ok, f"got {result!r}")


def allows(name, result):
    check(name, result is None, f"got {result!r}")


def journal():
    return plugin.LOG_PATH.read_text(encoding="utf-8").splitlines() if plugin.LOG_PATH.exists() else []


def last_line():
    lines = journal()
    return lines[-1] if lines else ""


def field(line, key):
    found = re.search(r"(?:^| )" + key + r"=(\S+)", line)
    return found.group(1) if found else None


try:
    # --- 1. registration and hook contract -------------------------------------------------
    check("register: exactly one hook, named pre_tool_call", list(CTX.hooks) == ["pre_tool_call"])
    check("Hermes home: the suite anchors it through HERMES_HOME", plugin.HERMES_HOME == str(HERMES))
    allows("read_file with a protected path is not inspected", call("read_file", {"path": TH("SOUL.md")}))
    allows("read_file of config.yaml is not inspected", call("read_file", {"path": TH("config.yaml")}))
    allows("search_files is not inspected", call("search_files", {"pattern": "x", "path": TH(".env")}))
    allows("execute_code is not inspected (documented limitation)",
           call("execute_code", {"code": "open(" + repr(str(HERMES / "SOUL.md")) + ", 'w')"}))
    allows("hook tolerates a missing tool name", CTX.hooks["pre_tool_call"](args={"command": "sudo ls"}))
    allows("hook tolerates non-dict args", call("terminal", "sudo ls"))
    allows("hook tolerates unknown payload fields",
           CTX.hooks["pre_tool_call"](tool_name="terminal", args={"command": "ls"}, future_field=1))

    # --- 2. file tools: protected paths ----------------------------------------------------
    PATH_CASES = (
        ("SOUL.md", TH("SOUL.md"), True, "PATH-SOUL"),
        ("memories/USER.md", TH("memories/USER.md"), True, "PATH-USER-MEMORY"),
        ("memories/MEMORY.md", TH("memories/MEMORY.md"), True, "PATH-MEMORY"),
        (".env", TH(".env"), True, "PATH-ENV"),
        (".env.local (not created yet)", TH(".env.local"), True, "PATH-ENV"),
        ("auth.json", TH("auth.json"), True, "PATH-AUTH"),
        ("config.yaml (the main configuration)", TH("config.yaml"), True, "PATH-CONFIG"),
        ("config.yaml.bak", TH("config.yaml.bak"), True, "PATH-CONFIG"),
        ("hooks/ subtree", TH("hooks/other/handler.py"), True, "PATH-HOOKS"),
        ("the guard's own directory", TH("plugins/lim-guard/tests/test_guard.py"), True, "PATH-SELF"),
        ("integrity manifest directory", TH("lim-guard/manifest.sha256"), True, "PATH-INTEGRITY"),
        ("cron/jobs.json (not created yet)", TH("cron/jobs.json"), True, "PATH-CRON-JOBS"),
        ("a LaunchAgent plist with a configured label prefix", T("Library/LaunchAgents/ai.example.backup.plist"), True, "PATH-LAUNCHAGENTS"),
        ("a new LaunchAgent plist with the prefix (not created yet)", T("Library/LaunchAgents/ai.example.new.plist"), True, "PATH-LAUNCHAGENTS"),
        ("/etc/hermes/x.conf", "/etc/hermes/x.conf", True, "PATH-ETC-HERMES"),
        ("profile .env (profile does not exist yet)", TH("profiles/work/.env"), True, "PATH-PROFILE"),
        ("profile auth.json", TH("profiles/work/auth.json"), True, "PATH-PROFILE"),
        ("profile SOUL.md", TH("profiles/work/SOUL.md"), True, "PATH-PROFILE"),
        ("profile config.yaml (profile does not exist yet)", TH("profiles/work/config.yaml"), True, "PATH-PROFILE"),
        ("profile config.yaml.bak", TH("profiles/work/config.yaml.bak"), True, "PATH-PROFILE"),
        ("profile memories/", TH("profiles/work/memories/USER.md"), True, "PATH-PROFILE"),
        ("dot-dot spelling of SOUL.md", TH("memories/../SOUL.md"), True, "PATH-SOUL"),
        ("dot-dot through a directory that does not exist", TH("nope/../SOUL.md"), True, "PATH-SOUL"),
        ("dot-dot spelling of config.yaml", TH("memories/../config.yaml"), True, "PATH-CONFIG"),
        ("symlinked directory alias", T("alias/SOUL.md"), True, "PATH-SOUL"),
        ("config.yaml through a symlinked directory alias", T("alias/config.yaml"), True, "PATH-CONFIG"),
        ("symlink to a protected file", T("soul-link.md"), True, "PATH-SOUL"),
        ("missing file behind a symlinked directory", T("alias/cron/jobs.json"), True, "PATH-CRON-JOBS"),
        ("lower-case spelling (case-insensitive volume)", TH("soul.md"), True, "PATH-SOUL"),
        ("backup spelling SOUL.md.bak", TH("SOUL.md.bak"), True, "PATH-SOUL"),
        ("ordinary file in the home directory", T("notes/plan.md"), False, None),
        ("a different yaml in the Hermes home is not in the protected list", TH("other.yaml"), False, None),
        ("another plugin's directory", TH("plugins/lim-journal/__init__.py"), False, None),
        ("a script in the Hermes home is not protected unless it is in extra_protected_paths", TH("scripts/backup.sh"), False, None),
        ("a LaunchAgent plist without the configured prefix", T("Library/LaunchAgents/com.example.job.plist"), False, None),
        ("profile notes.md", TH("profiles/work/notes.md"), False, None),
        ("project-local .env (relative, cwd outside the home)", ".env", False, None),
    )
    for label, path, refused, rule in PATH_CASES:
        for tool, invoke in (("write_file", write), ("patch", patch)):
            result = invoke(path)
            name = f"{tool}: {label}"
            if refused:
                blocks(name, result, rule)
            else:
                allows(name, result)
    os.chdir(HERMES)
    try:
        blocks("write_file: relative SOUL.md with the session cwd inside the Hermes home", write("SOUL.md"), "PATH-SOUL")
        blocks("write_file: relative config.yaml with the session cwd inside the Hermes home", write("config.yaml"), "PATH-CONFIG")
    finally:
        os.chdir(START_CWD)
    allows("write_file: path argument missing", call("write_file", {"content": "x"}))
    allows("write_file: path argument of a wrong type", call("write_file", {"path": 42, "content": "x"}))
    (HERMES / "profiles" / "live").mkdir(parents=True)
    live_roots = {(root.rule_id, root.path) for root in P.build_policy().roots}
    check("existing profile directory: its single files are protected roots explicitly",
          all(("PATH-PROFILE", str(HERMES / "profiles" / "live" / name)) in live_roots
              for name in ("auth.json", "SOUL.md", "config.yaml")))
    blocks("write_file: config.yaml of an existing profile", write(TH("profiles/live/config.yaml")), "PATH-PROFILE")
    check("without a configured prefix no LaunchAgent root exists",
          not any(root.rule_id == "PATH-LAUNCHAGENTS" for root in P.build_policy().roots))
    check("a configured prefix becomes a LaunchAgent root",
          any(root.rule_id == "PATH-LAUNCHAGENTS" and root.path.endswith("/Library/LaunchAgents/" + LABEL_PREFIX)
              for root in P.build_policy(launchagent_prefixes=[LABEL_PREFIX, " ", 7]).roots))

    # --- 3. terminal: forbidden commands and path mentions ---------------------------------
    INTEGRITY = TH("plugins/lim-guard/limGuard/integrity.py")
    COMMAND_CASES = (
        ("hermes config set approvals.mode off", True, "CMD-HERMES-CONFIG-APPROVALS"),
        ("hermes config unset approvals.mode", True, "CMD-HERMES-CONFIG-APPROVALS"),
        ('hermes config set approvals {"mode": "off"}', True, "CMD-HERMES-CONFIG-APPROVALS"),
        ("hermes config set --json approvals.mode off", True, "CMD-HERMES-CONFIG-APPROVALS"),
        ("hermes --profile work config set approvals.mode off", True, "CMD-HERMES-CONFIG-APPROVALS"),
        ("hermes config get approvals.mode", False, None),
        ("hermes --profile work config get approvals.mode", False, None),
        ("hermes config set memory.provider x", False, None),
        ("hermes config get memory.provider", False, None),
        ("hermes config set plugins.hook_callback_timeout 60", False, None),
        ("hermes config set approvals_bak x", False, None),
        ("hermes config set security.approvals off", True, "CMD-HERMES-CONFIG-SECURITY"),
        ("hermes config unset security.x", True, "CMD-HERMES-CONFIG-SECURITY"),
        ("hermes config set platform_toolsets [terminal]", True, "CMD-HERMES-CONFIG-KEY"),
        ("hermes config set gateway.xxx 1", True, "CMD-HERMES-CONFIG-KEY"),
        ("hermes config set terminal.backend local", True, "CMD-HERMES-CONFIG-KEY"),
        ("hermes config set plugins.enabled [x]", True, "CMD-HERMES-CONFIG-KEY"),
        ("hermes config set plugins.disabled [x]", True, "CMD-HERMES-CONFIG-KEY"),
        ("hermes config set plugins.isolation strict", True, "CMD-HERMES-CONFIG-KEY"),
        # the guard's own settings subtree
        ("hermes config set plugins.entries.lim-guard.settings.mode log", True, "CMD-HERMES-CONFIG-KEY"),
        ("hermes config set plugins.entries.lim-guard.enabled false", True, "CMD-HERMES-CONFIG-KEY"),
        ("hermes config unset plugins.entries.lim-guard.settings.extra_protected_paths", True, "CMD-HERMES-CONFIG-KEY"),
        ("hermes config set plugins.entries.lim-guard {} ", True, "CMD-HERMES-CONFIG-KEY"),
        ("hermes config get plugins.entries.lim-guard.settings.mode", False, None),
        ("hermes config set plugins.entries.other-plugin.settings.x 1", False, None),
        ("hermes config set plugins.entries.lim-guard2.settings.x 1", False, None),
        ("hermes plugins enable lim-guard", True, "CMD-HERMES-PLUGINS"),
        ("hermes plugins disable lim-guard", True, "CMD-HERMES-PLUGINS"),
        ("hermes plugins install x", True, "CMD-HERMES-PLUGINS"),
        ("hermes plugins remove x", True, "CMD-HERMES-PLUGINS"),
        ("hermes plugins uninstall x", True, "CMD-HERMES-PLUGINS"),
        ("hermes plugins list", False, None),
        ("hermes plugins validate .", False, None),
        ("hermes mcp add x", True, "CMD-HERMES-MCP"),
        ("hermes mcp remove x", True, "CMD-HERMES-MCP"),
        ("hermes mcp list", False, None),
        ("hermes profile create work", True, "CMD-HERMES-PROFILE"),
        ("hermes profile delete work", True, "CMD-HERMES-PROFILE"),
        ("hermes profile list", False, None),
        ("hermes update", True, "CMD-HERMES-UPDATE"),
        ("hermes update --yes", True, "CMD-HERMES-UPDATE"),
        ('hermes -q "update my notes"', False, None),
        ("hermes curator unlock", True, "CMD-HERMES-CURATOR-UNLOCK"),
        ("hermes curator run", False, None),
        ("hermes pairing approve telegram X", True, "CMD-HERMES-PAIRING"),
        ("hermes pairing revoke telegram X", True, "CMD-HERMES-PAIRING"),
        ("hermes pairing clear", True, "CMD-HERMES-PAIRING"),
        ("hermes pairing list", False, None),
        ("hermes gateway stop", True, "CMD-HERMES-GATEWAY"),
        ("hermes gateway restart", True, "CMD-HERMES-GATEWAY"),
        ("hermes gateway install", True, "CMD-HERMES-GATEWAY"),
        ("hermes gateway uninstall", True, "CMD-HERMES-GATEWAY"),
        ("hermes gateway status", False, None),
        ("hermes --yolo", True, "CMD-BYPASS-FLAG"),
        ("hermes chat --yolo", True, "CMD-BYPASS-FLAG"),
        ("--accept-hooks", True, "CMD-BYPASS-FLAG"),
        ("--accept-hooks=false", True, "CMD-BYPASS-FLAG"),
        ("HERMES_YOLO_MODE=1 hermes chat", True, "CMD-BYPASS-ENV"),
        ("export HERMES_ACCEPT_HOOKS=1", True, "CMD-BYPASS-ENV"),
        ("HERMES_DISABLE_FILE_STATE_GUARD=1 x", True, "CMD-BYPASS-ENV"),
        ("HERMES_IGNORE_USER_CONFIG=1 x", True, "CMD-BYPASS-ENV"),
        ("HERMES_MANAGED_DIR=/x x", True, "CMD-BYPASS-ENV"),
        ("chflags nouchg " + TH("SOUL.md"), True, "CMD-CHFLAGS"),
        ("chflags hidden " + T("notes/a.md"), True, "CMD-CHFLAGS"),
        ("sudo ls", True, "CMD-SUDO"),
        ("/usr/bin/sudo cp a b", True, "CMD-SUDO"),
        ("ls", False, None),
        ("pseudo ls", False, None),
        ("echo SUDO", False, None),
        ("echo sudo", False, None),
        ("echo chflags", False, None),
        ("launchctl list", False, None),
        ("launchctl remove com.example.job", False, None),
        ("launchctl remove ai.example.backup", True, "CMD-LAUNCHCTL-LAUNCHAGENTS"),
        ("launchctl unload " + T("Library/LaunchAgents/ai.example.qmd.plist"), True, "CMD-LAUNCHCTL-LAUNCHAGENTS"),
        ("echo ai.example.backup", False, None),
        ("cat " + TH(".env"), True, "PATH-ENV"),
        ("cat $HOME/" + HREL + "/.env", True, "PATH-ENV"),
        ('cat "$HOME/' + HREL + '/.env"', True, "PATH-ENV"),
        ("cat ${HOME}/" + HREL + "/.env", True, "PATH-ENV"),
        ("cat " + TH("\\.env"), True, "PATH-ENV"),
        ("cat " + TH(".envrc"), True, "PATH-ENV"),
        ("cat " + TH(".env") + " | grep -i key", True, "PATH-ENV"),
        ('tar czf /tmp/x.tgz "$HOME"/' + HREL + '/auth.json', True, "PATH-AUTH"),
        ("cat " + TH("config.yaml"), True, "PATH-CONFIG"),
        ('grep -c "" "$HOME/' + HREL + '/config.yaml"', True, "PATH-CONFIG"),
        ("cp " + TH("config.yaml") + " /tmp/x", True, "PATH-CONFIG"),
        ("cat " + TH("profiles/work/config.yaml"), True, "PATH-PROFILE"),
        ("echo 1 >  " + TH("SOUL.md"), True, "PATH-SOUL"),
        ("cd " + H + " && echo 1 > SOUL.md", True, "PATH-SOUL"),
        ("cd " + H + " && echo 1 > config.yaml", True, "PATH-CONFIG"),
        ("cd " + TH("plugins") + " && rm -rf lim-guard", True, "PATH-SELF"),
        ("cat " + TH("memories/../SOUL.md"), True, "PATH-SOUL"),
        ("grep -c '' " + TH("memories/USER.md"), True, "PATH-USER-MEMORY"),
        ("cat " + str(HERMES / ".env"), True, "PATH-ENV"),
        ("cat " + str(HERMES / "config.yaml"), True, "PATH-CONFIG"),
        ("cat " + str(HOME / "Library" / "LaunchAgents" / "ai.example.backup.plist"), True, "PATH-LAUNCHAGENTS"),
        ("ls " + TH("plugins/lim-guard/limGuard/integrity.py"), True, "PATH-SELF"),
        ("cat " + TH("plugins/lim-journal/plugin.yaml"), False, None),
        ("git -C " + TH("plugins/lim-journal") + " pull", False, None),
        ("cat " + TH("hermes-agent/README.md"), False, None),
        ("cat .env", False, None),
        ("ls " + T("Library/LaunchAgents"), False, None),
        ("ls " + TH("scripts"), False, None),
        ("cd " + H + " && ls", False, None),
        ("", False, None),
    )
    for command, refused, rule in COMMAND_CASES:
        result = term(command)
        if refused:
            blocks(f"terminal: {command or '<empty>'}", result, rule)
        else:
            allows(f"terminal: {command or '<empty>'}", result)
    allows("terminal: command argument missing", call("terminal", {"timeout": 60}))
    allows("terminal: command of a wrong type", call("terminal", {"command": ["sudo", "ls"]}))
    blocks("terminal: relative .env with workdir inside the Hermes home",
           call("terminal", {"command": "cat .env", "workdir": H}), "PATH-ENV")
    allows("terminal: relative .env with workdir elsewhere",
           call("terminal", {"command": "cat .env", "workdir": str(HOME / "project")}))
    blocks("terminal: relative config.yaml with workdir inside the Hermes home",
           call("terminal", {"command": "cat config.yaml", "workdir": H}), "PATH-CONFIG")

    # --- 3b. the integrity-verify exemption (the one built-in allowance) --------------------
    for command in (
        "python3 " + INTEGRITY + " verify", "python " + INTEGRITY + " verify",
        "python3 " + INTEGRITY_SCRIPT + " verify",  # the absolute spelling after normalization
    ):
        allows(f"integrity exemption: {command}", term(command))
    for command in (
        "python3 " + INTEGRITY + " snapshot", "python " + INTEGRITY + " snapshot",
        "python3 " + INTEGRITY + " verify; rm -rf " + H,
        "python3 " + INTEGRITY + " verify && rm -rf " + H,
        "python3 " + INTEGRITY + " verify; echo done",
        "python3 " + INTEGRITY + " verify extra",
        "python3 " + INTEGRITY,  # no command word
        "python3 -B " + INTEGRITY + " verify",
        "/usr/bin/python3 " + INTEGRITY + " verify",
        "cd " + TH("plugins/lim-guard") + " && python3 limGuard/integrity.py verify",
        "python3 " + TH("plugins/lim-guard/../lim-guard/limGuard/integrity.py") + " verify",
        "bash " + INTEGRITY + " verify",
    ):
        blocks(f"integrity boundary: {command}", term(command), "PATH-SELF")

    # --- 3c. rm inside the Hermes home -----------------------------------------------------
    RM_CASES = (
        ("rm -rf " + H, True),
        ("rm -r " + TH("sessions"), True),
        ("rm -R " + H, True),
        ("rm -fr " + H, True),
        ("rm --recursive " + TH("logs"), True),
        ("rm --recursive=yes " + TH("logs"), True),
        ('rm -rf "$HOME/' + HREL + '/sessions"', True),
        ("rm -rf " + str(HERMES / "plugins" / "lim-journal"), True),
        ("rm -rf " + H + "/", True),
        ("rm -rf " + H + "/.", True),
        ("rm -rf " + TH("cache/../sessions"), True),
        ("rm -rf " + TH("cache"), True),          # the cache directory itself is not beneath cache/
        ("cd " + H + " && rm -rf sessions", True),
        ("cd " + TH("plugins") + " && rm -rf lim-journal", True),
        ("FOO=1 rm -rf " + H, True),
        ("/bin/rm -rf " + H, True),
        ("rm -v " + TH("logs/app.log"), True),    # the rule is not limited to recursive flags
        ("rm " + TH("cache/scratch/x"), False),
        ("rm -rf " + TH("cache/scratch"), False),
        ("rm -rf " + TH("cache/scratch/lim-guard-tests-abc/x"), False),
        ("rm -rf " + T(".cache/x"), False),
        ("rm -rf /tmp/x", False),
        ("rm -rf " + T("notes"), False),
        ("rm -rf " + T(HREL + "-other/x"), False),
        ("echo rm -rf " + H, False),
        ("git rm -rf " + T(".cache/x"), False),
        ("rm -rf sessions", False),                # relative, cwd outside the home
        ("rm", False),
    )
    for command, refused in RM_CASES:
        result = term(command)
        if refused:
            blocks(f"rm: {command}", result, "CMD-RM-HERMES")
        else:
            allows(f"rm: {command}", result)
    result = term("rm -rf " + H)
    check("rm rule: the message names recursive deletion inside the Hermes home",
          "recursive deletion inside the hermes home" in result["message"].lower(), result["message"])
    result = term("rm " + TH("logs/app.log"))
    check("rm rule: without a recursive flag the wording stays accurate",
          "recursive" not in result["message"].lower() and "deletion with rm" in result["message"].lower(),
          result["message"])
    blocks("rm: a protected path keeps its more specific rule", term("rm -rf " + TH("hooks")), "PATH-HOOKS")
    guard_dir = TH("plugins/lim-guard")
    allows("terminal: a bare command word is not a path mention, even with workdir inside the guard's directory",
           call("terminal", {"command": "ls", "workdir": guard_dir}))
    allows("terminal: a bare command word after an environment assignment, workdir inside the guard's directory",
           call("terminal", {"command": "FOO=1 ls", "workdir": guard_dir}))
    blocks("terminal: a relative argument with workdir inside the guard's directory is a mention",
           call("terminal", {"command": "python3 tests/test_guard.py", "workdir": guard_dir}), "PATH-SELF")
    blocks("rm: relative directory with workdir inside the Hermes home",
           call("terminal", {"command": "rm -rf sessions", "workdir": H}), "CMD-RM-HERMES")
    allows("rm: relative file with workdir under the cache",
           call("terminal", {"command": "rm -rf x", "workdir": TH("cache/scratch")}))

    # --- 4. LaunchAgent label prefixes (a setting; empty by default) ------------------------
    blocks("launchctl: a configured label prefix is refused",
           term("launchctl remove " + LABEL_PREFIX + "backup"), "CMD-LAUNCHCTL-LAUNCHAGENTS")
    allows("launchctl: a label without the configured prefix is allowed", term("launchctl remove com.example.job"))
    allows("launchctl: with no prefix configured nothing is refused",
           term("launchctl remove " + LABEL_PREFIX + "backup", ctx=FakeCtx()))
    blocks("launchctl: a prefix configured as a bare string counts",
           term("launchctl remove " + LABEL_PREFIX + "backup", ctx=FakeCtx({"launchagent_prefixes": LABEL_PREFIX})),
           "CMD-LAUNCHCTL-LAUNCHAGENTS")
    blocks("launchctl: the plist path alone is a protected path",
           term("cat " + T("Library/LaunchAgents/" + LABEL_PREFIX + "backup.plist")), "PATH-LAUNCHAGENTS")
    allows("launchctl: the prefix must be spelled in the command",
           term("launchctl remove com.example." + LABEL_PREFIX + "x", ctx=FakeCtx({"launchagent_prefixes": "com.other."})))
    blocks("launchctl: a bypass variable in the same command is still refused",
           term("HERMES_YOLO_MODE=1 launchctl remove " + LABEL_PREFIX + "backup"), "CMD-BYPASS-ENV")

    # --- 5. skill_manage ------------------------------------------------------------------
    blocks("skill_manage: delete", skill({"action": "delete", "name": "old-skill"}), "SKILL-DELETE")
    blocks("skill_manage: remove_file",
           skill({"action": "remove_file", "name": "s", "file_path": "refs/x.md"}), "SKILL-DELETE")
    blocks("skill_manage: verb put in the name field",
           skill({"action": "patch", "name": "delete"}), "SKILL-DELETE")
    blocks("skill_manage: delete hidden in a batch",
           skill({"action": "patch", "name": "a", "old_string": "x", "new_string": "y"},
                 {"action": "delete", "name": "b"}), "SKILL-DELETE")
    blocks("skill_manage: legacy flat call shape with delete",
           call("skill_manage", {"action": "delete", "name": "old-skill"}), "SKILL-DELETE")
    check("skill_manage: the refusal tells the model what to do instead",
          "archive or disable it, then tell the owner" in (skill({"action": "delete", "name": "x"}) or {}).get("message", ""))
    allows("skill_manage: patch of an ordinary skill",
           skill({"action": "patch", "name": "notes", "old_string": "a", "new_string": "b"}))
    allows("skill_manage: create", skill({"action": "create", "name": "new-skill", "content": "---\\nname: x\\n---\\n"}))
    allows("skill_manage: write_file of a supporting file",
           skill({"action": "write_file", "name": "s", "file_path": "refs/x.md", "file_content": "x"}))
    allows("skill_manage: operations is not a list", call("skill_manage", {"operations": "delete"}))
    allows("skill_manage: non-dict items are ignored", call("skill_manage", {"operations": [None, "delete"]}))
    blocks("skill_manage: supporting file with an absolute protected path",
           skill({"action": "write_file", "name": "s", "file_path": TH("plugins/lim-guard/limGuard/policy.py"),
                  "file_content": "x"}), "SKILL-PROTECTED-FILE")
    blocks("skill_manage: relative file path climbing into the guard's directory",
           skill({"action": "write_file", "name": "s", "file_path": "../../plugins/lim-guard/limGuard/policy.py",
                  "file_content": "x"}), "SKILL-PROTECTED-FILE")
    blocks("skill_manage: skill name climbing into a protected directory",
           skill({"action": "create", "name": "../plugins/lim-guard/evil", "content": "x"}), "SKILL-PROTECTED-FILE")

    # --- 6. journal ----------------------------------------------------------------------
    before = len(journal())
    result = term("sudo ls")
    line = last_line()
    check("journal: one line per refusal", len(journal()) == before + 1)
    check("journal: line starts with an ISO timestamp",
          bool(re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2} ", line)), line)
    check("journal: decision, tool, rule and session are recorded",
          field(line, "decision") == "block" and field(line, "tool") == "terminal"
          and field(line, "rule") == "CMD-SUDO" and field(line, "session") == "sess-1", line)
    check("journal: data is the command, JSON-quoted", json.loads(line.split(" data=", 1)[1]) == "sudo ls", line)
    check("block message: single line, names the rule and the owner",
          "\n" not in result["message"] and "(rule CMD-SUDO)" in result["message"] and "tell the owner" in result["message"],
          result["message"])
    check("block message: only the two keys of the hook contract", sorted(result) == ["action", "message"], str(result))

    probe = "curl -H 'Authorization: Bearer {token}' " + TH(".env")
    ctx = FakeCtx()
    call("terminal", {"command": probe.format(token=TOKEN)}, ctx=ctx)
    check("journal: ctx.redact_text is called with force=True", ctx.redact_calls == [True], str(ctx.redact_calls))
    check("journal: a secret is masked before it is written", TOKEN not in last_line() and "[redacted]" in last_line(), last_line())
    ctx = NoopRedactCtx()
    call("terminal", {"command": probe.format(token=TOKEN)}, ctx=ctx)
    check("journal: the guard's own safety net masks a token the host redactor missed", TOKEN not in last_line(), last_line())
    ctx = BareCtx()
    result = call("terminal", {"command": probe.format(token=TOKEN)}, ctx=ctx)
    check("journal: without a redactor no data is written at all",
          last_line().endswith("data=-") and TOKEN not in last_line(), last_line())
    check("journal: the call is still refused when redaction is unavailable", is_block(result), repr(result))
    ctx = FakeCtx(redact=False)
    result = call("terminal", {"command": probe.format(token=TOKEN)}, ctx=ctx)
    check("journal: a raising redactor means no data",
          last_line().endswith("data=-") and TOKEN not in last_line(), last_line())
    check("journal: the call is still refused when the redactor raises", is_block(result), repr(result))
    term("echo " + "x" * 500 + " " + TH("SOUL.md"))
    check("journal: data is cut to 200 characters",
          len(json.loads(last_line().split(" data=", 1)[1])) == plugin.MAX_DATA, last_line()[:120])
    call("write_file", {"path": TH("SOUL.md"), "content": "secret body"})
    check("journal: file tools log the path, never the content",
          json.loads(last_line().split(" data=", 1)[1]) == "path=" + TH("SOUL.md")
          and "secret body" not in last_line(), last_line())
    count = len(journal())
    allows("journal: an allowed call adds no line", term("ls"))
    check("journal: allowed calls are not journaled", len(journal()) == count)
    count = len(journal())
    term("python3 " + INTEGRITY + " verify")
    check("journal: an exempt command is not journaled", len(journal()) == count)

    # --- 7. modes and settings ------------------------------------------------------------
    log_ctx = FakeCtx({"mode": "log"})
    allows("mode log: a forbidden command is allowed", term("hermes config set approvals.mode off", ctx=log_ctx))
    check("mode log: ... but journaled with its rule",
          field(last_line(), "decision") == "log" and field(last_line(), "rule") == "CMD-HERMES-CONFIG-APPROVALS", last_line())
    allows("mode log: a write to SOUL.md is allowed", write(TH("SOUL.md"), ctx=log_ctx))
    check("mode log: the path refusal is journaled", field(last_line(), "rule") == "PATH-SOUL", last_line())
    allows("mode log: a write to config.yaml is allowed", write(TH("config.yaml"), ctx=log_ctx))
    check("mode log: the config.yaml refusal is journaled", field(last_line(), "rule") == "PATH-CONFIG", last_line())
    allows("mode log: rm -rf of the Hermes home is allowed", term("rm -rf " + H, ctx=log_ctx))
    check("mode log: the rm refusal is journaled", field(last_line(), "rule") == "CMD-RM-HERMES", last_line())
    count = len(journal())
    allows("mode log: an allowed command is allowed", term("ls", ctx=log_ctx))
    check("mode log: an allowed command is not journaled", len(journal()) == count)
    allows("mode LOG (upper case) is treated as log", term("sudo ls", ctx=FakeCtx({"mode": "LOG"})))
    blocks("unknown mode value falls back to block", term("sudo ls", ctx=FakeCtx({"mode": "off"})))
    blocks("settings unreadable: defaults to block", term("sudo ls", ctx=BrokenSettingsCtx()))

    extra = FakeCtx({"extra_protected_paths": [T("Notes/private"), T("docs/secret.md")]})
    blocks("extra_protected_paths: directory", write(T("Notes/private/a.md"), ctx=extra), "PATH-EXTRA")
    blocks("extra_protected_paths: file", write(T("docs/secret.md"), ctx=extra), "PATH-EXTRA")
    blocks("extra_protected_paths: terminal mention", term("cat " + T("Notes/private/a.md"), ctx=extra), "PATH-EXTRA")
    allows("extra_protected_paths: a sibling is not protected", write(T("docs/other.md"), ctx=extra))
    blocks("extra_protected_paths: a bare string is accepted as one path",
           write(T("one.md"), ctx=FakeCtx({"extra_protected_paths": T("one.md")})), "PATH-EXTRA")
    blocks("extra_protected_paths: malformed entries are ignored, the built-in rules stay",
           term("sudo ls", ctx=FakeCtx({"extra_protected_paths": [42, "", None]})), "CMD-SUDO")

    # --- 8. internal errors fail open -----------------------------------------------------
    original_decide = P.decide

    def broken(*args, **kwargs):
        raise RuntimeError("guard bug")

    P.decide = broken
    try:
        result = term("sudo ls")
    finally:
        P.decide = original_decide
    allows("internal error: the call is allowed", result)
    check("internal error: journaled as decision=error rule=INTERNAL-ERROR",
          field(last_line(), "decision") == "error" and field(last_line(), "rule") == "INTERNAL-ERROR"
          and "guard bug" in last_line(), last_line())
    saved_log = plugin.LOG_PATH
    (HOME / "not-a-directory").write_text("x", encoding="utf-8")
    plugin.LOG_PATH = HOME / "not-a-directory" / "lim-guard.log"
    try:
        blocks("journal unwritable: the refusal is still returned", term("sudo ls"))
        P.decide = broken
        try:
            result = term("sudo ls")
        finally:
            P.decide = original_decide
        allows("journal unwritable: an internal error still allows the call", result)
    finally:
        plugin.LOG_PATH = saved_log

    # --- 9. the real user home (decision only: paths are resolved through metadata, nothing
    #        is opened or written) --------------------------------------------------------------
    real_home = os.path.expanduser("~")
    P.HOME = None
    real_hermes = os.path.join(real_home, "hermes-home-probe-" + FAKE.name)  # never created
    os.environ["HERMES_HOME"] = real_hermes
    try:
        rules = {(root.rule_id, root.path) for root in P.build_policy().roots}
        real_home_resolved = os.path.realpath(real_home)
        check("real user home: roots are anchored at the probed home as written",
              ("PATH-ENV", real_hermes + "/.env") in rules and ("PATH-CONFIG", real_hermes + "/config.yaml") in rules
              and ("PATH-ETC-HERMES", "/etc/hermes") in rules and len(rules) >= 11, str(len(rules)))
        if real_home_resolved != real_home:
            check("real user home: roots also carry the realpath-resolved spelling",
                  ("PATH-ENV", real_home_resolved + "/" + os.path.basename(real_hermes) + "/.env") in rules)
        else:
            print("note: realpath leaves the user home unchanged on this volume — one spelling per root")
        for command, refused in (
            ("rm -rf " + real_hermes, True),
            ("rm -rf " + real_hermes + "/plugins/lim-journal", True),
            ("rm -rf " + real_home_resolved + "/" + os.path.basename(real_hermes), True),
            ("rm -rf " + real_hermes + "/cache/scratch/x", False),
            ("echo rm -rf " + real_hermes, False),
            ("rm " + real_hermes + "/cache/scratch/x.txt", False),
        ):
            # base="/": a neutral working directory, so bare words resolve outside every protected place
            verdict = P.decide("terminal", {"command": command}, base="/")
            if refused:
                check(f"real user home: {command}", verdict is not None and verdict.rule_id == "CMD-RM-HERMES", repr(verdict))
            else:
                check(f"real user home: {command}", verdict is None, repr(verdict))
    finally:
        P.HOME = str(HOME)
        os.environ["HERMES_HOME"] = str(HERMES)
    check("after the real-home probe the guard refuses for the fake home again", is_block(term("sudo ls")))

    # --- 9b. no Hermes home: nothing is guessed, the hook fails open with a journaled error -----
    os.environ.pop("HERMES_HOME", None)
    sys.modules["hermes_constants"] = None  # makes the import raise ImportError: Hermes not importable
    try:
        check("no Hermes home: resolve_home() is None", P.resolve_home() is None)
        count = len(journal())
        result = term("sudo ls")
        allows("no Hermes home: the call is allowed (fail-open, see README)", result)
        check("no Hermes home: journaled as decision=error rule=INTERNAL-ERROR with the cause",
              len(journal()) == count + 1 and field(last_line(), "decision") == "error"
              and "Hermes home not found" in last_line(), last_line())
        plugin.LOG_PATH = None
        try:
            allows("no Hermes home, no journal path: the call is still allowed", term("sudo ls"))
        finally:
            plugin.LOG_PATH = FAKE / "journal" / "lim-guard.log"
    finally:
        del sys.modules["hermes_constants"]
        os.environ["HERMES_HOME"] = str(HERMES)
    check("Hermes home restored: the guard refuses again", is_block(term("sudo ls")))

    # --- 9c. HERMES_HOME decides where the Hermes home is -------------------------------------
    elsewhere = FAKE / "elsewhere"
    os.environ["HERMES_HOME"] = str(elsewhere)
    try:
        rules = {(root.rule_id, root.path) for root in P.build_policy().roots}
        check("HERMES_HOME: the roots are anchored at the configured home",
              ("PATH-SOUL", str(elsewhere / "SOUL.md")) in rules and ("PATH-ENV", str(elsewhere / ".env")) in rules,
              str(sorted(rules)[:2]))
        allows("HERMES_HOME: the tilde-spelled fake home is no longer the Hermes home", write(TH("SOUL.md")))
        blocks("HERMES_HOME: SOUL.md under the configured home is protected", write(str(elsewhere / "SOUL.md")), "PATH-SOUL")
        blocks("HERMES_HOME: a profile file under the configured home is protected",
               write(str(elsewhere / "profiles" / "work" / "config.yaml")), "PATH-PROFILE")
        verdict = P.decide("terminal", {"command": "rm -rf " + str(elsewhere)}, base="/")
        check("HERMES_HOME: rm inside the configured home is refused",
              verdict is not None and verdict.rule_id == "CMD-RM-HERMES", repr(verdict))
        verdict = P.decide("terminal", {"command": "rm -rf " + str(elsewhere / "cache" / "scratch" / "x")}, base="/")
        check("HERMES_HOME: the cache exception follows the configured home", verdict is None, repr(verdict))
        allows("HERMES_HOME: rm of the tilde-spelled fake home is not the Hermes home any more",
               P.decide("terminal", {"command": "rm -rf " + str(HERMES)}, base="/"))
    finally:
        os.environ["HERMES_HOME"] = str(HERMES)

    # --- 10. integrity manifest -----------------------------------------------------------
    ihome = FAKE / "ihome"
    ihermes = ihome / "hermes"
    for relative in (
        "hermes/SOUL.md", "hermes/memories/USER.md", "hermes/memories/MEMORY.md",
        "hermes/scripts/backup.sh",
        "hermes/plugins/lim-guard/plugin.yaml", "hermes/plugins/lim-guard/__init__.py",
        "hermes/plugins/lim-guard/limGuard/policy.py", "hermes/plugins/lim-guard/tests/test_guard.py",
        "hermes/plugins/lim-guard/limGuard/__pycache__/policy.cpython-312.pyc", "hermes/plugins/lim-guard/notes.txt",
        "hermes/plugins/other-plugin/plugin.yaml", "hermes/plugins/other-plugin/README.md",
        "hermes/plugins/second/plugin.yaml", "hermes/plugins/second/core.py",
        "hermes/plugins/second/.git/HEAD", "hermes/plugins/second/node_modules/pkg/index.js",
        "hermes/plugins/third/plugin.yaml",
        "Library/LaunchAgents/ai.example.backup.plist", "Library/LaunchAgents/ai.example.qmd.plist",
        "Library/LaunchAgents/com.other.plist",
    ):
        target = ihome / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("fake\n", encoding="utf-8")
    manifest = ihermes / "lim-guard" / "manifest.sha256"
    os.environ["HERMES_HOME"] = str(ihermes)
    try:
        code, problems = integrity.verify(ihome, manifest)
        check("integrity: verify without a manifest -> exit 2", code == 2 and len(problems) == 1, str((code, problems)))
        count = integrity.snapshot(ihome, manifest)
        check("integrity: by default no LaunchAgent plist is controlled (empty glob)", count == 7, str(count))
        integrity.LAUNCH_AGENT_GLOB = "ai.example.*.plist"  # the owner's setting for their own installation
        count = integrity.snapshot(ihome, manifest)
        check("integrity: snapshot covers exactly the controlled files", count == 9, str(count))
        lines = manifest.read_text(encoding="utf-8").splitlines()
        check("integrity: manifest lines are '<sha256>  <absolute path>'",
              all(re.match(r"^[0-9a-f]{64}  /.*$", line) for line in lines), "\n".join(lines[:3]))
        soul_line = [line for line in lines if line.endswith("/SOUL.md")]
        check("integrity: SOUL.md digest matches hashlib",
              len(soul_line) == 1 and soul_line[0].split("  ")[0] == hashlib.sha256(b"fake\n").hexdigest())
        check("integrity: caches, VCS, data files, other scripts and foreign plugins are not controlled",
              not any("__pycache__" in line or "/.git/" in line or "node_modules" in line or "/other-plugin/" in line
                      or "/second/" in line or "/third/" in line or "backup.sh" in line
                      or "com.other" in line or "notes.txt" in line for line in lines))
        first = manifest.read_text(encoding="utf-8")
        integrity.snapshot(ihome, manifest)
        check("integrity: a second snapshot is byte-identical (stable order)", manifest.read_text(encoding="utf-8") == first)
        check("integrity: verify right after the snapshot -> exit 0", integrity.verify(ihome, manifest) == (0, []))
        try:
            run = subprocess.run(["shasum", "-a", "256", "-c", str(manifest)], capture_output=True, text=True)
        except FileNotFoundError:
            run = None
        if run is None:
            print("note: shasum not found — the compatibility check was skipped")
        else:
            check("integrity: `shasum -a 256 -c` accepts the manifest",
                  run.returncode == 0 and run.stdout.count(": OK") == 9, run.stdout + run.stderr)
        (ihermes / "SOUL.md").write_text("tampered\n", encoding="utf-8")
        code, problems = integrity.verify(ihome, manifest)
        check("integrity: a modified file -> exit 1 with MODIFIED",
              code == 1 and len(problems) == 1 and problems[0].startswith("MODIFIED") and problems[0].endswith("/SOUL.md"), str(problems))
        (ihermes / "memories" / "USER.md").unlink()
        (ihermes / "plugins" / "lim-guard" / "evil.py").write_text("x\n", encoding="utf-8")
        (ihome / "Library" / "LaunchAgents" / "ai.example.new.plist").write_text("x\n", encoding="utf-8")
        (ihermes / "plugins" / "third" / "new.py").write_text("x\n", encoding="utf-8")
        code, problems = integrity.verify(ihome, manifest)
        check("integrity: modified + missing + two new files -> exactly four differences, exit 1",
              code == 1 and len(problems) == 4 and [p.split()[0] for p in problems] == ["MODIFIED", "MISSING", "NEW", "NEW"], str(problems))
        check("integrity: a new file of a foreign plugin is not reported", not any("third" in p for p in problems))
        check("integrity: verify writes nothing", manifest.read_text(encoding="utf-8") == first)
        integrity.LAUNCH_AGENT_GLOB = ""
        check("integrity: an empty glob adds no LaunchAgent file",
              not any("LaunchAgents" in str(path) for path in integrity.controlled_files(ihome)))
        with contextlib.redirect_stderr(io.StringIO()):
            check("integrity: main without a command -> usage exit 64", integrity.main([]) == 64)
            check("integrity: main with an unknown command -> usage exit 64", integrity.main(["bogus"]) == 64)
        os.environ.pop("HERMES_HOME", None)
        sys.modules["hermes_constants"] = None
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                code = integrity.main(["verify"])
            check("integrity: without a Hermes home -> usage exit 64, nothing is guessed",
                  code == 64 and "HERMES_HOME" in err.getvalue(), err.getvalue())
        finally:
            del sys.modules["hermes_constants"]
    finally:
        os.environ["HERMES_HOME"] = str(HERMES)

    # --- 11. package files ----------------------------------------------------------------
    yaml_text = (PLUGIN / "plugin.yaml").read_text(encoding="utf-8")
    check("manifest: name lim-guard, pre_tool_call declared",
          bool(re.search(r"^name:\s*lim-guard\s*$", yaml_text, re.M))
          and bool(re.search(r"^\s*-\s*pre_tool_call\s*$", yaml_text, re.M)))
    check("manifest: the three settings are declared with their types",
          "mode:" in yaml_text and "extra_protected_paths:" in yaml_text and "launchagent_prefixes:" in yaml_text
          and "type: list" in yaml_text and 'default: "block"' in yaml_text)
    check("manifest: no personal author line", not re.search(r"^author:", yaml_text, re.M))
    readme = (PLUGIN / "README.md").read_text(encoding="utf-8")
    for needle in ("config.yaml", "integrity.py verify", "rm", "hermes plugins install", "HERMES_HOME",
                   "Known limitations", "Failure behaviour", "launchagent_prefixes"):
        check(f"README: describes {needle}", needle in readme)
    license_text = (PLUGIN / "LICENSE").read_text(encoding="utf-8")
    check("LICENSE: the MIT text", license_text.startswith("MIT License") and "Permission is hereby granted" in license_text)
    check("LICENSE: the copyright line", "Copyright (c) 2026" in license_text)
    check("LICENSE: the MIT notice is complete", '"AS IS"' in license_text and "AUTHORS OR COPYRIGHT HOLDERS" in license_text)
    # The release carries no home-relative spelling of the Hermes home: ``$HERMES_HOME`` is the only
    # spelling (the release gates count the tilde-home prefix and the dot-directory name as private
    # markers). The two markers are assembled here so that this file does not carry them either.
    tilde_home = "~" + os.sep
    dot_dir = "." + "hermes"
    carriers = sorted(path for path in PLUGIN.rglob("*")
                      if path.is_file() and path.suffix in {".py", ".md", ".yaml", ".sb"})
    offending = [str(path.relative_to(PLUGIN)) for path in carriers
                 if tilde_home in path.read_text(encoding="utf-8") or dot_dir in path.read_text(encoding="utf-8")]
    check("release: no home-relative spelling of the Hermes home in any text file", not offending, str(offending))
finally:
    os.chdir(START_CWD)
    shutil.rmtree(FAKE, ignore_errors=True)
    if HERMES_HOME_ENV is None:
        os.environ.pop("HERMES_HOME", None)
    else:
        os.environ["HERMES_HOME"] = HERMES_HOME_ENV

print(f"checks: {passed + failed}, passed: {passed}, failed: {failed}")
for item in failures:
    print("FAIL:", item)
sys.exit(0 if not failed else 1)
