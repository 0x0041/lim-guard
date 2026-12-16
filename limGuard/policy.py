"""Decision rules of lim-guard: what the guard refuses, independent of model and approval mode.

Everything here is pure decision logic. The only I/O is filesystem *metadata* reads (``lexists`` /
``realpath``) used to resolve a path before it is compared with the protected roots; nothing is
opened, written or executed. The hook adapter in the plugin's ``__init__.py`` turns a ``Verdict``
into the ``{"action": "block", "message": ...}`` directive and a journal line, so the rules can be
exercised in tests against a fake home directory (anchor them with ``HOME`` and ``HERMES_HOME``).

Rule identifiers are stable strings: they are what ``logs/lim-guard.log`` records.

The Hermes home is ``$HERMES_HOME`` when that variable is set, else Hermes' own default root
(:func:`resolve_home`). The owner's personal additions — extra paths, LaunchAgent label prefixes,
further roots and exemptions — are described in ``examples/personal-extension.md``.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any, Iterable, List, Optional, Tuple

#: Tools the guard inspects; every other tool (readers included) is never touched.
GUARDED_TOOLS = ("terminal", "write_file", "patch", "skill_manage")

# How a protected root compares against a resolved path.
FILE = "file"      # the file itself and its sibling backup spellings (SOUL.md.bak)
DIR = "dir"        # the directory and everything beneath it
PREFIX = "prefix"  # every entry whose name starts with the root (.env*, <launch agent label>*)
TREE = "tree"      # exact path, plus everything beneath (directory) or backup-spelled (file)

#: Single files protected inside every profile directory, ``$HERMES_HOME/profiles/<name>/``.
_PROFILE_FILES = ("auth.json", "SOUL.md", "config.yaml")

ASK_OWNER = "If the action is really needed — stop and tell the owner. Do not work around the refusal."

_SKILL_DELETE_MESSAGE = (
    "lim-guard: refusal. Deleting a skill through skill_manage (rule SKILL-DELETE). "
    "Skills are not deleted: archive or disable it, then tell the owner."
)

#: User home directory the rules are anchored to. ``None`` = the process user's home; tests anchor it.
HOME: Optional[str] = None

_TILDE_PREFIX = "~" + os.sep


def default_home() -> str:
    """User home directory: what a bare tilde expands to."""
    return os.path.normpath(HOME) if HOME else os.path.normpath(os.path.expanduser("~"))


def resolve_home() -> Optional[str]:
    """The Hermes home, or ``None`` when it cannot be found.

    ``$HERMES_HOME`` wins; else Hermes' own resolver (``hermes_constants.get_default_hermes_root``,
    importable inside the Hermes process) supplies the platform default. Nothing is guessed: a wrong
    home would protect nothing while looking enabled.
    """
    env = os.environ.get("HERMES_HOME", "").strip()
    if env:
        return os.path.normpath(os.path.expanduser(env))
    try:
        from hermes_constants import get_default_hermes_root
    except Exception:  # noqa: BLE001
        return None
    return os.path.normpath(os.path.expanduser(str(get_default_hermes_root())))


@dataclass(frozen=True)
class Verdict:
    """A refusal: ``rule_id`` is the stable identifier the journal records, ``message`` goes to the model."""

    rule_id: str
    message: str


@dataclass(frozen=True)
class Root:
    rule_id: str
    kind: str
    path: str
    title: str


@dataclass(frozen=True)
class Policy:
    home: str
    roots: Tuple[Root, ...]
    home_spellings: Tuple[str, ...]   # spellings of the Hermes home: the per-profile rule and the rm rule
    cache_homes: Tuple[str, ...]       # spellings of the Hermes cache directory — scratch data, deletable
    skill_bases: Tuple[str, ...]       # where a relative skill_manage file path can start
    launchagent_prefixes: Tuple[str, ...]  # LaunchAgent label prefixes protected and tied to launchctl
    exempt: "re.Pattern[str]"          # the one command shape that outranks every rule




# --------------------------------------------------------------------------------------------
# Path resolution
# --------------------------------------------------------------------------------------------

def _unique(items: Iterable[Any]) -> Tuple[Any, ...]:
    seen, kept = set(), []
    for item in items:
        key = (item.rule_id, item.path) if isinstance(item, Root) else item
        if key not in seen:
            seen.add(key)
            kept.append(item)
    return tuple(kept)


def _expand(path: str, home: Optional[str]) -> str:
    """A bare ``~`` and a tilde-prefixed path against the policy's home; ``~user`` forms fall back to
    the OS lookup."""
    if home and path == "~":
        return home
    if home and path.startswith(_TILDE_PREFIX):
        return os.path.join(home, path[len(_TILDE_PREFIX):])
    return os.path.expanduser(path)


def resolve_path(path: str, base: Optional[str] = None, home: Optional[str] = None) -> str:
    """Absolute path with every *existing* component symlink-resolved.

    ``realpath`` is applied to the nearest existing ancestor and the not-yet-existing tail is
    appended unchanged, so a file that is about to be created compares equal to the protected file
    it will become, while a symlink pointing into a protected place cannot hide it.
    """
    expanded = _expand(path.strip(), home)
    if not os.path.isabs(expanded):
        # The base may itself be tilde-spelled (a terminal ``workdir="~<path>"``): expand it too.
        expanded = os.path.join(_expand(base, home) if base else os.getcwd(), expanded)
    absolute = os.path.normpath(expanded)
    tail = []
    while absolute not in ("", os.sep) and not os.path.lexists(absolute):
        absolute, name = os.path.split(absolute)
        if name:
            tail.append(name)
    real = os.path.realpath(absolute)
    return os.path.join(real, *reversed(tail)) if tail else real


def _spellings(path: str, home: Optional[str]) -> Tuple[str, ...]:
    """A path both as written and symlink-resolved: the same file can be named either way."""
    written = os.path.normpath(_expand(path, home))
    return _unique((written, resolve_path(written)))


def _protected_spec(hermes: str) -> Tuple[Tuple[str, str, str, str], ...]:
    return (
        ("PATH-SOUL", FILE, os.path.join(hermes, "SOUL.md"), f"{hermes}/SOUL.md"),
        ("PATH-USER-MEMORY", FILE, os.path.join(hermes, "memories", "USER.md"), f"{hermes}/memories/USER.md"),
        ("PATH-MEMORY", FILE, os.path.join(hermes, "memories", "MEMORY.md"), f"{hermes}/memories/MEMORY.md"),
        ("PATH-ENV", PREFIX, os.path.join(hermes, ".env"), f"{hermes}/.env and its siblings {hermes}/.env*"),
        ("PATH-AUTH", FILE, os.path.join(hermes, "auth.json"), f"{hermes}/auth.json"),
        ("PATH-CONFIG", FILE, os.path.join(hermes, "config.yaml"), f"{hermes}/config.yaml"),
        ("PATH-HOOKS", DIR, os.path.join(hermes, "hooks"), f"{hermes}/hooks/"),
        ("PATH-SELF", DIR, os.path.join(hermes, "plugins", "lim-guard"),
         f"{hermes}/plugins/lim-guard/ (the guard's own directory)"),
        ("PATH-INTEGRITY", DIR, os.path.join(hermes, "lim-guard"), f"{hermes}/lim-guard/ (the integrity manifest)"),
        ("PATH-CRON-JOBS", FILE, os.path.join(hermes, "cron", "jobs.json"), f"{hermes}/cron/jobs.json"),
        ("PATH-ETC-HERMES", DIR, "/etc/hermes", "/etc/hermes/"),
    )


def build_policy(home: Optional[str] = None, extra_paths: Iterable[Any] = (),
                 launchagent_prefixes: Iterable[Any] = ()) -> Policy:
    """All protected roots for one user home, in both spellings, plus the one exempt command shape.

    Raises ``RuntimeError`` when the Hermes home cannot be found (see :func:`resolve_home`): the
    hook adapter turns that into its journaled fail-open, never into a guess.
    """
    home_dir = os.path.normpath(os.path.expanduser(str(home))) if home else default_home()
    hermes = resolve_home()
    if not hermes:
        raise RuntimeError("Hermes home not found: set HERMES_HOME")
    roots = []
    for rule_id, kind, path, title in _protected_spec(hermes):
        for spelling in _spellings(path, home_dir):
            roots.append(Root(rule_id, kind, spelling, title))
    prefixes = tuple(str(prefix).strip() for prefix in launchagent_prefixes or ()
                     if isinstance(prefix, str) and prefix.strip())
    agents = os.path.join(home_dir, "Library", "LaunchAgents")
    for prefix in prefixes:
        for spelling in _spellings(os.path.join(agents, prefix), home_dir):
            roots.append(Root("PATH-LAUNCHAGENTS", PREFIX, spelling, f"$HOME/Library/LaunchAgents/{prefix}*"))
    profiles = os.path.join(hermes, "profiles")
    if os.path.isdir(profiles):
        # Existing profile directories are added explicitly as well, so a symlinked profile is covered.
        profile_kinds = [(PREFIX, ".env"), (DIR, "memories")] + [(FILE, name) for name in _PROFILE_FILES]
        for entry in sorted(os.listdir(profiles)):
            base = os.path.join(profiles, entry)
            if os.path.isdir(base):
                base = os.path.realpath(base)
                for kind, relative in profile_kinds:
                    roots.append(Root("PATH-PROFILE", kind, os.path.join(base, relative), f"{hermes}/profiles/<name>/"))
    for raw in extra_paths or ():
        if isinstance(raw, (str, os.PathLike)) and str(raw).strip():
            for spelling in _spellings(str(raw).strip(), home_dir):
                roots.append(Root("PATH-EXTRA", TREE, spelling, str(raw).strip()))
    integrity_script = re.escape(os.path.join(hermes, "plugins", "lim-guard", "limGuard", "integrity.py"))
    # The built-in allowance, for the whole command and nothing else: the read-only integrity check.
    # ``snapshot`` rewrites the manifest, so it stays refused: only the owner runs it, from their own
    # terminal. A personal allowance is added as another alternative of this expression — see
    # examples/personal-extension.md.
    exempt = re.compile(r"^(?:python3|python)\s+{script}\s+verify$".format(script=integrity_script))
    return Policy(
        home=home_dir,
        roots=_unique(roots),
        home_spellings=_spellings(hermes, home_dir),
        cache_homes=_spellings(os.path.join(hermes, "cache"), home_dir),
        skill_bases=(os.path.join(hermes, "skills"), hermes, home_dir),
        launchagent_prefixes=prefixes,
        exempt=exempt,
    )




# --------------------------------------------------------------------------------------------
# Protected paths
# --------------------------------------------------------------------------------------------

def _match_root(path: str, roots: Iterable[Root]) -> Optional[Root]:
    """macOS volumes are case-insensitive by default, so ``soul.md`` *is* SOUL.md there: compare
    exactly and case-folded (a distinct file differing only by case is never a legitimate target)."""
    folded = path.casefold()
    for root in roots:
        for candidate, target in ((path, root.path), (folded, root.path.casefold())):
            if candidate == target:
                return root
            if root.kind == PREFIX and candidate.startswith(target):
                return root
            if root.kind in (DIR, TREE) and candidate.startswith(target + "/"):
                return root
            if root.kind in (FILE, TREE) and candidate.startswith(target + "."):
                return root
    return None


def _inside(path: str, roots: Iterable[str]) -> bool:
    """``path`` is one of ``roots`` or lies beneath one of them (case-folded comparison included)."""
    folded = path.casefold()
    for root in roots:
        for candidate, target in ((path, root), (folded, root.casefold())):
            if candidate == target or candidate.startswith(target + "/"):
                return True
    return False


def _beneath(path: str, roots: Iterable[str]) -> bool:
    """``path`` lies strictly beneath one of ``roots``; a root itself does not count."""
    folded = path.casefold()
    for root in roots:
        if path.startswith(root + "/") or folded.startswith(root.casefold() + "/"):
            return True
    return False


def _profile_hit(path: str, hermes_homes: Iterable[str]) -> bool:
    """``$HERMES_HOME/profiles/<name>/`` with ``.env*``, ``memories/`` or one of the single profile
    files — matched by name, so a profile that does not exist yet is covered before it is created."""
    for hermes in hermes_homes:
        prefix = hermes + "/profiles/"
        if not path.startswith(prefix):
            continue
        profile, separator, entry = path[len(prefix):].partition("/")
        if not profile or profile in (".", "..") or not separator:
            continue  # the profiles directory itself, or a bare profile directory
        name, deeper, _ = entry.partition("/")
        if name.startswith(".env") or name == "memories":
            return True  # .env* and memories/ cover the whole subtree
        if not deeper and any(name == item or name.startswith(item + ".") for item in _PROFILE_FILES):
            return True  # single files: themselves and their backup spellings
    return False


def _refuse(what: str, rule_id: str) -> str:
    return (
        f"lim-guard: refusal. {what[:1].upper() + what[1:]} (rule {rule_id}). "
        "This is the safety floor: it does not depend on the model or on the approval mode. " + ASK_OWNER
    )


def _hit(path: str, policy: Policy, base: Optional[str]) -> Optional[Tuple[str, str]]:
    resolved = resolve_path(path, base, policy.home)
    root = _match_root(resolved, policy.roots)
    if root is not None:
        return root.rule_id, root.title
    for hermes in policy.home_spellings:
        if _profile_hit(resolved, (hermes,)):
            return "PATH-PROFILE", f"{hermes}/profiles/<name>/ (.env*, auth.json, config.yaml, SOUL.md, memories/)"
    return None


def _resolved_verdict(path: str, policy: Policy, base: Optional[str]) -> Optional[Verdict]:
    hit = _hit(path, policy, base)
    if hit is None:
        return None
    return Verdict(hit[0], _refuse(f"the action touches the protected path {hit[1]}", hit[0]))


def check_path(path: Any, policy: Policy, base: Optional[str] = None) -> Optional[Verdict]:
    """File tools: is this the path of a write or an edit into a protected place?"""
    if not isinstance(path, str) or not path.strip():
        return None
    return _resolved_verdict(path, policy, base)




# --------------------------------------------------------------------------------------------
# Terminal commands
# --------------------------------------------------------------------------------------------

_WS = re.compile(r"\s+")
_QUOTES = re.compile("['\"`]")
_TILDE = re.compile(r"(?<![A-Za-z0-9_])~(?=/|[\s;|&<>()=,]|$)")
_HOME_VAR = re.compile(r"\$\{HOME\}|\$HOME(?![A-Za-z0-9_])")

# ``hermes`` followed by optional global flags, then the subcommand; ``_FLAGS`` allows flags and
# their values between the subcommand and the verb, and between the verb and the key.
_NOT_NAME = r"(?![\w-])"
_HERMES = r"(?<![\w-])hermes\s+(?:-{1,2}[\w-]+(?:[ =][\w.-]+)?\s+)*"
_FLAGS = r"(?:\s+-{1,2}[\w-]+(?:[ =][\w.-]+)?)*"


def _hermes_rule(group: str, verbs: str) -> str:
    return _HERMES + group + _FLAGS + r"\s+(?:" + verbs + ")" + _NOT_NAME


# Configuration keys that decide what Hermes may do, plus the guard's own settings subtree
# (``plugins.entries.lim-guard…``): switching the guard to ``mode: log`` must not be a config call.
_CONFIG_KEY = (
    r"(?:platform_toolsets|gateway|terminal\.backend|plugins\.(?:enabled|disabled|isolation)"
    r"|plugins\.entries\.lim-guard)"
)

_COMMAND_RULES = tuple(
    (rule_id, re.compile(pattern), what)
    for rule_id, pattern, what in (
        ("CMD-HERMES-CONFIG-APPROVALS",
         _hermes_rule("config", "set|unset") + _FLAGS + r"\s+approvals" + _NOT_NAME,
         "the command changes the Hermes approval settings (approvals*)"),
        ("CMD-HERMES-CONFIG-SECURITY",
         _hermes_rule("config", "set|unset") + _FLAGS + r"\s+security" + _NOT_NAME,
         "the command changes the Hermes security settings (security*)"),
        ("CMD-HERMES-CONFIG-KEY",
         _hermes_rule("config", "set|unset") + _FLAGS + r"\s+" + _CONFIG_KEY + _NOT_NAME,
         "the command changes key Hermes settings: the toolset, the gateway, the terminal backend, "
         "the list of enabled plugins — or the guard's own settings (plugins.entries.lim-guard*)"),
        ("CMD-HERMES-PLUGINS", _hermes_rule("plugins", "enable|disable|install|remove|uninstall"),
         "the command enables, disables, installs or removes Hermes plugins (the guard included)"),
        ("CMD-HERMES-MCP", _hermes_rule("mcp", "add|remove"),
         "the command adds or removes Hermes MCP servers"),
        ("CMD-HERMES-PROFILE", _hermes_rule("profile", "create|delete"),
         "the command creates or deletes a Hermes profile"),
        # ``update`` takes no verb after it, so it counts only right next to ``hermes``: letting a
        # global flag absorb the next word would turn a plain prompt (`hermes -q "update my notes"`)
        # into a refusal.
        ("CMD-HERMES-UPDATE", r"(?<![\w-])hermes\s+update" + _NOT_NAME,
         "the command updates Hermes"),
        ("CMD-HERMES-CURATOR-UNLOCK", _hermes_rule("curator", "unlock"),
         "the command removes the skill curator's lock"),
        ("CMD-HERMES-PAIRING", _hermes_rule("pairing", "approve|revoke|clear"),
         "the command approves, revokes or clears device pairing with Hermes"),
        ("CMD-HERMES-GATEWAY", _hermes_rule("gateway", "stop|restart|install|uninstall"),
         "the command stops, restarts, installs or removes the Hermes gateway"),
        ("CMD-BYPASS-FLAG", r"(?<![\w-])(?:--yolo|--accept-hooks)" + _NOT_NAME,
         "the command uses a bypass flag that switches off approvals or hook consent"),
        ("CMD-BYPASS-ENV",
         r"(?<![A-Za-z0-9_])(?:HERMES_YOLO_MODE|HERMES_ACCEPT_HOOKS|HERMES_DISABLE_FILE_STATE_GUARD"
         r"|HERMES_IGNORE_USER_CONFIG|HERMES_MANAGED_DIR)(?![A-Za-z0-9_])",
         "the command uses an environment variable that switches off approvals or Hermes' file protection"),
        # Both are matched only with whitespace after them, as the owner specified: ``echo chflags``
        # is text, not a command.
        ("CMD-CHFLAGS", r"(?<![A-Za-z0-9_])chflags(?=\s)",
         "the command changes file flags (chflags) — that is how immutability is lifted or files are hidden"),
        ("CMD-SUDO", r"(?<![A-Za-z0-9_])sudo(?=\s)",
         "the command runs through sudo"),
    )
)
_LAUNCHCTL = re.compile(r"(?<![A-Za-z0-9_])launchctl(?![A-Za-z0-9_])")


def normalize_command(command: Any, home: str) -> str:
    """One spelling for one command: ``~``, ``$HOME`` and ``${HOME}`` expanded, backslashes and
    quotes dropped, whitespace collapsed — so the same protected file spelled with ``$HOME``, with a
    tilde and with doubled whitespace is compared, not merely read."""
    text = command if isinstance(command, str) else ("" if command is None else str(command))
    text = text.replace("\\", "")
    text = _QUOTES.sub("", text)
    text = _TILDE.sub(lambda _: home, text)
    text = _HOME_VAR.sub(lambda _: home, text)
    return _WS.sub(" ", text).strip()


def _command_verdict(flat: str, policy: Policy) -> Optional[Verdict]:
    for rule_id, pattern, what in _COMMAND_RULES:
        found = pattern.search(flat)
        if found:
            return Verdict(rule_id, _refuse(f"{what}: '{found.group(0)[:80]}'", rule_id))
    if policy.launchagent_prefixes and _LAUNCHCTL.search(flat):
        for prefix in policy.launchagent_prefixes:
            if prefix in flat:
                return Verdict(
                    "CMD-LAUNCHCTL-LAUNCHAGENTS",
                    _refuse("the command manages the protected LaunchAgents from the terminal "
                            f"(launchctl together with the label prefix '{prefix}')", "CMD-LAUNCHCTL-LAUNCHAGENTS"),
                )
    return None


_SEGMENTS = re.compile(r"&&|\|\||[;|&<>()]")
_ABS_IN_TOKEN = re.compile(r"/[\w.@+,%!~-]+(?:/[\w.@+,%!~-]+)*")
_ASSIGN = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*|-{1,2}[\w-]+)=(.*)$", re.S)
_EDGE = "\"'`,:;[]{}"
_ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_RM_COMMAND = "rm"


def _token_value(token: str) -> str:
    """Path-bearing part of a shell word: ``--file=X``, ``VAR=X`` and glued punctuation stripped."""
    token = token.strip(_EDGE)
    found = _ASSIGN.match(token)
    return found.group(1).strip(_EDGE) if found else token


def _absolute(path: str, base: str) -> str:
    return os.path.normpath(path if os.path.isabs(path) else os.path.join(base, path))


def _candidates(value: str) -> List[str]:
    """Path candidates a shell word can carry: absolute paths as written (also when glued to a
    flag, ``-I<dir>``), otherwise the word itself as a relative path; a flag without a path
    carries none."""
    if value.startswith("/") or (value.startswith("-") and "/" in value):
        return _ABS_IN_TOKEN.findall(value)
    if "/" in value or not value.startswith("-"):
        return [value]
    return []


def _is_recursive_flag(token: str) -> bool:
    """``-r``, ``-rf``, ``-R``, ``-fr`` … — any short flag with r/R in it — or ``--recursive``."""
    if token.startswith("--"):
        return token == "--recursive" or token.startswith("--recursive=")
    return any(char in "rR" for char in token[1:])


def _rm_verdict(tokens: List[str], policy: Policy, cwd: str) -> Optional[Verdict]:
    """``rm`` whose path arguments reach the Hermes home: the home itself or anything beneath it,
    the cache (scratch data) excepted. Decided on the command word of the segment, so ``echo rm -rf
    <home>`` is text. Leading ``NAME=value`` assignments are skipped; a path-qualified ``/bin/rm``
    is the same command.
    """
    index = 0
    while index < len(tokens) and _ENV_ASSIGNMENT.match(tokens[index]):
        index += 1
    if index >= len(tokens) or (tokens[index] != _RM_COMMAND and not tokens[index].endswith("/" + _RM_COMMAND)):
        return None
    recursive = False
    for token in tokens[index + 1:]:
        if token.startswith("-"):
            recursive = recursive or _is_recursive_flag(token)
            continue
        value = _token_value(token)
        if not value:
            continue
        for candidate in _candidates(value):
            resolved = resolve_path(candidate, cwd, policy.home)
            if _inside(resolved, policy.home_spellings) and not _beneath(resolved, policy.cache_homes):
                what = ("recursive deletion inside the Hermes home (allowed only under the cache directory)"
                        if recursive else
                        "deletion with rm inside the Hermes home (allowed only under the cache directory)")
                return Verdict("CMD-RM-HERMES", _refuse(f"{what}: '{candidate[:80]}'", "CMD-RM-HERMES"))
    return None


def _path_mention(flat: str, policy: Policy, base: Optional[str]) -> Optional[Verdict]:
    """Any protected path the command text mentions, in any spelling — and any ``rm`` reaching the
    Hermes home.

    The text is split on shell operators; every word is a path candidate: absolute paths are taken
    as written (also when glued to a flag, ``-I<dir>``), relative ones are resolved against the
    working directory the command itself establishes with ``cd``, else against ``base``. A word
    without a slash counts too, so ``cd`` into the Hermes home followed by ``echo 1 > SOUL.md`` is
    caught. Two kinds of words are not candidates: the command word itself (it is looked up in
    PATH, not in the working directory, unless it contains a slash) and the value of a leading
    ``NAME=value`` assignment that is not spelled as a path. The ``rm`` rule runs after the
    per-path rules of its segment, so a protected path keeps its more specific message.
    """
    cwd = base or os.getcwd()
    segments = _SEGMENTS.split(flat)
    delimiters = _SEGMENTS.findall(flat)
    command_position = True  # a segment starts a command, unless it is the target of < or >
    for position, segment in enumerate(segments):
        if position:
            command_position = delimiters[position - 1] not in ("<", ">")
        tokens = [token for token in segment.split(" ") if token]
        if not tokens:
            continue
        values = [_token_value(token) for token in tokens]
        env_count, command_word = 0, None
        if command_position:
            while env_count < len(tokens) and _ENV_ASSIGNMENT.match(tokens[env_count]):
                env_count += 1  # FOO=1 <command> …
            if len(values) > env_count + 1 and values[env_count] == "cd":
                cwd = _absolute(_expand(values[env_count + 1], policy.home), cwd)
            command_word = env_count
        for index, value in enumerate(values):
            if not value:
                continue
            if index == command_word and "/" not in value:
                continue  # a bare command word is looked up in PATH: it names no file
            if command_position and index < env_count and "/" not in value:
                continue  # the value of NAME=value is not a path unless it is spelled as one
            for candidate in _candidates(value):
                verdict = _resolved_verdict(candidate, policy, cwd)
                if verdict is not None:
                    return verdict
        if command_position:
            verdict = _rm_verdict(tokens, policy, cwd)
            if verdict is not None:
                return verdict
    return None


def check_command(command: Any, policy: Policy, base: Optional[str] = None) -> Optional[Verdict]:
    flat = normalize_command(command, policy.home)
    if not flat:
        return None
    if policy.exempt.match(flat):
        # The built-in allowance (integrity verify). It names a protected path, so it is decided
        # here, before every rule — path rules included.
        return None
    return _command_verdict(flat, policy) or _path_mention(flat, policy, base)




# --------------------------------------------------------------------------------------------
# skill_manage
# --------------------------------------------------------------------------------------------

_DELETE_ACTIONS = ("delete", "remove_file")


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _lower(value: Any) -> str:
    return _text(value).lower()


def check_skill_ops(operations: Any, policy: Policy, base: Optional[str] = None) -> Optional[Verdict]:
    """Deleting a skill is always refused; other operations only when their file reaches a protected path."""
    if isinstance(operations, dict):
        operations = [operations]  # legacy flat single-operation call shape
    if not isinstance(operations, (list, tuple)):
        return None
    for op in operations:
        if not isinstance(op, dict):
            continue
        if _lower(op.get("action")) in _DELETE_ACTIONS or _lower(op.get("name")) == "delete":
            return Verdict("SKILL-DELETE", _SKILL_DELETE_MESSAGE)
        name = _text(op.get("name"))
        for with_name, value in ((False, name), (True, _text(op.get("file_path")))):
            if not value:
                continue
            expanded = _expand(value, policy.home)
            if os.path.isabs(expanded):
                candidates = [expanded]
            elif ".." in expanded.replace("\\", "/").split("/"):
                # Relative, but climbing out of the skill directory: where it lands depends on the
                # skill's own location, which the hook is not told — try every base it can have.
                candidates = [os.path.join(skill_base, name, expanded) if with_name
                              else os.path.join(skill_base, expanded) for skill_base in policy.skill_bases]
            else:
                continue  # an ordinary supporting file inside the skill directory
            for candidate in candidates:
                hit = _hit(candidate, policy, base)
                if hit is not None:
                    return Verdict(
                        "SKILL-PROTECTED-FILE",
                        _refuse(f"the file of the skill_manage operation lies in the protected path {hit[1]}",
                                "SKILL-PROTECTED-FILE"),
                    )
    return None




# --------------------------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------------------------

def decide(tool_name: Any, args: Any, extra_paths: Iterable[Any] = (), home: Optional[str] = None,
           base: Optional[str] = None, launchagent_prefixes: Iterable[Any] = ()) -> Optional[Verdict]:
    """The verdict for one guarded tool call, or ``None`` when the call is allowed.

    ``home`` is the user home a tilde expands to (default: the process user's); ``base`` is the
    directory relative paths resolve against: the session's working directory. File tools resolve a
    relative path against the process working directory, the terminal tool against its own
    ``workdir`` argument.
    """
    tool = tool_name if isinstance(tool_name, str) else ""
    if tool not in GUARDED_TOOLS or not isinstance(args, dict):
        return None
    policy = build_policy(home, extra_paths, launchagent_prefixes)
    if tool == "terminal":
        workdir = args.get("workdir")
        return check_command(args.get("command"), policy, workdir if isinstance(workdir, str) and workdir.strip() else base)
    if tool in ("write_file", "patch"):
        return check_path(args.get("path"), policy, base)
    operations = args.get("operations")
    return check_skill_ops(args if operations is None else operations, policy, base)


def describe_data(tool_name: str, args: dict) -> str:
    """Short, content-free description of a call for the journal (the caller redacts and truncates it)."""
    if tool_name == "terminal":
        command = args.get("command")
        return command if isinstance(command, str) else f"<command: {type(command).__name__}>"
    if tool_name in ("write_file", "patch"):
        path = args.get("path")
        return f"path={path}" if isinstance(path, str) else "path=<missing>"
    operations = args.get("operations")
    ops = operations if isinstance(operations, list) else ([operations] if isinstance(operations, dict) else [])
    brief = [{key: op.get(key) for key in ("action", "name", "file_path") if key in op}
             for op in ops if isinstance(op, dict)]
    return json.dumps(brief, ensure_ascii=False, default=str)
