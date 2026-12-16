# A guard plugin on the `pre_tool_call` hook

## What the platform gives (per the Hermes documentation on hooks)

- The hook is called before the tool with its name and arguments; a `block` verdict beats `approve`
  — if at least one hook blocks, the call is declined.
- A hook timeout and an exception in it are a block (fail closed). Therefore all internal logic is
  in `try/except`, and on an error — a journal line and a pass; refusing to block on an error is the
  owner's decision.
- The hook sees the arguments, the settings and the toolset of the session: through it calls can be
  refused and tools removed from the set.
- A hook must not close the directories of its own data: without access to them it cannot read its
  own policy.
- A plugin's hooks are registered when it is enabled and act without a gateway restart.

## Layout

- `plugin.yaml`, `__init__.py` (hook registration on the needed tools), the package with `policy.py`
  (argument parsing and verdicts) and `integrity.py` (the manifest), `tests/`, `README`.
- Tools under veto: `terminal`, `write_file`, `patch`, `skill_manage`. Reading is not checked.
- Expand paths one way for all tools: `expanduser`, `realpath`, both spellings (the symlink and the
  target), the path relative to the working directory.
- Journal: one line per hit, at most 200 characters, through `ctx.redact_text(force=True)`; when the
  redactor is unavailable — no data, only the fact.
- The guard's code and manifest live in a closed directory: editing them, running `integrity.py`
  from a session and mentioning the directory in commands are refused. The status of background
  services is through a separate wrapper script, with an exemption in the exact shape
  `<script name> status|pause|resume`.
- Before enabling: run the guard's tests, `hermes plugins validate <plugin path>`, then
  `hermes plugins enable <name>` and live probes.

## Hook contracts (per the sources of the current installation)

- `pre_tool_call(tool_name, args, task_id, session_id, tool_call_id, turn_id, …)`: return
  `{"action": "block", "message": …}` — veto, `message` required; `{"action": "modify", "args": {…}}`
  — argument substitution; `None` — pass. An internal error of a policy hook blocks the tool by
  default — wrap in `try/except` and pass with a journal line.
- `transform_llm_output(response_text, session_id, model, platform, turn_id, …)`: the first
  non-empty returned string replaces the final reply, fires once per turn before it is saved to
  history. Used for masking secrets and marking replies.
- `post_llm_call`, `on_tool_start` are observers: the return value is discarded.
- The deferred-tools bridge (`tool_call`) is unwrapped to the real tool: hooks, approvals and the
  guard see the real name. For local tools there is exactly one entry per bridge call; only cloud
  connectors go in batches.
- `hermes_tools.*` calls from `execute_code` go through the common dispatcher — hooks see them. The
  code's direct operations (files, network) — not.

## A rule over a tool with actions

The rule "a call without a condition is declined" over a tool that has an `action` field (for
example `delegate_task`) breaks on the actions themselves:

- **Check every exception to the rule against the tool's source, not against the action's name.**
  An action with a "controlling" name can be a full launch: in Hermes `continue` gives the child a
  new task with a full budget — so it is checked as a launch, and control is only what spawns nothing
  (`list`, `steer`, `stop`). A build written by names blocked stopping the child and let its restart
  through.
- **Normalise the action the way the tool does** (`strip().lower()`), otherwise case or a space give
  a false block on a healthy system. Check an unknown value as a launch: the tool's enum declines it
  anyway, and "pass everything that is not spawn" becomes a hole the moment a new spawning action
  appears.
- **The rule has no settings file and no environment variable of its own.** A file or a variable the
  plugin reads is a way for the model to switch the rule off or weaken it by a write, without a trace
  in the gates. Constants are in code; redirection for tests is an explicit parameter of the inner
  function, and the hook adapter calls it without parameters; the only switch is
  `hermes plugins disable`, closed to the model by the guard.
- **Role markers from the environment are the boundary of the floor, not of the plugin.** A worker
  or child marker arrives in an environment variable of Hermes itself; forging it needs a write into
  the environment file, which is closed by the guard — write this in the README as a boundary
  together with the guard's known limitation.
- **Open foreign databases read-only and with a short timeout** (`mode=ro`, `timeout` about a
  second): a busy database must not eat the hook's timeout. An unreadable database is a pass with an
  error in the journal naming the database; state in the README honestly that a permanently broken
  database switches the check off for such calls.
- **The journal must not be able to raise** even in the error branch — otherwise the hook carries the
  exception out, and the platform blocks the tool.

## Accepting a rule build

1. Hashes of the changed files and the tests — by your own run, on the gateway's interpreter too,
   then `hermes plugins validate <path>`. In the builder's return notice read the edit verifier's
   block: a failed write means the claimed change did not reach the disk — check that file yourself.
2. An independent reviewer over the diff with the rule "a remark without a reproduced scenario is
   not a remark"; plan two or three rounds, the next round to the same reviewer by their id from
   `subagent_ids` of the launch result (save it at once: `delegate_task list` shows only the running
   ones). Ask for mutations — the reviewer breaks one line per rule and runs the test set: a
   surviving mutation is a missing test; a green hundred and fifty tests do not show that by
   themselves.
3. After enabling — a live probe of the rule in a session and a read of its journal: green tests do
   not yet mean the hook is called with those arguments.

## Checking detectors before enabling

- Bypass attacks: what got past goes into the README as the rule's boundary.
- A run over real texts the agent wrote (journal, reports, notes): false positives are cured with an
  exception list, not by editing the pattern.
- Self-check: no file of the plugin itself may match its own detector — write examples in the README
  in words, not as secret-looking literals: the self-check catches a literal in the documentation
  the same way as in code.
