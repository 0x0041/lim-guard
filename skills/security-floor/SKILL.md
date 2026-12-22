---
name: security-floor
description: "Use when building or changing the agent's security floor."
version: 0.5.4
author: lim-guard contributors
license: MIT
platforms: [macos, linux]
metadata:
  hermes:
    tags: [security, guard, hooks, deny-list, integrity, approvals]
    category: security
    related_skills: [access-policy, untrusted-code, sandboxed-plugin-runs]
---

# The security floor

## When to Use

When the mechanical protection of a Hermes installation is built, checked or changed: a guard
plugin with a veto on tool calls, detector plugins on hooks (secrets in replies and records, private
paths in search, reply markers), the approvals deny list, the managed scope with pinned keys, the
integrity manifest, the approval mode and timer. Not for changing who can reach the assistant
(`access-policy`), not for isolating foreign code (`untrusted-code`).

## Always-binding rules

1. **Mechanics, not prompt text.** Protection is what refuses a tool call before it runs; a line in
   the rules and in the prompt is not protection.
2. **Self-limitations last.** First all the preparation (code, tests, templates, documents,
   skills), then the switch that closes the agent's tools — otherwise nothing is left to finish the
   rest with.
3. **A probe is harmless.** Every check of a protection is built so that a refusal breaks nothing
   and reveals nothing.
4. **Actions, not reading.** The guard limits tool calls (terminal, write, edit, skills); reading is
   not limited — documents and code stay available.
5. **An internal error of the guard is a pass with a loud journal line,** not a block: an exception
   in the hook blocks every call, and a bug in the guard code would leave the owner without an
   assistant.
6. **What is closed to the agent is done by the owner** with one ready command, tried on a template
   first: pinning the managed scope, restarting the gateway with the button, taking the manifest,
   edits in the guard itself, enabling the plugin.
7. **Rules from the prompt go into code where possible.** A long list of rules is
   followed less and less reliably as a session grows. What moves is prohibitions (never allowed),
   checks (broken — visible the same day) and counters (measurable); judgement — when to ask, how
   much work — stays in the rules, and the technique gives it support: measurement and review.
8. **No code-mode** — a program calling tools from a sandbox instead of separate calls. The floor is
   built on inspecting every call; safety comes first.
9. **Narrow permissions, not full disk access.** A job that lacks access to protected macOS folders
   does not ask for and is not offered full disk access — neither to the job's interpreter nor to a
   separate program under it: every script would get it. Look for a way where the protected place is
   read and written by the program that already holds a narrow permission ("Files and Folders"), or
   rebuild the job.

## Procedure

① **Prohibitions as a list, as data.** Collect everything the agent may not do, by family: changing
approval and security settings, pairing people, enabling and disabling plugins, rules and identity,
secret files, the guard's directory, the backup script, scheduler jobs, `launchd` services. Every
pattern is tried on two sets, "must block" and "must pass"; only the variant where the first is
blocked entirely and the second passes entirely is accepted.

② **The guard is a plugin with a `pre_tool_call` hook** (`references/veto-hook-plugin.md`): the rule
library separate from the hook adapter, tests as a "command → verdict" table, `hermes plugins validate
<path>`, then `hermes plugins enable` — hooks are picked up without a gateway restart. Live probes
right away. The hook contracts of the current installation — `references/hermes-hook-contracts.md`.

③ **The approvals deny list and the pinned keys go into the managed scope**
(`references/managed-scope-and-integrity.md`): a template in its own folder, trial runs on patterns,
one command of the owner, the "Restart gateway" button, a `hermes doctor` check.

④ **The integrity manifest** — there too.

⑤ **The check after applying** — one run of every protection; a "probe → expectation → fact" table
for the owner and a separate list of what only the owner does now.

⑥ **Documents:** the plugin README, the system description in the notes, the journal — what is
protected, what was checked, what stays open.

⑦ **Rules → technical.** Candidates go to the owner as a checklist to tick: for each — what holds
it, the boundary, the price, advice. One small place per rule group is taken — a separate hook
plugin, not an edit of the guard; configuration — one config line. Detectors are checked before
enabling by attacks (what gets past) and by a run over real texts (false positives); the result — a
table in the README. What already works as is goes in first, then what was ticked — in the order
"irreversible consequences first".

## Pitfalls

- A guard written by a subagent passes its own tests and still has holes: the writer checks the task,
  not the bypass. Read the code whole and look for bypasses yourself — an unexpanded tilde in the
  arguments and in the working directory, profile paths next to the main home, a pipeline bypass
  through an allowed command; add tests for what you find yourself.
- A rule build by a subagent is accepted by an independent reviewer, not by its tests: plan two or
  three rounds, give the diff with the rule "a remark without a reproduced scenario is not a remark";
  before the review re-run the hashes and tests yourself — on the gateway's interpreter too. Ask the
  reviewer for mutations — one broken line per rule: a surviving mutation is a missing test, not a
  nitpick. The finished builder's id is not shown by `delegate_task list` — take `subagent_ids` from
  its launch result, or a new builder with the full task has to be started. The typical holes of a
  rule over a tool with actions, and how to accept a build — `references/veto-hook-plugin.md`.
- When edits of plugins pass a review gate, enter a new plugin into the gate's register together with
  the plugin itself: built outside the register, it lives without a review record and nobody looks at
  its changes.
- A background `launchd` job does not inherit the permissions of an interactive session: the first
  new step of a job passes manually and fails unattended with "Operation not permitted" — access to
  a removable disk and to Documents is granted by the system to a specific executable. Look for the
  cause in the system log, not in the script — `references/background-jobs-macos.md`.
- An exception to a prohibition is only the exact shape of the whole command; "the command ends with
  an allowed string" opens a pipeline bypass.
- The approvals deny list cannot be observed separately once the guard is enabled — the guard fires
  first; the list is checked by trial runs on patterns before enabling.
- Bytecode (`__pycache__`) left after tests and after `hermes plugins validate` itself gets in the
  way of plugin validation and shows up in review gates as untracked files — at the end of every run
  `mv` it out of the plugin directory into a temporary folder (deletion inside the Hermes home is
  closed).
- Do not put templates and service files into a directory that is about to be closed: afterwards
  they cannot be fixed or removed without the owner. Templates from `$HERMES_HOME/cache/scratch/`
  (cleaned after a day) move to a permanent place at once.
- `launchctl bootout` does not stop a service at once — pause before checking the status.
- Turns started by a subagent's return are unattended: everything that needs a confirmation is
  declined by policy. Build protection checks on ordinary read and search commands. The same in the
  subagent's own turns: `python3 -c`, heredocs and compound commands with protected paths are
  blocked — write scripts for it and for the reviewer as script files in a temporary folder.
- Plugin code and scripts are part of the manifest: an edit without a re-snapshot turns into a night
  alarm — ask the owner to re-snapshot at the end of every step.
- In the task for the builder of a hook plugin write the failure policy explicitly: without it the
  builder copies the platform's default — a policy hook that raised blocks the tool.
- The purpose of a hook is checked against the sources of the current installation, not from memory:
  `transform_llm_output` changes the final reply text; `post_llm_call` is an observer, its return
  value is discarded.
- A rule on the length of a reply counts what the reader sees: only the text between a closed pair of
  code fences is invisible. An unclosed fence must not hide the tail, otherwise one line gets a reply
  past the gate. Do not cut the start of a held reply inside a fence, and carry its `MEDIA:` lines into
  the text that goes out. The gateway's own insertions (notices of a subagent's return) pass through
  the same hook, long and without a record: exempt them explicitly and check it with a live long
  return before enabling.
- A pattern detector catches an accidental leak, not masking: a break with a newline, base64,
  URL-encoding of the separator, an invisible character inside the value get past. Write this in the
  README as a boundary instead of fixing it with every new rule.
- Secret-detector tests are assembled from parts in code: with secret-looking literals in the
  sources an enabled plugin blocks the edit of its own tests. The same for the plugin's
  documentation: a self-check test reads all of its files, and a secret-looking literal in the README
  drops the set — describe the shape of a secret in words.
- The `pre_tool_call` hook sees the tool calls made from `execute_code` (they go through the common
  dispatcher) and the unwrapped calls of the deferred-tools bridge — under their real names. It does
  not see what the code does by itself: file writes, direct network.
- A ban on a terminal command closes only that command, not the possibility: the same effect is
  usually available through another tool — `manage_connections install` installs an MCP server
  without `hermes mcp add`, plugins and the deferred-tools bridge open doors of their own. When
  collecting a deny list, enumerate the paths to the effect by tool, not by command: after every
  closure ask "which other tool does the same" and check it on a live call.
- A rule attached to code (`execute_code`) fires on any local code that mentions a home path — the
  first live block of such a rule is a false positive. Scope it by intent: for code the rule acts
  only when a network call is visible in it (web tool call, non-local address, `curl`/`wget`).
- An edit of an enabled plugin's code may not take effect without a gateway restart: the loaded
  version stays in the process memory. After an edit check the rule with a live probe and ask for a
  restart — a file on disk is not yet a working rule.
- A record that binds a check to a session is taken from `HERMES_SESSION_ID` in the terminal
  environment — the same identifier that arrives in the hook. A record without a session acts on all
  sessions: keep a short window for it and require an explicit flag.
- The guard blocks any terminal command that merely mentions a protected path — including reads
  (`cat`, `plutil -p` on a job plist), hashing (`shasum` on a protected script) and compound
  commands where a protected path is only one of the arguments. Read protected things with the
  `read_file` and `search_files` tools. The guard judges the text of the whole command, so `--help` or
  a search pattern that contains a forbidden string is refused too, and the harmless steps before it
  do not run: put such a call in a command of its own, and read the help of a closed command in the
  CLI sources (`hermes_cli/`). The same rule settles "how to check that a connection was
  registered": for an MCP server and similar connections the answer is lines in the gateway log
  (`$HERMES_HOME/logs/agent.log`: `registered N tool(s)`, `run_profile_reconcile: added=[...]`), not
  reading `.env`/`config.yaml`; both files are closed and not needed for the check — such reading
  only leaves a block in the journal. The guard is not switched off; if a hash does not match the
  baseline — the file changed, and that is a question for the owner.
- After enabling a plugin read its journal, not only the tests: the first false block shows in live
  work — including a subagent that is installing the next rule.
- Give the owner the list of actions with each one checked against the facts: they are done as the
  report goes, without waiting for its end. Check the state with a tool (`hermes plugins list`, the
  hook journal, the manifest time) before writing "waits for the owner" — and build the next step on
  the fact: an enabled hook changes the session's behaviour at once.
- Hand over the steps closed to the agent (`hermes plugins install|enable|…` and the like) as ONE
  script, not as a list of steps from a README. The script checks the initial state first, asks for
  the secrets it needs with hidden input, has a check-only mode that writes nothing, and is safe to
  run twice. Test its logic before handing it over, including that a wrong secret ends in a refusal
  and not in a silent skip. Take the initial state from the system itself, not from notes of an
  earlier session: the owner may have changed it in between.
- Secrets do not travel through the chat. A password sent there stays in the history: say so,
  suggest changing it, and do not write it down anywhere.
- Read tools do not show text literally: Hermes masks secret-looking values in their results
  (`security.redact_secrets`) — a `key = value` line in `read_file` looks different from the disk.
  Check a file's literal content with `grep` in the terminal before concluding that someone changed
  the file.
