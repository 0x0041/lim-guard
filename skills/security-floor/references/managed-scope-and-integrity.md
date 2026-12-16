# Approvals, the managed scope, the manifest

## Approvals

- `approvals.deny` — hard patterns: per the documentation they are bypassed neither by a mode nor by
  an allow list. Easy to add; only the owner can remove one.
- `approvals.mode: smart` — doubtful commands are shown to the owner for confirmation.
  `approvals.timeout` — how many seconds the answer is awaited before an auto-refusal: set it by
  their pace (they are not always at the screen), not a minute.
- `unattended_mode`, `cron_mode`, `single_query_mode: deny` — a turn without a human (scheduler,
  a subagent's return, a one-shot query) gets no confirmations: everything that needs a question is
  declined.
- The pattern syntax and the current list — in the managed-scope template of the installation and
  in the settings reference of the Hermes repository; before editing the list check against them,
  not against memory.

## The managed scope

- The default directory is `/etc/hermes`, owner — an administrator account, mode `0644`; the path is
  changed by the `HERMES_MANAGED_DIR` environment variable, and mentioning it in the agent's
  commands is closed.
- The `config.yaml` file — the same schema as the user config; a value replaces the user's one
  entirely (a list — the whole list).
- The agent reads the scope only indirectly: `hermes doctor` — "Managed scope active: N config
  key(s) pinned by /etc/hermes"; `hermes config` shows the source and the pinned keys;
  `hermes config set <pinned key>` — the refusal "it is managed by your administrator and cannot be
  changed".
- The owner applies it: the agent prepares one command for them — create the scope directory with
  the needed owner and mode `0644` and install the template there with administrator rights — then
  the gateway is restarted (the Desktop's "Restart gateway" button). Without a restart the gateway
  works on the old environment.
- What to pin: the mode, the timer and the approvals deny list, the unattended modes, secret
  masking, the file protection of the rules, auto-approval of subagents.

## The integrity manifest

- A list of files (plugin code, scripts) with checksums. `verify` — exit code `0`: no differences,
  `1`: there are changed files, `2`: no manifest. Checked daily together with the backup;
  differences go into the integrity journal.
- Only the owner re-takes the manifest:
  `python3 <plugin directory>/limGuard/integrity.py snapshot`. An edit of code from the list — ask
  for it with one command at the end of the step.
