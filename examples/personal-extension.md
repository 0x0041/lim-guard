# A personal extension of the floor — stub example

The guard ships with the generic rules only (README, "What is blocked"). Everything tied to one
installation — a backup script, a job wrapper, a LaunchAgent label — is added by the owner in one
of four places, each shown here with a stub. The assistant can do none of them: the guard's
directory and `config.yaml` are protected, and `hermes plugins …` is refused.

## 1. Settings: extra paths and LaunchAgent label prefixes — no code

`hermes config set` is closed to the assistant for the guard's own settings, so the owner edits
`config.yaml` directly (or uses the Desktop settings form):

```yaml
plugins:
  entries:
    lim-guard:
      settings:
        mode: block
        extra_protected_paths:
          - $HOME/scripts/backup.sh     # a single file: itself and its backup spellings
          - $HOME/Notes/private         # a directory: everything beneath it
        launchagent_prefixes:
          - ai.example.                # $HOME/Library/LaunchAgents/ai.example.* and launchctl on them
```

## 2. A new protected root or command rule — `limGuard/policy.py`

The rules are code on purpose: a file or a variable the plugin would read is a way for the model to
switch a rule off by a write. Add a line to the table in `_protected_spec` (a protected path) or
to `_COMMAND_RULES` (a forbidden command), with a row in `tests/test_guard.py`, and re-run the
suite:

```python
("PATH-BACKUP-SCRIPT", FILE, os.path.join(hermes, "scripts", "backup.sh"), f"{hermes}/scripts/backup.sh"),
```

## 3. A whole-command exemption — `build_policy`

An exemption is the exact shape of the whole command and nothing else; "the command ends with an
allowed string" opens a pipeline bypass. The built-in one is the read-only integrity check; a job
wrapper is added as a second alternative of the `exempt` regular expression:

```python
jobs = re.escape(os.path.join(hermes, "scripts", "jobs"))
exempt = re.compile(
    r"^(?:(?:{jobs}|(?:bash|sh)\\s+{jobs})\\s+(?:status|pause|resume)"
    r"|(?:python3|python)\\s+{script}\\s+verify)$".format(jobs=jobs, script=integrity_script)
)
```

`status`, `pause` and `resume` are then allowed; `stop`, a bare call and the same script through
`python3` are not — each with its boundary test.

## 4. The integrity manifest — `limGuard/integrity.py`

Add a file to `HERMES_FILES`, a plugin to `PLUGIN_NAMES`, set `LAUNCH_AGENT_GLOB` — the manifest
covers files by name, not by directory — then the owner re-takes it:

    python3 <plugin directory>/limGuard/integrity.py snapshot

## After every change

`python3 tests/test_guard.py`, `hermes plugins validate <plugin directory>`, a live probe in a
session, and a look at `$HERMES_HOME/logs/lim-guard.log`: the first false block shows in live work,
not in the tests.
