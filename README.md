# lim-guard — the safety floor

A guard plugin for Hermes Agent: a `pre_tool_call` hook that refuses, **before they run**, the tool
calls the owner has ruled out. Every refusal is deterministic — it does not depend on the model or
on the approval mode. File *readers* are never inspected: documents and code stay readable.

The repository is the plugin directory: `plugin.yaml`, the package (`limGuard/`), `tests/`, and the
module's skills under `skills/`:

| Skill | For |
|---|---|
| `security-floor` | building and changing the mechanical protection: the guard, the deny list, the managed scope, the integrity manifest |
| `access-policy` | changing who can reach the assistant |
| `untrusted-code` | running foreign code in an isolation profile, a foreign product in a container stand |
| `sandboxed-plugin-runs` | running a plugin's own tests without touching its live databases and services (macOS) |

The plugin does not register them; see [Skills](#skills).

## What is blocked

Guarded tools: `terminal`, `write_file`, `patch`, `skill_manage`.

1. **Protected paths** — for the terminal any mention in the command text, for the file tools
   writes and edits: `$HERMES_HOME/SOUL.md`, `$HERMES_HOME/memories/{USER,MEMORY}.md`,
   `$HERMES_HOME/.env*`, `$HERMES_HOME/auth.json`, `$HERMES_HOME/config.yaml`, `$HERMES_HOME/hooks/`,
   `$HERMES_HOME/plugins/lim-guard/` (the guard itself), `$HERMES_HOME/lim-guard/` (the integrity
   manifest), `$HERMES_HOME/cron/jobs.json`, `/etc/hermes/`, the same `.env*` / `auth.json` /
   `config.yaml` / `SOUL.md` / `memories/` in `$HERMES_HOME/profiles/<name>/`, every
   `$HOME/Library/LaunchAgents/<prefix>*` for an entry of `launchagent_prefixes`, and every path from
   `extra_protected_paths`. Paths are expanded (a tilde, symlinks) and compared by prefix; on a
   case-insensitive volume the comparison is case-folded.
2. **Forbidden commands** (on the normalized text: `~`, `$HOME`, `${HOME}` expanded, quotes and
   backslashes dropped): `hermes config set|unset` for `approvals.*`, `security.*`,
   `platform_toolsets`, `gateway.*`, `terminal.backend`, `plugins.enabled|disabled|isolation`,
   `plugins.entries.lim-guard*`; `hermes plugins enable|disable|install|remove|uninstall`;
   `hermes mcp add|remove`; `hermes profile create|delete`; `hermes update`; `hermes curator unlock`;
   `hermes pairing approve|revoke|clear`; `hermes gateway stop|restart|install|uninstall`; `--yolo`,
   `--accept-hooks`, `HERMES_YOLO_MODE`, `HERMES_ACCEPT_HOOKS`, `HERMES_DISABLE_FILE_STATE_GUARD`,
   `HERMES_IGNORE_USER_CONFIG`, `HERMES_MANAGED_DIR`; `chflags `, `sudo `; `launchctl` together with
   a configured LaunchAgent label prefix.
   Allowed: `hermes config get …`, `hermes config set` for every other key, `hermes pairing list`,
   `hermes plugins list|validate`.
3. **`rm` inside the Hermes home** — refused when at least one path argument resolves to
   `$HERMES_HOME` or anything beneath it. Exception: paths under `$HERMES_HOME/cache/` (the `cache`
   directory itself is not excepted).
4. **One exemption**, for the whole command and nothing else, with priority over every rule:
   `python3 <absolute path>/limGuard/integrity.py verify` (or `python`). `integrity.py snapshot`
   stays refused: only the owner rewrites the manifest, from their own terminal.
5. **`skill_manage`** — deleting a skill (`delete`, `remove_file`) is always refused: "skills are
   not deleted: archive or disable it, then tell the owner". Other operations are refused when
   their file reaches a protected path.

A refusal is `{"action": "block", "message": …}`. Every decision is written to
`$HERMES_HOME/logs/lim-guard.log`: time, tool, rule, up to 200 characters of call data — only after
secrets are masked (no redactor available — no data is written).

Consequence of protecting `config.yaml`: reading `$HERMES_HOME/config.yaml` through the terminal is
closed too — read settings with `hermes config get …`, and read protected files with the file read
tools.

## Parameters

The Hermes home is `$HERMES_HOME` when that variable is set (Hermes pins it in its own process),
else Hermes' own default home (`hermes_constants.get_default_hermes_root`, used in-process). When
neither is available the guard cannot anchor its rules and fails open with a journaled error —
nothing is guessed. Outside Hermes (the tests, `integrity.py` from a terminal) export
`HERMES_HOME` first.

Plugin settings (`plugins.entries.lim-guard.settings.*` in `config.yaml`, or the Desktop settings
form):

| setting | type | default | effect |
|---|---|---|---|
| `mode` | str | `block` | `block` — refuse the call; `log` — write the journal line only and let the call through. |
| `extra_protected_paths` | list | `[]` | Additional paths (files or directories, `~` allowed) protected from writes, edits and command mentions. |
| `launchagent_prefixes` | list | `[]` | LaunchAgent label prefixes (`$HOME/Library/LaunchAgents/<prefix>*`) protected from writes, edits and command mentions; `launchctl` in one command with such a prefix is refused. |

The rules themselves are code (`limGuard/policy.py`): nothing the model can write switches them
off. `examples/personal-extension.md` shows how a personal rule is added.

## Installation

From the owner's terminal — the assistant cannot run these commands, that is the point:

    hermes plugins install 0x0041/lim-guard
    hermes plugins validate <plugin directory>
    hermes plugins enable lim-guard

### Skills

Enabling the plugin does not make its skills available: the plugin registers one hook and nothing
else, and Hermes does not pick up a `skills/` folder of a plugin that has a `plugin.yaml`. Copy the
ones you need into the skills directory of the Hermes home:

    mkdir -p "$HERMES_HOME/skills/security"
    cp -R <plugin directory>/skills/* "$HERMES_HOME/skills/security/"

Export `HERMES_HOME` first when your shell does not have it. Copy again after a plugin update. The
profiles of `untrusted-code` and `sandboxed-plugin-runs` are templates and are rendered before use,
as each skill describes.

### Integrity manifest

    python3 <plugin directory>/limGuard/integrity.py snapshot   # owner only: writes $HERMES_HOME/lim-guard/manifest.sha256
    python3 <plugin directory>/limGuard/integrity.py verify     # exit 0 = matches, 1 = differences, 2 = no manifest

The manifest covers the files named in `integrity.py` — `HERMES_FILES`, the plugins in
`PLUGIN_NAMES`, the LaunchAgent plists matching `LAUNCH_AGENT_GLOB` — as `shasum -a 256 -c`
compatible lines. `verify` reports modified, missing and new files and writes nothing.

## Failure behaviour (as in the code)

- **An internal error of the guard fails open.** Hermes itself fails closed for this hook: a
  `pre_tool_call` callback that raises or times out is turned into a block. The guard catches every
  exception instead, journals it as `decision=error rule=INTERNAL-ERROR` and lets that one call
  through — a guard bug must not leave the owner without an assistant. An exception escaping the
  hook would have refused *every* guarded call.
- **An unwritable journal never changes the decision**; the refusal is still returned.
- **Settings unreadable, or an unknown `mode`,** — the defaults, i.e. `block`.
- **No redactor** (`ctx.redact_text` missing, raising or empty) — the journal line is written
  without call data, never with raw data. The call is still refused.

## Tests

Standard library only, no third-party packages:

    TMPDIR="$(cd "${TMPDIR:-/tmp}" && pwd -P)" python3 tests/test_guard.py

The prefix gives the suite the real path of the temporary folder: on macOS the default one goes
through a symlink, and without the prefix one check about profile directories can fail there.

Exit code 0 = all checks passed; the output is the number of checks, passed and failed. The suite
anchors the rules to a fake home inside `$HERMES_HOME/cache/scratch` (else `TMPDIR`), redirects the
journal there and removes everything it created; `HERMES_HOME` is removed from the environment for
the run and restored afterwards. A few cases are decided against the real home too — decisions
only, paths resolved through filesystem metadata, nothing opened or written.

## Disabling (owner only)

`hermes plugins disable lim-guard` from the owner's own terminal. For the assistant this command
is refused, as are edits of the plugin directory and of `config.yaml`.

## Known limitations

- This is a policy, not a sandbox. It does not see inside `execute_code`; a path assembled in Python
  code or through shell variables (`P=$HERMES_HOME; cat $P/.env`) is not recognised. `$HERMES_HOME` is
  not expanded in command text either — only a tilde, `$HOME` and `${HOME}` are.
- Only the four tools above are inspected; other plugins' tools and `browser_exec` are not.
- Deletion that bypasses rule 3 is not recognised: `bash -c "rm -rf $HERMES_HOME"`, `find … -delete`,
  paths above `$HERMES_HOME` (`rm -rf ~`), renaming and moving directories.
- An internal error does not block the call (see Failure behaviour).
- LaunchAgent protection is active only for the configured `launchagent_prefixes`.
- The sandbox profiles shipped with the skills are templates: they do nothing until rendered, and an
  unrendered path protects nothing (see the skills). They rely on `sandbox-exec`, an undocumented
  macOS mechanism.

## License

MIT — see `LICENSE`.
