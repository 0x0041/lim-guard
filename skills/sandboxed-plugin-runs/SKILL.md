---
name: sandboxed-plugin-runs
description: "Use when tests or probes must not touch live stores."
version: 0.1.0
author: lim-guard contributors
license: MIT
platforms: [macos]
metadata:
  hermes:
    tags: [security, sandbox, testing, plugins]
    category: security
    related_skills: [untrusted-code, security-floor]
---

# Running a plugin's tests away from the live stores

## When to Use

When the tests or probes of your own plugin run on the machine where the plugin also works for real:
its databases, the port of its local service and the cloud must stay out of reach. Test fixtures and
stubs do not cover subprocesses and lazy imports; the kernel sandbox does.

Not for foreign code: this profile allows reading everything and writing almost everywhere — use
`untrusted-code` for that.

Below, `$H` is the Hermes home — `H="$HERMES_HOME"`; export it first when the shell does not have
it — and `$SKILL_DIR` is the directory of this skill.

## The profile

`profiles/no-live-stores.sb` is a template: `sandbox-exec` does not expand variables, so render it
before the run:

```
sed -e "s|__LIVE_DIR__|<store directory>|g" -e "s|__LIVE_DB__|<database file>|g" \
    -e "s|__DENIED_PORT__|<port of the live service>|g" \
    "$SKILL_DIR/profiles/no-live-stores.sb" > "$H/cache/scratch/no-live-stores.sb"
```

- List every store: the plugin's databases, its settings, its index and cache folders, the
  snapshots. One `deny` line per directory, database or port — repeat the line for each.
- No local service to close — delete the `deny` line with `__DENIED_PORT__`: unrendered, it does not
  parse. An unrendered store does parse and protects nothing, so check that
  `grep -n '^(.*__' "$H/cache/scratch/no-live-stores.sb"` finds no lines.
- Give real paths: `realpath <store>`. A path that goes through a symlink protects nothing and
  raises no error.

## Order

1. **Isolate the test module itself.** The shell of a running agent may export `HERMES_HOME`, so
   `os.environ.setdefault` isolates nothing. Set it by force, at import, for the whole module:
   `os.environ.update({"HERMES_HOME": tmp, "XDG_CONFIG_HOME": tmp + "/config", "XDG_CACHE_HOME": tmp + "/cache"})`.
2. **Self-check inside the sandbox, with the same rendered copy.** Name every denied port and store:

   ```
   P="$H/cache/scratch/no-live-stores.sb"
   sandbox-exec -f "$P" python3 "$SKILL_DIR/scripts/selfcheck.py" --port <port> --store <directory> --store <database>
   ```

   Exit code 0 and `ok` on every line. The script connects to a reserved address, to each port, and
   opens each store for writing without writing: nothing is changed even when a rule does not work.
   Run it once without `sandbox-exec` too: there it must fail, otherwise it proves nothing.
3. **The run:** `sandbox-exec -f "$P" env PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests`.
   The variable keeps bytecode out of the plugin tree, so its hashes stay the same.
4. **Compare hashes** of the plugin tree before and after: `shasum -a 256 -c <list>` from the
   directory the list was made in — relative paths do not resolve from anywhere else.
5. **Find the tests that still depend on a live store:** uncomment the `deny file-read*` lines at the
   end of the rendered copy and run every suite once. What fails is the list to fix. A test whose
   purpose is the live configuration itself is named in the report, not silenced.

## Who touched the store

A denied call shows up as a failed test, but not always (see Pitfalls). To name the culprit, start the
run from a script that installs an audit hook first:

```python
import os, sys

LIVE = ("<store directory>", "<database file>")
EVENTS = {"open", "sqlite3.connect", "os.mkdir", "os.remove", "os.rename", "shutil.rmtree", "shutil.move"}
LOG = open("<log file>", "a", buffering=1)  # opened before the hook: open() inside it would recurse

def hook(event, args):
    if event not in EVENTS:
        return
    for value in args[:2]:
        if isinstance(value, (str, bytes, os.PathLike)):  # sqlite3.connect may hand over bytes or a Path
            value = os.fsdecode(value)
            if any(store in value for store in LIVE):
                frame = sys._getframe(1)
                while frame and not frame.f_code.co_name.startswith("test"):
                    frame = frame.f_back
                LOG.write(f"{event} {value} {frame.f_code.co_name if frame else '-'}\n")

sys.addaudithook(hook)
```

The hook sees only its own interpreter: a subprocess is covered by the sandbox, not by the log. Add
`socket.connect` and `subprocess.Popen` when connections and children are in question.

## What it does not give

- A process reached over loopback or a unix socket is outside the sandbox and acts with its own
  rights: a local database server, a container daemon. Close its port, or remove the unix-socket
  lines when the tests do not need them.
- The store is protected under its path. Renaming a parent directory of the store is not denied.
- `sandbox-exec` is an undocumented Apple mechanism; the self-check is what tells whether it still
  works after a system update.

## Pitfalls

- `(allow network* (local ip "localhost:*"))` after `(deny network*)` cancels the deny completely: a
  connection to an outside address goes through. Use the split `network-outbound` with `remote ip`,
  `network-inbound` and `network-bind` with `local ip`, as in the template.
- The last matching rule wins: the `deny` of a port must stand after the `allow` of loopback.
- `os.mkdir` of a directory that already exists under a denied path answers "File exists", not
  "Operation not permitted", and `os.makedirs(…, exist_ok=True)` passes silently. The deny does not
  reveal such a call; the audit log does.
- SQLite reports the denied write in its own words — "attempt to write a readonly database",
  "authorization denied" — so searching the output for "Operation not permitted" is not enough.
- In an audit hook convert the value before any check for `str`: a `Path` or `bytes` argument
  otherwise passes unnoticed, and exactly that open stays out of the log.
- A sandboxed process cannot start another `sandbox-exec` ("sandbox_apply: Operation not
  permitted"): tests that use the sandbox themselves run separately.
- The rendered copy lives in the scratch folder, which is cleaned periodically: render again and
  repeat the self-check before the next run.
