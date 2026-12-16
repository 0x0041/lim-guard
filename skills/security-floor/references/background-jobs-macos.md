# macOS background jobs and system permissions

## Symptom

A new step of a `launchd` background job (mirroring to an external disk, a copy from Documents, an
archive check) passes manually from a session and fails unattended with `Operation not permitted`.
The earlier steps of the same run work — "snapshot written, check failed" in one journal is not a
contradiction.

## Why

Access to removable disks and to the Documents folder is granted by the system to a specific
executable. A run from a session goes in the name of the application that already has the
permission; the job has it neither in its interpreter (`/bin/bash`) nor in the system programs it
calls (`rsync`, `unzip`), and the system cannot show a request without a human. The same work done by
another executable passes.

## Diagnosis — by the system log, not by the script

```
log show --start '<YYYY-MM-DD HH:MM:SS>' --end '<YYYY-MM-DD HH:MM:SS>' --style compact \
  --predicate 'subsystem == "com.apple.TCC"'
```

Take the window with a minute of margin around the failure; narrow the filter by
`process == "rsync"` or `eventMessage CONTAINS "unzip"`.

- `AUTHREQ_ATTRIBUTION … responsible={… binary_path=/bin/bash}, accessing={… binary_path=/usr/bin/rsync}`
  — to whom the system attributes the request and which program made it.
- `AUTHREQ_CTX … service=kTCCServiceSystemPolicyRemovableVolumes` (or `…DocumentsFolder`) — which
  access exactly is missing.
- `AUTHREQ_PROMPTING` — the system had to show a request to a human (possible only when someone is
  at the console). `AUTHREQ_RESULT … authValue=2` — allowed, `0` — refused, `1` — "unknown, a request
  is needed".
- `Publishing <TCCDEvent: type=Create, service=…, identifier=<path to the executable>>` — a narrow
  permission (one service) was created for this file, and it already acts for the job.

## Where to look after a change to the job

- The backup log (`$HERMES_HOME/logs/backup.log`) — the first unattended run after every new step: a
  step that passed only manually is not proven.
- Snapshot names of `hermes backup --quick` are UTC time: `20261212-191008` is four in the morning of
  the next day locally; do not take it for yesterday's snapshot.
- The jobs wrapper's `status` — the service works at such a failure: "works" does not mean "every
  step passed".

## The way without full disk access

Full disk access is not given to a job (rule 9 of the skill). Rebuild the step so that the protected
place is read and written by the program that already holds a narrow permission — in a Hermes
installation that is the Hermes Python under `$HERMES_HOME/tools/` (the system has already shown it
the request); copying and checking the archive — by its means, not by `rsync` and `unzip`. The missing
narrow permission is asked for by the system at the first access, when a human is at the console.
Until the rebuild the failure is visible in the backup log — report to the owner, do not fix blind.

Child processes started by such a Python under `launchd` (for example `git` writing a repository to a
removable disk) inherit the access — they need no separate permissions. Three ways to prove the right
without waiting for the night:

- The job script's access-probe mode — a read of Documents and a write to the disk with a report to
  the log (code 0/1/2); the snapshot and the integrity check are not started.
- A probe under the scheduler itself: `launchctl submit -l <label> -- <python> <probe script>` with a
  report to a file; `launchctl` from the agent's turn is closed by the guard when a label prefix is
  configured (`CMD-LAUNCHCTL-LAUNCHAGENTS`), together with the ban on dangerous commands in an
  automatic turn — run it by asking the owner verbally (`launchctl start <job label>`), or in a turn
  started by their message.
- How the scheduler's own run ended:
  `log show --last 10m --style compact --predicate 'process == "launchd"'` →
  `Successfully spawned sh[...]`, `exited due to exit(0), ran for ...`.
