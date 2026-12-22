# A container stand for a foreign product

When: the owner allowed a foreign product to be installed and tried as a whole (a stack, a CLI, a
service, a test suite), and it must not live on the host. Process isolation (`sandbox-exec`) does not
fit here: an installer writes in many places and needs the network.

`$H` is the Hermes home, `$S` — the directory of the stand.

## The directory of the stand

`$H/stands/<name>-<YYYY-MM>/`, mode `0700`:

| What | Directory | In the container |
|---|---|---|
| home and state of the product | `data/` | the path the image expects |
| data to work on | `input-ro/` | `/mnt/input`, read-only |
| results, measurements | `results/` | `/mnt/results`, writable |
| build logs | `logs/` | not mounted |
| scripts that build the snapshot | `tools/` | not mounted |

Not in the scratch folder: that one is cleaned, and a run must be repeatable.

## Order

1. Build the directory and the data snapshot **before** the container starts.
2. Start it from the official image, with limits and without published ports:
   ```
   docker run -d --name <name> --memory 4g --cpus 4 \
     --mount type=bind,source="$S/data",target=<path the image expects> \
     --mount type=bind,source="$S/input-ro",target=/mnt/input,readonly \
     --mount type=bind,source="$S/results",target=/mnt/results \
     <official image>
   ```
   The user is the one set in the image. Ports are not published, but the container still has
   outbound network: a run that does not need it gets `--network none`.
3. Install, initialise and configure the product only inside the container (`docker exec`). Nothing
   goes into the owner's home: the permission was to try it on a stand, not to add it to the system.
4. Check the mounts from inside: `docker exec <name> ls -la /mnt/input`. With `-v` Docker creates a
   missing source as an empty directory, and the stand works without data and without an error.
5. Run; results go to `results/`. Read them on the host before answering the owner, instead of
   retelling the executor's report.

## Data for the stand

- A snapshot instead of access: the container gets a consistent copy, never a live database, even
  read-only. Live databases, the config, plugins, correspondence and keys do not go in.
- Copy a database by its own means (`.backup()` for SQLite), not by copying the file. Then switch the
  copy with `PRAGMA journal_mode=DELETE`: a copy left in WAL mode does not open from a read-only
  mount.
- Write a machine-readable manifest: files, bytes, SHA-256, counters per collection, the list of what
  was excluded.
- Secrets: `gitleaks dir <snapshot> --no-banner --redact --report-format json --report-path <report>`.
  Files with findings do not go into the snapshot; their relative paths go into an exclusion list next
  to the build script. After the exclusion — a second scan.
- Do not read or show the values that were found: tell the owner that they exist and where, and wait
  for the decision.
- A model key inside the container is readable by all the code there: only a separate key with a
  spending limit, on the owner's word, never the working one.

## Pitfalls

- A gitleaks report carries each path together with the scanned root. An exclusion list built straight
  from it does not match the relative paths of the build script, the exclusion silently does nothing,
  and the build ends "successfully". Proof: a non-zero counter of excluded files in the manifest
  **and** a second scan with exit code 0.
- Rebuilding into the same directory mixes files of two builds: move the old snapshot aside first.
- `mv <directory> <existing directory>` puts the first **inside** the second. A suffix made of the
  minute repeats within a minute: use seconds or check that the target does not exist, and afterwards
  check that there is exactly one snapshot directory.
- Set the acceptance expectations from the snapshot data, not from the executor's conclusions:
  "checked" means your own control search over the snapshot.
