#!/usr/bin/env python3
"""Integrity manifest for the files lim-guard protects.

    python3 integrity.py snapshot   # write $HERMES_HOME/lim-guard/manifest.sha256
    python3 integrity.py verify     # exit 0 = everything matches, 1 = differences, 2 = no manifest

The manifest holds ``<sha256>  <absolute path>`` lines, so ``shasum -a 256 -c`` can check it too.
``verify`` compares the hashes and also reports files that disappeared and new files that appeared
in the controlled set. It never writes anything.

The Hermes home is ``$HERMES_HOME`` when set, else Hermes' own default root when Hermes is
importable; outside Hermes, export ``HERMES_HOME`` first (usage exit 64 otherwise).

The controlled set is defined by the constants below: single files under the Hermes home, the
``plugin.yaml`` and code of the plugins named in ``PLUGIN_NAMES``, and the LaunchAgent plists
matching ``LAUNCH_AGENT_GLOB`` (empty = none). The owner extends the constants for their own
installation, then re-takes the manifest.

Standard library only. Meant to be run directly; it does not import the plugin package, which
needs Hermes' plugin loader.
"""
from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

# Single files under the Hermes home.
HERMES_FILES = ("SOUL.md", "memories/USER.md", "memories/MEMORY.md")
# Plugins whose plugin.yaml and code files are controlled.
PLUGIN_NAMES = ("lim-guard",)
CODE_SUFFIXES = {".py", ".pyi", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".lua"}
SKIP_DIRS = {
    ".git", "__pycache__", ".venv", "venv", "node_modules", "site-packages", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".tox", ".eggs", "dist", "build",
}
# LaunchAgent plists under $HOME/Library/LaunchAgents matching this glob are controlled; "" = none.
LAUNCH_AGENT_GLOB = ""

EXIT_OK, EXIT_DIFFERENCES, EXIT_NO_MANIFEST, EXIT_USAGE = 0, 1, 2, 64


def hermes_dir() -> Path:
    """The Hermes home: ``$HERMES_HOME`` when set, else Hermes' own default root when Hermes is
    importable. Raises ``RuntimeError`` when neither is available — nothing is guessed."""
    env = os.environ.get("HERMES_HOME", "").strip()
    if env:
        return Path(os.path.expanduser(env))
    try:
        from hermes_constants import get_default_hermes_root
    except Exception:  # noqa: BLE001
        raise RuntimeError("Hermes home not found: set HERMES_HOME") from None
    return Path(os.path.expanduser(str(get_default_hermes_root())))


def controlled_files(user_home: Optional[Path] = None) -> List[Path]:
    """Every file the manifest covers, in a stable order."""
    user_home = Path(user_home) if user_home else Path.home()
    hermes = hermes_dir()
    files = [hermes / relative for relative in HERMES_FILES]
    for name in PLUGIN_NAMES:
        plugin = hermes / "plugins" / name
        if (plugin / "plugin.yaml").is_file():
            files.append(plugin / "plugin.yaml")
        if plugin.is_dir():
            for directory, subdirs, names in os.walk(plugin):
                subdirs[:] = sorted(entry for entry in subdirs if entry not in SKIP_DIRS)
                files += sorted(Path(directory) / entry for entry in names if Path(entry).suffix in CODE_SUFFIXES)
    agents = user_home / "Library" / "LaunchAgents"
    if LAUNCH_AGENT_GLOB and agents.is_dir():
        files += sorted(entry for entry in agents.glob(LAUNCH_AGENT_GLOB) if entry.is_file())
    return sorted(set(files), key=str)


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def default_manifest() -> Path:
    return hermes_dir() / "lim-guard" / "manifest.sha256"


def snapshot(user_home: Optional[Path] = None, manifest: Optional[Path] = None) -> int:
    """Write the manifest atomically; returns the number of files recorded."""
    manifest = Path(manifest) if manifest else default_manifest()
    lines = [f"{_digest(path)}  {path}" for path in controlled_files(user_home)]
    manifest.parent.mkdir(parents=True, exist_ok=True)
    temporary = manifest.with_name(manifest.name + ".tmp")
    temporary.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    os.replace(temporary, manifest)
    return len(lines)


def verify(user_home: Optional[Path] = None, manifest: Optional[Path] = None) -> Tuple[int, List[str]]:
    """Compare the files with the manifest: ``(exit code, problem lines)``. Read-only."""
    manifest = Path(manifest) if manifest else default_manifest()
    if not manifest.is_file():
        return EXIT_NO_MANIFEST, [f"NO MANIFEST  {manifest} — run snapshot first"]
    expected = {}
    problems: List[str] = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        digest, separator, path = line.partition("  ")
        digest = digest.strip().lower()
        if not separator or len(digest) != 64 or set(digest) - set("0123456789abcdef") or not path.startswith("/"):
            problems.append(f"CORRUPT      {line[:120]}")
            continue
        expected[path] = digest
    current = {str(path) for path in controlled_files(user_home)}
    for path, digest in sorted(expected.items()):
        if not Path(path).is_file():
            problems.append(f"MISSING      {path}")
        elif _digest(Path(path)) != digest:
            problems.append(f"MODIFIED     {path}")
    problems += [f"NEW          {path}" for path in sorted(current - set(expected))]
    return (EXIT_DIFFERENCES if problems else EXIT_OK), problems


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] not in (["snapshot"], ["verify"]):
        print(__doc__.strip() if not argv else f"unknown command: {argv[0]}\n\n{__doc__.strip()}", file=sys.stderr)
        return EXIT_USAGE
    try:
        manifest = default_manifest()
    except RuntimeError as exc:
        print(f"{argv[0]}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if argv[:1] == ["snapshot"]:
        try:
            count = snapshot(manifest=manifest)
        except OSError as exc:
            print(f"snapshot: FAILED — {exc}", file=sys.stderr)
            return EXIT_DIFFERENCES
        print(f"snapshot: {count} files -> {manifest}")
        return EXIT_OK
    code, problems = verify(manifest=manifest)
    print("\n".join(problems) if problems else f"verify: OK ({manifest})")
    return code


if __name__ == "__main__":
    sys.exit(main())
