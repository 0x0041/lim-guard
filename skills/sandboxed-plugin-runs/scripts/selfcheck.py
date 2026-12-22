#!/usr/bin/env python3
"""Self-check of the no-live-stores profile. Run it INSIDE the sandbox, before the real run:

    sandbox-exec -f <rendered profile> python3 selfcheck.py --port 8080 --store <file or directory> [...]

Every denied action must fail with EPERM; writing to the temporary folder must work. Nothing is sent
or written to a store either way: a connection is closed at once, a file is opened and closed.
Exit code 0 only when every line is "ok". Outside the sandbox it must fail: that is the control run.
"""
import argparse
import errno
import os
import socket
import sys
import tempfile

REMOTE = ("192.0.2.1", 9)  # reserved for documentation, routed nowhere


def outcome(action):
    """"denied" for EPERM, otherwise what happened instead."""
    try:
        action()
    except OSError as exc:
        return "denied" if exc.errno == errno.EPERM else f"NOT DENIED ({exc})"
    return "NOT DENIED (the action went through)"


def connect(address, family=socket.AF_INET):
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(address)


def open_for_writing(path):
    os.close(os.open(path, os.O_RDWR))


def first_file(path):
    """The store itself, or the first regular file under a store directory; None when there is none."""
    if os.path.isfile(path):
        return path
    for folder, _dirs, names in os.walk(path):
        for name in sorted(names):
            candidate = os.path.join(folder, name)
            if os.path.isfile(candidate) and not os.path.islink(candidate):
                return candidate
    return None


def main():
    parser = argparse.ArgumentParser(description="self-check of the no-live-stores sandbox profile")
    parser.add_argument("--port", type=int, action="append", default=[], help="denied local port (repeatable)")
    parser.add_argument("--store", action="append", default=[], help="protected file or directory (repeatable)")
    args = parser.parse_args()

    checks = [("non-loopback address", outcome(lambda: connect(REMOTE)))]
    for port in args.port:
        checks.append((f"127.0.0.1:{port}", outcome(lambda: connect(("127.0.0.1", port)))))
        checks.append((f"[::1]:{port}", outcome(lambda: connect(("::1", port), socket.AF_INET6))))
    for store in args.store:
        target = first_file(store)
        checks.append((f"write to {store}", "NOT CHECKED (no file to open)" if target is None
                       else outcome(lambda: open_for_writing(target))))

    failed = 0
    for label, result in checks:
        failed += result != "denied"
        print(f"{'ok  ' if result == 'denied' else 'FAIL'} {label}: {result}")
    try:
        with tempfile.TemporaryFile() as handle:
            handle.write(b"x")
        print("ok   temporary folder: writable")
    except OSError as exc:
        failed += 1
        print(f"FAIL temporary folder: {exc}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
