#!/usr/bin/env python3
"""Judge one replay run: did the replay block re-earn the bundle's verdicts?

  python tools/replay_predicates.py --manifest bundle/vac.json \\
      --transcript transcript.txt --cmp-log cmp.log --bundle-dir bundle

replay.yml runs the bundle's replay block verbatim, with tools/replay-bin
first on PATH so every `cmp` it runs records its outcome in the cmp log.
This reads that log and the transcript and exits 1 naming each reason the
run does not count as a replay:

- byte-compare profiles (fleet, evalmut, crashkit, modeldrift): at least one
  compare ran; every compare that ran succeeded; no compare was of a file
  with itself; no compare was of two empty files. A compare the block hid
  behind `|| true`, `cmp -s` or a non-final `&&` is still in the log.
- certlab: certlab.regrade prints `<bundle>: <status> ...` per bundle. At
  least one status line must be `consistent`, and none may be `stale-code`
  or `mismatch` (regrade exits 0 when it refuses a stale bundle). xtrace
  lines (`+ ...`) are ignored, so a command that merely contains the word
  cannot satisfy it, and `inconsistent` is not `consistent`.

Stdlib only. Reads files; writes nothing.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys

CMP_PROFILES = ("fleet-board-v1", "evalmut-run-v1", "crashkit-battery-v1",
                "modeldrift-board-v1")
_STATUS = re.compile(r"^\S+: (consistent|stale-code|mismatch)(\s|$)")


def _profiles(manifest: pathlib.Path) -> set[str]:
    m = json.loads(manifest.read_text(encoding="utf-8"))
    return {c.get("profile") for c in (m.get("results") or {}).get("checks")
            or [] if isinstance(c, dict)}


def _resolve(p: str, base: pathlib.Path) -> pathlib.Path:
    q = pathlib.Path(p)
    return (q if q.is_absolute() else base / q)


def cmp_failures(log_text: str, base: pathlib.Path) -> list[str]:
    out: list[str] = []
    ok = 0
    for line in log_text.splitlines():
        parts = line.split("\t")
        if parts[0] == "FAIL":
            out.append(f"byte-compare failed (cmp exit {parts[1] if len(parts) > 1 else '?'}): "
                       + " ".join(parts[2:]))
        elif parts[0] == "OK" and len(parts) >= 3:
            a, b = _resolve(parts[-2], base), _resolve(parts[-1], base)
            try:
                same = os.path.realpath(a) == os.path.realpath(b)
                empty = a.stat().st_size == 0 and b.stat().st_size == 0
            except OSError:
                same, empty = False, False
            if same:
                out.append(f"byte-compare of a file with itself proves nothing: {parts[-2]} {parts[-1]}")
            elif empty:
                out.append(f"byte-compare of two empty files proves nothing: {parts[-2]} {parts[-1]}")
            else:
                ok += 1
        elif line.strip():
            out.append(f"unreadable cmp log line: {line!r}")
    if ok == 0:
        out.append("no successful byte-compare ran: byte identity with the "
                   "downloaded artifacts was never checked")
    return out


def certlab_failures(transcript: str) -> list[str]:
    statuses = []
    for line in transcript.splitlines():
        if line.startswith("+"):
            continue  # xtrace echo of a command, not output
        if "cannot regrade" in line:
            return [f"regrade refused: {line.strip()}"]
        m = _STATUS.match(line)
        if m:
            statuses.append((m.group(1), line.strip()))
    bad = [ln for st, ln in statuses if st != "consistent"]
    if bad:
        return [f"regrade did not re-earn the verdicts: {ln}" for ln in bad]
    if not statuses:
        return ["regrade never reported a `<bundle>: consistent` status "
                "line; the verdicts were not re-earned"]
    return []


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest", type=pathlib.Path, required=True)
    ap.add_argument("--transcript", type=pathlib.Path, required=True)
    ap.add_argument("--cmp-log", type=pathlib.Path, required=True)
    ap.add_argument("--bundle-dir", type=pathlib.Path, required=True,
                    help="the directory the replay block ran in, against "
                         "which relative cmp paths resolve")
    a = ap.parse_args(argv)
    profiles = _profiles(a.manifest)
    transcript = a.transcript.read_text(encoding="utf-8", errors="replace")
    failures: list[str] = []
    if "certlab-bundle-v1" in profiles:
        failures += certlab_failures(transcript)
    if profiles & set(CMP_PROFILES):
        log = (a.cmp_log.read_text(encoding="utf-8", errors="replace")
               if a.cmp_log.is_file() else "")
        failures += cmp_failures(log, a.bundle_dir)
    if not profiles & (set(CMP_PROFILES) | {"certlab-bundle-v1"}):
        failures.append(f"no replay predicate covers profiles {sorted(profiles)}")
    for f in failures:
        print(f"REPLAY-PREDICATE FAIL {f}")
    if not failures:
        print(f"replay predicates: PASS ({', '.join(sorted(profiles))})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
