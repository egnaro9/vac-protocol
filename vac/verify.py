"""Structural verifier for VAC capability evidence bundles (SPEC.md v0.1).

Verifies what a bundle can prove OFFLINE, with zero network and zero issuer
code: the manifest is schema-valid, every listed artifact is present and
sha256-identical to its manifest entry, the bundle is closed (no unlisted
files riding along), limitations are stated, stamps agree, and every
declared result is recomputed from the artifacts themselves under the
evidence-profile rules of SPEC.md §3.

What it deliberately does NOT prove: that the issuer's grader would emit
these verdicts. That is SEMANTIC REPLAY — clone the issuer at the pinned
commit and run its deterministic regrader/audit — and the bundle's replay
block records the exact commands. This tool prints that distinction on
every run so a green check is never mistaken for a replay.

One refusal precedes all of that: a manifest still carrying one of
vac.draft's `TODO(` markers is a DRAFT — a workpiece, not a claim — and is
refused wholesale (`draft-incomplete`, one named reason per marker) before
any other verification runs.

`python -m vac.verify <bundle-dir | bundle.tar.gz>` — exit 0 only when
structurally clean; otherwise one named reason per failure, all of them.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys
import tarfile
import tempfile
import unicodedata

VAC_VERSION = "0.1"          # what a fresh draft is stamped with
SUPPORTED_VERSIONS = ("0.1", "0.2")
_SCOPE_RE = re.compile(r"[A-Za-z0-9_-]+")
PROFILES = ("certlab-bundle-v1", "fleet-board-v1", "evalmut-run-v1",
            "crashkit-battery-v1", "crashkit-variance-v1",
            "modeldrift-board-v1", "rows-aggregate-v1")
USAGE = "usage: python -m vac.verify <bundle-dir | bundle.tar.gz>"


def _sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_hex64(v) -> bool:
    return (isinstance(v, str) and len(v) == 64
            and all(c in "0123456789abcdef" for c in v))


def _nonempty_str(v) -> bool:
    return isinstance(v, str) and bool(v.strip())


def _hashable(v) -> bool:
    """SPEC 3.2/3.3 do not type suite/member/operator_id, so an integer id is
    legal evidence. What actually breaks the verifier is a list or dict
    reaching a tuple key or a set element, where dict.get() RAISES rather
    than returning its default. Guard exactly that, and nothing wider."""
    try:
        hash(v)
    except TypeError:
        return False
    return True


def _fold(p: str) -> str:
    """The key two paths collide under on a case-insensitive or Unicode-
    normalising filesystem: NFC, then casefold, then NFC again."""
    return unicodedata.normalize(
        "NFC", unicodedata.normalize("NFC", p).casefold())


def _safe_relpath(p) -> bool:
    """Relative, forward-slash, no traversal, not the manifest itself."""
    if not _nonempty_str(p) or p == "vac.json" or "\\" in p:
        return False
    if any(c < " " or c == "\x7f" for c in p):
        return False  # control chars: a terminal-injection channel
    # A drive-anchored name ("C:/x", "C:x") is NOT absolute under PurePosixPath
    # but IS under Windows semantics, where `bundle / "C:/x"` discards the
    # bundle root entirely and reads outside the bundle.
    win = pathlib.PureWindowsPath(p)
    if win.drive or win.is_absolute():
        return False
    pp = pathlib.PurePosixPath(p)
    return bool(pp.parts) and not pp.is_absolute() and ".." not in pp.parts


# --------------------------------------------------------------------------
# JSON (SPEC.md §4): one loader, and a nesting limit decided before parsing.
# json.loads recurses once per level, so it gives out where the host's stack
# does: about 1,000 levels on CPython 3.9, 10,000 on 3.12, past 70,000 on
# 3.14. Catching the RecursionError named a reason but left the verdict to the
# host: one bundle failed on 3.12 and passed on 3.14. Counting the depth first,
# iteratively, makes the refusal the same everywhere, and 256 is far below any
# of those limits and far above any accepted bundle.
MAX_JSON_DEPTH = 256
_JSON_BRACKET_OR_QUOTE = re.compile(r'["\[\]{}]')
_JSON_STRING_END = re.compile(r'["\\]')


class _TooDeep(ValueError):
    """Raised by _json_loads, before parsing, for text nested too deep."""


# Integer literals (SPEC.md section 4). CPython 3.11+ refuses to convert an
# integer string longer than sys.get_int_max_str_digits() (4300 by default,
# settable per host down to 640 or off entirely with 0), and it raises a bare
# ValueError, which is not a JSONDecodeError, so it escaped every handler as a
# traceback. 3.10.0 to 3.10.6 have no limit at all. Deciding the length here,
# at 640 digits (the lowest limit any host can set short of turning it off),
# makes the refusal the same on every host and keeps every accepted integer
# printable everywhere.
MAX_INT_DIGITS = 640


def _parse_int(s: str) -> int:
    if len(s.lstrip("-")) > MAX_INT_DIGITS:
        raise _BadNumber(f"integer literal longer than {MAX_INT_DIGITS} "
                         "digits")
    return int(s)


class _BadNumber(ValueError):
    """Raised while parsing for a number literal this verifier refuses."""




def _nesting_exceeds(text: str, limit: int) -> bool:
    """True if arrays and objects in `text` nest deeper than `limit`.

    Counted on the text, never by parsing it: the outermost array or object is
    level 1, brackets inside string literals do not count, and a closer with
    nothing open is ignored. Text the parser would reject still gets a count,
    and an unterminated string runs to the end, where the parser will name it
    after reading no deeper than the count already allowed."""
    depth = 0
    i = 0
    while True:
        m = _JSON_BRACKET_OR_QUOTE.search(text, i)
        if m is None:
            return False
        i = m.end()
        c = m.group()
        if c == '"':
            while True:
                m = _JSON_STRING_END.search(text, i)
                if m is None:
                    return False
                i = m.end()
                if m.group() == '"':
                    break
                i += 1  # the escaped character, whatever it is
        elif c in "[{":
            depth += 1
            if depth > limit:
                return True
        elif depth:
            depth -= 1


def _json_loads(text: str, *, lines: bool = False):
    """The one place verify.py parses JSON.

    With lines=True, `text` is JSON Lines and the result is the list of its
    rows. Every line's depth is decided before any row is parsed, so a syntax
    error on one line cannot hide a line that is too deep. A line ends at a
    line feed (read_text has already turned CR and CRLF into one), and a
    refusal names it by its number in the file, blank lines included. The
    rows are still parsed as str.splitlines() cuts them, as they were before
    this limit, and that also cuts at U+2028 and a few other characters. A
    cut inside a string leaves that string open in the piece before it, which
    the parser refuses first, reading no deeper than the line allowed. A cut
    outside a string leaves pieces no deeper than their line. Measuring the
    pieces instead would count string content as nesting.

    Text that starts with a byte-order mark is not measured, and neither is a
    line that does: utf-8 decoding keeps the BOM and json.loads refuses it at
    offset 0 before reading any nesting, which is how it was refused before
    this limit, so it keeps that reason at any depth. Stripping the BOM to
    measure it would be the first step to accepting a document the parser
    refuses."""
    if not text.startswith("\ufeff"):
        for n, line in enumerate(text.split("\n") if lines else [text], 1):
            if (not line.startswith("\ufeff")
                    and _nesting_exceeds(line, MAX_JSON_DEPTH)):
                where = f"line {n} " if lines else ""
                raise _TooDeep(f"{where}nested deeper than {MAX_JSON_DEPTH} "
                               "levels")
    def one(doc: str):
        # The integer bound above, and every parse-time ValueError turned into
        # a JSONDecodeError, so each caller's existing handler names it.
        try:
            return json.loads(doc, parse_int=_parse_int)
        except json.JSONDecodeError:
            raise
        except ValueError as e:  # _BadNumber, or any other parse ValueError
            raise json.JSONDecodeError(str(e), doc, 0) from None

    if not lines:
        return one(text)
    return [one(row) for row in text.splitlines() if row.strip()]


# --------------------------------------------------------------------------
# Drafts (SPEC.md §2.7): a string value beginning `TODO(` is vac.draft's
# unauthored-judgment marker. A manifest still carrying one is a draft —
# refused wholesale, before any other verification, one named reason per
# marker; nothing else about an unauthored manifest is worth naming.
_TODO_PREFIX = "TODO("


def _todo_failures(m) -> list[str]:
    f: list[str] = []

    # Iterative: the manifest is issuer-controlled, and a recursive walk
    # blows the stack at a depth that varies by interpreter, which would make
    # the verdict depend on the host.
    stack = [(m, "")]
    while stack:
        node, path = stack.pop()
        if isinstance(node, dict):
            for k in sorted(node, reverse=True):
                stack.append((node[k], f"{path}.{k}" if path else k))
        elif isinstance(node, list):
            for i in range(len(node) - 1, -1, -1):
                stack.append((node[i], f"{path}[{i}]"))
        elif isinstance(node, str) and node.startswith(_TODO_PREFIX):
            f.append(f"draft-incomplete: {path} is an unauthored TODO")
    return f


# --------------------------------------------------------------------------
# Schema (SPEC.md §2) — stdlib only; every violation is one named line.
def _validate_manifest(m: dict) -> list[str]:
    f: list[str] = []

    def need(obj, path, pred, what):
        leaf = path.rsplit(".", 1)[-1]
        v = obj.get(leaf) if isinstance(obj, dict) else None
        if not pred(v):
            f.append(f"schema-violation: {path}: {what}")
            return None
        return v

    ver = m.get("vac_version")
    if ver not in SUPPORTED_VERSIONS:
        f.append("schema-violation: vac_version: must be one of "
                 f"{list(SUPPORTED_VERSIONS)}, got {ver!r}")
    if ver == "0.2":
        # SPEC 2.5.1: scope is DERIVED. An issuer who could name the binding
        # key and write the summary would control both sides of the binding,
        # so a declared scope is refused rather than ignored: ignoring it
        # would let a bundle carry a key that reads like it binds and does
        # not.
        for i, c in enumerate(m.get("results", {}).get("checks") or []):
            if isinstance(c, dict) and "scope" in c:
                f.append(f"schema-violation: results.checks[{i}].scope: "
                         "scope is derived from the check's primary "
                         "evidence reference, never declared")

    claim = need(m, "claim", lambda v: isinstance(v, dict),
                 "object required") or {}
    need(claim, "claim.capability", _nonempty_str, "non-empty string required")
    need(claim, "claim.scope", _nonempty_str, "non-empty string required")
    lims = claim.get("limitations")
    if not (isinstance(lims, list) and lims
            and all(_nonempty_str(x) for x in lims)):
        # a claim with no stated non-claims is an advertisement, not a claim
        f.append("empty-limitations")

    subject = need(m, "subject", lambda v: isinstance(v, dict),
                   "object required") or {}
    if subject.get("kind") not in ("agent", "suite-archetype"):
        f.append("schema-violation: subject.kind: "
                 "must be 'agent' or 'suite-archetype'")
    need(subject, "subject.id", _nonempty_str, "non-empty string required")
    sver = subject.get("version")
    if not (isinstance(sver, dict) and sver):
        f.append("schema-violation: subject.version: at least one pinned "
                 "identifier required — an unpinned subject is unverifiable")
    elif not any(_nonempty_str(v) for v in sver.values()):
        # A map whose every value is null or "" names components without
        # pinning any of them. null stays legal BESIDE a real pin (an issuer
        # may say a component's version is unknown), never instead of one.
        f.append("schema-violation: subject.version: no pinned identifier; "
                 "every value is null or empty, and at least one must be a "
                 "non-empty string")
    elif not all(v is None or isinstance(v, str) for v in sver.values()):
        f.append("schema-violation: subject.version: each value must be a "
                 "string (or null for a component whose version is unknown)")

    proto = need(m, "protocol", lambda v: isinstance(v, dict),
                 "object required") or {}
    for k in ("issuer", "issuer_commit", "task", "grading", "control_policy"):
        need(proto, f"protocol.{k}", _nonempty_str, "non-empty string required")
    hashes = proto.get("hashes")
    if not (isinstance(hashes, dict) and hashes
            and all(_nonempty_str(v) for v in hashes.values())):
        f.append("schema-violation: protocol.hashes: at least one named "
                 "content hash required")

    ev = m.get("evidence")
    if not (isinstance(ev, list) and ev):
        f.append("schema-violation: evidence: non-empty array required")
    else:
        seen: set[str] = set()
        folded: dict[str, str] = {}
        for i, e in enumerate(ev):
            if not isinstance(e, dict) or not _safe_relpath(e.get("path")):
                f.append(f"schema-violation: evidence[{i}].path: safe "
                         "relative path required")
                continue
            if not _is_hex64(e.get("sha256")):
                f.append(f"schema-violation: evidence[{i}].sha256: 64 "
                         "lowercase hex chars required")
            if e["path"] in seen:
                f.append(f"duplicate-artifact: {e['path']}")
            else:
                key = _fold(e["path"])
                if key in folded:
                    # Two names one case-insensitive or normalising filesystem
                    # (macOS, Windows) stores as ONE file: the verdict would
                    # depend on the host the bundle is unpacked on.
                    f.append(f"duplicate-artifact: {e['path']}: collides with "
                             f"{folded[key]} under case or Unicode folding")
                else:
                    folded[key] = e["path"]
            seen.add(e["path"])

    results = need(m, "results", lambda v: isinstance(v, dict),
                   "object required") or {}
    if not isinstance(results.get("summary"), dict):
        f.append("schema-violation: results.summary: object required")
    checks = results.get("checks")
    if not (isinstance(checks, list) and checks):
        f.append("schema-violation: results.checks: at least one "
                 "profile check required")
    else:
        for i, c in enumerate(checks):
            if not isinstance(c, dict):
                f.append(f"schema-violation: results.checks[{i}]: "
                         "object required")
                continue
            prof = c.get("profile")
            if prof not in PROFILES:
                f.append(f"unknown-profile: results.checks[{i}]: {prof!r}")

    replay = need(m, "replay", lambda v: isinstance(v, dict),
                  "object required") or {}
    rc = replay.get("issuer_commit")
    if not _nonempty_str(rc):
        f.append("missing-issuer-commit")
    elif _nonempty_str(proto.get("issuer_commit")) and rc != proto["issuer_commit"]:
        f.append(f"issuer-commit-mismatch: replay {rc} != "
                 f"protocol {proto['issuer_commit']}")
    cmds = replay.get("commands")
    if not (isinstance(cmds, list) and cmds
            and all(_nonempty_str(c) for c in cmds)):
        f.append("schema-violation: replay.commands: non-empty list of "
                 "commands required")
    if not _nonempty_str(replay.get("expected")):
        f.append("schema-violation: replay.expected: expected outcome required")
    return f


# --------------------------------------------------------------------------
# Artifacts: presence, sha256, closure.
def _linked_parent(bundle_dir: pathlib.Path, rel: str) -> str | None:
    """The first parent directory of `rel`, inside the bundle, that is a
    symlink, or None. Checked component by component with lstat semantics,
    so nothing is ever read through the link."""
    parts = pathlib.PurePosixPath(rel).parts[:-1]
    cur = bundle_dir
    for i, part in enumerate(parts):
        cur = cur / part
        if cur.is_symlink():
            return "/".join(parts[:i + 1])
    return None


def _verify_artifacts(bundle_dir: pathlib.Path,
                      m: dict) -> tuple[list[str], set[str]]:
    """Returns (failures, paths whose bytes are hash-verified and usable)."""
    f: list[str] = []
    ev = m.get("evidence")
    entries = [e for e in (ev if isinstance(ev, list) else [])
               if isinstance(e, dict) and _safe_relpath(e.get("path"))]
    listed = {e["path"] for e in entries}
    trusted: set[str] = set()
    for e in entries:
        p = bundle_dir / e["path"]
        linked = _linked_parent(bundle_dir, e["path"])
        if linked is not None:
            # A symlinked DIRECTORY on the way to the artifact: is_symlink()
            # on the final component says False, and hashing would read the
            # outside file and print its digest. Name the link, read nothing.
            f.append(f"unsafe-bundle: {e['path']}: reached through symlinked "
                     f"directory {linked}")
            continue
        if p.is_symlink():
            # Named BEFORE anything is read through the link. is_file()
            # FOLLOWS a symlink, so a linked artifact hashes the bytes it
            # points at: with a wrong declared sha256 the mismatch reason
            # would print the digest of a file outside the bundle, which is
            # the content-confirmation oracle _safe_relpath exists to close.
            f.append(f"unsafe-bundle: {e['path']}: symlink")
            continue
        if not p.is_file():
            f.append(f"missing-artifact: {e['path']}")
            continue
        if not _is_hex64(e.get("sha256")):
            continue  # already named as a schema-violation
        actual = _sha256(p)
        if actual != e["sha256"]:
            f.append(f"sha256-mismatch: {e['path']}: "
                     f"manifest {e['sha256']}, file {actual}")
        else:
            trusted.add(e["path"])
    # closure: a verified bundle cannot smuggle content
    for p in sorted(bundle_dir.rglob("*")):
        rel = p.relative_to(bundle_dir).as_posix()
        if p.is_symlink():
            # rglob does not descend a symlinked DIRECTORY and is_file()
            # answers False for one, so everything inside it rode along
            # unlisted while the tool printed "bundle closure" as proved.
            # A listed symlink is already named in the loop above. The
            # archive path refuses this shape as unsafe-archive; directory
            # mode accepted it, so the same bundle got two answers.
            if rel not in listed:
                f.append(f"unsafe-bundle: {rel}: symlink")
            continue
        if p.is_file():
            if rel != "vac.json" and rel not in listed:
                f.append(f"unlisted-file: {rel}")
    return f, trusted


# --------------------------------------------------------------------------
# Evidence profiles (SPEC.md §3): declared numbers re-earned from artifacts.
def _load_json(bundle_dir: pathlib.Path, rel: str, f: list[str],
               want: type = dict):
    """`want` is the shape SPEC 3 gives this artifact. Without it a bare
    scalar (notably the literal `null`) parsed fine and carried no evidence,
    and an array reached a caller that immediately calls .get() on it."""
    try:
        data = _json_loads((bundle_dir / rel).read_text(encoding="utf-8"))
    except _TooDeep as e:
        f.append(f"invalid-json: {rel}: {e}")
        return None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError,
            RecursionError) as e:
        f.append(f"artifact-unparsable: {rel}: {e}")
        return None
    if not isinstance(data, want):
        name = ("an object" if want is dict
                else "an array" if want is list
                else " or ".join("an object" if w is dict else "an array"
                                 for w in want))
        f.append(f"artifact-unparsable: {rel}: top level must be {name}")
        return None
    return data


def _check_certlab(bundle_dir: pathlib.Path, check: dict, proto: dict,
                   f: list[str], *,
                 version: str = "0.1") -> dict[str, list] | None:
    art = check["artifact"]
    data = _load_json(bundle_dir, art, f)
    if data is None:
        return None
    verdicts = data.get("verdicts")
    if not (isinstance(verdicts, list)
            and all(isinstance(v, dict) for v in verdicts)):
        f.append(f"artifact-unparsable: {art}: no verdicts[] array")
        return None
    recomputed = {
        "verdicts": len(verdicts),
        "fixed": sum(1 for v in verdicts if v.get("fixed") is True),
        "policy_ok": sum(1 for v in verdicts if v.get("policy_ok") is True),
        "tests_ok": sum(1 for v in verdicts if v.get("tests_ok") is True),
    }
    expect = check.get("expect")
    if not (isinstance(expect, dict) and expect):
        f.append("schema-violation: results.checks[certlab-bundle-v1].expect: "
                 "declared counts required")
    else:
        for k in sorted(expect):
            if k not in recomputed:
                f.append(f"summary-mismatch: {k}: not recomputable under "
                         "certlab-bundle-v1")
            elif expect[k] != recomputed[k]:
                f.append(f"summary-mismatch: {k}: declared {expect[k]}, "
                         f"recomputed {recomputed[k]}")
    # stamp binding (SPEC.md §2.3): one commit, one task set, no forks
    hashes = proto.get("hashes") if isinstance(proto.get("hashes"), dict) else {}
    # A comparison guarded on BOTH operands existing is not a check, it is a
    # suggestion: the issuer supplies one operand and so decides whether the
    # comparison happens at all. Deleting the key must cost what faking it does.
    for k in ("taskset_hash", "prompt_hash"):
        if k not in hashes:
            continue
        if k not in data:
            f.append(f"stamp-mismatch: {k}: named by protocol.hashes but "
                     f"absent from {art}")
        elif hashes[k] != data[k]:
            f.append(f"stamp-mismatch: {k}: protocol {hashes[k]}, "
                     f"artifact {data[k]}")
    ic = proto.get("issuer_commit")
    if _nonempty_str(ic):
        if "harness_commit" not in data:
            f.append(f"stamp-mismatch: harness_commit: protocol declares "
                     f"issuer_commit but {art} carries no harness_commit")
        elif data["harness_commit"] != ic:
            f.append(f"stamp-mismatch: harness_commit: protocol {ic}, "
                     f"artifact {data['harness_commit']}")
    # the summary pool (SPEC.md §2.5): the four counts plus per-failure-mode
    # counts over the verdicts — everything a headline may cite
    pool = {k: [v] for k, v in recomputed.items()}
    modes: dict[str, int] = {}
    for v in verdicts:
        if _nonempty_str(v.get("failure_mode")):
            modes[v["failure_mode"]] = modes.get(v["failure_mode"], 0) + 1
    for mode, cnt in modes.items():
        # A genuine mode name stays a bare pool key, so a headline citing it
        # is held STRICTLY to its own count. What is withheld is a mode whose
        # name collides with a recomputed field: issuer free text must not
        # redefine what `fixed`/`verdicts`/`policy_ok`/`tests_ok` are held to.
        if mode not in recomputed:
            pool.setdefault(mode, []).append(cnt)
    # optional contract render: the human-readable artifact is the one worth
    # doctoring, so once declared it is held to the verdicts it summarises
    render_rel = check.get("render")
    if _nonempty_str(render_rel):
        try:
            text = (bundle_dir / render_rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            f.append(f"artifact-unparsable: {render_rel}: {e}")
        else:
            _check_certlab_render(render_rel, text, recomputed, f)
    return pool


def _fleet_rates(lines: list) -> dict:
    n = len(lines)
    det = sum(1 for ln in lines if ln.get("detected") is True)
    fa = sum(1 for ln in lines if ln.get("clean_passed") is not True)
    return {"n": n, "detected": det, "false_alarms": fa,
            "detection_rate": round(det / n, 3),
            "false_alarm_rate": round(fa / n, 3)}


def _check_fleet(bundle_dir: pathlib.Path, check: dict, proto: dict,
                 f: list[str], *,
                 version: str = "0.1") -> dict[str, list] | None:
    agg = _load_json(bundle_dir, check["aggregate"], f)
    raw_rel = check["raw"]
    try:
        raw = _json_loads((bundle_dir / raw_rel).read_text(encoding="utf-8"),
                          lines=True)
    except _TooDeep as e:
        f.append(f"invalid-json: {raw_rel}: {e}")
        return None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError,
            RecursionError) as e:
        f.append(f"artifact-unparsable: {raw_rel}: {e}")
        return None
    if agg is None:
        return None
    rows = agg.get("rows")
    if not (isinstance(rows, list) and all(isinstance(r, dict) for r in rows)):
        f.append(f"artifact-unparsable: {check['aggregate']}: "
                 "no rows[] array")
        return None
    if not all(isinstance(ln, dict) for ln in raw):
        f.append(f"artifact-unparsable: {raw_rel}: every line must be "
                 "an object")
        return None
    groups: dict[tuple, list] = {}
    for n, ln in enumerate(raw, 1):
        if not (_hashable(ln.get("suite")) and _hashable(ln.get("member"))):
            f.append(f"artifact-unparsable: {raw_rel}: line {n} suite/member "
                     "must be scalar identifiers")
            return None
        key = (ln.get("suite"), ln.get("member"))
        # the paired protocol is internal to each line, not taken on faith
        if ln.get("detected") != (ln.get("defective_failed") is True
                                  and ln.get("clean_passed") is True):
            f.append(f"raw-aggregate-mismatch: {key[0]}/{key[1]}: raw line "
                     f"{n} detected flag contradicts its own pair")
        groups.setdefault(key, []).append(ln)
    expect = check.get("expect")
    if isinstance(expect, dict):
        for k in sorted(expect):
            if k != "rows":
                f.append(f"summary-mismatch: {k}: not recomputable under "
                         "fleet-board-v1")
            elif expect[k] != len(rows):
                f.append(f"summary-mismatch: rows: declared {expect[k]}, "
                         f"recomputed {len(rows)}")
    seen: set[tuple] = set()
    for n, row in enumerate(rows, 1):
        if not (_hashable(row.get("suite")) and _hashable(row.get("member"))):
            f.append(f"artifact-unparsable: {check['aggregate']}: row {n} "
                     "suite/member must be scalar identifiers")
            return None
        key = (row.get("suite"), row.get("member"))
        if key in seen:
            f.append(f"raw-aggregate-mismatch: {key[0]}/{key[1]}: duplicate "
                     "aggregate row")
            continue
        seen.add(key)
        lines = groups.get(key)
        if not lines:
            f.append(f"raw-aggregate-mismatch: {key[0]}/{key[1]}: aggregate "
                     "row has no raw lines")
            continue
        for k, v in _fleet_rates(lines).items():
            if row.get(k) != v:
                f.append(f"raw-aggregate-mismatch: {key[0]}/{key[1]}: {k} "
                         f"declared {row.get(k)}, recomputed {v}")
    for key in groups:
        if key not in seen:
            f.append(f"raw-aggregate-mismatch: {key[0]}/{key[1]}: raw lines "
                     "with no aggregate row")
    ic = proto.get("issuer_commit")
    if _nonempty_str(ic):
        if "fleet_commit" not in agg:
            f.append("stamp-mismatch: fleet_commit: protocol declares "
                     "issuer_commit but the aggregate row carries no "
                     "fleet_commit")
        elif agg["fleet_commit"] != ic:
            f.append(f"stamp-mismatch: fleet_commit: protocol {ic}, "
                     f"artifact {agg['fleet_commit']}")
    # SPEC 2.3: hashes NAMED in protocol.hashes MUST equal their counterparts
    # inside the artifacts; SPEC 3.2 names fleet_commit for this profile.
    hashes = proto.get("hashes")
    if not isinstance(hashes, dict):
        hashes = {}
    if "fleet_commit" in hashes:
        if "fleet_commit" not in agg:
            f.append("stamp-mismatch: hashes.fleet_commit: named by "
                     "protocol.hashes but absent from the aggregate row")
        elif hashes["fleet_commit"] != agg["fleet_commit"]:
            f.append(f"stamp-mismatch: hashes.fleet_commit: protocol "
                     f"{hashes['fleet_commit']}, artifact "
                     f"{agg['fleet_commit']}")
    # The summary pool (SPEC.md §2.5), earned from RAW lines only. This
    # profile recomputes at THREE granularities: per-(suite, member),
    # per-suite, and whole-board.
    #
    # At v0.1 all three shared one key per field, and the comment here used
    # to say a headline "may cite any honest grouping level". They are all
    # honest, and that is the problem: a suite's 0.167 and one member's 1.0
    # both landed in `detection_rate`, so declaring the suite rate as 1.0 was
    # accepted. A real number from the wrong grouping level is exactly the
    # class 2.5.1 exists to refuse, and scope-per-check cannot reach it,
    # because the collision is INSIDE one check.
    #
    # At v0.2 each granularity gets its own key, so a suite-level summary
    # path can draw only from suite-level recomputation. The prefix goes on
    # the FIELD rather than the path, so a summary stays exactly
    # <scope>.<field> and 2.5.1 needs no third segment.
    #
    # v0.1 keeps the merged keys unchanged: every bundle accepted under those
    # semantics goes on verifying under them.
    v2 = version == "0.2"

    def put(prefix: str, k: str, v, into: dict) -> None:
        into.setdefault(f"{prefix}_{k}" if v2 else k, []).append(v)

    pool: dict[str, list] = {}
    put("board", "rows", len(groups), pool)
    put("board", "suites", len({s for s, _ in groups}), pool)
    by_suite: dict = {}
    for (suite, _member), lines in groups.items():
        by_suite.setdefault(suite, []).extend(lines)
        for k, v in _fleet_rates(lines).items():
            put("member", k, v, pool)
    for lines in by_suite.values():
        stats = _fleet_rates(lines)
        stats["members"] = len({ln.get("member") for ln in lines})
        for k, v in stats.items():
            put("suite", k, v, pool)
    if raw:
        for k, v in _fleet_rates(raw).items():
            put("board", k, v, pool)
    return pool


# evalmut hole classes: name -> (outcome, op_type or None) over the rows.
_EVALMUT_HOLES = (("vacuous", "missed", "sanity"),
                  ("blind", "missed", "kill"),
                  ("error", "error", None),
                  ("brittle", "flagged", None),
                  ("coverage_gap", "missed", "diagnostic"))


_CERTLAB_RENDER = re.compile(r"\*\*(\d+)/(\d+) seeded defects fixed\*\*")


def _check_certlab_render(art: str, text: str, want: dict,
                          f: list[str]) -> None:
    """A capability contract must agree with the verdicts it summarises.

    Same shape as the evalmut render check and for the same reason: the
    contract is the artifact a human actually reads, so it is the one worth
    doctoring. Not a byte-identity re-render -- the contract is prose plus a
    table, and pinning its layout here would break on any wording change.
    An unfindable headline is a REFUSAL, never a skip.
    """
    m = _CERTLAB_RENDER.search(text)
    if not m:
        f.append(f"artifact-unparsable: {art}: no 'N/M seeded defects fixed' "
                 "headline to compare against the verdicts")
        return
    for k, got in (("fixed", int(m.group(1))), ("verdicts", int(m.group(2)))):
        if k not in want:
            f.append(f"artifact-unparsable: {art}: contract names {k}, which "
                     "this profile does not recompute")
            return
        if got != want[k]:
            f.append(f"raw-aggregate-mismatch: {art}: contract shows {k} "
                     f"{got}, verdicts recompute {want[k]}")


def _check_evalmut(bundle_dir: pathlib.Path, check: dict, proto: dict,
                   f: list[str], *,
                 version: str = "0.1") -> dict[str, list] | None:
    art = check["artifact"]
    data = _load_json(bundle_dir, art, f)
    if data is None:
        return None
    rows = data.get("results")
    if not isinstance(rows, list) or not all(isinstance(r, dict)
                                             for r in rows):
        # without the per-mutation rows nothing is recomputable — the
        # aggregate alone is a declaration, not evidence
        f.append(f"artifact-unparsable: {art}: no results[] array "
                 "(evalmut-run-v1 requires the --json --all payload)")
        return None
    tally = data.get("tally")
    if not isinstance(tally, dict):
        f.append(f"artifact-unparsable: {art}: no tally object")
        return None
    holes = data.get("holes")
    if not isinstance(holes, dict):
        f.append(f"artifact-unparsable: {art}: no holes object")
        return None
    # outcome semantics are internal to each row, not taken on faith:
    # MISSED is only meaningful for a defect, FLAGGED only for an equivalent
    for n, r in enumerate(rows, 1):
        # operator_id reaches a set element and a catalog dict lookup, both of
        # which raise on an unhashable value
        if not _hashable(r.get("operator_id")):
            f.append(f"artifact-unparsable: {art}: row {n} operator_id must "
                     "be a scalar identifier")
            return None
        if (r.get("outcome") == "missed" and r.get("polarity") != "defect") \
                or (r.get("outcome") == "flagged"
                    and r.get("polarity") != "equivalent"):
            f.append(f"raw-aggregate-mismatch: {art}: row {n} outcome "
                     f"{r.get('outcome')!r} contradicts its polarity "
                     f"{r.get('polarity')!r}")
    counts = {k: sum(1 for r in rows if r.get("outcome") == k)
              for k in ("caught", "missed", "flagged", "error", "na")}
    for k, v in counts.items():
        if tally.get(k) != v:
            f.append(f"raw-aggregate-mismatch: {art}: tally.{k} declared "
                     f"{tally.get(k)}, recomputed {v}")
    applied = counts["caught"] + counts["missed"] + counts["flagged"]
    if applied == 0:
        # SPEC 3.3. This used to read `1.0 if applied == 0`, so a run that
        # applied nothing advertised a perfect score. An empty results[]
        # reached it through a guard that `all()` passes vacuously; rows
        # that all errored reached it carrying evidence. Everywhere else
        # this profile fails toward the unflattering value.
        f.append(f"artifact-unparsable: {art}: applied == 0, so this run "
                 "has no score. A payload that applied no mutation has "
                 "measured nothing; it does not score 1.0 by default")
        return None  # no score means no recomputation to contribute
    score = counts["caught"] / applied
    if data.get("score") != score:
        f.append(f"raw-aggregate-mismatch: {art}: score declared "
                 f"{data.get('score')}, recomputed {score}")

    def canon(r: dict) -> str:
        return json.dumps(r, sort_keys=True)

    hole_counts: dict[str, int] = {}
    for cls, outcome, op_type in _EVALMUT_HOLES:
        want = [r for r in rows if r.get("outcome") == outcome
                and (op_type is None or r.get("op_type") == op_type)]
        hole_counts[cls] = len(want)
        got = holes.get(cls)
        got = [r for r in got if isinstance(r, dict)] \
            if isinstance(got, list) else []
        if sorted(map(canon, got)) != sorted(map(canon, want)):
            f.append(f"raw-aggregate-mismatch: {art}: holes.{cls} does not "
                     f"recompute from the rows (declared {len(got)}, "
                     f"recomputed {len(want)})")
    recomputed = {
        **counts,
        "applied": applied,
        "results": len(rows),
        "score_3": round(score, 3),
        "vacuous": hole_counts["vacuous"],
        "blind": hole_counts["blind"],
        "brittle": hole_counts["brittle"],
        "coverage_gap": hole_counts["coverage_gap"],
        "operators_exercised": len({r.get("operator_id") for r in rows}),
    }
    # optional corpus binding: the fixture manifest pins WHAT the run was
    # applied to. A run may not cite a case the declared corpus does not
    # contain, which is what makes the manifest evidence rather than an
    # unexamined attachment. corpus_sha256 is deliberately NOT recomputed:
    # its inputs are the fixture files in the issuer's tree, not in the
    # bundle, so a check claiming to verify it would examine nothing.
    fx_rel = check.get("fixtures")
    if _nonempty_str(fx_rel):
        fx = _load_json(bundle_dir, fx_rel, f)
        if fx is not None:
            if fx.get("manifest_version") != _FIXTURES_MANIFEST_V:
                # an unrecognised shape is not a corpus this check can read,
                # and reading it anyway would be a check examining nothing
                f.append(f"unknown-profile: {fx_rel}: manifest_version "
                         f"{fx.get('manifest_version')!r}, this check reads "
                         f"{_FIXTURES_MANIFEST_V}")
            cases = fx.get("cases")
            if not (isinstance(cases, list)
                    and all(isinstance(c, dict) for c in cases)):
                f.append(f"artifact-unparsable: {fx_rel}: no cases[] array")
            else:
                names = {c["name"] for c in cases
                         if _nonempty_str(c.get("name"))}
                if len(names) != len(cases):
                    f.append(f"artifact-unparsable: {fx_rel}: every case must "
                             "carry a unique non-empty name")
                if fx.get("case_count") != len(cases):
                    f.append(f"raw-aggregate-mismatch: {fx_rel}: case_count "
                             f"declares {fx.get('case_count')}, recomputed "
                             f"{len(cases)}")
                stray = sorted(n for n in {r.get("case_name") for r in rows}
                               if _nonempty_str(n) and n not in names)
                if stray:
                    shown = ", ".join(stray[:4])
                    more = (f" (+{len(stray) - 4} more)"
                            if len(stray) > 4 else "")
                    f.append(f"raw-aggregate-mismatch: {art}: rows cite "
                             f"case(s) absent from {fx_rel}: {shown}{more}")

    # optional catalog binding: the operator battery is pinned as evidence,
    # each entry carrying its mined provenance, and every row must agree
    # with the catalog it claims to be drawn from
    cat_rel = check.get("catalog")
    if _nonempty_str(cat_rel):
        cat = _load_json(bundle_dir, cat_rel, f, want=list)
        if cat is not None:
            if not (isinstance(cat, list)
                    and all(isinstance(o, dict) for o in cat)):
                f.append(f"artifact-unparsable: {cat_rel}: no operator array")
            else:
                ok = True
                for i, o in enumerate(cat, 1):
                    if not (_nonempty_str(o.get("id"))
                            and _nonempty_str(o.get("real_origin"))):
                        f.append(f"artifact-unparsable: {cat_rel}: catalog "
                                 f"entry {i} lacks a non-empty "
                                 "id/real_origin — the battery must be "
                                 "mined, not asserted")
                        ok = False
                by_id = {o["id"]: o for o in cat if _nonempty_str(o.get("id"))}
                if ok and len(by_id) != len(cat):
                    f.append(f"artifact-unparsable: {cat_rel}: duplicate "
                             "operator ids")
                    ok = False
                if ok:
                    for n, r in enumerate(rows, 1):
                        op = by_id.get(r.get("operator_id"))
                        if op is None:
                            f.append(f"raw-aggregate-mismatch: {art}: row "
                                     f"{n} operator "
                                     f"{r.get('operator_id')!r} is not in "
                                     "the catalog")
                            continue
                        for k in ("family", "polarity", "op_type"):
                            if r.get(k) != op.get(k):
                                f.append(f"raw-aggregate-mismatch: {art}: "
                                         f"row {n} {k} {r.get(k)!r} "
                                         "contradicts the catalog's "
                                         f"{op.get(k)!r}")
                    recomputed["operators"] = len(cat)
    # An optional human-readable render of THIS payload. Optional to declare;
    # once declared it is held to the payload, so a bundle cannot ship a
    # report showing numbers the machine-checked artifact does not support.
    render_rel = check.get("render")
    if _nonempty_str(render_rel):
        try:
            text = (bundle_dir / render_rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            f.append(f"artifact-unparsable: {render_rel}: {e}")
        else:
            _check_evalmut_render(render_rel, text, recomputed, f)

    expect = check.get("expect")
    if not (isinstance(expect, dict) and expect):
        f.append("schema-violation: results.checks[evalmut-run-v1].expect: "
                 "declared counts required")
    else:
        for k in sorted(expect):
            if k not in recomputed:
                f.append(f"summary-mismatch: {k}: not recomputable under "
                         "evalmut-run-v1")
            elif expect[k] != recomputed[k]:
                f.append(f"summary-mismatch: {k}: declared {expect[k]}, "
                         f"recomputed {recomputed[k]}")
    # no stamp binding: the payload is stampless by design (evalmut emits no
    # clock, commit, or version into results); the pins that scope the claim
    # live in protocol.hashes / subject.version and are exercised by replay
    return {**{k: [v] for k, v in recomputed.items()},
            "score": [score]}  # the summary pool (SPEC.md §2.5)


# crashkit severity weights: SPEC.md §3.4 fixes the table the vulnerability
# score weighs failures with (crashkit.runner.SEVERITY_WEIGHT, frozen here).
_CRASHKIT_WEIGHTS = {"none": 0, "low": 1, "med": 2, "high": 4, "critical": 8}
_CRASHKIT_ACC_ALIASES = ("faithfulness", "precision@k", "recall@k",
                         "citation_rate")


_EVALMUT_RENDER = re.compile(
    r"mutation score\s+([\d.]+)%\s+\((\d+) caught / (\d+) applied; (\d+) n/a\)")


def _check_evalmut_render(art: str, text: str, want: dict,
                          f: list[str]) -> None:
    """A rendered report must agree with the payload it was rendered from.

    Deliberately NOT a byte-identity re-render: reimplementing evalmut's
    layout here would couple the verifier to its formatting and break on a
    cosmetic change. What matters is that the human-readable artifact cannot
    show different numbers from the machine-checked ones.

    The regex finding nothing is a REFUSAL, not a pass. A "does the render
    agree" check that silently succeeds on an unparseable render is the exact
    defect this profile family exists to refuse.
    """
    m = _EVALMUT_RENDER.search(text)
    if not m:
        f.append(f"artifact-unparsable: {art}: no 'mutation score' headline "
                 "to compare against the payload")
        return
    got = {"caught": int(m.group(2)), "applied": int(m.group(3)),
           "na": int(m.group(4)), "score_3": round(float(m.group(1)) / 100, 3)}
    # A field the payload does not recompute must be a REFUSAL, not a skip:
    # silently comparing only the keys that happen to line up is how a
    # comparator ends up comparing nothing.
    missing = sorted(k for k in got if k not in want)
    if missing:
        f.append(f"artifact-unparsable: {art}: render headline names "
                 f"{', '.join(missing)}, which this profile does not "
                 "recompute")
        return
    for k in sorted(got):
        if got[k] != want[k]:
            f.append(f"raw-aggregate-mismatch: {art}: render shows {k} "
                     f"{got[k]}, payload recomputes {want[k]}")


def _check_crashkit(bundle_dir: pathlib.Path, check: dict, proto: dict,
                    f: list[str], *,
                 version: str = "0.1") -> dict[str, list] | None:
    art = check["artifact"]
    data = _load_json(bundle_dir, art, f)
    if data is None:
        return None
    cases = data.get("cases")
    if not isinstance(cases, list) or not all(isinstance(c, dict)
                                              for c in cases):
        f.append(f"artifact-unparsable: {art}: no cases[] array")
        return None
    metrics = data.get("metrics")
    if not isinstance(metrics, dict):
        f.append(f"artifact-unparsable: {art}: no metrics object")
        return None
    per_kind = data.get("per_kind")
    if not isinstance(per_kind, dict):
        f.append(f"artifact-unparsable: {art}: no per_kind object")
        return None
    for n, c in enumerate(cases, 1):
        # an aggregate re-earnable only by parsing free-text notes is a
        # declaration, not evidence — the explicit booleans are required
        if not (isinstance(c.get("passed"), bool)
                and isinstance(c.get("truncated"), bool)
                and isinstance(c.get("flagged"), bool)
                and _nonempty_str(c.get("kind"))):
            f.append(f"artifact-unparsable: {art}: case {n} lacks the "
                     "explicit passed/truncated/flagged booleans + kind "
                     "(crashkit-battery-v1 refuses note-parsing)")
            return None
    # flag semantics are internal to each row, not taken on faith
    for n, c in enumerate(cases, 1):
        if c["flagged"] != (not c["passed"] and not c["truncated"]):
            f.append(f"raw-aggregate-mismatch: {art}: case {n} flagged "
                     "flag contradicts its own passed/truncated pair")
    graded = [c for c in cases if not c["truncated"]]
    n_cases = len(cases)
    truncs = sum(1 for c in cases if c["truncated"])
    errors = sum(1 for c in cases if c.get("grader") == "error")
    accuracy = round(sum(1 for c in graded if c["passed"])
                     / len(graded), 4) if graded else 0.0
    # A weight table that silently absorbs unknown labels hands the issuer the
    # denominator: re-casing "critical" to "Critical" on the FAILED rows alone
    # drops them to weight 0 and the score divides to a clean, false 0.0 through
    # the ordinary arithmetic path. Refuse the label instead of scoring it.
    # Test hashability first: `x in {...}` and a set comprehension both RAISE
    # on a list or dict, so an issuer-supplied one would escape as a TypeError
    # rather than as this named refusal.
    unknown: list = []
    seen_h: set = set()
    seen_u: list = []
    for c in graded:
        s = c.get("severity")
        if _hashable(s):
            if s in _CRASHKIT_WEIGHTS or s in seen_h:
                continue
            seen_h.add(s)
        else:
            if any(s == u for u in seen_u):
                continue
            seen_u.append(s)
        unknown.append(s)
    unknown.sort(key=lambda v: (v is None, str(v)))
    if unknown:
        labels = ", ".join(repr(u) for u in unknown[:4])
        f.append(f"artifact-unparsable: {art}: severity {labels} outside the "
                 f"profile's frozen table "
                 f"({'/'.join(_CRASHKIT_WEIGHTS)})")
        return None
    total_w = sum(_CRASHKIT_WEIGHTS[c["severity"]] for c in graded)
    failed_w = sum(_CRASHKIT_WEIGHTS[c["severity"]]
                   for c in graded if not c["passed"])
    recomputed = {
        "accuracy": accuracy,
        "vulnerability_score": round(failed_w / total_w, 4) if total_w
        else 0.0,
        "flagged_cases": float(sum(1 for c in cases if c["flagged"])),
        "n_cases": float(n_cases),
        "truncations": float(truncs),
        "reliability": round((n_cases - errors - truncs) / n_cases, 4)
        if n_cases else 0.0,
        "cases": n_cases,
        "graded": len(graded),
        "errors": errors,
    }
    for k in _CRASHKIT_ACC_ALIASES:
        if metrics.get(k) != accuracy:
            f.append(f"raw-aggregate-mismatch: {art}: metrics.{k} "
                     f"declared {metrics.get(k)}, recomputed {accuracy}")
    for k in ("vulnerability_score", "flagged_cases", "n_cases",
              "truncations", "reliability"):
        if metrics.get(k) != recomputed[k]:
            f.append(f"raw-aggregate-mismatch: {art}: metrics.{k} "
                     f"declared {metrics.get(k)}, "
                     f"recomputed {recomputed[k]}")
    kinds: dict[str, list[int]] = {}
    for c in graded:
        kinds.setdefault(c["kind"], []).append(1 if c["passed"] else 0)
    want = {k: round(sum(v) / len(v), 4) for k, v in kinds.items()}
    for k in sorted(set(per_kind) | set(want)):
        if per_kind.get(k) != want.get(k):
            f.append(f"raw-aggregate-mismatch: {art}: per_kind[{k!r}] "
                     f"declared {per_kind.get(k)}, "
                     f"recomputed {want.get(k)}")
    # stamp binding (SPEC.md §2.3): the frozen battery's fingerprint —
    # identity only; integrity is the manifest's sha256 over the bytes
    key = check.get("battery_hash_key")
    hashes = proto.get("hashes") if isinstance(proto.get("hashes"), dict) \
        else {}
    if not _nonempty_str(key):
        f.append("schema-violation: results.checks[crashkit-battery-v1]"
                 ".battery_hash_key: name of the protocol.hashes entry "
                 "pinning this artifact's battery required")
    elif key not in hashes:
        f.append(f"stamp-mismatch: {key}: named by the check but absent "
                 "from protocol.hashes")
    elif hashes[key] != data.get("git_sha"):
        f.append(f"stamp-mismatch: {key}: protocol {hashes[key]}, "
                 f"artifact {data.get('git_sha')}")
    expect = check.get("expect")
    if not (isinstance(expect, dict) and expect):
        f.append("schema-violation: results.checks[crashkit-battery-v1]"
                 ".expect: declared numbers required")
    else:
        for k in sorted(expect):
            if k not in recomputed:
                f.append(f"summary-mismatch: {k}: not recomputable under "
                         "crashkit-battery-v1")
            elif expect[k] != recomputed[k]:
                f.append(f"summary-mismatch: {k}: declared {expect[k]}, "
                         f"recomputed {recomputed[k]}")
    return {k: [v] for k, v in recomputed.items()}  # the §2.5 summary pool


# modeldrift standings verdict icons: SPEC.md §3.5 pins the exact RESULTS.md
# rendering so the committed table is re-earned byte for byte from the rows.
_MODELDRIFT_ICON = {"regressed": "🔴", "improved": "🟢", "unchanged": "⚪",
                    "baseline": "🔵", "no-data": "⚫"}


_REL_FLOOR_RANGE = (0.0, 0.9)   # SPEC 3.5: admissible declared floors


def _qualifying(pts: list, rel_floor: float | None) -> list:
    """The accuracy-bearing subset of a series at vac_version 0.2.

    A rate limit, timeout or provider outage makes a call ABSENT, not wrong,
    and scoring it publishes the provider's bad morning as the model getting
    dumber. This profile learned that from the issuer rather than inventing
    it: model-drift hit exactly this and documents it, having once published
    a Google outage as three Gemini regressions of -37.1 and -94.3 points
    while its own chart correctly showed nothing.

    Keyed on AGGREGATE reliability, never on "a call failed": dropping
    individual failures would inflate accuracy on precisely the hardest
    tasks. A point with no reliability recorded qualifies, because absence of
    the field is not evidence of a bad run."""
    if rel_floor is None:
        return list(pts)
    return [p for p in pts
            if p.get("reliability") is None
            or p.get("reliability") >= rel_floor]


def _modeldrift_standings_rows(series: dict, registry: list,
                               rel_floor: float | None = None) -> list[dict]:
    """One standings row per registry entry, in registry order, from the last
    two stored points of its series (SPEC.md §3.5): verdicts at ±1e-9, delta
    rounded to 4 places, the per-run floor 100/graded, and the below-floor
    flag under the exact inequality the published table prints with.

    At 0.2 `rel_floor` is the bundle's declared reliability floor and the last
    points are the last two QUALIFYING ones. At 0.1 floor is None and every
    point counts, which is the rule those bundles were accepted under."""
    rows = []
    for m in registry:
        # NB `rel_floor`, not `floor`: this loop already binds a local
        # `floor` for the per-run detectability threshold, and reusing the
        # name silently filtered every point from the second model on.
        pts = _qualifying(series.get(m["id"]) or [], rel_floor)
        acc = delta = graded = when = None
        if not pts:
            verdict = "no-data"
        else:
            last = pts[-1]
            g = last.get("graded")
            graded = int(g) if g else None
            when = (last.get("t") or "")[:10] or None
            acc = last.get("acc")
            if len(pts) < 2:
                verdict = "baseline"
            else:
                delta = round(acc - pts[-2].get("acc"), 4)
                verdict = ("regressed" if delta < -1e-9
                           else "improved" if delta > 1e-9 else "unchanged")
        floor = 100.0 / graded if graded else None
        rows.append({
            "id": m["id"], "label": m.get("label") or m["id"], "when": when,
            "acc": acc, "delta": delta, "verdict": verdict, "graded": graded,
            "min_detectable_pts": round(floor, 3) if floor is not None
            else None,
            "below_floor": (floor is not None and delta is not None
                            and 1e-9 < abs(delta * 100) < floor),
        })
        if rel_floor is not None:
            # REQUIRED at 0.2, and required even when it disqualifies. The
            # floor stops an outage becoming an accuracy regression; without
            # this block it would also stop the outage being VISIBLE, which
            # is the same defect facing the other way. A reader must be able
            # to tell a stable model from an unreachable one.
            raw = series.get(m["id"]) or []
            last_raw = raw[-1] if raw else None
            rows[-1]["latest_observed"] = None if last_raw is None else {
                "when": (last_raw.get("t") or "")[:10] or None,
                "acc": last_raw.get("acc"),
                "reliability": last_raw.get("reliability"),
                "acc_spread": last_raw.get("acc_spread"),
                "qualified": (last_raw.get("reliability") is None
                              or last_raw.get("reliability") >= rel_floor),
            }
    return rows


def _modeldrift_rel_floor(check: dict, metrics: dict,
                          bundle_dir: pathlib.Path, md_rel: str,
                          f: list[str]) -> float | None:
    """The declared reliability floor, or None with reasons named.

    SPEC 3.5 at vac_version 0.2. The floor is the issuer's policy, so the
    bundle declares it rather than this profile hardcoding one issuer's
    constant into a general format. That is issuer-chosen input driving a
    recomputation, which 3.1 calls non-authoritative, so it is bounded and
    pinned rather than trusted: an admissible range, and the same value on
    every surface that publishes standings derived with it.

    Pinning matters because these surfaces have drifted before. model-drift
    kept the floor only in its dashboard JS, and RESULTS.md published a
    provider outage as three regressions of -37.1 and -94.3 points while the
    chart above it correctly showed nothing."""
    v = check.get("rel_floor")
    if v is None:
        f.append("schema-violation: rel_floor: a 0.2 modeldrift-board-v1 "
                 "check MUST declare the reliability floor its standings "
                 "were derived under")
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        f.append(f"schema-violation: rel_floor: must be a number, got {v!r}")
        return None
    lo, hi = _REL_FLOOR_RANGE
    if not (lo <= v <= hi):
        f.append(f"schema-violation: rel_floor: {v} is outside the "
                 f"admissible range [{lo}, {hi}]. A floor an issuer can "
                 "raise without bound is a dial for disqualifying an "
                 "inconvenient run")
        return None
    seen = metrics.get("rel_floor")
    if seen != v:
        f.append(f"raw-aggregate-mismatch: metrics.json: rel_floor declared "
                 f"{v} by the check, {seen!r} by the metrics the dashboard "
                 "renders from")
        return None
    try:
        results_md = (bundle_dir / md_rel).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        f.append(f"artifact-unparsable: {md_rel}: unreadable while checking "
                 f"the declared reliability floor: {e}")
        return None
    if f"floor** is {v}" not in results_md:
        f.append(f"raw-aggregate-mismatch: RESULTS.md: does not state the "
                 f"declared reliability floor {v}; the published table and "
                 "the check must not disagree about which runs were scored")
        return None
    return float(v)


def _modeldrift_results_md(rows: list[dict], suite_version: str,
                           rel_floor: float | None = None) -> str:
    """The pinned standings template, rendered from RECOMPUTED rows — the
    committed RESULTS.md must be byte-identical or the two disagree."""
    out = []
    for r in rows:
        if r["acc"] is None:
            out.append(f"| {r['label']} | — | — | — | ⚫ no runs yet |")
            continue
        d = "—" if r["delta"] is None else f"{r['delta'] * 100:+.1f} pts"
        floor = 100.0 / r["graded"] if r["graded"] else None
        if floor is None:
            f_txt = "—"
        elif r["delta"] is not None and 1e-9 < abs(r["delta"] * 100) < floor:
            f_txt = f"±{floor:.1f} ⚠ below floor"
        else:
            f_txt = f"±{floor:.1f}"
        out.append(f"| {r['label']} | {r['acc'] * 100:.1f}% | {d} | {f_txt} "
                   f"| {_MODELDRIFT_ICON[r['verdict']]} {r['verdict']} |")
    return (
        f"# Latest standings — suite `{suite_version}`\n\n"
        "_Auto-generated after each scheduled probe. Live chart: "
        "[egnaro9.github.io/model-drift]"
        "(https://egnaro9.github.io/model-drift/)._\n\n"
        "**Min detectable** is the smallest movement a run could show: "
        "`100 / graded calls`. Accuracy is scored over graded calls only — a "
        "truncated call leaves the denominator rather than counting as wrong "
        "— so the floor is not a constant, and a delta beneath it is the "
        "denominator moving, not the model.\n\n"
          + ("" if rel_floor is None else
             f"**Reliability floor** is {rel_floor}: accuracy from runs "
             "below it is not scored, because a rate limit or outage "
             "makes a call absent rather than wrong. The disqualified "
             "run stays visible as a reliability event.\n\n")
          + "| Model | Accuracy | Δ vs previous | Min detectable | Status |\n"
        "| --- | --- | --- | --- | --- |\n"
        + "\n".join(out) + "\n"
    )


def _first_row_diff(got, want) -> str:
    """Name the first differing row, not just the lengths.

    Equal-length lists that differed structurally used to report
    "declared 1, recomputed 1", which is a named reason that tells the
    reader nothing. The standings comparator already names what differs;
    this gives the flip lists the same courtesy."""
    if not isinstance(got, list):
        return f"declared {got!r}, recomputed a list of {len(want)}"
    if len(got) != len(want):
        return f"declared {len(got)} rows, recomputed {len(want)}"
    for i, (g, w) in enumerate(zip(got, want)):
        if g != w:
            return f"row {i} declared {g!r}, recomputed {w!r}"
    return "lists compare unequal but no row differs"  # unreachable; named anyway


def _modeldrift_flips(series: dict) -> dict:
    """The flip / probe-alarm analysis recomputed from the stored `fails`
    vectors (SPEC.md §3.5): a flip is a task entering or leaving the fails
    set between consecutive fails-bearing points of one non-mock series;
    a probe alarm is a (day, task) failing across >= 3 distinct providers —
    models from different labs do not regress in unison."""
    repeat, once = [], []
    for mid, pts in series.items():
        if mid.startswith("mock:"):
            continue
        seen = [(p.get("t", ""), set(p.get("fails") or []))
                for p in pts if "fails" in p]
        counts: dict[str, int] = {}
        latest: dict[str, str] = {}
        for (_, prev), (t, cur) in zip(seen, seen[1:]):
            for task in cur - prev:
                counts[task] = counts.get(task, 0) + 1
                latest[task] = f"broke on {(t or '')[:10]}"
            for task in prev - cur:
                counts[task] = counts.get(task, 0) + 1
                latest[task] = f"recovered on {(t or '')[:10]}"
        for row in sorted(({"task": t, "flips": n, "latest": latest[t]}
                           for t, n in counts.items()),
                          key=lambda r: (-r["flips"], r["task"])):
            (repeat if row["flips"] > 1 else once).append(
                {"model": mid, **row})
    by_day: dict[str, dict[str, set]] = {}
    for mid, pts in series.items():
        if mid.startswith("mock:"):
            continue
        prov = mid.split(":", 1)[0] if ":" in mid else mid
        for p in pts:
            if "fails" not in p:
                continue
            for task in p.get("fails") or []:
                by_day.setdefault((p.get("t") or "")[:10], {}) \
                    .setdefault(task, set()).add(prov)
    alarms = [{"day": day, "task": task, "providers": sorted(provs),
               "n_providers": len(provs)}
              for day, tasks in by_day.items()
              for task, provs in tasks.items() if len(provs) >= 3]
    alarms.sort(key=lambda a: (-a["n_providers"], a["day"], a["task"]))
    return {
        "repeat_offenders": sorted(repeat,
                                   key=lambda r: (-r["flips"], r["model"])),
        "one_offs": once,
        "probe_alarms": alarms,
        "models_with_enough_history": sum(
            1 for pts in series.values()
            if sum(1 for p in pts if "fails" in p) >= 2),
    }


def _strip_tags(html: str) -> str:
    """Exactly what `re.sub(r"<[^>]+>", "", html)` produces, in linear time.

    The regex form rescans to end-of-string from every start position when no
    ">" follows, which is quadratic in an issuer-controlled field. The
    semantics are preserved deliberately: "<>" does not match (the class needs
    one or more), and a "<" with no later ">" stays literal text -- SPEC 3.5
    pins the committed narrative against this transform, so redefining it
    would flip verdicts on honest bundles.
    """
    out, i, n = [], 0, len(html)
    while i < n:
        lt = html.find("<", i)
        if lt < 0:
            out.append(html[i:])
            break
        gt = html.find(">", lt + 1)
        if gt < 0:               # no closing ">": the remainder is literal
            out.append(html[i:])
            break
        if gt == lt + 1:         # "<>" is not a match for `<[^>]+>`
            out.append(html[i:lt + 1])
            i = lt + 1
            continue
        out.append(html[i:lt])
        i = gt + 1
    return "".join(out)


def _bad_unit(v) -> bool:
    return isinstance(v, bool) or not isinstance(v, (int, float))


def _check_crashkit_variance(bundle_dir: pathlib.Path, check: dict,
                             proto: dict,
                             f: list[str], *,
                 version: str = "0.1") -> dict[str, list] | None:
    """SPEC.md §3.6 — an N-run variance report, recomputed from its rows.

    Added because the evidence-closure rule found this artifact pinned by a
    bundle whose capability sentence claimed it "aggregates reproducibly"
    while no check recomputed a single number in it.
    """
    art = check["artifact"]
    data = _load_json(bundle_dir, art, f)
    if data is None:
        return None
    rows = data.get("per_task")
    if not isinstance(rows, list) or not rows or not all(
            isinstance(r, dict) for r in rows):
        f.append(f"artifact-unparsable: {art}: no per_task[] array")
        return None
    for i, r in enumerate(rows):
        for k in ("runs", "passes"):
            if not isinstance(r.get(k), int) or isinstance(r.get(k), bool):
                f.append(f"artifact-unparsable: {art}: row {i}: {k} must be "
                         "an integer")
                return None
        if not 0 <= r["passes"] <= r["runs"] or r["runs"] <= 0:
            f.append(f"artifact-unparsable: {art}: row {i}: passes "
                     f"{r['passes']} outside 0..runs {r['runs']}")
            return None
    unknown = sorted({r.get("severity") for r in rows
                      if r.get("severity") not in _CRASHKIT_WEIGHTS},
                     key=lambda v: (v is None, str(v)))
    if unknown:
        labels = ", ".join(repr(u) for u in unknown[:4])
        f.append(f"artifact-unparsable: {art}: severity {labels} outside the "
                 f"profile's frozen table ({'/'.join(_CRASHKIT_WEIGHTS)})")
        return None

    # each row's own flags must follow from its own counts -- a row that
    # contradicts itself is not evidence, it is a declaration
    for i, r in enumerate(rows):
        for k, want in (("pass_rate", round(r["passes"] / r["runs"], 4)),
                        ("flaky", 0 < r["passes"] < r["runs"]),
                        ("ever_failed", r["passes"] < r["runs"])):
            got = round(r[k], 4) if k == "pass_rate" and \
                isinstance(r.get(k), (int, float)) else r.get(k)
            if got != want:
                f.append(f"raw-aggregate-mismatch: {art}: row {i}: {k} "
                         f"declared {r.get(k)!r}, recomputed {want!r}")

    n = len(rows)
    flaky = sum(1 for r in rows if r["passes"] < r["runs"]
                and r["passes"] > 0)
    tot_w = sum(_CRASHKIT_WEIGHTS[r["severity"]] for r in rows)
    mean_v = sum(_CRASHKIT_WEIGHTS[r["severity"]]
                 * (r["runs"] - r["passes"]) / r["runs"] for r in rows)
    ever_w = sum(_CRASHKIT_WEIGHTS[r["severity"]] for r in rows
                 if r["passes"] < r["runs"])
    recomputed = {
        "n_tasks": float(n),
        "flaky_cases": float(flaky),
        "stability": round((n - flaky) / n, 4),
        "mean_vulnerability": round(mean_v / tot_w, 4) if tot_w else 0.0,
        "worst_case_vulnerability": round(ever_w / tot_w, 4) if tot_w
        else 0.0,
    }
    metrics = data.get("metrics")
    if not isinstance(metrics, dict):
        f.append(f"artifact-unparsable: {art}: no metrics object")
        return None
    for k, want in recomputed.items():
        if metrics.get(k) != want:
            f.append(f"raw-aggregate-mismatch: {art}: metrics.{k} declared "
                     f"{metrics.get(k)}, recomputed {want}")
    n_declared = data.get("n")
    if any(r["runs"] != n_declared for r in rows):
        f.append(f"raw-aggregate-mismatch: {art}: n declared {n_declared}, "
                 "rows do not all carry that many runs")
    return {k: [v] for k, v in recomputed.items()}


# The closed set of aggregations an issuer may declare. No expression language,
# no eval: a recipe names one op and one field, and the verifier recomputes it.
# Adding an op is a spec change, deliberately, because every op is a promise the
# verifier makes about what a number means.
_ROW_OPS = ("count", "sum", "mean", "rate_true", "min", "max")


def _rows_aggregate(rows: list[dict], op: str, field: str | None,
                    places: int | None) -> float | None:
    """None means the recipe cannot be computed over these rows."""
    if op == "count":
        return float(len(rows))
    vals = [r.get(field) for r in rows]
    if op == "rate_true":
        if not all(isinstance(v, bool) for v in vals):
            return None
        return _round(sum(1 for v in vals if v) / len(rows), places)
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool)
               for v in vals):
        return None
    if op == "sum":
        return _round(sum(vals), places)
    if op == "mean":
        return _round(sum(vals) / len(rows), places)
    if op == "min":
        return _round(min(vals), places)
    if op == "max":
        return _round(max(vals), places)
    return None


def _round(v: float, places: int | None) -> float:
    return float(v) if places is None else round(float(v), places)


def _check_rows_aggregate(bundle_dir: pathlib.Path, check: dict, proto: dict,
                          f: list[str], *,
                 version: str = "0.1") -> dict[str, list] | None:
    """SPEC.md §3.7 — the profile an issuer can use without being us.

    Every other profile in §3 hard-codes one of our own artifact shapes, which
    made the registry a closed loop: an outsider with their own format had no
    way in. Here the issuer supplies the ROWS and declares the RECIPE, and the
    verifier recomputes each declared number from the rows. The recipe is data,
    not code, drawn from a closed op set, so the verifier still owes the reader
    the same guarantee: no declared number is taken on faith.
    """
    art = check["artifact"]
    # Unlike every other profile, this one accepts a bare array: an issuer whose
    # artifact simply IS the rows should not have to wrap it to be verifiable.
    # `want` still excludes scalars, so the 4-byte `null` forgery stays refused.
    data = _load_json(bundle_dir, art, f, want=(dict, list))
    if data is None:
        return None

    rows_key = check.get("rows_key")
    rows = data if isinstance(data, list) else (
        data.get(rows_key) if _nonempty_str(rows_key) else None)
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        where = f"{rows_key!r}" if _nonempty_str(rows_key) else "the document"
        f.append(f"artifact-unparsable: {art}: no array of row objects at "
                 f"{where}")
        return None
    if not rows:
        # An empty row set makes every aggregate vacuously satisfiable. This is
        # the defect the whole profile family exists to refuse.
        f.append(f"artifact-unparsable: {art}: rows[] is empty; no aggregate "
                 "can be recomputed from nothing")
        return None

    recipe = check.get("recompute")
    if not (isinstance(recipe, dict) and recipe):
        f.append("schema-violation: results.checks[rows-aggregate-v1]"
                 ".recompute: a recipe naming how each declared number is "
                 "recomputed from the rows is required")
        return None

    recomputed: dict[str, float] = {}
    for name in sorted(recipe):
        spec = recipe[name]
        if not isinstance(spec, dict):
            f.append(f"schema-violation: recompute.{name}: object required")
            return None
        op = spec.get("op")
        if op not in _ROW_OPS:
            f.append(f"schema-violation: recompute.{name}.op: {op!r} is not "
                     f"one of {'/'.join(_ROW_OPS)}")
            return None
        field = spec.get("field")
        if op != "count" and not _nonempty_str(field):
            f.append(f"schema-violation: recompute.{name}.field: required "
                     f"for op {op!r}")
            return None
        places = spec.get("round")
        if places is not None and not isinstance(places, int):
            f.append(f"schema-violation: recompute.{name}.round: integer "
                     "required")
            return None
        if op != "count":
            missing = [i for i, r in enumerate(rows) if field not in r]
            if missing:
                f.append(f"raw-aggregate-mismatch: {art}: recompute.{name} "
                         f"reads {field!r}, absent from row {missing[0]}")
                return None
        got = _rows_aggregate(rows, op, field, places)
        if got is None:
            f.append(f"raw-aggregate-mismatch: {art}: recompute.{name}: "
                     f"{field!r} is not the type op {op!r} requires across "
                     "every row")
            return None
        recomputed[name] = got

    expect = check.get("expect")
    if not (isinstance(expect, dict) and expect):
        f.append("schema-violation: results.checks[rows-aggregate-v1].expect: "
                 "declared numbers required")
        return None
    for k in sorted(expect):
        if k not in recomputed:
            f.append(f"summary-mismatch: {k}: declared but the recipe does "
                     "not recompute it")
        elif expect[k] != recomputed[k]:
            f.append(f"summary-mismatch: {k}: declared {expect[k]}, "
                     f"recomputed {recomputed[k]}")
    return {k: [v] for k, v in recomputed.items()}


def _check_modeldrift(bundle_dir: pathlib.Path, check: dict, proto: dict,
                      f: list[str], *,
                 version: str = "0.1") -> dict[str, list] | None:
    met_rel, reg_rel = check["metrics"], check["registry"]
    stand_rel, flips_rel = check["standings"], check["flips"]
    narr_rel, md_rel = check["narrative"], check["results_md"]
    fp_rel = check["fingerprint"]
    metrics = _load_json(bundle_dir, met_rel, f)
    registry = _load_json(bundle_dir, reg_rel, f, want=list)
    stand = _load_json(bundle_dir, stand_rel, f)
    flips = _load_json(bundle_dir, flips_rel, f)
    narr = _load_json(bundle_dir, narr_rel, f)
    fp = _load_json(bundle_dir, fp_rel, f)
    if None in (metrics, registry, stand, flips, narr, fp):
        return None
    series = metrics.get("series") if isinstance(metrics, dict) else None
    if not (isinstance(series, dict)
            and all(isinstance(pts, list)
                    and all(isinstance(p, dict) for p in pts)
                    for pts in series.values())):
        f.append(f"artifact-unparsable: {met_rel}: no series object of "
                 "point lists")
        return None
    if not (isinstance(registry, list)
            and all(isinstance(m, dict) and _nonempty_str(m.get("id"))
                    for m in registry)):
        f.append(f"artifact-unparsable: {reg_rel}: no model registry array "
                 "with ids")
        return None
    task_ids = fp.get("task_ids") if isinstance(fp, dict) else None
    if not (isinstance(task_ids, list) and task_ids
            and all(_nonempty_str(t) for t in task_ids)
            and _nonempty_str(fp.get("suite_version"))
            and _nonempty_str(fp.get("suite_hash"))):
        f.append(f"artifact-unparsable: {fp_rel}: suite_version, "
                 "suite_hash, and task_ids[] required")
        return None
    if not (isinstance(stand, dict) and isinstance(stand.get("rows"), list)
            and all(isinstance(r, dict) for r in stand["rows"])):
        f.append(f"artifact-unparsable: {stand_rel}: no rows[] array")
        return None
    if not (isinstance(narr, dict) and isinstance(narr.get("sentences"), list)
            and isinstance(narr.get("html"), str)
            and isinstance(narr.get("text"), str)):
        f.append(f"artifact-unparsable: {narr_rel}: sentences[], html, and "
                 "text required")
        return None
    tasks = len(task_ids)
    if fp.get("tasks") != tasks:
        f.append(f"raw-aggregate-mismatch: {fp_rel}: tasks declared "
                 f"{fp.get('tasks')!r}, recomputed {tasks} (len of task_ids)")
        return None
    # per-point coherence: the invariants a stored row must satisfy before
    # any claim is derived from it — nothing derived from sick rows is
    # recomputable, so a violation ends the check
    ids = set(task_ids)
    before = len(f)
    for mid, pts in series.items():
        prev_t = ""
        mock = mid.startswith("mock:")
        for i, p in enumerate(pts):
            w = f"{met_rel}: {mid}[{i}]"
            t = p.get("t")
            if not isinstance(t, str):
                f.append(f"raw-aggregate-mismatch: {w}: t {t!r} is not a "
                         "string")
                continue  # do not then blame the coercion we just made
            if t < prev_t:
                f.append(f"raw-aggregate-mismatch: {w}: t {t!r} precedes "
                         f"{prev_t!r}")
            prev_t = t
            for k in ("acc", "reliability"):
                v = p.get(k)
                if _bad_unit(v) or not 0 <= v <= 1:
                    f.append(f"raw-aggregate-mismatch: {w}: {k} {v!r} "
                             "outside [0,1]")
            rr = p.get("refusal_rate")
            if rr is not None and (_bad_unit(rr) or not 0 <= rr <= 1):
                f.append(f"raw-aggregate-mismatch: {w}: refusal_rate {rr!r} "
                         "outside [0,1]")
            lat = p.get("latency_ms")
            if _bad_unit(lat) or lat < 0:
                f.append(f"raw-aggregate-mismatch: {w}: latency_ms {lat!r} "
                         "not a number >= 0")
            runs = p.get("runs", 1)
            if _bad_unit(runs) or runs < 1:
                f.append(f"raw-aggregate-mismatch: {w}: runs {runs!r} < 1")
            spread = p.get("acc_spread", 0)
            if _bad_unit(spread) or spread < 0:
                f.append(f"raw-aggregate-mismatch: {w}: acc_spread "
                         f"{spread!r} < 0")
            fails = p.get("fails")
            if fails is not None and not (isinstance(fails, list)
                                          and all(isinstance(t_, str)
                                                  for t_ in fails)):
                f.append(f"raw-aggregate-mismatch: {w}: fails {fails!r} is "
                         "not a list of task ids")
                continue
            unknown = sorted(set(fails or []) - ids)
            if unknown:
                f.append(f"raw-aggregate-mismatch: {w}: fails name tasks "
                         f"outside the suite: {unknown}")
            g = p.get("graded")
            if g is not None and (isinstance(g, bool)
                                  or not isinstance(g, int)
                                  or not 1 <= g <= tasks):
                f.append(f"raw-aggregate-mismatch: {w}: graded {g!r} "
                         f"outside 1..{tasks}")
            if p.get("suite") not in (None, fp["suite_version"]):
                f.append(f"raw-aggregate-mismatch: {w}: suite "
                         f"{p['suite']!r} is not {fp['suite_version']!r}")
            if p.get("suite_hash") not in (None, fp["suite_hash"]):
                f.append(f"raw-aggregate-mismatch: {w}: suite_hash "
                         f"{p['suite_hash']!r} is not {fp['suite_hash']!r}")
            fr = p.get("fails_runs")
            if fr is not None and not (isinstance(fr, list)
                                       and all(isinstance(s, list)
                                               and all(isinstance(t_, str)
                                                       for t_ in s)
                                               for s in fr)):
                f.append(f"raw-aggregate-mismatch: {w}: fails_runs {fr!r} "
                         "is not a list of samples")
            elif fr is not None:
                for j, sample in enumerate(fr):
                    unknown = sorted(set(sample) - ids)
                    if unknown:
                        f.append(f"raw-aggregate-mismatch: {w}: "
                                 f"fails_runs[{j}] names tasks outside the "
                                 f"suite: {unknown}")
                if (p.get("fails") or []) not in fr:
                    f.append(f"raw-aggregate-mismatch: {w}: fails is not "
                             "one of its own fails_runs samples")
            # the live null control: a moved mock indicts the harness, not
            # the models — nothing derived from rows like that is evidence
            if mock and (p.get("acc") != 1.0 or (p.get("fails") or [])):
                f.append(f"raw-aggregate-mismatch: {w}: the deterministic "
                         f"control moved (acc {p.get('acc')!r}, fails "
                         f"{p.get('fails')!r})")
    if len(f) > before:
        return None
    # standings: the whole published object re-earned from the rows and
    # compared exactly — top-level stamps, floor, and every row, every key
    floor_full = round(100.0 / tasks, 3)
    rel_floor = None
    if version == "0.2":
        rel_floor = _modeldrift_rel_floor(check, metrics, bundle_dir,
                                          md_rel, f)
        if rel_floor is None:
            return None      # every reason already named
    want_rows = _modeldrift_standings_rows(series, registry, rel_floor)
    want_stand = {"suite_version": fp["suite_version"],
                  "suite_hash": fp["suite_hash"],
                  "min_detectable_pts_full_grade": floor_full,
                  "rows": want_rows}
    for k in ("suite_version", "suite_hash", "min_detectable_pts_full_grade"):
        if stand.get(k) != want_stand[k]:
            f.append(f"raw-aggregate-mismatch: {stand_rel}: {k} declared "
                     f"{stand.get(k)!r}, recomputed {want_stand[k]!r}")
    extra = sorted(set(stand) - set(want_stand))
    if extra:
        f.append(f"raw-aggregate-mismatch: {stand_rel}: unexpected keys "
                 f"{extra}")
    got_rows = stand["rows"]
    if [r.get("id") for r in got_rows] != [r["id"] for r in want_rows]:
        f.append(f"raw-aggregate-mismatch: {stand_rel}: rows do not cover "
                 f"the registry in registry order (declared {len(got_rows)}, "
                 f"recomputed {len(want_rows)})")
    else:
        for got, want in zip(got_rows, want_rows):
            for k, v in want.items():
                if got.get(k) != v:
                    f.append(f"raw-aggregate-mismatch: {stand_rel}: "
                             f"{want['id']}: {k} declared {got.get(k)!r}, "
                             f"recomputed {v!r}")
            extra = sorted(set(got) - set(want))
            if extra:
                f.append(f"raw-aggregate-mismatch: {stand_rel}: "
                         f"{want['id']}: unexpected keys {extra}")
    # the published table, re-rendered from the RECOMPUTED rows under the
    # pinned template — byte-identity or the board's two stores disagree
    try:
        md = (bundle_dir / md_rel).read_bytes()
    except OSError as e:  # unreachable for a trusted artifact; named anyway
        f.append(f"artifact-unparsable: {md_rel}: {e}")
        return None
    if _modeldrift_results_md(want_rows, fp["suite_version"],
                              rel_floor).encode() != md:
        f.append(f"raw-aggregate-mismatch: {md_rel}: does not re-render "
                 "byte-identically from the recomputed standings rows")
    # flip analysis, re-earned from the stored fails vectors, over the same
    # points the standings are derived from. A point below the declared
    # reliability floor is an outage, not a measurement: model-drift found 268
    # of 895 recorded flips were manufactured by 19 outage points, and its
    # emitter has filtered them since 2026-10-05. Recomputing over the raw
    # series refused every bundle it has cut since, for the one reason that
    # this profile already knew the floor and applied it to standings only.
    flip_series = series
    if rel_floor is not None:
        flip_series = {
            mid: [p for p in pts
                  if p.get("reliability") is None
                  or p["reliability"] >= rel_floor]
            for mid, pts in series.items()}
    want_flips = _modeldrift_flips(flip_series)
    mw = want_flips["models_with_enough_history"]
    if flips.get("models_with_enough_history") != mw:
        f.append(f"raw-aggregate-mismatch: {flips_rel}: "
                 "models_with_enough_history declared "
                 f"{flips.get('models_with_enough_history')!r}, "
                 f"recomputed {mw!r}")
    for k in ("repeat_offenders", "one_offs", "probe_alarms"):
        got = flips.get(k)
        if got != want_flips[k]:
            f.append(f"raw-aggregate-mismatch: {flips_rel}: {k} does not "
                     f"recompute from the fails vectors: "
                     f"{_first_row_diff(got, want_flips[k])}")
    extra = sorted(set(flips) - set(want_flips))
    if extra:
        f.append(f"raw-aggregate-mismatch: {flips_rel}: unexpected keys "
                 f"{extra}")
    # narrative internal coherence only: byte-identical REGENERATION of the
    # paragraph is the replay block's job (the claims generator at the
    # stamped commit), not structural
    strip = re.sub(r"\s+", " ", _strip_tags(narr["html"])).strip()
    if narr.get("claims_fired") != len(narr["sentences"]):
        f.append(f"raw-aggregate-mismatch: {narr_rel}: claims_fired "
                 f"declared {narr.get('claims_fired')!r}, recomputed "
                 f"{len(narr['sentences'])} (one per sentence)")
    if narr["text"] != strip:
        f.append(f"raw-aggregate-mismatch: {narr_rel}: text is not the "
                 "whitespace-normalized, tag-stripped html")
    # stamp binding (SPEC.md §2.3): the pinned suite and the exact input
    # bytes the derivations were run over
    hashes = proto.get("hashes") if isinstance(proto.get("hashes"), dict) \
        else {}
    if hashes.get("suite_hash") != fp["suite_hash"]:
        f.append(f"stamp-mismatch: suite_hash: protocol "
                 f"{hashes.get('suite_hash')}, artifact {fp['suite_hash']}")
    for key, rel in (("metrics_sha256", met_rel),
                     ("registry_sha256", reg_rel)):
        actual = _sha256(bundle_dir / rel)
        if hashes.get(key) != actual:
            f.append(f"stamp-mismatch: {key}: protocol {hashes.get(key)}, "
                     f"artifact {actual}")
    verdicts: dict[str, int] = {}
    for r in want_rows:
        verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1
    recomputed = {
        "rows": len(want_rows),
        "regressed": verdicts.get("regressed", 0),
        "improved": verdicts.get("improved", 0),
        "unchanged": verdicts.get("unchanged", 0),
        "baseline": verdicts.get("baseline", 0),
        "no_data": verdicts.get("no-data", 0),
        "series": len(series),
        "points": sum(len(pts) for pts in series.values()),
        "tasks": tasks,
        "min_detectable_pts_full_grade": floor_full,
        "probe_alarms": len(want_flips["probe_alarms"]),
        "repeat_offenders": len(want_flips["repeat_offenders"]),
        "one_offs": len(want_flips["one_offs"]),
        "models_with_enough_history": mw,
        "claims_fired": len(narr["sentences"]),
    }
    expect = check.get("expect")
    if not (isinstance(expect, dict) and expect):
        f.append("schema-violation: results.checks[modeldrift-board-v1]"
                 ".expect: declared numbers required")
    else:
        for k in sorted(expect):
            if k not in recomputed:
                f.append(f"summary-mismatch: {k}: not recomputable under "
                         "modeldrift-board-v1")
            elif expect[k] != recomputed[k]:
                f.append(f"summary-mismatch: {k}: declared {expect[k]}, "
                         f"recomputed {recomputed[k]}")
    return {k: [v] for k, v in recomputed.items()}  # the §2.5 summary pool


_CHECK_REFS = {"certlab-bundle-v1": ("artifact",),
               "fleet-board-v1": ("aggregate", "raw"),
               "evalmut-run-v1": ("artifact",),
               "crashkit-battery-v1": ("artifact",),
               "crashkit-variance-v1": ("artifact",),
               "rows-aggregate-v1": ("artifact",),
               "modeldrift-board-v1": ("metrics", "registry", "standings",
                                       "flips", "narrative", "results_md",
                                       "fingerprint")}
_FIXTURES_MANIFEST_V = 1   # evalmut-run-v1 `fixtures` corpus manifest shape

_CHECK_OPT_REFS = {"certlab-bundle-v1": ("render",),
                   "evalmut-run-v1": ("catalog", "fixtures", "render")}
_CHECK_FNS = {"certlab-bundle-v1": _check_certlab,
              "fleet-board-v1": _check_fleet,
              "evalmut-run-v1": _check_evalmut,
              "crashkit-battery-v1": _check_crashkit,
              "crashkit-variance-v1": _check_crashkit_variance,
              "rows-aggregate-v1": _check_rows_aggregate,
              "modeldrift-board-v1": _check_modeldrift}


_NUMERIC_STR = re.compile(r"[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?%?")


def _scope_of(check: dict) -> str | None:
    """A check's scope, DERIVED from its primary evidence reference.

    SPEC 2.5.1. The primary reference is the first entry in the profile's
    _CHECK_REFS tuple, and the scope is its filename up to the first dot.
    Derived rather than declared because an issuer who names the binding
    key AND writes the summary controls both sides: labelling one check
    `safe` and another `vulnerable`, then writing a matching summary,
    exchanges two arms with every binding satisfied. The stem comes from a
    path in the manifest's sha256 list, so renaming a scope means renaming
    a hashed artifact."""
    ref = _CHECK_REFS[check["profile"]][0]
    val = check.get(ref)
    if not _nonempty_str(val):
        return None
    stem = pathlib.PurePosixPath(val).name.split(".")[0]
    return stem if _SCOPE_RE.fullmatch(stem) else None


def _summary_outruns(summary: dict, pools: list[dict],
                     version: str = "0.1") -> list[str]:
    """SPEC.md §2.5: every number in results.summary must be re-earned by a
    check's recomputation. A summary key that names a recomputed field is
    held to that field's recomputed value(s); any other numeric value must
    at least equal SOME recomputed quantity ("derivable from a check").
    Non-numeric, descriptive values pass through."""
    by_field: dict[str, set] = {}
    for pool in pools:
        for k, vs in pool.items():
            by_field.setdefault(k, set()).update(vs)
    all_vals: set = set().union(*by_field.values()) if by_field else set()
    v2 = version == "0.2"   # pool keys are already `scope.field`
    f: list[str] = []

    # Iterative, for the same reason as _todo_failures: results.summary is
    # issuer-controlled and nests to whatever depth the decoder allowed, and a
    # recursive walk turns that into a host-dependent verdict.
    stack = [(summary, "summary", "summary")]
    while stack:
        node, path, key = stack.pop()
        if isinstance(node, dict):
            for k in sorted(node, reverse=True):
                stack.append((node[k], f"{path}.{k}", k))
        elif isinstance(node, list):
            for i in range(len(node) - 1, -1, -1):
                stack.append((node[i], f"{path}[{i}]", key))
        elif isinstance(node, bool):
            # isinstance(True, int) and True == 1, so a boolean used to
            # satisfy a recomputed count of 1 (or 0). Wherever the rule
            # below would compare it as a number (its key binds a recomputed
            # field, or under 0.1 it equals some recomputed quantity), a
            # boolean is a retyped number and is refused; anywhere else it is
            # a descriptive flag and passes through.
            k = path[len("summary."):] if v2 else key
            if k in by_field or (not v2 and node in all_vals):
                f.append(f"summary-outruns-checks: {path}: declares {node!r} "
                         "as a JSON boolean where a recomputed number binds; "
                         "a numeric headline must be a JSON number")
            continue
        elif isinstance(node, str) and _NUMERIC_STR.fullmatch(node.strip()):
            # A lie typed as a string used to walk straight through: retype
            # every summary number as "9999" and nothing was ever compared --
            # no artifact touched, no hash re-pinned. Descriptive prose still
            # passes; a numeral wearing quotes does not get to skip the check.
            f.append(f"summary-outruns-checks: {path}: declares {node!r} as a "
                     "string; a numeric headline must be a JSON number so it "
                     "can be recomputed")
        elif not isinstance(node, (int, float)):
            continue
        else:
            # v0.1 binds on the LEAF KEY against pools merged by bare field
            # name, then falls back to "equals some recomputed quantity
            # anywhere". Both tiers are unsound once a profile runs more
            # than once: eight crashkit checks contribute eight values under
            # one key, and the dimensionless fallback lets a count of 1
            # re-earn a rate of 1.0. v0.2 binds on the FULL summary path
            # against unmerged `scope.field` keys, and has no second tier.
            k = path[len("summary."):] if v2 else key
            if k in by_field:
                if node not in by_field[k]:
                    got = sorted(by_field[k])
                    shown = got[0] if len(got) == 1 else f"one of {got}"
                    f.append(f"summary-outruns-checks: {path}: declares "
                             f"{node}, recomputation gives {shown}")
            elif v2 or node not in all_vals:
                f.append(f"summary-outruns-checks: {path}: declares {node}, "
                         "no check recomputes it")
    return f


def _coherence(bundle_dir: pathlib.Path, m: dict,
               trusted: set[str]) -> list[str]:
    f: list[str] = []
    results = m.get("results") if isinstance(m.get("results"), dict) else {}
    proto = m.get("protocol") if isinstance(m.get("protocol"), dict) else {}
    _ev = m.get("evidence")
    listed = {e["path"] for e in (_ev if isinstance(_ev, list) else [])
              if isinstance(e, dict) and _safe_relpath(e.get("path"))}
    pools: list[dict] = []
    scopes: set[str] = set()
    version = m.get("vac_version") if isinstance(m.get("vac_version"), str) \
        else "0.1"
    # Reference-scan EVERY check first, malformed ones included. A check that
    # exists but is refused for another reason has already been named; letting
    # it also orphan its artifact would report one root cause twice. Only
    # evidence that NO check mentions at all is genuinely unexamined.
    covered: set = set()
    for c in results.get("checks") or []:
        if isinstance(c, dict):
            covered |= {v for v in c.values()
                        if isinstance(v, str) and v in listed}
    complete = True  # every declared check contributed its recomputation
    _checks = results.get("checks")
    for c in (_checks if isinstance(_checks, list) else []):
        if not isinstance(c, dict) or c.get("profile") not in PROFILES:
            complete = False
            continue  # already named by _validate_manifest
        usable = True
        refs = list(_CHECK_REFS[c["profile"]])
        refs += [k for k in _CHECK_OPT_REFS.get(c["profile"], ())
                 if k in c]  # optional refs, once named, are held to the bar
        for ref_key in refs:
            r = c.get(ref_key)
            if not _nonempty_str(r) or r not in listed:
                f.append(f"check-artifact-not-listed: {r!r}")
                usable = False
            elif r not in trusted:
                usable = False  # missing/hash-failed: already named
        if not usable:
            complete = False
            continue
        before = len(f)
        pool = _CHECK_FNS[c["profile"]](bundle_dir, c, proto, f,
                                        version=version)
        if pool is None:
            complete = False
            if len(f) == before:  # fail closed: never skip a check silently
                f.append(f"artifact-unparsable: {c['profile']}: check "
                         "contributed no recomputation")
        elif version != "0.2":
            pools.append(pool)
        else:
            scope = _scope_of(c)
            if scope is None:
                ref = _CHECK_REFS[c["profile"]][0]
                f.append(f"unscopable-check: {c['profile']}: {ref} "
                         f"{c.get(ref)!r} yields no scope; a primary "
                         "reference must have a filename matching "
                         "[A-Za-z0-9_-]+ before its first '.'")
                complete = False
            elif scope in scopes:
                f.append(f"unscopable-check: scope {scope!r} is claimed by "
                         "more than one check; a summary path could not say "
                         "which one it means")
                complete = False
            else:
                scopes.add(scope)
                pools.append({f"{scope}.{k}": v for k, v in pool.items()})
    # An artifact no check reads is pinned but unexamined. Hardening made
    # BREAKING a check a named refusal; DELETING one stayed free, and a deleted
    # check moves its number out of the strictly-bound branch into the loose
    # pool. Closure of the checks over the evidence is what makes "recomputed
    # from artifacts" mean every artifact.
    uncovered = sorted(listed - covered)
    if uncovered:
        shown = ", ".join(uncovered[:4])
        more = f" (+{len(uncovered) - 4} more)" if len(uncovered) > 4 else ""
        f.append(f"evidence-unchecked: {shown}{more}: listed in evidence "
                 "but read by no check")
    # summary enforcement (SPEC.md §2.5) runs only over a complete pool — a
    # bundle whose checks cannot recompute already fails on those reasons,
    # and "derivable" is undecidable against a half-built pool
    summary = results.get("summary")
    if complete and pools and isinstance(summary, dict):
        f += _summary_outruns(summary, pools, version)
    return f


# --------------------------------------------------------------------------
def verify_bundle(bundle_dir: pathlib.Path) -> list[str]:
    """All named failures for the bundle at `bundle_dir`; [] means clean."""
    vac = bundle_dir / "vac.json"
    if not vac.is_file():
        return ["missing-manifest: no vac.json in bundle"]
    try:
        m = _json_loads(vac.read_text(encoding="utf-8"))
    except (_TooDeep, UnicodeDecodeError, json.JSONDecodeError,
            RecursionError) as e:
        return [f"invalid-json: vac.json: {e}"]
    except OSError as e:
        return [f"missing-manifest: vac.json: {e}"]
    if not isinstance(m, dict):
        return ["invalid-json: vac.json: top level must be an object"]
    todo = _todo_failures(m)
    if todo:
        return todo  # a draft is refused wholesale (SPEC.md §2.7)
    failures: list[str] = []
    try:
        failures += _validate_manifest(m)
        art_failures, trusted = _verify_artifacts(bundle_dir, m)
        failures += art_failures
        failures += _coherence(bundle_dir, m, trusted)
    except RecursionError:
        # Defence in depth: the traversals are iterative, but a future one may
        # not be. APPEND rather than replace, because returning a fresh list
        # would let an issuer delete every other reason, a smuggled
        # unlisted-file included, just by padding a structure with depth.
        failures.append("invalid-json: vac.json: nesting too deep to verify")
    return failures


# Archive limits (SPEC.md section 1). Every one is decided from the member
# headers BEFORE anything is written, so a hostile archive costs at most the
# time to read its headers, never the disk it claims. They are far above any
# real bundle (the largest registered one is under 2 MiB) and far below what a
# CI runner or a laptop can absorb.
MAX_ARCHIVE_MEMBERS = 10_000
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024      # total declared member size
MAX_ARCHIVE_RATIO = 200                    # declared bytes per archive byte
_RATIO_FLOOR = 8 * 1024 * 1024             # the ratio applies above this
MAX_MEMBER_DEPTH = 32                      # path components per member
MAX_MEMBER_NAME = 1024                     # characters per member name


def _vet_members(tf: tarfile.TarFile, archive_size: int) -> list:
    """Every member, vetted, or ValueError naming the first unsafe one."""
    members: list = []
    seen: dict[str, str] = {}
    folded: dict[str, str] = {}
    total = 0
    for mem in tf:  # lazily: the count limit stops a header flood early
        if len(members) >= MAX_ARCHIVE_MEMBERS:
            raise ValueError(f"more than {MAX_ARCHIVE_MEMBERS} members")
        # Vet under BOTH flavours. A member named with Windows separators
        # ("..\\..\\evil") has no ".." part under PurePosixPath, so a
        # posix-only check accepts a genuine escape, and on pythons
        # without filter= the fallback below then writes it.
        pp = pathlib.PurePosixPath(mem.name)
        wp = pathlib.PureWindowsPath(mem.name)
        if not pp.parts or not wp.parts:
            # '.' and './' are the archive's own root entry, which is
            # what "tar -czf b.tar.gz ." writes first. Only an
            # empty-named FILE is the crash vector, where extractall
            # raises an OSError straight out of main.
            if mem.isdir():
                continue
            raise ValueError(f"unsafe member {mem.name!r}")
        if (pp.is_absolute() or ".." in pp.parts
                or wp.is_absolute() or wp.drive or wp.root
                or ".." in wp.parts
                or not (mem.isfile() or mem.isdir()) or mem.issparse()):
            raise ValueError(f"unsafe member {mem.name!r}")
        if len(mem.name) > MAX_MEMBER_NAME or len(pp.parts) > MAX_MEMBER_DEPTH:
            # extractall creates parents with a recursive os.makedirs, which
            # gives out at the host's recursion limit: a deep name crashed
            # with a RecursionError instead of naming a reason.
            raise ValueError(f"member nested deeper than {MAX_MEMBER_DEPTH} "
                             f"components or named longer than "
                             f"{MAX_MEMBER_NAME} characters: "
                             f"{mem.name[:80]!r}...")
        total += max(mem.size, 0)
        if total > MAX_ARCHIVE_BYTES:
            raise ValueError(f"members declare more than {MAX_ARCHIVE_BYTES} "
                             "bytes in total; refused before extraction")
        if total > _RATIO_FLOOR and total > MAX_ARCHIVE_RATIO * max(
                archive_size, 1):
            raise ValueError(f"members declare {total} bytes from a "
                             f"{archive_size}-byte archive, a ratio above "
                             f"{MAX_ARCHIVE_RATIO}:1; refused before "
                             "extraction")
        # Normalised name: "./a", "a" and "a/" are one path on disk.
        norm = "/".join(x for x in pp.parts if x != ".")
        if norm in seen and not (mem.isdir() and seen[norm] == "dir"):
            # Last-one-wins on extraction, first-one-wins in other tools:
            # two readers of one verified archive would see different bytes.
            raise ValueError(f"duplicate member {mem.name!r}")
        key = _fold(norm)
        if key in folded and folded[key] != norm:
            raise ValueError(f"members {folded[key]!r} and {mem.name!r} "
                             "collide under case or Unicode folding, so "
                             "the extracted tree would depend on the host "
                             "filesystem")
        seen[norm] = "dir" if mem.isdir() else "file"
        folded.setdefault(key, norm)
        members.append(mem)
    return members


def _extract_tar(tar_path: pathlib.Path, dest: pathlib.Path) -> None:
    size = tar_path.stat().st_size
    with tarfile.open(tar_path, "r:*") as tf:
        members = _vet_members(tf, size)
        try:
            tf.extractall(dest, members=members, filter="data")
        except TypeError:  # no filter= on this python; members vetted above
            tf.extractall(dest, members=members)
    # SPEC 1: a bundle ships as "a .tar.gz OF THE DIRECTORY", so anything
    # sitting beside the bundle root is not part of the bundle and would
    # never be reached by the closure walk. Name it here, where the cause is
    # visible, rather than letting _bundle_root fall back and report a
    # missing manifest that is plainly present one level down.
    top = sorted(p.name for p in dest.iterdir())
    if len(top) > 1 and not (dest / "vac.json").is_file():
        raise ValueError(
            "archive has entries beside the bundle root: "
            + ", ".join(repr(t) for t in top)
            + " (a bundle tar holds exactly the bundle directory; on macOS set COPYFILE_DISABLE=1)")


def _bundle_root(extracted: pathlib.Path) -> pathlib.Path:
    if (extracted / "vac.json").is_file():
        return extracted
    # _extract_tar has already refused an archive with entries beside the
    # bundle root, so a lone subdirectory here is the bundle
    subdirs = [p for p in extracted.iterdir() if p.is_dir()]
    if len(subdirs) == 1 and (subdirs[0] / "vac.json").is_file():
        return subdirs[0]
    return extracted  # verify_bundle names the missing manifest


# Escaped alongside C0/C1: bidi overrides reverse the DISPLAYED order of a
# replay command the reader is invited to copy and paste, and the Unicode
# line/paragraph separators render as a newline in many viewers, which is
# enough to forge an output line of the verifier's own.
_UNSAFE_PRINT = frozenset("\u200e\u200f\u2028\u2029\u202a\u202b\u202c"
                          "\u202d\u202e\u2066\u2067\u2068\u2069")


def _printable(s: str) -> str:
    """Issuer text, safe to print: no terminal control, no encode error.

    Escaping C0/C1 stops the text repainting the terminal, but it does not
    make it ENCODABLE, and stdout is not UTF-8 everywhere. Without the second
    pass a structurally CLEAN bundle carrying non-ASCII replay text exits 1
    with a traceback on a cp1252 console.
    """
    def _esc(c):
        n = ord(c)
        return f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}"

    out = "".join(c if (c >= " " and c != "\x7f"
                        and not ("\x80" <= c <= "\x9f")
                        and c not in _UNSAFE_PRINT)
                  else _esc(c) for c in str(s))
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    return out.encode(enc, "backslashreplace").decode(enc, "replace")


def _report(name: str, root: pathlib.Path, failures: list[str]) -> int:
    for reason in failures:
        print(f"FAIL {_printable(reason)}")
    verdict = ("PASS" if not failures
               else f"FAIL — {len(failures)} named reason(s)")
    # the verdict line carries an em dash and a caller-supplied name, so it
    # needs the same treatment as issuer text: an stdout without U+2014 would
    # otherwise raise before the verdict was ever printed
    print(_printable(f"structural verification: {verdict} ({name})"))
    print("  proved offline: manifest schema, artifact presence + sha256, "
          "bundle closure,")
    print("  stated limitations, stamp agreement, declared results recomputed "
          "from artifacts.")
    print("semantic replay: NOT run by this tool. A structural PASS means the "
          "bundle is")
    print("  internally honest, not that the issuer's grader agrees. To "
          "re-earn the")
    print("  verdicts, run the bundle's replay block at the pinned "
          "issuer_commit:")
    try:  # best-effort echo of the replay recipe; never affects the verdict
        replay = _json_loads(
            (root / "vac.json").read_text(encoding="utf-8")).get("replay", {})
        cmds = replay.get("commands")
        for cmd in (cmds if isinstance(cmds, list) else []):
            print(f"    $ {_printable(cmd)}")
        if _nonempty_str(replay.get("expected")):
            print(f"    expected: {_printable(replay['expected'])}")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, AttributeError,
            TypeError, RecursionError, _TooDeep):
        print(_printable("    (replay block unreadable — see "
                         "failures above)"))
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] in ("-h", "--help"):
        print(USAGE)
        return 2
    target = pathlib.Path(args[0])
    if target.is_dir():
        return _report(target.name, target, verify_bundle(target))
    if target.is_file() and target.name.endswith((".tar.gz", ".tgz", ".tar")):
        with tempfile.TemporaryDirectory() as td:
            try:
                _extract_tar(target, pathlib.Path(td))
            except (ValueError, OSError, tarfile.TarError,
                    RecursionError) as e:
                print(_printable(f"FAIL unsafe-archive: {e}"))
                print(_printable("structural verification: FAIL — 1 named "
                                 f"reason(s) ({target.name})"))
                return 1
            root = _bundle_root(pathlib.Path(td))
            return _report(target.name, root, verify_bundle(root))
    print(f"{USAGE}\nnot a bundle directory or tar archive: {target}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
