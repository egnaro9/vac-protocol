"""Every declared ref must BIND something, not merely be referenced.

The closure rule (`evidence-unchecked`) proves a check *references* an
artifact. It does not prove the check reads anything in it. A profile could
declare a ref, open the file, ignore its contents, and satisfy closure while
binding nothing — "artifact-read coverage" without "field-binding coverage".
Today that gap is closed only by author discipline, which is exactly the kind
of unenforced convention this repo exists to distrust.

This is the mechanical version: for every ref of every check in the valid
fixture, corrupt the referenced artifact (re-pinning its sha256 HONESTLY, so
the hash check cannot be what catches it) and require the verifier to refuse.
A ref whose artifact can be corrupted without complaint is unbound at that
field, and this test fails unless the gap is recorded in KNOWN_UNBOUND with a
reason.

What it found on first run, and the honest reading: 4 of 12 refs went clean.
Three were the `schema` version field and one non-load-bearing digit in a raw
stream — unbound FIELDS inside otherwise-bound artifacts, not decorative refs.
That is a weaker result than the raw 4/12 suggests, and it is the one worth
reporting.

Credit where due: this gap was pointed out in an external review, not found
here.
"""
from __future__ import annotations

import json
import pathlib
import shutil

import pytest

from vac.verify import _CHECK_OPT_REFS, _CHECK_REFS, _sha256, verify_bundle

FIX = pathlib.Path(__file__).resolve().parents[1] / "fixtures"
MANIFEST = json.loads((FIX / "valid/vac.json").read_text(encoding="utf-8"))


def _refs() -> list[tuple[int, str, str, str]]:
    """(check index, profile, ref key, artifact path) for every declared ref."""
    out = []
    for i, c in enumerate(MANIFEST["results"]["checks"]):
        prof = c.get("profile")
        keys = list(_CHECK_REFS.get(prof, ()))
        keys += [k for k in _CHECK_OPT_REFS.get(prof, ()) if k in c]
        for k in keys:
            if isinstance(c.get(k), str):
                out.append((i, prof, k, c[k]))
    return out


REFS = _refs()

# Fields a corrupting probe can change without the verifier noticing. Found by
# this test after an external reviewer pointed out that evidence closure proves
# a check READS an artifact, never that it BINDS anything in it. Each entry is
# a real gap, recorded rather than hidden; the probe mutates the first numeric
# leaf, so the named field is what it happened to reach first. This probe sees
# one field per artifact and skips an artifact with no number in it. The
# every-leaf sweep at the end of this file, with its ledger
# KNOWN_UNBOUND_LEAVES, is the complete record.
KNOWN_UNBOUND = {
    "certlab-bundle-v1:artifact":
        "`schema` (format version) is not recomputed. An issuer could declare "
        "a schema version it did not emit. Low severity, real.",
    "fleet-board-v1:aggregate":
        "`schema` again, same shape as certlab's.",
    "fleet-board-v1:raw":
        "the first digit in the raw JSONL stream is not load-bearing for the "
        "recomputation; the paired-outcome fields it does bind are pinned by "
        "test_refusals_last_five.py.",
    "modeldrift-board-v1:narrative":
        "`models` (a count inside the narrative) is not recomputed, though "
        "claims_fired is. The narrative is partly bound, not decorative.",
}


def _corrupt(p: pathlib.Path) -> bool:
    """Change one meaningful value in place. True if something changed."""
    raw = p.read_bytes()
    try:
        d = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        # line-delimited or plain text: bump the first digit we find
        s = raw.decode("utf-8", "replace")
        for ch in s:
            if ch.isdigit():
                p.write_text(s.replace(ch, str((int(ch) + 5) % 10), 1),
                             encoding="utf-8")
                return True
        return False

    changed = False

    def walk(node):
        nonlocal changed
        if changed:
            return node
        if isinstance(node, dict):
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        if isinstance(node, bool):
            return node
        if isinstance(node, (int, float)):
            changed = True
            return node + 7
        return node

    d2 = walk(d)
    if changed:
        p.write_text(json.dumps(d2, indent=1) + "\n", encoding="utf-8")
    return changed


@pytest.mark.parametrize(
    "profile,ref,art",
    [(p, k, a) for _, p, k, a in REFS],
    ids=[f"{p}:{k}" for _, p, k, _ in REFS])
def test_corrupting_a_referenced_artifact_is_refused(tmp_path, profile, ref,
                                                     art):
    b = tmp_path / "b"
    shutil.copytree(FIX / "valid", b)
    target = b / art
    if not _corrupt(target):
        pytest.skip(f"no corruptible value in {art}")

    # honest re-pin: the hash must NOT be what catches this, or the test proves
    # only that sha256 works — which we already know
    man_p = b / "vac.json"
    man = json.loads(man_p.read_text(encoding="utf-8"))
    for e in man["evidence"]:
        if e["path"] == art:
            e["sha256"] = _sha256(target)
    man_p.write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8")

    out = verify_bundle(b)
    if not out:
        key = f"{profile}:{ref}"
        assert key in KNOWN_UNBOUND, (
            f"{key} -> {art}: the artifact was corrupted and honestly "
            "re-pinned, and the verifier returned CLEAN. Either bind the "
            f"field or add {key!r} to KNOWN_UNBOUND with a reason.")
        pytest.xfail(f"{key}: {KNOWN_UNBOUND[key]}")
    assert not any(x.startswith("sha256-mismatch") for x in out), out


def test_the_ref_inventory_is_not_empty():
    """Liveness for the parametrisation itself. If _refs() ever returns [],
    every test above vanishes silently and this file reports all-green while
    checking nothing."""
    assert len(REFS) >= 8, REFS


# --------------------------------------------------------------------------
# The sweep above mutates only the FIRST numeric leaf of each artifact, so it
# says nothing about any other field, and it skips an artifact with no
# number at all. The sweep below mutates EVERY leaf of every JSON and JSON
# Lines artifact in fixtures/valid, one at a time (number +7, string +"x",
# boolean flipped, null to 0), re-pins the artifact honestly, and records
# every mutation the verifier returns CLEAN for. That set must equal the
# ledger below, exactly: a new unbound field fails the test, and so does a
# ledger line that no longer describes a gap. `[*]` stands for any index;
# `[n]` names the one element that is unbound when the others are bound.
#
# Measured at this revision: 533 leaves mutated, 138 returned clean. Most
# are prose or identifiers that no profile in SPEC section 3 defines a
# recomputation for. Several are numbers or flags a reader could take for
# bound, and they are named here so nobody has to find them again.
KNOWN_UNBOUND_LEAVES: dict[str, dict[str, str]] = {
    "evidence/bundle.json": {
        "agent_id": "not bound to subject.id; SPEC 3.1 binds verdicts, not "
                    "the agent label",
        "agent_kind": "descriptive",
        "grading": "descriptive; protocol.grading is the declared field",
        "model": "descriptive; subject.version carries the pin",
        "schema": "format version, not recomputed",
        "verdicts.[*].agent_note": "prose",
        "verdicts.[*].changed_files.[*]": "not cross-checked against the diff",
        "verdicts.[*].defect_class": "descriptive label",
        "verdicts.[*].diffs.toy.py": "the diff text is replay's to judge "
                                     "(certlab.regrade), not structure's",
        "verdicts.[*].failure_mode": "descriptive",
        "verdicts.[*].task_id": "task ids are not bound to a task-set hash "
                                "structurally; regrade binds them",
    },
    "evidence/eval_run.json": {
        "cases.[*].answer": "prose",
        "cases.[*].detail": "prose",
        "cases.[*].grader": "descriptive",
        "cases.[*].kind": "per-kind breakdown is not recomputed per case",
        "cases.[*].note": "prose",
        "cases.[3].passed": "case 3 is truncated, and the metrics exclude "
                            "truncated cases, so its passed flag is unbound",
        "cases.[3].severity": "case 3 is truncated, so its severity weight "
                              "never enters the vulnerability score; an "
                              "unknown severity string is accepted there",
        "cases.[*].q": "prose",
        "cases.[*].scores.citation": "per-case scores are not recomputed and "
                                     "not range-checked; a value outside "
                                     "[0, 1] is accepted",
        "cases.[*].scores.faithfulness": "same as scores.citation",
        "cases.[*].scores.precision@k": "same as scores.citation",
        "cases.[*].scores.recall@k": "same as scores.citation",
        "label": "descriptive",
        "run": "descriptive run label",
        "source": "descriptive",
    },
    "evidence/evalmut_fixtures.json": {
        "cases.[*].fixture": "fixture names are not cross-checked",
        "cases.[*].sha256": "the fixture hashes are carried, not recomputed: "
                            "the fixture files are not in the bundle",
        "corpus_sha256": "same: carried, not recomputed",
    },
    "evidence/evalmut_run.json": {
        "results.[*].defect_shape": "descriptive",
        "results.[*].detail": "prose",
        "results.[*].grader_error": "descriptive error text",
        "results.[*].grader_id": "descriptive",
        "results.[*].mutant_preview": "prose",
        "results.[*].real_origin": "descriptive",
    },
    "evidence/narrative.json": {
        "clean": "a count inside the narrative that is not recomputed",
        "models": "a count inside the narrative that is not recomputed",
        "sentences.[*]": "prose; claims_fired is the bound part",
    },
    "evidence/operators.json": {
        "[*].defect_shape": "descriptive",
        "[*].field": "descriptive",
        "[*].real_origin": "descriptive",
    },
    "evidence/raw_results.jsonl": {
        "[*].i": "a row index, not part of the paired-outcome recomputation",
        "[7].defective_failed": "row 7's pair is decided by its other "
                                "fields; this one flag is not load-bearing",
    },
    "evidence/results.json": {
        "protocol": "descriptive",
        "rows.[*].engine": "descriptive engine label",
        "schema": "format version, not recomputed",
    },
}


def _leaves(node, path=()):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _leaves(v, path + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _leaves(v, path + (i,))
    else:
        yield path, node


def _mutated(v):
    if isinstance(v, bool):
        return not v
    if v is None:
        return 0
    if isinstance(v, (int, float)):
        return v + 7
    return str(v) + "x"


def _set(root, path, val):
    for k in path[:-1]:
        root = root[k]
    root[path[-1]] = val


def _name(path) -> str:
    return ".".join(f"[{k}]" if isinstance(k, int) else str(k) for k in path)


def _matches(pattern: str, name: str) -> bool:
    import re
    rx = re.escape(pattern).replace(re.escape("[*]"), r"\[\d+\]")
    return re.fullmatch(rx, name) is not None


def _clean_leaves(tmp_path) -> tuple[int, dict[str, set[str]]]:
    import copy
    b = tmp_path / "b"
    shutil.copytree(FIX / "valid", b)
    man_text = (FIX / "valid/vac.json").read_text(encoding="utf-8")
    arts = [e["path"] for e in MANIFEST["evidence"]
            if e["path"].endswith((".json", ".jsonl"))]
    total, clean = 0, {}
    for art in arts:
        raw = (b / art).read_text(encoding="utf-8")
        jl = art.endswith(".jsonl")
        root = ([json.loads(x) for x in raw.splitlines() if x.strip()]
                if jl else json.loads(raw))
        for path, v in list(_leaves(root)):
            total += 1
            r2 = copy.deepcopy(root)
            _set(r2, path, _mutated(v))
            (b / art).write_text(
                "".join(json.dumps(x) + "\n" for x in r2) if jl
                else json.dumps(r2, indent=1) + "\n", encoding="utf-8")
            man = json.loads(man_text)
            for e in man["evidence"]:
                if e["path"] == art:
                    e["sha256"] = _sha256(b / art)
            (b / "vac.json").write_text(json.dumps(man, indent=1) + "\n",
                                        encoding="utf-8")
            if not verify_bundle(b):
                clean.setdefault(art, set()).add(_name(path))
        (b / art).write_text(raw, encoding="utf-8")
        (b / "vac.json").write_text(man_text, encoding="utf-8")
    return total, clean


def test_every_leaf_of_every_artifact_is_bound_or_in_the_ledger(tmp_path):
    total, clean = _clean_leaves(tmp_path)
    assert total >= 400, total  # liveness: the sweep reached the artifacts
    unlisted = sorted(f"{a}: {n}" for a, names in clean.items() for n in names
                      if not any(_matches(p, n)
                                 for p in KNOWN_UNBOUND_LEAVES.get(a, {})))
    assert unlisted == [], (
        "corrupted, honestly re-pinned, and verified CLEAN, but not in "
        f"KNOWN_UNBOUND_LEAVES: {unlisted}")
    stale = sorted(f"{a}: {p}" for a, pats in KNOWN_UNBOUND_LEAVES.items()
                   for p in pats
                   if not any(_matches(p, n) for n in clean.get(a, ())))
    assert stale == [], f"ledger lines that no longer describe a gap: {stale}"


def test_the_leaf_sweep_can_fail():
    """The matcher is what turns a clean leaf into a ledger hit, so prove it
    refuses: an unlisted name matches nothing, and [*] is not a wildcard for
    names."""
    assert _matches("cases.[*].q", "cases.[12].q")
    assert not _matches("cases.[*].q", "cases.q")
    assert not _matches("cases.[3].passed", "cases.[4].passed")
    assert not any(_matches(p, "metrics.vulnerability_score")
                   for p in KNOWN_UNBOUND_LEAVES["evidence/eval_run.json"])
