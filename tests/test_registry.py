"""The registry generator must accept only what verifies, record everything
else PENDING with its exact reason (absent emitter, structural failure,
stolen issuer identity — named, never fabricated, never silently dropped),
hash COMMITTED bytes rather than the working tree, and regenerate
byte-identically — from local checkouts and from fetched artifacts alike."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import re
import subprocess
import pytest

from vac.verify import SUPPORTED_VERSIONS
from vac.registry import (GATES, RegistryError, _entry, _j,
                          _mutable_ref_failures,
                          build, check_fetched,
                          fetch_bundle, matrix)
from vac.verify import _sha256

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures"
BP = "certifications/toy-2026-08-14"
RAW_HOST = "https://raw.githubusercontent.com/example/toy-issuer"


def _raw(repo: pathlib.Path) -> str:
    """Artifact URLs are addressed at the commit whose bytes were hashed.

    These used to assert `/main/`, which locked in the defect they should have
    caught: a sha256 pin on a mutable ref stops matching the moment the issuer
    pushes. The test now derives the expected commit the same way the registry
    does, so it fails if the generator ever goes back to a branch name."""
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    return f"{RAW_HOST}/{head}/{BP}"


def _issuer(tmp_path, with_vac=True, mangle=None) -> pathlib.Path:
    repo = tmp_path / "toy-issuer"
    dest = repo / BP
    shutil.copytree(FIX / "valid", dest)
    if not with_vac:
        (dest / "vac.json").unlink()
    if mangle:
        mangle(dest)
    subprocess.run(["git", "init", "-q", str(repo)],
                   check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"],
                   check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t",
                    "-c", "user.email=t@example.com", "commit", "-q",
                    "-m", "x"], check=True, capture_output=True)
    return repo


def _cfg(repo, url="https://github.com/example/toy-issuer") -> dict:
    return {"repo": url, "checkout_env": "VAC_TEST_UNSET_ENV",
            "default_checkout": str(repo), "bundles": "certifications/*"}


@pytest.fixture
def admits_v01(monkeypatch):
    """Admit the 0.1 `fixtures/valid` corpus for tests that are NOT about
    admission.

    Production admits 0.2 only (registry.MIN_ADMITTED_VERSION), because the
    version lives in the issuer-controlled manifest and 0.1 merges its
    summary pools by bare field name. The shared test corpus is still a 0.1
    bundle, and re-emitting it at 0.2 means editing metrics.json and
    re-pinning its sha256, which is a deliberate separate change. Until then
    a test that asks for this fixture is saying "this is about hashing /
    issuer binding / fetch drift, not about which version is admitted", and
    the two tests that ARE about admission take the real default.
    """
    import vac.registry as R
    monkeypatch.setattr(R, "MIN_ADMITTED_VERSION", "0.1")


def test_valid_committed_bundle_is_accepted(tmp_path, admits_v01):
    repo = _issuer(tmp_path)
    doc = build([_cfg(repo)])
    assert [p["name"] for p in doc["pending"]] == []
    (e,) = doc["entries"]
    assert e["name"] == "toy-issuer/toy-2026-08-14"
    assert e["issuer"] == "example/toy-issuer"
    assert e["issuer_commit"] == "f1e2d3c"  # from vac.json, not from git
    # ...and separately, the commit the registry actually hashed. The manifest
    # states a claim; this records the fact the URLs and pins are anchored to.
    assert re.match(r"^[0-9a-f]{40}$", e["pinned_commit"]), e["pinned_commit"]
    assert e["bundle_path"] == BP
    assert e["status"] == "accepted" and e["challenges"] == []
    assert [a["path"] for a in e["artifacts"]] == [
        "evidence/RESULTS.md", "evidence/bundle.json",
        "evidence/eval_run.json", "evidence/evalmut_fixtures.json", "evidence/evalmut_run.json",
        "evidence/flips.json", "evidence/metrics.json",
        "evidence/models.json", "evidence/narrative.json",
        "evidence/operators.json", "evidence/raw_results.jsonl",
        "evidence/results.json", "evidence/standings.json",
        "evidence/suite-fingerprint.json", "vac.json"]
    raw = _raw(repo)
    for a in e["artifacts"]:
        assert a["sha256"] == _sha256(FIX / "valid" / a["path"])
        assert a["url"] == f"{raw}/{a['path']}"
        # the ref between repo and path must be an immutable commit sha
        assert re.match(rf"^{RAW_HOST}/[0-9a-f]{{40}}/", a["url"]), a["url"]
    # SPEC.md section 5: the replay gate is not skipped silently — every
    # entry says where each gate runs
    assert "replay.yml" in e["gates"]["semantic"]


def test_absent_vac_json_is_pending_not_fabricated(tmp_path):
    doc = build([_cfg(_issuer(tmp_path, with_vac=False))])
    assert doc["entries"] == []
    (p,) = doc["pending"]
    assert p["name"] == "toy-issuer/toy-2026-08-14"
    assert "vac.json is not in the committed tree" in p["reason"]
    assert "sha256" not in json.dumps(p)  # nothing invented for a pending row


def test_absent_bundle_dir_is_pending_not_dropped(tmp_path):
    """A configured single-directory bundle path with nothing committed
    under it is a named hole in the registry, not a silent absence — the
    evalmut case until its emitter lands."""
    repo = _issuer(tmp_path)  # has certifications/... but no vac/
    cfg = {"repo": "https://github.com/example/toy-issuer",
           "checkout_env": "VAC_TEST_UNSET_ENV",
           "default_checkout": str(repo), "bundles": "vac"}
    doc = build([cfg])
    assert doc["entries"] == []
    (p,) = doc["pending"]
    assert p["name"] == "toy-issuer/vac"
    assert p["bundle_path"] == "vac"
    assert "no committed files at vac" in p["reason"]
    assert "sha256" not in json.dumps(p)  # nothing invented for a pending row


def test_registry_hashes_committed_bytes_not_the_working_tree(tmp_path, admits_v01):
    repo = _issuer(tmp_path)
    (repo / BP / "evidence/bundle.json").write_text("{\"cooked\": true}\n")
    (e,) = build([_cfg(repo)])["entries"]
    art = next(a for a in e["artifacts"]
               if a["path"] == "evidence/bundle.json")
    assert art["sha256"] == _sha256(FIX / "valid/evidence/bundle.json")


def test_structural_failure_is_pending_with_named_reasons(tmp_path):
    def mangle(dest):
        man = json.loads((dest / "vac.json").read_text())
        man["evidence"][0]["sha256"] = "0" * 64
        (dest / "vac.json").write_text(_j(man))
    doc = build([_cfg(_issuer(tmp_path, mangle=mangle))])
    assert doc["entries"] == []
    (p,) = doc["pending"]
    assert "refused at generation" in p["reason"]
    assert "sha256-mismatch" in p["reason"]


def test_foreign_issuer_identity_is_refused(tmp_path):
    doc = build([_cfg(_issuer(tmp_path),
                      url="https://github.com/somebody/else")])
    assert doc["entries"] == []
    assert "issuer-mismatch" in doc["pending"][0]["reason"]


def test_host_prefixed_issuer_binds_to_the_same_identity(tmp_path, admits_v01):
    def mangle(dest):
        man = json.loads((dest / "vac.json").read_text())
        man["protocol"]["issuer"] = "github.com/example/toy-issuer"
        # editing the manifest is safe: vac.json is never its own evidence
        (dest / "vac.json").write_text(_j(man))
    doc = build([_cfg(_issuer(tmp_path, mangle=mangle))])
    assert len(doc["entries"]) == 1 and doc["pending"] == []
    assert doc["entries"][0]["issuer"] == "example/toy-issuer"


def test_registry_regenerates_byte_identically(tmp_path):
    cfg = _cfg(_issuer(tmp_path))
    assert _j(build([cfg])) == _j(build([cfg]))


def _served_by(repo: pathlib.Path):
    raw = _raw(repo)

    def fetch(url: str) -> bytes:
        assert url.startswith(raw + "/"), url
        rel = url[len(raw) + 1:]
        blob = subprocess.run(
            ["git", "-C", str(repo), "cat-file", "blob", f"HEAD:{BP}/{rel}"],
            capture_output=True)
        if blob.returncode != 0:
            raise RegistryError(f"fetch-failed: {url}: HTTP 404 — is the "
                                "emitter commit pushed to main?")
        return blob.stdout
    return fetch


def test_check_fetched_round_trips(tmp_path):
    repo = _issuer(tmp_path)
    reg = tmp_path / "registry.json"
    reg.write_text(_j(build([_cfg(repo)])))
    assert check_fetched(reg, fetch=_served_by(repo)) == []


def test_check_fetched_names_drifted_bytes(tmp_path, admits_v01):
    repo = _issuer(tmp_path)
    reg = tmp_path / "registry.json"
    reg.write_text(_j(build([_cfg(repo)])))
    served = _served_by(repo)

    def drifted(url):
        data = served(url)
        return data + b" " if url.endswith("evidence/bundle.json") else data
    failures = check_fetched(reg, fetch=drifted)
    assert any(f.startswith("sha256-drift: toy-issuer/toy-2026-08-14/"
                            "evidence/bundle.json") for f in failures)


def test_check_fetched_names_the_unfetchable_artifact(tmp_path, admits_v01):
    repo = _issuer(tmp_path)
    reg = tmp_path / "registry.json"
    reg.write_text(_j(build([_cfg(repo)])))

    def gone(url):
        raise RegistryError(f"fetch-failed: {url}: HTTP 404 — is the "
                            "emitter commit pushed to main?")
    failures = check_fetched(reg, fetch=gone)
    assert failures and all("HTTP 404" in f for f in failures)


def test_check_fetched_flags_a_hand_edited_registry(tmp_path, admits_v01):
    """The committed registry must be exactly what the artifacts regenerate —
    a hand-sweetened capability line is registry-drift, not an edit."""
    repo = _issuer(tmp_path)
    doc = build([_cfg(repo)])
    doc["entries"][0]["capability"] = "does everything, trust me"
    reg = tmp_path / "registry.json"
    reg.write_text(_j(doc))
    failures = check_fetched(reg, fetch=_served_by(repo))
    assert failures and failures[0].startswith("registry-drift:")


def test_fetch_bundle_refuses_drift_and_unknown_names(tmp_path, admits_v01):
    repo = _issuer(tmp_path)
    reg = tmp_path / "registry.json"
    reg.write_text(_j(build([_cfg(repo)])))
    dest = tmp_path / "dl"
    assert fetch_bundle("toy-issuer/toy-2026-08-14", dest, reg,
                        fetch=_served_by(repo)) == []
    assert (dest / "vac.json").is_file()
    served = _served_by(repo)
    failures = fetch_bundle("toy-issuer/toy-2026-08-14", tmp_path / "dl2",
                            reg, fetch=lambda u: served(u) + b" ")
    assert failures and all(f.startswith("sha256-mismatch:")
                            for f in failures)
    assert fetch_bundle("no/such", tmp_path / "dl3", reg,
                        fetch=served)[0].startswith("no accepted entry")


def test_matrix_carries_exactly_what_replay_needs(tmp_path, admits_v01):
    doc = build([_cfg(_issuer(tmp_path))])
    (m,) = matrix(doc)
    assert m == {"name": "toy-issuer/toy-2026-08-14",
                 "issuer": "example/toy-issuer",
                 "issuer_repo": "https://github.com/example/toy-issuer",
                 "issuer_commit": "f1e2d3c",
                 "bundle_path": BP}


def test_committed_registry_is_wellformed():
    doc = json.loads((ROOT / "registry.json").read_text())
    assert doc["registry_version"] == "0.1"
    names = [e["name"] for e in doc["entries"]] + \
            [p["name"] for p in doc["pending"]]
    assert len(names) == len(set(names))
    for e in doc["entries"]:
        assert e["status"] in ("accepted", "confirmed", "narrowed",
                               "superseded", "invalidated")
        assert e["issuer_commit"] and e["artifacts"]
        for a in e["artifacts"]:
            assert len(a["sha256"]) == 64
            assert a["url"].startswith("https://raw.githubusercontent.com/")
    for p in doc["pending"]:
        assert p["reason"]


def test_a_sha256_pin_on_a_mutable_ref_is_refused():
    """The defect this registry shipped with, now a failing condition.

    Every artifact was addressed at `main` while carrying a sha256 pin. That
    is a promise that expires on the issuer's next push, and on 2026-08-21 it
    had: two entries served bytes that no longer matched their own pins, and
    the daily verification had been failing for four days. A pin and a mutable
    ref cannot both be authoritative.
    """
    doc = {"entries": [{
        "name": "toy/entry",
        "artifacts": [
            {"path": "vac.json", "sha256": "0" * 64,
             "url": f"{RAW_HOST}/main/{BP}/vac.json"},
            {"path": "ok.json", "sha256": "0" * 64,
             "url": f"{RAW_HOST}/{'a' * 40}/{BP}/ok.json"},
        ]}]}
    failures = _mutable_ref_failures(doc)
    assert len(failures) == 1, failures
    assert "mutable-ref" in failures[0]
    assert "vac.json" in failures[0]
    assert "'main'" in failures[0]


def test_the_mutable_ref_guard_passes_a_fully_pinned_registry():
    doc = {"entries": [{
        "name": "toy/entry",
        "artifacts": [{"path": "vac.json", "sha256": "0" * 64,
                       "url": f"{RAW_HOST}/{'b' * 40}/{BP}/vac.json"}]}]}
    assert _mutable_ref_failures(doc) == []


def test_gates_declares_that_rule_3_is_not_machine_checked():
    """SPEC 5 rule 3, issue #6.

    Six of the seven registry rules have a mechanical path; rule 3 has
    none, and README claimed five grounds for rejection without saying
    which were checked by a machine. registry.py already declares its
    delegated SEMANTIC gate in so many words, and the accurate statement
    about grading deserved the same voice rather than silence."""
    assert "grading" in GATES, \
        "a gate that rests on human review must SAY so; silence reads as enforcement"
    g = GATES["grading"].lower()
    assert "not machine-checked" in g
    assert "human" in g and "replay" in g


def test_no_check_reads_protocol_grading_beyond_non_emptiness():
    """The claim GATES makes about this repository, asserted against the
    repository. If a future check starts reading protocol.grading, this
    fails and the GATES wording has to be revisited rather than quietly
    becoming false."""
    src = (ROOT / "vac" / "verify.py").read_text()
    uses = [l.strip() for l in src.splitlines() if '"grading"' in l]
    assert uses == ['for k in ("issuer", "issuer_commit", "task", "grading", '
                    '"control_policy"):'], uses


def _valid_copy(tmp_path, version=None):
    b = tmp_path / "b"
    shutil.copytree(ROOT / "fixtures" / "valid", b)
    if version is not None:
        man_path = b / "vac.json"
        man = json.loads(man_path.read_text())
        if version == "__absent__":
            del man["vac_version"]
        else:
            man["vac_version"] = version
        man_path.write_text(json.dumps(man, indent=1) + "\n")
    return b


def test_every_entry_publishes_the_version_its_own_manifest_declares():
    """0.1 and 0.2 differ in what they GUARANTEE about a summary, so a
    registry may not leave a reader to infer which applies to an entry.

    This asserted a MIX of {0.1, 0.2} until 2026-08-28, to catch a registry
    that had quietly become single-version while the field stopped carrying
    information. Every issuer has since migrated deliberately, so the mix is
    gone and that assertion would now fail for the right reason at the wrong
    moment. The durable property is not the mix: it is that the published
    version is the ISSUER'S OWN, never a registry-side default.

    So it is checked against each bundle's manifest where the issuer is
    checked out locally, which is what a registry-side default would break.

    LAYERING, so the mutation result is not misread: this test reads the
    COMMITTED registry.json, so injecting a default into _entry does not kill
    it until the registry is regenerated. That code path is covered by
    test_the_version_is_read_from_the_bundle_and_cannot_fall_back, which does
    die on that mutant. One guards the artifact, the other the generator, and
    a stale artifact and a broken generator are different failures."""
    from vac.registry import ISSUERS
    doc = json.loads((ROOT / "registry.json").read_text())
    versions = {e["name"]: e["vac_version"] for e in doc["entries"]}
    assert versions, "no accepted entries at all"
    assert all(v in SUPPORTED_VERSIONS for v in versions.values()), versions

    checked = 0
    for src in ISSUERS:
        # resolve the checkout the way registry.py does, so this test and the
        # generator disagree about nothing, and the same override works here
        co = pathlib.Path(os.environ.get(src["checkout_env"])
                          or (ROOT / src["default_checkout"])).resolve()
        for e in doc["entries"]:
            if e["issuer_repo"] != src["repo"]:
                continue
            man = co / e["bundle_path"] / "vac.json"
            if not man.is_file():
                continue          # issuer not checked out here
            declared = json.loads(man.read_text())["vac_version"]
            assert e["vac_version"] == declared, (e["name"], declared)
            checked += 1
    if not checked:
        # CI clones only this repo, so the issuer trees this compares against
        # are absent there. Skipping is the honest report: the property goes
        # unverified HERE. It is not unverified everywhere -- check_fetched
        # regenerates registry.json from artifacts fetched at their pinned
        # commits and requires byte-identity, which covers the same claim by
        # a different route and does run on CI.
        pytest.skip("no issuer checked out locally; --check-fetched covers "
                    "this claim on CI")


def test_the_registry_admits_02_only_and_names_why(tmp_path):
    """A 0.1 bundle VERIFIES and is still not ADMITTED.

    This is the hole that recording the version did not close. verify.py
    keeps supporting 0.1 indefinitely and on purpose, so old bundles never
    stop verifying. But 0.1 merges recomputation pools by bare field name, so
    a member-level 1.0 satisfies a suite-level rate (SPEC 2.5.1), and
    vac_version is written by the ISSUER. An issuer able to publish at 0.1
    would therefore opt out of the scope binding by relabelling their own
    manifest, and the registry would have recorded the downgrade rather than
    refused it.

    No fixture override here: this asserts the production default.
    """
    b = _valid_copy(tmp_path)          # fixtures/valid, still 0.1
    man = json.loads((b / "vac.json").read_text())
    assert man["vac_version"] == "0.1", "fixture moved; rewrite this test"
    issuer = "/".join(man["protocol"]["issuer"].rstrip("/").split("/")[-2:])
    entry, reasons = _entry(issuer, f"https://github.com/{issuer}", "vac", b,
                            sorted(p.relative_to(b).as_posix()
                                   for p in b.rglob("*") if p.is_file()),
                            "c" * 40)
    assert entry is None, "a 0.1 bundle was admitted"
    assert any(r.startswith("version-not-admitted:") for r in reasons), reasons
    # the reason has to say what to do, not just that it said no
    assert any("0.2" in r for r in reasons), reasons


def test_a_refused_version_becomes_a_pending_record_not_a_silent_drop(
        tmp_path):
    """Non-acceptance is RECORDED. The registry regenerates mechanically, so
    a bundle it will not admit must appear with its reason rather than
    vanishing and leaving the issuer to guess."""
    doc = build([_cfg(_issuer(tmp_path))])
    assert doc["entries"] == [], "a 0.1 bundle reached the accepted list"
    (pend,) = doc["pending"]
    assert "version-not-admitted" in pend["reason"], pend["reason"]


@pytest.mark.parametrize("bad", ["0.3", "", "__absent__"])
def test_a_bundle_whose_version_is_absent_or_unsupported_yields_no_entry(
        tmp_path, bad):
    """Rejected, never defaulted. The verifier refuses the bundle before an
    entry is built, so there is no path on which the registry invents 0.1."""
    entry, reasons = _entry("egnaro9/toy", "https://github.com/egnaro9/toy",
                            "vac", _valid_copy(tmp_path, bad), ["vac.json"],
                            "c" * 40)
    assert entry is None
    assert any("vac_version" in r for r in reasons), reasons


def test_the_version_is_read_from_the_bundle_and_cannot_fall_back(
        tmp_path, monkeypatch):
    """The guard above is the verifier's, so this pins the entry builder's own
    behaviour if that guard ever moves: with verification stubbed out, an
    absent version must RAISE, not publish an entry claiming 0.1."""
    import vac.registry as R
    monkeypatch.setattr(R, "verify_bundle", lambda _d: [])
    b = _valid_copy(tmp_path, "__absent__")
    # the issuer must MATCH, or _entry returns on the issuer check and never
    # reaches the line this test is about
    issuer = "/".join(json.loads((b / "vac.json").read_text())
                      ["protocol"]["issuer"].rstrip("/").split("/")[-2:])
    with pytest.raises(KeyError):
        R._entry(issuer, f"https://github.com/{issuer}", "vac", b,
                 ["vac.json"], "c" * 40)

def test_named_invalidated_entries_stay_invalidated_and_leave_the_replay_matrix():
    """model-drift/vac stays dead across regeneration, and weekly replay skips it."""
    from vac.registry import INVALIDATED_NAMES, _apply_status, matrix
    assert "model-drift/vac" in INVALIDATED_NAMES
    entry = {
        "name": "model-drift/vac",
        "status": "accepted",
        "issuer": "egnaro9/model-drift",
        "issuer_repo": "https://github.com/egnaro9/model-drift",
        "issuer_commit": "d6286ed",
        "bundle_path": "vac",
    }
    out = _apply_status(entry)
    assert out["status"] == "invalidated"
    assert entry["status"] == "accepted"  # the helper copies, it does not mutate
    other = {
        "name": "crashkit/vac",
        "status": "accepted",
        "issuer": "egnaro9/crashkit",
        "issuer_repo": "https://github.com/egnaro9/crashkit",
        "issuer_commit": "abc",
        "bundle_path": "vac",
    }
    confirmed = dict(other, name="evalmut/vac", status="confirmed")
    dead = dict(other, name="reference-fleet/vac", status="superseded")
    doc = {"entries": [out, other, confirmed, dead], "pending": []}
    names = [m["name"] for m in matrix(doc)]
    assert names == ["crashkit/vac", "evalmut/vac"]
    committed = json.loads((ROOT / "registry.json").read_text())
    live = next(e for e in committed["entries"] if e["name"] == "model-drift/vac")
    assert live["status"] == "invalidated"

