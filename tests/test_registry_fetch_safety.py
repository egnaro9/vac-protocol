"""The registry's fetch paths treat registry.json as hostile input.

replay.yml runs `--fetch-bundle` on a CI runner and pages.yml runs
`--check-fetched`, both over a file anyone can propose in a PR. Each test
here was red on 33a2743: an artifact path escaped --dest, refused bytes were
left on disk, file:// and http:// URLs were opened, a mutable-ref URL was
fetched, an invalidated entry was replayed, an entry name carrying shell
syntax reached a CI command line, and a replay block checking out another
commit than issuer_commit went unrecorded.
"""
from __future__ import annotations

import copy
import io
import json
import pathlib
import subprocess
import sys

import pytest

import vac.registry as R
from vac.registry import RegistryError, check_fetched, fetch_bundle

ROOT = pathlib.Path(__file__).resolve().parents[1]
SHA = "a" * 40
GOOD_URL = f"https://raw.githubusercontent.com/egnaro9/x/{SHA}/vac/vac.json"


def _reg(tmp_path, artifacts, status="accepted", name="x/vac") -> pathlib.Path:
    doc = {"registry_version": "0.1", "protocol": "p",
           "entries": [{"name": name, "issuer": "egnaro9/x",
                        "issuer_repo": "https://github.com/egnaro9/x",
                        "issuer_commit": "abc1234", "pinned_commit": SHA,
                        "bundle_path": "vac", "status": status,
                        "artifacts": artifacts}],
           "pending": []}
    p = tmp_path / "registry.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def _sha(b: bytes) -> str:
    import hashlib
    return hashlib.sha256(b).hexdigest()


def _never(url):  # a fetch that must not be reached
    raise AssertionError(f"fetched {url}")


@pytest.mark.parametrize("bad", ["../../escaped.txt", "ABS",
                                 "a/../../escaped.txt", "C:/x", "a\\..\\..\\x"])
def test_fetch_bundle_refuses_an_artifact_path_outside_dest(tmp_path, bad):
    if bad == "ABS":
        bad = str(tmp_path / "abs-escape.txt")
    reg = _reg(tmp_path, [{"path": bad, "sha256": _sha(b"pwned"),
                           "url": GOOD_URL}])
    dest = tmp_path / "a" / "b" / "dest"
    out = fetch_bundle("x/vac", dest, reg, fetch=_never)
    assert out and all(x.startswith("unsafe-path:") for x in out), out
    assert not (tmp_path / "a" / "escaped.txt").exists()
    assert not (tmp_path / "escaped.txt").exists()
    assert not (tmp_path / "abs-escape.txt").exists()


def test_fetch_bundle_hashes_before_it_writes(tmp_path):
    reg = _reg(tmp_path, [{"path": "vac.json", "sha256": _sha(b"honest"),
                           "url": GOOD_URL}])
    dest = tmp_path / "dest"
    out = fetch_bundle("x/vac", dest, reg, fetch=lambda u: b"cooked")
    assert out and out[0].startswith("sha256-mismatch: vac.json"), out
    assert not (dest / "vac.json").exists()
    assert fetch_bundle("x/vac", dest, reg, fetch=lambda u: b"honest") == []
    assert (dest / "vac.json").read_bytes() == b"honest"


@pytest.mark.parametrize("url", [
    f"https://raw.githubusercontent.com/egnaro9/x/main/vac/vac.json",
    "http://example.invalid/main/x",
    "file:///etc/hostname"])
def test_fetch_bundle_applies_the_mutable_ref_screen(tmp_path, url):
    reg = _reg(tmp_path, [{"path": "vac.json", "sha256": "0" * 64,
                           "url": url}])
    out = fetch_bundle("x/vac", tmp_path / "d", reg, fetch=_never)
    assert out and all(x.startswith("mutable-ref:") for x in out), out


@pytest.mark.parametrize("url", ["file:///etc/hostname", "http://x/y",
                                 "ftp://x/y", "data:,pwned", ""])
def test_the_real_fetcher_opens_https_only(url):
    with pytest.raises(RegistryError, match="only https://"):
        R._fetch(url)


def test_the_real_fetcher_refuses_redirects():
    h = R._NoRedirect()

    class Req:
        full_url = GOOD_URL
    with pytest.raises(Exception, match="redirect to"):
        h.redirect_request(Req(), io.BytesIO(b""), 302, "Found", {},
                           "https://elsewhere.invalid/x")


def test_an_invalidated_entry_is_not_fetched_for_replay(tmp_path):
    reg = _reg(tmp_path, [{"path": "vac.json", "sha256": _sha(b"x"),
                           "url": GOOD_URL}], status="invalidated")
    out = fetch_bundle("x/vac", tmp_path / "d", reg, fetch=_never)
    assert out and "status 'invalidated'" in out[0], out
    assert out[0].startswith("no accepted entry named 'x/vac'")


@pytest.mark.parametrize("bad", ["../../escaped.txt", "ABS"])
def test_check_fetched_never_writes_outside_its_temp_dir(tmp_path, bad):
    if bad == "ABS":
        bad = str(tmp_path / "abs-escape2.txt")
    reg = _reg(tmp_path, [{"path": bad, "sha256": _sha(b"pwned"),
                           "url": GOOD_URL}])
    out = check_fetched(reg, fetch=lambda u: b"pwned")
    assert any(x.startswith("unsafe-path: x/vac") for x in out), out
    assert not (tmp_path / "abs-escape2.txt").exists()


# -- M5 / M6: entry names and the matrix --------------------------------------
@pytest.mark.parametrize("name", ["agent-certlab/x$(id>&2)", "a/b c", "a/b;c",
                                  "a/`id`", "a/b/c", "a", "../x", "a/.hidden",
                                  "a/" + "x" * 101, "a/b\n"])
def test_unsafe_names_are_refused(name):
    assert not R._safe_name(name)


@pytest.mark.parametrize("name", ["agent-certlab/claude-code-2026-08-14",
                                  "model-drift/vac", "reference-fleet/vac",
                                  "toy-issuer/toy-2026-08-14", "a_b/c.d"])
def test_real_names_are_safe(name):
    assert R._safe_name(name)


def test_every_committed_entry_name_is_safe():
    doc = json.loads((ROOT / "registry.json").read_text(encoding="utf-8"))
    assert doc["entries"]
    assert all(R._safe_name(e["name"]) for e in doc["entries"])


def test_entry_refuses_an_unsafe_bundle_directory_name(tmp_path):
    out, rej = R._entry("example/toy-issuer",
                        "https://github.com/example/toy-issuer",
                        "certifications/x$(id>&2)", ROOT / "fixtures/valid",
                        [], SHA, min_version="0.1")
    assert out is None and rej and rej[0].startswith("unsafe-name:"), rej


def test_fetch_bundle_refuses_an_unsafe_name(tmp_path):
    reg = _reg(tmp_path, [], name="x/vac")
    out = fetch_bundle("x/$(id)", tmp_path / "d", reg, fetch=_never)
    assert out and out[0].startswith("unsafe-name:"), out


def _emit(tmp_path, doc, monkeypatch, capsys) -> tuple[int, str, str]:
    p = tmp_path / "registry.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    monkeypatch.setattr(R, "REGISTRY", p)
    rc = R.main(["--emit-matrix"])
    c = capsys.readouterr()
    return rc, c.out, c.err


def test_emit_matrix_fails_when_nothing_is_replayable(tmp_path, monkeypatch,
                                                     capsys):
    doc = json.loads((ROOT / "registry.json").read_text(encoding="utf-8"))
    for e in doc["entries"]:
        e["status"] = "invalidated"
    rc, out, err = _emit(tmp_path, doc, monkeypatch, capsys)
    assert rc == 1 and out == "" and "no accepted entries" in err


def test_emit_matrix_refuses_an_unsafe_name(tmp_path, monkeypatch, capsys):
    doc = json.loads((ROOT / "registry.json").read_text(encoding="utf-8"))
    doc["entries"][0]["name"] = "agent-certlab/x$(id>&2)"
    rc, out, err = _emit(tmp_path, doc, monkeypatch, capsys)
    assert rc == 1 and out == "" and "unsafe entry name" in err


def test_the_entries_step_fails_when_emit_matrix_fails(tmp_path):
    """The workflow line itself, run the way Actions runs `shell: bash`."""
    wf = (ROOT / ".github/workflows/replay.yml").read_text(encoding="utf-8")
    assert 'matrix="$(python -m vac.registry --emit-matrix)"' in wf
    script = ('matrix="$(false)"\n'
              'echo "matrix=${matrix}" >> "$GITHUB_OUTPUT"\n')
    out = tmp_path / "out"
    rc = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail",
                         "-c", script], env={"GITHUB_OUTPUT": str(out),
                                             "PATH": "/usr/bin:/bin"}).returncode
    assert rc != 0 and not out.exists()


def test_replay_yml_never_interpolates_matrix_values_into_run_text():
    wf = (ROOT / ".github/workflows/replay.yml").read_text(encoding="utf-8")
    run_blocks, cur = [], None
    for line in wf.splitlines():
        s = line.strip()
        if s.startswith("run:") or s.startswith("- run:"):
            cur = [s]
            run_blocks.append(cur)
        elif cur is not None and (s.startswith("- ") or s.startswith("name:")
                                  or (s.endswith(":") and not s.startswith("#")
                                      and len(line) - len(line.lstrip()) <= 6)):
            cur = None
        elif cur is not None:
            cur.append(s)
    assert run_blocks
    text = "\n".join("\n".join(b) for b in run_blocks)
    assert "${{" not in text, text
    assert "VAC_ENTRY: ${{ matrix.entry.name }}" in wf
    assert '--fetch-bundle "$VAC_ENTRY"' in wf


def test_replay_yml_checkouts_do_not_persist_credentials():
    wf = (ROOT / ".github/workflows/replay.yml").read_text(encoding="utf-8")
    n = wf.count("uses: actions/checkout@")
    assert n >= 3
    assert wf.count("persist-credentials: false") == n


# -- M8: what a replay block checks out is recorded ---------------------------
def test_replay_checkouts_are_read_from_the_commands():
    cmds = ["git clone https://github.com/egnaro9/agent-certlab issuer",
            "git -C issuer checkout e7dd865",
            "git clone x md && git -C md checkout 3df0ccb && true"]
    assert R._replay_checkouts(cmds) == ["e7dd865", "3df0ccb"]
    assert R._replay_checkouts(None) == []


def test_the_committed_registry_records_the_two_certlab_replay_commits():
    doc = json.loads((ROOT / "registry.json").read_text(encoding="utf-8"))
    differs = {e["name"]: e["replay_checks_out"] for e in doc["entries"]
               if e["replay_checks_out"] != [e["issuer_commit"]]}
    assert differs == {
        "agent-certlab/claude-code-2026-08-14": ["e7dd865"],
        "agent-certlab/claude-code-cloud-2026-08-14": ["e7dd865"],
        "crashkit/vac": ["689b2ba", "3df0ccb"],
    }, differs


def test_the_semantic_gate_no_longer_claims_issuer_commit_only():
    assert "replay_checks_out" in R.GATES["semantic"]
    assert "at issuer_commit and" not in R.GATES["semantic"]
