"""CI and Pages gates that must be able to fail.

On 33a2743 the CI and Pages liveness loops passed with zero fixtures (the
unmatched glob "fixtures/tamper-*" fails to verify and so counted as
refused) and never visited the attack-* forgeries; fixture regeneration
ignored new untracked files; dco accepted a sign-off by substring.
"""
from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIVE = ROOT / "tools" / "fixture_liveness.sh"
WF = ROOT / ".github" / "workflows"


def _liveness(cwd, minimum="25") -> subprocess.CompletedProcess:
    py = pathlib.Path(sys.executable).parent
    env = {"PATH": f"{py}:/usr/bin:/bin",
           "PYTHONPATH": str(ROOT), "HOME": str(cwd)}
    return subprocess.run(["sh", str(LIVE), minimum], cwd=cwd, env=env,
                          capture_output=True, text=True)


pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs sh")


@pytest.fixture
def tree(tmp_path):
    t = tmp_path / "repo"
    (t / "fixtures").mkdir(parents=True)
    shutil.copytree(ROOT / "fixtures" / "valid", t / "fixtures" / "valid")
    return t


def test_liveness_passes_on_the_committed_fixtures():
    r = _liveness(ROOT)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "all 25 tamper/attack fixtures refused" in r.stdout


def test_liveness_fails_with_no_tamper_or_attack_fixtures(tree):
    r = _liveness(tree)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "not a fixture directory" in r.stdout


def test_liveness_fails_below_the_minimum_count(tree):
    for name in ("tamper-wrong-sha256", "attack-fleet-stamp-deleted"):
        shutil.copytree(ROOT / "fixtures" / name, tree / "fixtures" / name)
    r = _liveness(tree)
    assert r.returncode == 1 and "only 2 tamper/attack" in r.stdout, r.stdout
    assert _liveness(tree, "2").returncode == 0


def test_liveness_needs_both_families_present(tree):
    shutil.copytree(ROOT / "fixtures" / "tamper-wrong-sha256",
                    tree / "fixtures" / "tamper-wrong-sha256")
    r = _liveness(tree, "1")
    assert r.returncode == 1, r.stdout
    assert "fixtures/attack-* is not a fixture directory" in r.stdout


def test_liveness_fails_when_an_attack_fixture_verifies_clean(tree):
    shutil.copytree(ROOT / "fixtures" / "tamper-wrong-sha256",
                    tree / "fixtures" / "tamper-wrong-sha256")
    shutil.copytree(ROOT / "fixtures" / "valid",
                    tree / "fixtures" / "attack-now-clean")
    r = _liveness(tree, "1")
    assert r.returncode == 1, r.stdout
    assert "attack-now-clean verified clean" in r.stdout


def test_ci_and_pages_both_run_the_guarded_liveness():
    for wf in ("ci.yml", "pages.yml"):
        text = (WF / wf).read_text(encoding="utf-8")
        assert "sh tools/fixture_liveness.sh 25" in text, wf
        assert "for d in fixtures/tamper-*; do" not in text, wf


def test_fixture_regeneration_also_refuses_untracked_files():
    text = (WF / "ci.yml").read_text(encoding="utf-8")
    assert "git status --porcelain --untracked-files=all fixtures/" in text


def test_pages_deploy_needs_verify():
    text = (WF / "pages.yml").read_text(encoding="utf-8")
    assert "  deploy:\n    needs: verify\n" in text


def _dco_check(tmp_path, author: str, body: str) -> int:
    text = (WF / "dco.yml").read_text(encoding="utf-8")
    line = next(l.strip() for l in text.splitlines()
                if "grep -q" in l and "Signed-off-by" in l)
    assert "grep -qxF" in line
    script = ('if ! printf "%s\\n" "$BODY" | '
              'grep -qxF "Signed-off-by: ${AUTHOR}"; then exit 1; fi\n')
    return subprocess.run(["bash", "-c", script],
                          env={"AUTHOR": author, "BODY": body,
                               "PATH": "/usr/bin:/bin"}).returncode


@pytest.mark.parametrize("body", [
    "x\n\nNot-Signed-off-by: A <a@x>",
    "x\n\n> Signed-off-by: A <a@x>",
    "x\n\nSigned-off-by: A <a@x>.evil",
])
def test_dco_refuses_a_substring_sign_off(tmp_path, body):
    assert _dco_check(tmp_path, "A <a@x>", body) == 1


def test_dco_accepts_a_real_sign_off(tmp_path):
    assert _dco_check(tmp_path, "A <a@x>", "x\n\nSigned-off-by: A <a@x>") == 0


def test_ci_tests_every_supported_python_floor():
    text = (WF / "ci.yml").read_text(encoding="utf-8")
    assert '"3.10"' in text   # requires-python >= 3.10


def test_make_fixtures_runs_from_a_plain_checkout(tmp_path):
    """No install, no PYTHONPATH, no site-packages: the generator finds the
    vac package beside it."""
    r = subprocess.run([sys.executable, "-I", "-S",
                        str(ROOT / "fixtures" / "make_fixtures.py"),
                        str(tmp_path / "out")], cwd=tmp_path,
                       env={"PATH": "/usr/bin:/bin"},
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "out" / "valid" / "vac.json").is_file()


def test_index_html_bundle_links_are_commit_addressed():
    text = (ROOT / "index.html").read_text(encoding="utf-8")
    assert "'/tree/main/' +\n      esc(e.bundle_path)" not in text
    assert "esc(e.pinned_commit) + '/' + esc(e.bundle_path)" in text


def test_docs_match_the_code_they_describe():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    spec = (ROOT / "SPEC.md").read_text(encoding="utf-8")
    sec = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    index = (ROOT / "index.html").read_text(encoding="utf-8")
    assert "five of\nthe protocol's seven evidence profiles" in readme
    assert "landing in a follow-up commit" not in spec
    assert "`unscopable-check`, `evidence-unchecked`" in spec
    assert "Both are accepted;" not in index
    assert "vac/verify.py:74" not in sec and "vac/verify.py:325" not in sec
    from vac import verify
    for name in ("_safe_relpath", "_linked_parent", "_verify_artifacts",
                 "_vet_members"):
        assert f"`{name}`" in sec and hasattr(verify, name), name
