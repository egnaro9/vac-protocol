"""The replay verdict comes from what actually ran, not from English text.

On 33a2743 the replay step's exit and the transcript-grep predicates went
green on a broken replay in several shapes: a failing cmp inside a non-final
`&&`, `cmp -s a b || true`, an `echo '+ cmp'`, a file compared with itself,
two empty files, and red on a good replay that printed the word "differ".
The certlab predicate matched "inconsistent" and xtrace echoes. These tests
run the real logging cmp (tools/replay-bin/cmp) under the same shell options
replay.yml uses, then the real predicates (tools/replay_predicates.py).
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = ROOT / "tools" / "replay-bin"
PRED = ROOT / "tools" / "replay_predicates.py"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None
                                or not (pathlib.Path("/usr/bin/cmp").exists()
                                        or pathlib.Path("/bin/cmp").exists()),
                                reason="needs bash and cmp")


def _bundle(tmp_path, profile="crashkit-battery-v1") -> pathlib.Path:
    b = tmp_path / "bundle"
    b.mkdir()
    (b / "vac.json").write_text(json.dumps(
        {"results": {"checks": [{"profile": profile}]}}), encoding="utf-8")
    (b / "a.json").write_text("same\n")
    (b / "a2.json").write_text("same\n")
    (b / "b.json").write_text("different\n")
    (b / "e1").write_text("")
    (b / "e2").write_text("")
    return b


def _replay(tmp_path, b, commands: list[str]) -> tuple[int, int, str]:
    """Run commands as replay.yml does; return (step rc, predicate rc, out)."""
    (tmp_path / "replay.sh").write_text("\n".join(commands) + "\n")
    log = tmp_path / "cmp.log"
    log.write_text("")
    env = {"PATH": f"{BIN}:/usr/bin:/bin", "VAC_CMP_LOG": str(log),
           "LC_ALL": "C", "HOME": str(tmp_path)}
    step = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
         "bash -euxo pipefail ../replay.sh 2>&1 | tee ../transcript.txt"],
        cwd=b, env=env, capture_output=True, text=True)
    pred = subprocess.run(
        [sys.executable, str(PRED), "--manifest", str(b / "vac.json"),
         "--transcript", str(tmp_path / "transcript.txt"),
         "--cmp-log", str(log), "--bundle-dir", str(b)],
        capture_output=True, text=True)
    return step.returncode, pred.returncode, pred.stdout


def test_a_real_passing_compare_is_green(tmp_path):
    b = _bundle(tmp_path)
    step, pred, out = _replay(tmp_path, b, ["cmp a.json a2.json"])
    assert (step, pred) == (0, 0), out


@pytest.mark.parametrize("commands", [
    ["cmp a.json nonexist && true", "cmp a.json a2.json"],   # non-final &&
    ["cmp -s a.json b.json || true", "cmp a.json a2.json"],  # swallowed
    ["cmp a.json b.json && cmp a.json a2.json || true"],
    ["echo '+ cmp fake'"],                                   # forged trace
    ["cmp a.json a.json"],                                   # self compare
    ["cmp /dev/null /dev/null"],                             # self compare
    ["cmp e1 e2"],                                           # empty files
    ["true"],                                                # no compare
])
def test_a_broken_replay_is_red_whatever_the_step_exit(tmp_path, commands):
    b = _bundle(tmp_path)
    _step, pred, out = _replay(tmp_path, b, commands)
    assert pred == 1, out
    assert "REPLAY-PREDICATE FAIL" in out


def test_the_word_differ_in_a_good_replay_is_not_a_failure(tmp_path):
    b = _bundle(tmp_path)
    step, pred, out = _replay(tmp_path, b, [
        "echo 'versions differ from upstream'", "cmp a.json a2.json"])
    assert (step, pred) == (0, 0), out


def test_a_compare_in_a_subshell_resolves_its_own_paths(tmp_path):
    b = _bundle(tmp_path)
    (b / "sub").mkdir()
    (b / "sub" / "x").write_text("1\n")
    (b / "sub" / "y").write_text("1\n")
    step, pred, out = _replay(tmp_path, b, ["( cd sub && cmp x y )"])
    assert (step, pred) == (0, 0), out
    log = (tmp_path / "cmp.log").read_text()
    assert f"OK\t{b}/sub/x\t{b}/sub/y" in log, log


def _certlab(tmp_path, lines) -> tuple[int, str]:
    b = _bundle(tmp_path, "certlab-bundle-v1")
    (tmp_path / "transcript.txt").write_text("\n".join(lines) + "\n")
    p = subprocess.run(
        [sys.executable, str(PRED), "--manifest", str(b / "vac.json"),
         "--transcript", str(tmp_path / "transcript.txt"),
         "--cmp-log", str(tmp_path / "none.log"), "--bundle-dir", str(b)],
        capture_output=True, text=True)
    return p.returncode, p.stdout


def test_certlab_consistent_status_is_green(tmp_path):
    rc, out = _certlab(tmp_path, ["+ python -m certlab.regrade bundle.json",
                                  "bundle.json: consistent \u2014 6/6 verdicts "
                                  "recomputed identical"])
    assert rc == 0, out


@pytest.mark.parametrize("lines", [
    ["+ echo consistent"],                                  # xtrace only
    ["bundle.json: inconsistent \u2014 3/6"],               # not a status
    ["the result was consistent with expectations"],        # prose
    ["bundle.json: stale-code \u2014 task set drifted"],
    ["a.json: consistent \u2014 6/6", "b.json: mismatch \u2014 1/6"],
    ["bundle.json: consistent \u2014 6/6", "cannot regrade b.json"],
    [],
])
def test_certlab_anything_but_a_consistent_status_is_red(tmp_path, lines):
    rc, out = _certlab(tmp_path, lines)
    assert rc == 1, out


def test_replay_yml_uses_the_logging_cmp_and_the_predicates():
    wf = (ROOT / ".github/workflows/replay.yml").read_text(encoding="utf-8")
    assert 'export PATH="$GITHUB_WORKSPACE/tools/replay-bin:$PATH"' in wf
    assert 'export VAC_CMP_LOG="$RUNNER_TEMP/vac-cmp.log"' in wf
    assert "python tools/replay_predicates.py" in wf
    assert "if: always()" in wf
    # the old English-text predicates are gone
    assert "grep -E 'differ|EOF on'" not in wf
    assert "grep -q 'consistent'" not in wf


def test_the_logging_cmp_is_executable_and_passes_cmp_exit_through(tmp_path):
    assert os.access(BIN / "cmp", os.X_OK)
    (tmp_path / "x").write_text("1")
    (tmp_path / "y").write_text("2")
    r = subprocess.run([str(BIN / "cmp"), "-s", str(tmp_path / "x"),
                        str(tmp_path / "y")], env={"PATH": "/usr/bin:/bin"})
    assert r.returncode == 1
