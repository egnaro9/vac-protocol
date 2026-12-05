"""INVALIDATION.md says its output blocks are real captured output, with
nothing authored by hand. Section 3 had been edited (its verdict line's dash
was rewritten). This reruns section 2's one-digit tamper and requires
section 3's block to be exactly what the verifier prints."""
from __future__ import annotations

import json
import pathlib
import re
import shutil

from vac.verify import main

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _section3_block() -> str:
    text = (ROOT / "INVALIDATION.md").read_text(encoding="utf-8")
    sec = text.split("## 3.", 1)[1]
    block = re.search(r"```\n(.*?)```", sec, re.S).group(1)
    first, rest = block.split("\n", 1)
    assert first == "$ python -m vac.verify demo"
    return rest


def test_section_3_is_the_verifiers_real_output(tmp_path, capsys,
                                                monkeypatch):
    demo = tmp_path / "demo"
    shutil.copytree(ROOT / "fixtures" / "valid", demo)
    p = demo / "vac.json"
    m = json.loads(p.read_text())
    e = next(e for e in m["evidence"] if e["path"] == "evidence/bundle.json")
    e["sha256"] = ("0" if e["sha256"][0] != "0" else "1") + e["sha256"][1:]
    p.write_text(json.dumps(m, indent=1) + "\n")
    monkeypatch.chdir(tmp_path)
    assert main(["demo"]) == 1
    out = capsys.readouterr().out
    assert out == _section3_block()
