"""Hostile inputs that used to crash the verifier or slip past it.

Each test here was red on 33a2743 and names the shape it holds:
a parse error that escaped as a traceback, an archive that cost the
verifier its stack or its disk, a duplicate or case-colliding member, an
artifact read through a symlinked parent, a boolean standing in for a
number, and a version map that pins nothing.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import shutil
import tarfile

import pytest

from vac import verify as V
from vac.verify import _sha256, main, verify_bundle

FIX = pathlib.Path(__file__).resolve().parents[1] / "fixtures"


def _copy(tmp_path, name="valid") -> pathlib.Path:
    b = tmp_path / "b"
    shutil.copytree(FIX / name, b)
    return b


def _repin(b: pathlib.Path) -> None:
    man_p = b / "vac.json"
    man = json.loads(man_p.read_text(encoding="utf-8"))
    for e in man["evidence"]:
        e["sha256"] = _sha256(b / e["path"])
    man_p.write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8")


def _edit_manifest(b, fn):
    p = b / "vac.json"
    m = json.loads(p.read_text(encoding="utf-8"))
    fn(m)
    p.write_text(json.dumps(m, indent=1) + "\n", encoding="utf-8")


def _run_main(capsys, target) -> tuple[int, str]:
    rc = main([str(target)])
    return rc, capsys.readouterr().out


# -- H1: integer literals ----------------------------------------------------
def test_a_long_integer_in_the_manifest_is_named_not_a_traceback(tmp_path,
                                                                capsys):
    b = _copy(tmp_path)
    p = b / "vac.json"
    p.write_text(p.read_text(encoding="utf-8").replace(
        '"verdicts": 3', '"verdicts": ' + "9" * 5000, 1), encoding="utf-8")
    assert '"verdicts": 999' in p.read_text(encoding="utf-8")
    out = verify_bundle(b)
    assert len(out) == 1 and out[0].startswith("invalid-json: vac.json:"), out
    assert "640 digits" in out[0]
    rc, text = _run_main(capsys, b)
    assert rc == 1 and "Traceback" not in text


def test_a_long_integer_in_an_honestly_pinned_artifact_is_named(tmp_path):
    b = _copy(tmp_path, "v02-twin-arms")
    art = b / "evidence/eval_run_safe.json"
    d = json.loads(art.read_text(encoding="utf-8"))
    d["metrics"]["n_cases"] = 0
    art.write_text(json.dumps(d, indent=1).replace(
        '"n_cases": 0', '"n_cases": ' + "7" * 5000), encoding="utf-8")
    _repin(b)
    out = verify_bundle(b)
    assert any(x.startswith("artifact-unparsable: evidence/eval_run_safe.json")
               and "640 digits" in x for x in out), out


def test_the_integer_bound_is_the_same_on_every_host(tmp_path):
    """641 digits is refused even where the host would parse it, and 640 is
    accepted even where the host default (4300) is irrelevant: the bound is
    the verifier's, not the interpreter's."""
    ok = V._json_loads('{"n": ' + "1" * 640 + "}")
    assert ok["n"] == int("1" * 640)
    with pytest.raises(json.JSONDecodeError, match="640 digits"):
        V._json_loads('{"n": ' + "1" * 641 + "}")
    with pytest.raises(json.JSONDecodeError):
        V._json_loads('{"n": -' + "1" * 641 + "}", lines=False)
    with pytest.raises(json.JSONDecodeError):
        V._json_loads('{"a": 1}\n{"n": ' + "2" * 700 + "}\n", lines=True)


# -- H2 / H3 / M1 / M9: archive member vetting --------------------------------
def _tar(path: pathlib.Path, members, mode="w:gz"):
    """members: (name, bytes or None for a dir, declared size or None)."""
    with tarfile.open(path, mode) as tf:
        for name, data, size in members:
            ti = tarfile.TarInfo(name)
            if data is None:
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
                continue
            ti.size = len(data) if size is None else size
            tf.addfile(ti, io.BytesIO(data) if size is None else None)
    return path


def _tree(root: pathlib.Path, prefix="b/"):
    out = []
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out.append((prefix + p.relative_to(root).as_posix(),
                        p.read_bytes(), None))
    return out


def test_a_deeply_nested_member_is_unsafe_archive_not_a_recursion_error(
        tmp_path, capsys):
    tar = _tar(tmp_path / "deep.tar", [("b/" + "d/" * 1000 + "f", b"", None)],
               mode="w")
    rc, out = _run_main(capsys, tar)
    assert rc == 1
    assert "FAIL unsafe-archive: member nested deeper than 32" in out, out
    assert "Traceback" not in out and "RecursionError" not in out


def test_a_member_at_the_depth_limit_is_still_extracted(tmp_path):
    tar = _tar(tmp_path / "ok.tar",
               [("/".join(["d"] * 31) + "/f", b"x", None)], mode="w")
    dest = tmp_path / "x"
    dest.mkdir()
    V._extract_tar(tar, dest)
    assert (dest / "/".join(["d"] * 31) / "f").read_bytes() == b"x"


def test_a_decompression_bomb_is_refused_before_anything_is_written(
        tmp_path, capsys):
    """One member declaring 1 GiB. Declared sizes are read from headers, so
    the refusal comes before a single data byte reaches the temp dir. The
    header alone is written here (size declared, no data), which is enough:
    the vet must refuse on the declaration."""
    tar = tmp_path / "bomb.tar"
    with tarfile.open(tar, "w") as tf:
        ti = tarfile.TarInfo("b/evidence/zeros.bin")
        ti.size = 1 << 30
        buf = tf.fileobj
        buf.write(ti.tobuf(tarfile.DEFAULT_FORMAT, tarfile.ENCODING, "strict"))
    with tarfile.open(tar, "r:*", ignore_zeros=False) as tf:
        with pytest.raises(ValueError, match="declare more than"):
            V._vet_members(tf, tar.stat().st_size)
    dest = tmp_path / "x"
    dest.mkdir()
    with pytest.raises(ValueError, match="declare more than"):
        V._extract_tar(tar, dest)
    assert list(dest.iterdir()) == []
    rc, out = _run_main(capsys, tar)
    assert rc == 1 and "FAIL unsafe-archive" in out


def test_a_high_ratio_archive_is_refused(tmp_path):
    tar = tmp_path / "ratio.tar.gz"
    with tarfile.open(tar, "w:gz") as tf:
        data = b"\0" * (12 * 1024 * 1024)
        ti = tarfile.TarInfo("b/evidence/zeros.bin")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    assert tar.stat().st_size * V.MAX_ARCHIVE_RATIO < 12 * 1024 * 1024
    dest = tmp_path / "x"
    dest.mkdir()
    with pytest.raises(ValueError, match="ratio above"):
        V._extract_tar(tar, dest)
    assert list(dest.iterdir()) == []


def test_a_member_flood_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(V, "MAX_ARCHIVE_MEMBERS", 50)
    tar = _tar(tmp_path / "flood.tar",
               [(f"b/e/{i}", b"", None) for i in range(60)], mode="w")
    dest = tmp_path / "x"
    dest.mkdir()
    with pytest.raises(ValueError, match="more than 50 members"):
        V._extract_tar(tar, dest)


def test_the_member_limit_is_far_above_a_real_bundle():
    assert V.MAX_ARCHIVE_MEMBERS >= 1000
    assert V.MAX_ARCHIVE_BYTES >= 64 * 1024 * 1024


def test_duplicate_members_are_refused_not_last_one_wins(tmp_path, capsys):
    honest = _tree(FIX / "v02-twin-arms")
    cooked = [("b/evidence/eval_run.json", b'{"cooked": true}', None)]
    tar = _tar(tmp_path / "dup.tar", cooked + honest, mode="w")
    rc, out = _run_main(capsys, tar)
    assert rc == 1, out
    assert "FAIL unsafe-archive: duplicate member" in out, out


def test_dot_slash_and_plain_names_are_one_member(tmp_path):
    tar = _tar(tmp_path / "dots.tar",
               [("./b/x", b"1", None), ("b/x", b"2", None)], mode="w")
    dest = tmp_path / "x"
    dest.mkdir()
    with pytest.raises(ValueError, match="duplicate member"):
        V._extract_tar(tar, dest)


def test_repeated_directory_entries_are_not_duplicates(tmp_path):
    tar = _tar(tmp_path / "dirs.tar",
               [("b/", None, None), ("./b/", None, None), ("b/x", b"1", None)],
               mode="w")
    dest = tmp_path / "x"
    dest.mkdir()
    V._extract_tar(tar, dest)
    assert (dest / "b/x").read_bytes() == b"1"


def test_case_colliding_members_are_refused(tmp_path):
    tar = _tar(tmp_path / "case.tar",
               [("b/evidence/a.json", b"1", None),
                ("b/evidence/A.json", b"2", None)], mode="w")
    dest = tmp_path / "x"
    dest.mkdir()
    with pytest.raises(ValueError, match="case or Unicode folding"):
        V._extract_tar(tar, dest)


def test_unicode_normalisation_colliding_members_are_refused(tmp_path):
    nfc, nfd = "b/caf\u00e9.json", "b/cafe\u0301.json"
    assert nfc != nfd
    tar = _tar(tmp_path / "nfd.tar", [(nfc, b"1", None), (nfd, b"2", None)],
               mode="w")
    dest = tmp_path / "x"
    dest.mkdir()
    with pytest.raises(ValueError, match="case or Unicode folding"):
        V._extract_tar(tar, dest)


def test_a_clean_bundle_tar_still_verifies(tmp_path, capsys):
    tar = tmp_path / "ok.tar.gz"
    with tarfile.open(tar, "w:gz") as tf:
        tf.add(FIX / "v02-twin-arms", arcname="my-claim")
    rc, out = _run_main(capsys, tar)
    assert rc == 0, out


# -- M9: case / Unicode collisions in the manifest ---------------------------
def test_evidence_paths_that_collide_under_case_folding_are_refused(tmp_path):
    b = _copy(tmp_path)
    src = b / "evidence/results.json"
    (b / "evidence/Results.json").write_bytes(src.read_bytes())

    def add(m):
        e = next(x for x in m["evidence"] if x["path"] == "evidence/results.json")
        m["evidence"].append({"path": "evidence/Results.json",
                              "sha256": e["sha256"]})
    _edit_manifest(b, add)
    out = verify_bundle(b)
    assert any(x.startswith("duplicate-artifact: evidence/Results.json: "
                            "collides with evidence/results.json")
               for x in out), out


# -- M2: symlinked parent directories ----------------------------------------
def test_an_artifact_behind_a_symlinked_directory_is_never_read(tmp_path):
    b = _copy(tmp_path)
    outside = tmp_path / "outside_ev"
    shutil.copytree(b / "evidence", outside)
    secret = b"secret bytes outside the bundle\n"
    (outside / "results.json").write_bytes(secret)
    shutil.rmtree(b / "evidence")
    try:
        os.symlink(outside, b / "evidence", target_is_directory=True)
    except (OSError, NotImplementedError) as e:
        pytest.skip(f"symlinks unavailable on this host: {e}")
    import hashlib
    digest = hashlib.sha256(secret).hexdigest()
    out = verify_bundle(b)
    assert any(x == "unsafe-bundle: evidence/results.json: reached through "
               "symlinked directory evidence" for x in out), out
    assert not any(digest in x for x in out), out
    assert not any(x.startswith("sha256-mismatch") for x in out), out


# -- M3: booleans standing in for numbers ------------------------------------
def test_a_boolean_bound_to_a_recomputed_field_is_refused_v01(tmp_path):
    b = _copy(tmp_path)
    _edit_manifest(b, lambda m: m["results"]["summary"].update(
        board_rows=True))
    out = verify_bundle(b)
    assert any(x.startswith("summary-outruns-checks: summary.board_rows: "
                            "declares True as a JSON boolean")
               for x in out), out


def test_a_boolean_bound_to_a_recomputed_field_is_refused_v02(tmp_path):
    b = _copy(tmp_path, "v02-twin-arms")
    _edit_manifest(b, lambda m: m["results"]["summary"]["eval_run"].update(
        vulnerability_score=False))
    out = verify_bundle(b)
    assert any(x.startswith("summary-outruns-checks: "
                            "summary.eval_run.vulnerability_score: declares "
                            "False as a JSON boolean") for x in out), out


def test_a_descriptive_boolean_flag_still_passes(tmp_path):
    b = _copy(tmp_path, "v02-twin-arms")
    _edit_manifest(b, lambda m: m["results"]["summary"].update(
        reviewed_by_hand=True))
    assert verify_bundle(b) == []


# -- M4: a version map that pins nothing --------------------------------------
@pytest.mark.parametrize("version", [{"model": None}, {"model": ""},
                                     {"a": None, "b": "  "}])
def test_a_version_map_with_no_pinned_value_is_refused(tmp_path, version):
    b = _copy(tmp_path, "v02-twin-arms")
    _edit_manifest(b, lambda m: m["subject"].update(version=version))
    out = verify_bundle(b)
    assert any(x.startswith("schema-violation: subject.version: no pinned "
                            "identifier") for x in out), out


@pytest.mark.parametrize("bad", [3, 1.5, True, ["x"], {"k": "v"}])
def test_a_version_value_must_be_a_string_or_null(tmp_path, bad):
    b = _copy(tmp_path, "v02-twin-arms")
    _edit_manifest(b, lambda m: m["subject"].update(
        version={"build": "toy-1", "odd": bad}))
    out = verify_bundle(b)
    assert any(x.startswith("schema-violation: subject.version: each value "
                            "must be a string") for x in out), out


def test_null_beside_a_real_pin_is_still_accepted(tmp_path):
    b = _copy(tmp_path, "v02-twin-arms")
    assert json.loads((b / "vac.json").read_text())["subject"]["version"] == {
        "build": "toy-1", "model": None}
    assert verify_bundle(b) == []
