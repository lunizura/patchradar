from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from patchradar.batch import diff_directories, render_batch_markdown, render_batch_text
from patchradar.cli import main as cli_main
from patchradar.errors import AnalysisError
from patchradar.models import Severity
from patchradar.synthetic_patches import make_demo_patch_pairs


def _make_trees(tmp_path: Path) -> tuple[Path, Path]:
    pairs = make_demo_patch_pairs()
    v1 = tmp_path / "v1"
    v2 = tmp_path / "v2"
    (v1 / "sub").mkdir(parents=True)
    (v2 / "sub").mkdir(parents=True)
    (v1 / "codec.dll").write_bytes(pairs["codec"][0])
    (v2 / "codec.dll").write_bytes(pairs["codec"][1])
    # Extensionless ELF daemon: detected by magic sniffing.
    (v1 / "sub" / "daemon").write_bytes(pairs["daemon"][0])
    (v2 / "sub" / "daemon").write_bytes(pairs["daemon"][1])
    (v2 / "new.dll").write_bytes(pairs["codec"][1])
    (v1 / "gone.dll").write_bytes(pairs["codec"][0])
    (v1 / "readme.txt").write_text("not a binary", encoding="utf-8")
    (v2 / "readme.txt").write_text("still not a binary", encoding="utf-8")
    (v1 / "corrupt.dll").write_bytes(b"MZ" + b"\x00" * 100)
    (v2 / "corrupt.dll").write_bytes(b"MZ" + b"\x00" * 100)
    return v1, v2


def test_batch_diff_pairs_added_removed_and_errors(tmp_path: Path) -> None:
    v1, v2 = _make_trees(tmp_path)
    report = diff_directories(v1, v2)
    by_path = {e.rel_path: e.status for e in report.entries}
    assert by_path == {
        "codec.dll": "diffed",
        "sub/daemon": "diffed",
        "new.dll": "added",
        "gone.dll": "removed",
        "corrupt.dll": "error",
    }
    assert report.max_risk_score > 0
    assert report.findings_by_severity["critical"] == 2
    assert report.has_finding_at_least(Severity.CRITICAL)
    assert report.has_finding_at_least(Severity.HIGH)

    payload = report.to_dict()
    summary = payload["summary"]
    assert isinstance(summary, dict)
    assert summary["files_diffed"] == 2
    assert summary["files_added"] == 1
    assert summary["files_removed"] == 1
    assert summary["files_error"] == 1
    json.dumps(payload)  # must be JSON-serializable

    text = render_batch_text(report)
    assert "patchradar batch:" in text
    assert "codec.dll (pe64)" in text
    assert "new.dll: added" in text
    assert "gone.dll: removed" in text
    assert "corrupt.dll: ERROR" in text
    # Highest-risk file is listed first.
    assert text.index("codec.dll") < text.index("sub/daemon")

    md = render_batch_markdown(report)
    assert "PatchRadar Batch Diff" in md
    assert "| `codec.dll` | diffed |" in md
    assert "### Security Findings" in md
    assert "### Errors" in md


def test_batch_cli_formats_and_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    v1, v2 = _make_trees(tmp_path)
    assert cli_main(["batch", str(v1), str(v2)]) == 0
    assert "patchradar batch:" in capsys.readouterr().out

    assert cli_main(["batch", str(v1), str(v2), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_diffed"] == 2

    out = tmp_path / "batch.md"
    rc = cli_main(
        ["batch", str(v1), str(v2), "--format", "markdown", "--fail-on", "high", "-o", str(out)]
    )
    assert rc == 2
    assert "PatchRadar Batch Diff" in out.read_text(encoding="utf-8")

    assert cli_main(["batch", str(v1), str(tmp_path / "missing")]) == 1
    assert "patchradar error:" in capsys.readouterr().err


def test_batch_rejects_non_directory(tmp_path: Path) -> None:
    with pytest.raises(AnalysisError, match="not a directory"):
        diff_directories(tmp_path / "nope", tmp_path)


def test_batch_does_not_follow_symlinks(tmp_path: Path) -> None:
    pairs = make_demo_patch_pairs()
    outside = tmp_path / "outside.dll"
    outside.write_bytes(pairs["codec"][0])
    v1 = tmp_path / "v1"
    v2 = tmp_path / "v2"
    v1.mkdir()
    v2.mkdir()
    try:
        os.symlink(outside, v1 / "linked.dll")
        os.symlink(outside, v2 / "linked.dll")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    report = diff_directories(v1, v2)
    assert report.entries == []


@pytest.mark.skipif(os.name == "nt", reason="ESC/pipe filenames cannot exist on Windows")
def test_batch_sanitizes_hostile_file_names(tmp_path: Path) -> None:
    pairs = make_demo_patch_pairs()
    v1 = tmp_path / "v1"
    v2 = tmp_path / "v2"
    v1.mkdir()
    v2.mkdir()
    evil = "evil\x1b[2J|name.dll"
    (v1 / evil).write_bytes(pairs["codec"][0])
    (v2 / evil).write_bytes(pairs["codec"][1])
    report = diff_directories(v1, v2)
    assert "\x1b" not in render_batch_text(report)
    md = render_batch_markdown(report)
    assert "\x1b" not in md
    assert "evil [2J\\|name.dll" in md


def test_diff_color_flag(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    pairs = make_demo_patch_pairs()
    p1 = tmp_path / "a.dll"
    p2 = tmp_path / "b.dll"
    p1.write_bytes(pairs["codec"][0])
    p2.write_bytes(pairs["codec"][1])
    assert cli_main(["diff", str(p1), str(p2), "--color", "always"]) == 0
    assert "\033[" in capsys.readouterr().out
    assert cli_main(["diff", str(p1), str(p2), "--color", "never"]) == 0
    assert "\033[" not in capsys.readouterr().out
    # auto + captured (non-tty) stdout: no color
    assert cli_main(["diff", str(p1), str(p2)]) == 0
    assert "\033[" not in capsys.readouterr().out
