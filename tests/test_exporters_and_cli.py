from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from patchradar.binary_loader import load_binary_bytes
from patchradar.cli import main as cli_main
from patchradar.exporters import render_markdown_summary, render_sarif, render_textconv
from patchradar.matcher import diff_binaries
from patchradar.models import FindingKind
from patchradar.report_html import generate_html_report
from patchradar.synthetic_patches import (
    _MiniX64Builder,
    build_pe64_binary,
    make_demo_patch_pairs,
    make_relocated_pe64_clone,
)


def test_textconv_determinism_and_relocation_immunity() -> None:
    v1_bytes, _v2_bytes = make_demo_patch_pairs()["codec"]
    cloned = make_relocated_pe64_clone(v1_bytes, text_shift=0x100, rdata_shift=0x1000, pad_bytes=64)

    tc_orig = render_textconv(load_binary_bytes(v1_bytes, name="orig.dll"))
    tc_clone = render_textconv(load_binary_bytes(cloned, name="clone.dll"))
    assert tc_orig == tc_clone
    assert "call import:sprintf" in tc_orig
    assert "lea [rip+str:'CODEC_OK']" in tc_orig


@pytest.mark.skipif(shutil.which("git") is None, reason="git executable not available")
def test_git_diff_textconv_integration(tmp_path: Path) -> None:
    v1_bytes, v2_bytes = make_demo_patch_pairs()["codec"]
    repo = tmp_path / "repo"
    repo.mkdir()

    def run_git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        )

    run_git("init")
    run_git("config", "user.name", "Test User")
    run_git("config", "user.email", "test@example.com")

    py_exe = sys.executable.replace("\\", "/")
    run_git("config", "diff.patchradar.textconv", f'"{py_exe}" -m patchradar.cli textconv')
    (repo / ".gitattributes").write_text("*.dll diff=patchradar\n", encoding="utf-8")

    target_dll = repo / "codec.dll"
    target_dll.write_bytes(v1_bytes)
    run_git("add", ".gitattributes", "codec.dll")
    run_git("commit", "-m", "Add codec v1")

    target_dll.write_bytes(v2_bytes)
    diff_res = run_git("diff", "codec.dll")
    out = diff_res.stdout

    assert "func format_banner" in out
    assert "-  call import:sprintf" in out
    assert "+  call import:snprintf" in out
    assert "func parse_packet" in out
    assert "+  cmp ecx, imm:0x100" in out
    assert "func alloc_frame" in out
    assert "+  jo rel_branch" in out
    assert "func validate_header" in out
    # Shifted untouched functions must not create diff hunks
    assert "CODEC_OK" not in out

    # Also verify ELF64 textconv diff in the same git repo
    d1_bytes, d2_bytes = make_demo_patch_pairs()["daemon"]
    (repo / ".gitattributes").write_text(
        "*.dll diff=patchradar\n*.elf diff=patchradar\n", encoding="utf-8"
    )
    target_elf = repo / "daemon.elf"
    target_elf.write_bytes(d1_bytes)
    run_git("add", ".gitattributes", "daemon.elf")
    run_git("commit", "-m", "Add daemon v1")

    target_elf.write_bytes(d2_bytes)
    elf_out = run_git("diff", "daemon.elf").stdout
    assert "func handle_request" in elf_out
    assert "-  call import:strcpy" in elf_out
    assert "+  call import:snprintf" in elf_out
    assert "DAEMON_READY" not in elf_out


def test_sarif_2_1_0_schema_and_markdown_export() -> None:
    v1_bytes, v2_bytes = make_demo_patch_pairs()["codec"]
    b1 = load_binary_bytes(v1_bytes, name="codec_v1.dll")
    b2 = load_binary_bytes(v2_bytes, name="codec_v2.dll")
    report = diff_binaries(b1, b2)

    sarif = json.loads(render_sarif(report))
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "patchradar"
    rule_ids = {r["id"] for r in driver["rules"]}
    assert rule_ids == {k.value for k in FindingKind}

    results = run["results"]
    assert len(results) == len(report.findings)
    levels_by_rule = {r["ruleId"]: r["level"] for r in results}
    assert levels_by_rule["unsafe_sink_replaced"] == "error"
    assert levels_by_rule["bounds_check_added"] == "error"
    assert levels_by_rule["attack_surface_added"] == "note"
    assert levels_by_rule["mitigation_hardened"] == "note"
    for r in results:
        assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "codec_v2.dll"

    md = render_markdown_summary(report)
    assert "## PatchRadar Binary Diff" in md
    assert "```diff" in md
    assert "unsafe_sink_replaced" in md


def test_html_report_xss_escaping() -> None:
    f1 = _MiniX64Builder("render", exported=True)
    f1.push_rbp()
    f1.lea_rax_str("msg")
    f1.call_iat("sprintf")
    f1.pop_rbp()
    f1.ret()

    f2 = _MiniX64Builder("render", exported=True)
    f2.push_rbp()
    f2.lea_rax_str("msg")
    f2.call_iat("snprintf")
    f2.pop_rbp()
    f2.ret()

    xss_str = b"<script>alert(1)</script>"
    b1 = load_binary_bytes(
        build_pe64_binary([f1], ["sprintf"], {"msg": xss_str}),
        name='v1"><script>alert(2)</script>.dll',
    )
    b2 = load_binary_bytes(
        build_pe64_binary([f2], ["snprintf"], {"msg": xss_str}),
        name='v2"><script>alert(2)</script>.dll',
    )
    report = diff_binaries(b1, b2)
    html_doc = generate_html_report(report)

    assert "<script>alert(1)</script>" not in html_doc
    assert "<script>alert(2)</script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html_doc


def test_cli_all_subcommands_and_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    v1_bytes, v2_bytes = make_demo_patch_pairs()["codec"]
    p1 = tmp_path / "codec_v1.dll"
    p2 = tmp_path / "codec_v2.dll"
    p1.write_bytes(v1_bytes)
    p2.write_bytes(v2_bytes)

    # 1. diff --format sarif --fail-on high -> exit code 2
    sarif_out = tmp_path / "out.sarif"
    rc = cli_main(
        ["diff", str(p1), str(p2), "--format", "sarif", "--fail-on", "high", "-o", str(sarif_out)]
    )
    assert rc == 2
    assert sarif_out.exists()
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"

    # diff --format json & markdown
    assert cli_main(["diff", str(p1), str(p2), "--format", "json"]) == 0
    json_out = capsys.readouterr().out
    assert json.loads(json_out)["format"] == "pe64"

    assert cli_main(["diff", str(p1), str(p2), "--format", "markdown"]) == 0
    assert "PatchRadar Binary Diff" in capsys.readouterr().out

    # 2. triage --min-severity high --json
    assert cli_main(["triage", str(p1), str(p2), "--min-severity", "high", "--json"]) == 0
    triage_data = json.loads(capsys.readouterr().out)
    assert all(f["severity"] in ("critical", "high") for f in triage_data["findings"])

    # 3. textconv
    assert cli_main(["textconv", str(p1)]) == 0
    assert "patchradar textconv" in capsys.readouterr().out

    # 4. verify
    assert cli_main(["verify"]) == 0
    verify_out = capsys.readouterr().out
    assert "[PASS] Gate 1" in verify_out
    assert "[PASS] Gate 2" in verify_out
    assert "[PASS] Gate 3" in verify_out

    # 5. inspect
    html_out = tmp_path / "report.html"
    assert cli_main(["inspect", str(p1), str(p2), "-o", str(html_out)]) == 0
    assert html_out.exists()
    assert "PatchRadar Semantic Patch Inspector" in html_out.read_text(encoding="utf-8")

    # 6. Error handling: missing file and corrupt binary -> exit code 1 (no uncaught exception)
    assert cli_main(["diff", str(tmp_path / "missing.dll"), str(p2)]) == 1
    assert "patchradar error:" in capsys.readouterr().err

    bad_file = tmp_path / "corrupt.dll"
    bad_file.write_bytes(b"BAD_BYTES")
    assert cli_main(["textconv", str(bad_file)]) == 1
    assert "patchradar error:" in capsys.readouterr().err

    # 7. Cross-format diff (PE vs ELF) -> exit code 1 cleanly
    d1_bytes, _ = make_demo_patch_pairs()["daemon"]
    e1 = tmp_path / "daemon_v1.elf"
    e1.write_bytes(d1_bytes)
    assert cli_main(["diff", str(p1), str(e1)]) == 1
    assert "different formats" in capsys.readouterr().err


def test_sarif_uri_encoding_and_markdown_table_escaping() -> None:
    f1 = _MiniX64Builder("bad|name\ninjected", exported=True)
    f1.push_rbp()
    f1.call_iat("sprintf")
    f1.pop_rbp()
    f1.ret()

    f2 = _MiniX64Builder("bad|name\ninjected", exported=True)
    f2.push_rbp()
    f2.call_iat("snprintf")
    f2.pop_rbp()
    f2.ret()

    b1 = load_binary_bytes(
        build_pe64_binary([f1], ["sprintf"], {}),
        name="my file v1 #1.dll",
    )
    b2 = load_binary_bytes(
        build_pe64_binary([f2], ["snprintf"], {}),
        name="my file v2 #1.dll",
    )
    report = diff_binaries(b1, b2)

    sarif = json.loads(render_sarif(report))
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]
    assert uri == "my%20file%20v2%20%231.dll"

    md = render_markdown_summary(report)
    finding_rows = [
        line for line in md.splitlines() if line.startswith("| `CRITICAL` | `unsafe_sink_replaced`")
    ]
    assert len(finding_rows) == 1
    row = finding_rows[0]
    assert "bad\\|name injected" in row
    assert "\n" not in row
