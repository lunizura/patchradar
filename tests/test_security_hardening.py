from __future__ import annotations

import json
import os
import struct

import pytest

from patchradar.binary_loader import (
    MAX_INPUT_BYTES,
    MAX_PE_SECTIONS,
    load_binary,
    load_binary_bytes,
)
from patchradar.cli import main as cli_main
from patchradar.errors import BinaryFormatError
from patchradar.exporters import (
    render_markdown_summary,
    render_sarif,
    render_text_diff,
    render_textconv,
)
from patchradar.matcher import diff_binaries
from patchradar.models import (
    FindingKind,
    MitigationProfile,
    PatchDiffReport,
    SecurityFinding,
    Severity,
)
from patchradar.report_html import generate_html_report
from patchradar.synthetic_patches import (
    _MiniX64Builder,
    build_elf64_binary,
    build_pe64_binary,
    make_demo_patch_pairs,
)
from patchradar.text_safety import sanitize_display_text, sanitize_symbol_name

ESC = "\x1b"
EVIL_NAME = f"evil{ESC}[2J{ESC}]8;;http://example.invalid\x07click{ESC}]8;;\x07"


def _evil_pe_pair() -> tuple[bytes, bytes]:
    f1 = _MiniX64Builder(EVIL_NAME, exported=True)
    f1.push_rbp()
    f1.call_iat(f"sprintf{ESC}[31mRED")
    f1.pop_rbp()
    f1.ret()
    f2 = _MiniX64Builder(EVIL_NAME, exported=True)
    f2.push_rbp()
    f2.call_iat("snprintf")
    f2.pop_rbp()
    f2.ret()
    return (
        build_pe64_binary([f1], [f"sprintf{ESC}[31mRED"], {}),
        build_pe64_binary([f2], ["snprintf"], {}),
    )


def test_sanitize_display_text_strips_controls_and_bidi() -> None:
    assert sanitize_display_text(f"a{ESC}[31mb\r\nc\x7fd\x85e") == "a [31mb  c d e"
    assert sanitize_display_text("x\u202ey\u2066z\ufeff") == "x y z "
    assert sanitize_display_text("keep\ttab and unicode \u00e9") == "keep\ttab and unicode \u00e9"
    assert sanitize_symbol_name("  a\tb\nc  ") == "a b c"
    # Lone surrogates (surrogateescape file names) must not reach UTF-8 output.
    assert sanitize_display_text("bad\udcffname").encode("utf-8")


def test_terminal_escape_injection_via_pe_names_neutralized() -> None:
    v1, v2 = _evil_pe_pair()
    b1 = load_binary_bytes(v1, name=f"v1{ESC}[2J.dll")
    b2 = load_binary_bytes(v2, name="v2.dll")
    assert all(ESC not in n and "\x07" not in n for n in b1.exports_by_rva.values())
    assert all(ESC not in n for n in b1.iat_imports.values())
    report = diff_binaries(b1, b2)
    # Color mode may contain only patchradar's own SGR codes.
    colored = render_text_diff(report, color=True)
    for code in ("\033[31m", "\033[32m", "\033[36m", "\033[33m", "\033[1m", "\033[0m"):
        colored = colored.replace(code, "")
    assert ESC not in colored
    for rendered in (
        render_text_diff(report),
        render_markdown_summary(report),
        render_textconv(b1),
        generate_html_report(report),
        render_sarif(report),
    ):
        assert ESC not in rendered
        assert "\x07" not in rendered


def test_terminal_escape_injection_via_elf_symbols_neutralized() -> None:
    f1 = _MiniX64Builder(EVIL_NAME, exported=True)
    f1.push_rbp()
    f1.call_plt("strcpy")
    f1.pop_rbp()
    f1.ret()
    binary = load_binary_bytes(build_elf64_binary([f1], ["strcpy"], {}), name="e.elf")
    assert all(ESC not in n for n in binary.symbols_by_rva.values())
    assert ESC not in render_textconv(binary)


def test_markdown_fence_breakout_via_import_name_blocked() -> None:
    fence_imp = "x\n```\n# INJECTED HEADING\n[click](javascript:alert(1))\n```diff\ny"
    g1 = _MiniX64Builder("victim", exported=True)
    g1.push_rbp()
    g1.call_iat(fence_imp)
    g1.lea_rax_str("msg")
    g1.pop_rbp()
    g1.ret()
    g2 = _MiniX64Builder("victim", exported=True)
    g2.push_rbp()
    g2.call_iat("snprintf")
    g2.lea_rax_str("msg")
    g2.pop_rbp()
    g2.ret()
    strings = {"msg": b"```\n# also injected"}
    b1 = load_binary_bytes(build_pe64_binary([g1], [fence_imp], strings), name="c1.dll")
    b2 = load_binary_bytes(build_pe64_binary([g2], ["snprintf"], strings), name="c2.dll")
    md = render_markdown_summary(diff_binaries(b1, b2))
    assert "\n# INJECTED HEADING" not in md
    assert "\n# also injected" not in md
    # Fence is longer than the longest backtick run inside the block.
    assert "````diff" in md
    assert md.rstrip().endswith("````")


def test_markdown_summary_escapes_html_and_links() -> None:
    report = PatchDiffReport(
        format="pe64",
        v1_name="v1.dll",
        v2_name="v2.dll",
        mitigations_v1=MitigationProfile(True, True, True, True),
        mitigations_v2=MitigationProfile(True, True, True, True),
        unchanged_count=0,
        modified=[],
        added=[],
        removed=[],
        findings=[
            SecurityFinding(
                kind=FindingKind.UNSAFE_SINK_REPLACED,
                severity=Severity.CRITICAL,
                func_name="f|n",
                rva_v1=0x1000,
                rva_v2=0x1000,
                summary="<img src=x onerror=alert(1)> [click](javascript:alert(1)) `code`",
                evidence=[],
                confidence=0.9,
            )
        ],
        risk_score=35.0,
    )
    md = render_markdown_summary(report)
    assert "<img" not in md
    assert "&lt;img" in md
    assert "[click](javascript:" not in md
    assert "\\[click\\]" in md


def test_sarif_uri_cannot_traverse() -> None:
    report = PatchDiffReport(
        format="pe64",
        v1_name="../../etc/passwd",
        v2_name="../../../tmp/evil name.dll",
        mitigations_v1=MitigationProfile(True, True, True, True),
        mitigations_v2=MitigationProfile(False, True, True, True),
        unchanged_count=0,
        modified=[],
        added=[],
        removed=[],
        findings=[
            SecurityFinding(
                kind=FindingKind.MITIGATION_REGRESSION,
                severity=Severity.HIGH,
                func_name="<binary>",
                rva_v1=None,
                rva_v2=None,
                summary="s",
                evidence=[],
                confidence=1.0,
            )
        ],
        risk_score=20.0,
    )
    sarif = json.loads(render_sarif(report))
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]
    assert uri == "evil%20name.dll"
    assert ".." not in uri and "/" not in uri


def test_html_report_has_csp_and_no_controls() -> None:
    v1, v2 = _evil_pe_pair()
    report = diff_binaries(load_binary_bytes(v1, name="a.dll"), load_binary_bytes(v2, name="b.dll"))
    doc = generate_html_report(report)
    assert "Content-Security-Policy" in doc
    assert "default-src 'none'" in doc
    assert ESC not in doc


def test_loader_rejects_oversized_input() -> None:
    with pytest.raises(BinaryFormatError, match="too large"):
        load_binary_bytes(b"MZ" + b"\x00" * MAX_INPUT_BYTES, name="big.dll")


def test_loader_rejects_too_many_pe_sections() -> None:
    v1, _ = make_demo_patch_pairs()["codec"]
    data = bytearray(v1)
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    # COFF header: machine(2) then NumberOfSections(2).
    struct.pack_into("<H", data, e_lfanew + 4 + 2, MAX_PE_SECTIONS + 1)
    with pytest.raises(BinaryFormatError, match="too many PE sections"):
        load_binary_bytes(bytes(data), name="many.dll")


def test_loader_rejects_huge_export_count() -> None:
    v1, _ = make_demo_patch_pairs()["codec"]
    binary = load_binary_bytes(v1, name="codec.dll")
    # Locate the export directory via data directory 0 and inflate counts.
    e_lfanew = struct.unpack_from("<I", v1, 0x3C)[0]
    opt_off = e_lfanew + 4 + 20
    exp_rva, _exp_size = struct.unpack_from("<II", v1, opt_off + 112)
    exp_off = binary.rva_to_offset(exp_rva)
    assert exp_off is not None
    data = bytearray(v1)
    struct.pack_into("<I", data, exp_off + 24, 0xFFFFFFFF)  # NumberOfNames
    with pytest.raises(BinaryFormatError, match="export count too large"):
        load_binary_bytes(bytes(data), name="exports.dll")


@pytest.mark.skipif(os.name == "nt", reason="ESC filenames cannot exist on Windows")
def test_load_binary_bounded_read_and_magic(tmp_path) -> None:
    bad = tmp_path / "bad.dll"
    bad.write_bytes(b"NOPE" + b"\x00" * 100)
    with pytest.raises(BinaryFormatError, match="unrecognized magic"):
        load_binary(bad)
    # A file name with control bytes is sanitized, not echoed raw.
    v1, _ = make_demo_patch_pairs()["codec"]
    evil = tmp_path / f"evil{ESC}[2J.dll"
    evil.write_bytes(v1)
    binary = load_binary(evil)
    assert ESC not in binary.name


@pytest.mark.skipif(os.name == "nt", reason="ESC filenames cannot exist on Windows")
def test_cli_error_output_sanitized(tmp_path, capsys) -> None:
    bad = tmp_path / f"bad{ESC}[2J.dll"
    bad.write_bytes(b"BAD_BYTES_HERE!!")
    assert cli_main(["textconv", str(bad)]) == 1
    err = capsys.readouterr().err
    assert "patchradar error:" in err
    assert ESC not in err
