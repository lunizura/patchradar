from __future__ import annotations

from patchradar.binary_loader import load_binary_bytes
from patchradar.matcher import diff_binaries
from patchradar.models import FindingKind, Severity
from patchradar.oracle import verify_diff_engine
from patchradar.synthetic_patches import (
    _MiniX64Builder,
    build_pe64_binary,
    make_demo_patch_pairs,
)


def test_codec_pe64_diff_and_cve_rules() -> None:
    pairs = make_demo_patch_pairs()
    v1_bytes, v2_bytes = pairs["codec"]

    b1 = load_binary_bytes(v1_bytes, name="codec_v1.dll")
    b2 = load_binary_bytes(v2_bytes, name="codec_v2.dll")
    report = diff_binaries(b1, b2)

    assert report.format == "pe64"
    assert report.unchanged_count == 2
    assert {m.fn_v2.name for m in report.modified if m.fn_v2} == {
        "parse_packet",
        "alloc_frame",
        "format_banner",
    }
    assert [m.fn_v2.name for m in report.added if m.fn_v2] == ["validate_header"]
    assert report.removed == []

    by_kind = {f.kind: f for f in report.findings}
    assert FindingKind.UNSAFE_SINK_REPLACED in by_kind
    assert by_kind[FindingKind.UNSAFE_SINK_REPLACED].severity == Severity.CRITICAL
    assert by_kind[FindingKind.UNSAFE_SINK_REPLACED].func_name == "format_banner"

    assert FindingKind.BOUNDS_CHECK_ADDED in by_kind
    assert by_kind[FindingKind.BOUNDS_CHECK_ADDED].severity == Severity.HIGH
    assert by_kind[FindingKind.BOUNDS_CHECK_ADDED].func_name == "parse_packet"

    assert FindingKind.INT_OVERFLOW_GUARD_ADDED in by_kind
    assert by_kind[FindingKind.INT_OVERFLOW_GUARD_ADDED].severity == Severity.HIGH
    assert by_kind[FindingKind.INT_OVERFLOW_GUARD_ADDED].func_name == "alloc_frame"

    assert FindingKind.MITIGATION_HARDENED in by_kind
    assert by_kind[FindingKind.MITIGATION_HARDENED].severity == Severity.INFO

    assert FindingKind.ATTACK_SURFACE_ADDED in by_kind
    assert by_kind[FindingKind.ATTACK_SURFACE_ADDED].severity == Severity.LOW
    assert report.risk_score > 0.0


def test_daemon_elf64_diff_and_cve_rules() -> None:
    pairs = make_demo_patch_pairs()
    v1_bytes, v2_bytes = pairs["daemon"]

    b1 = load_binary_bytes(v1_bytes, name="daemon_v1.elf")
    b2 = load_binary_bytes(v2_bytes, name="daemon_v2.elf")
    report = diff_binaries(b1, b2)

    assert report.format == "elf64"
    assert report.unchanged_count == 2
    assert [m.fn_v2.name for m in report.modified if m.fn_v2] == ["handle_request"]
    assert report.added == []
    assert report.removed == []

    kinds = {f.kind for f in report.findings}
    assert FindingKind.UNSAFE_SINK_REPLACED in kinds
    assert FindingKind.BOUNDS_CHECK_ADDED in kinds


def test_null_check_added_and_mitigation_regression() -> None:
    f1 = _MiniX64Builder("use_alloc", exported=True)
    f1.push_rbp()
    f1.mov_rbp_rsp()
    f1.call_iat("HeapAlloc")
    f1.mov_rdi_rcx_al()
    f1.pop_rbp()
    f1.ret()

    f2 = _MiniX64Builder("use_alloc", exported=True)
    f2.push_rbp()
    f2.mov_rbp_rsp()
    f2.call_iat("HeapAlloc")
    f2.test_rax_rax()
    f2.jcc_rel8(0x74, 3)  # je fail
    f2.mov_rdi_rcx_al()
    f2.pop_rbp()
    f2.ret()

    b1 = load_binary_bytes(
        build_pe64_binary([f1], ["HeapAlloc"], {}, dll_chars=0x4140),
        name="null_v1.dll",
    )
    b2 = load_binary_bytes(
        build_pe64_binary([f2], ["HeapAlloc"], {}, dll_chars=0x0040),
        name="null_v2.dll",
    )
    report = diff_binaries(b1, b2)

    kinds_sev = {(f.kind, f.severity) for f in report.findings}
    assert (FindingKind.NULL_CHECK_ADDED, Severity.MEDIUM) in kinds_sev
    assert (FindingKind.MITIGATION_REGRESSION, Severity.HIGH) in kinds_sev


def test_stripped_anchor_matching_on_modified_function() -> None:
    f1 = _MiniX64Builder("anon_fmt", exported=False)
    f1.push_rbp()
    f1.mov_rbp_rsp()
    f1.lea_rdi_str("fmt")
    f1.call_iat("sprintf")
    f1.pop_rbp()
    f1.ret()

    f2 = _MiniX64Builder("anon_fmt", exported=False)
    f2.push_rbp()
    f2.mov_rbp_rsp()
    f2.lea_rdi_str("fmt")
    f2.call_iat("snprintf")
    f2.pop_rbp()
    f2.ret()

    b1 = load_binary_bytes(
        build_pe64_binary([f1], ["sprintf"], {"fmt": b"MSG:%s"}, include_pdata=False),
        name="stripped_v1.dll",
    )
    b2 = load_binary_bytes(
        build_pe64_binary(
            [f2], ["snprintf"], {"fmt": b"MSG:%s"}, text_prefix_pad=0x30, include_pdata=False
        ),
        name="stripped_v2.dll",
    )
    report = diff_binaries(b1, b2)
    assert len(report.modified) == 1
    assert report.modified[0].match_tier in ("tier3_anchor", "tier4_seq")
    assert any(f.kind == FindingKind.UNSAFE_SINK_REPLACED for f in report.findings)


def test_three_gate_oracle_passes() -> None:
    oracle = verify_diff_engine()
    assert oracle.passed is True
    assert len(oracle.gates) == 3
    assert all(g.passed for g in oracle.gates)


def test_partial_unsafe_sink_replacement_and_null_check_precision() -> None:
    from patchradar.matcher import match_functions
    from patchradar.models import FunctionIR, NormInsn

    # Partial replacement: 2x sprintf -> 1x sprintf + 1x snprintf
    f1 = _MiniX64Builder("multi_fmt", exported=True)
    f1.push_rbp()
    f1.call_iat("sprintf")
    f1.call_iat("sprintf")
    f1.pop_rbp()
    f1.ret()

    f2 = _MiniX64Builder("multi_fmt", exported=True)
    f2.push_rbp()
    f2.call_iat("sprintf")
    f2.call_iat("snprintf")
    f2.pop_rbp()
    f2.ret()

    rep = diff_binaries(
        load_binary_bytes(build_pe64_binary([f1], ["sprintf"], {}), name="v1.dll"),
        load_binary_bytes(build_pe64_binary([f2], ["sprintf", "snprintf"], {}), name="v2.dll"),
    )
    assert any(f.kind == FindingKind.UNSAFE_SINK_REPLACED for f in rep.findings)

    # Non-null check (cmp eax, 5; js) must not trigger NULL_CHECK_ADDED
    n1 = _MiniX64Builder("check_err", exported=True)
    n1.push_rbp()
    n1.call_iat("HeapAlloc")
    n1.pop_rbp()
    n1.ret()

    n2 = _MiniX64Builder("check_err", exported=True)
    n2.push_rbp()
    n2.call_iat("HeapAlloc")
    n2.emit(b"\x83\xf8\x05\x78\x02")  # cmp eax, 5; js +2
    n2.pop_rbp()
    n2.ret()

    rep_n = diff_binaries(
        load_binary_bytes(build_pe64_binary([n1], ["HeapAlloc"], {}), name="n1.dll"),
        load_binary_bytes(build_pe64_binary([n2], ["HeapAlloc"], {}), name="n2.dll"),
    )
    assert not any(f.kind == FindingKind.NULL_CHECK_ADDED for f in rep_n.findings)

    # Duplicate static symbol names swapped in v2 still match unchanged by norm_hash
    fn_a = FunctionIR(
        0x1000,
        1,
        "static_helper",
        False,
        [NormInsn(0x1000, "c3", "ret", "ret", "ret")],
        "hA",
        [],
        [],
        1,
    )
    fn_b = FunctionIR(
        0x1010,
        1,
        "static_helper",
        False,
        [NormInsn(0x1010, "90", "nop", "nop", "other")],
        "hB",
        [],
        [],
        1,
    )
    unchanged, modified, added, removed = match_functions([fn_a, fn_b], [fn_b, fn_a])
    assert len(unchanged) == 2
    assert modified == []
    assert added == []
    assert removed == []


def test_no_false_positives_on_branch_polarity_flip_and_bitmask_test() -> None:
    # 1. Polarity flips (jo -> jno and je -> jne) must NOT trigger new guard findings
    v1 = _MiniX64Builder("alloc_and_check", exported=True)
    v1.push_rbp()
    v1.imul_ecx_edx()
    v1.jcc_rel8(0x70, 6)  # jo
    v1.call_iat("HeapAlloc")
    v1.test_rax_rax()
    v1.jcc_rel8(0x74, 2)  # je
    v1.pop_rbp()
    v1.ret()

    v2 = _MiniX64Builder("alloc_and_check", exported=True)
    v2.push_rbp()
    v2.imul_ecx_edx()
    v2.jcc_rel8(0x71, 6)  # jno (polarity flip)
    v2.call_iat("HeapAlloc")
    v2.test_rax_rax()
    v2.jcc_rel8(0x75, 2)  # jne (polarity flip)
    v2.pop_rbp()
    v2.ret()

    rep_flip = diff_binaries(
        load_binary_bytes(build_pe64_binary([v1], ["HeapAlloc"], {}), name="flip_v1.dll"),
        load_binary_bytes(build_pe64_binary([v2], ["HeapAlloc"], {}), name="flip_v2.dll"),
    )
    assert not any(
        f.kind in (FindingKind.INT_OVERFLOW_GUARD_ADDED, FindingKind.NULL_CHECK_ADDED)
        for f in rep_flip.findings
    )

    # 2. Bitmask tests (test al, 1; jne and test eax, 1; jne and test rax, rbx; je) must NOT trigger NULL_CHECK_ADDED
    for idx, bitmask_bytes in enumerate(
        (
            b"\xa8\x01\x75\x01",  # test al, 0x1; jne +1
            b"\xf6\xc0\x01\x75\x01",  # test al, 0x1 (ModR/M); jne +1
            b"\x48\x85\xd8\x74\x01",  # test rax, rbx; je +1
        )
    ):
        b1_fn = _MiniX64Builder("check_bit", exported=True)
        b1_fn.push_rbp()
        b1_fn.call_iat("HeapAlloc")
        b1_fn.pop_rbp()
        b1_fn.ret()

        b2_fn = _MiniX64Builder("check_bit", exported=True)
        b2_fn.push_rbp()
        b2_fn.call_iat("HeapAlloc")
        b2_fn.emit(bitmask_bytes)
        b2_fn.pop_rbp()
        b2_fn.ret()

        rep_bm = diff_binaries(
            load_binary_bytes(build_pe64_binary([b1_fn], ["HeapAlloc"], {}), name=f"bm1_{idx}.dll"),
            load_binary_bytes(build_pe64_binary([b2_fn], ["HeapAlloc"], {}), name=f"bm2_{idx}.dll"),
        )
        assert not any(f.kind == FindingKind.NULL_CHECK_ADDED for f in rep_bm.findings)

    # 3. Real cmp rax, 0; je after call MUST trigger NULL_CHECK_ADDED
    c1_fn = _MiniX64Builder("check_cmp_zero", exported=True)
    c1_fn.push_rbp()
    c1_fn.call_iat("HeapAlloc")
    c1_fn.pop_rbp()
    c1_fn.ret()

    c2_fn = _MiniX64Builder("check_cmp_zero", exported=True)
    c2_fn.push_rbp()
    c2_fn.call_iat("HeapAlloc")
    c2_fn.emit(b"\x48\x83\xf8\x00\x74\x01")  # cmp rax, 0; je +1
    c2_fn.pop_rbp()
    c2_fn.ret()

    rep_cmp = diff_binaries(
        load_binary_bytes(build_pe64_binary([c1_fn], ["HeapAlloc"], {}), name="cmp1.dll"),
        load_binary_bytes(build_pe64_binary([c2_fn], ["HeapAlloc"], {}), name="cmp2.dll"),
    )
    assert any(f.kind == FindingKind.NULL_CHECK_ADDED for f in rep_cmp.findings)


def test_oracle_gate2_detects_disjointness_violations() -> None:
    from patchradar.models import FuncMatch, FunctionIR, NormInsn
    from patchradar.oracle import _check_bijective

    f1 = FunctionIR(
        0x1000, 1, "fn1", True, [NormInsn(0x1000, "c3", "ret", "ret", "ret")], "h1", [], [], 1
    )
    f2 = FunctionIR(
        0x1010, 1, "fn2", True, [NormInsn(0x1010, "c3", "ret", "ret", "ret")], "h2", [], [], 1
    )

    # Overlap: RVA 0x1000 present in both unchanged and removed must FAIL
    ok, detail = _check_bijective(
        unchanged=[FuncMatch("unchanged", f1, f1, 1.0, "tier1_symbol")],
        modified=[],
        added=[],
        removed=[FuncMatch("removed", f1, None, 0.0, "unmatched")],
        funcs_v1=[f1, f2],
        funcs_v2=[f1],
    )
    assert ok is False
    assert "overlap" in detail

    # Duplicate input RVA in v1 must FAIL
    ok_dup, detail_dup = _check_bijective(
        unchanged=[FuncMatch("unchanged", f1, f1, 1.0, "tier1_symbol")],
        modified=[],
        added=[],
        removed=[FuncMatch("removed", f1, None, 0.0, "unmatched")],
        funcs_v1=[f1, f1],
        funcs_v2=[f1],
    )
    assert ok_dup is False
    assert "duplicate" in detail_dup


def test_diff_binaries_rejects_mismatched_formats() -> None:
    import pytest

    from patchradar.errors import AnalysisError

    pairs = make_demo_patch_pairs()
    pe_bin = load_binary_bytes(pairs["codec"][0], name="codec_v1.dll")
    elf_bin = load_binary_bytes(pairs["daemon"][0], name="daemon_v1.elf")
    with pytest.raises(AnalysisError, match="different formats"):
        diff_binaries(pe_bin, elf_bin)
