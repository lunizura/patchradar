from __future__ import annotations

from dataclasses import dataclass

from patchradar.analyzer import analyze_binary
from patchradar.binary_loader import load_binary_bytes
from patchradar.matcher import diff_binaries, match_functions
from patchradar.models import FindingKind, FuncMatch, FunctionIR, PatchDiffReport
from patchradar.synthetic_patches import make_demo_patch_pairs, make_relocated_pe64_clone


@dataclass(frozen=True)
class GateOutcome:
    gate: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class OracleReport:
    passed: bool
    gates: list[GateOutcome]


def _check_bijective(
    unchanged: list[FuncMatch],
    modified: list[FuncMatch],
    added: list[FuncMatch],
    removed: list[FuncMatch],
    funcs_v1: list[FunctionIR],
    funcs_v2: list[FunctionIR],
    report: PatchDiffReport | None = None,
) -> tuple[bool, str]:
    v1_rvas = [f.rva for f in funcs_v1]
    v2_rvas = [f.rva for f in funcs_v2]
    if len(set(v1_rvas)) != len(v1_rvas):
        return False, "duplicate function RVA in v1"
    if len(set(v2_rvas)) != len(v2_rvas):
        return False, "duplicate function RVA in v2"

    unchanged_v1: set[int] = set()
    unchanged_v2: set[int] = set()
    for m in unchanged:
        if m.status != "unchanged" or m.fn_v1 is None or m.fn_v2 is None:
            return False, "unchanged match invalid"
        if m.fn_v1.rva in unchanged_v1 or m.fn_v2.rva in unchanged_v2:
            return False, "duplicate function in unchanged"
        unchanged_v1.add(m.fn_v1.rva)
        unchanged_v2.add(m.fn_v2.rva)

    modified_v1: set[int] = set()
    modified_v2: set[int] = set()
    for m in modified:
        if m.status != "modified" or m.fn_v1 is None or m.fn_v2 is None:
            return False, "modified match missing fn_v1 or fn_v2"
        if m.fn_v1.rva in modified_v1 or m.fn_v2.rva in modified_v2:
            return False, "duplicate function in modified"
        modified_v1.add(m.fn_v1.rva)
        modified_v2.add(m.fn_v2.rva)

    removed_v1: set[int] = set()
    for m in removed:
        if m.status != "removed" or m.fn_v1 is None or m.fn_v2 is not None:
            return False, "removed match invalid"
        if m.fn_v1.rva in removed_v1:
            return False, "duplicate function in removed"
        removed_v1.add(m.fn_v1.rva)

    added_v2: set[int] = set()
    for m in added:
        if m.status != "added" or m.fn_v2 is None or m.fn_v1 is not None:
            return False, "added match invalid"
        if m.fn_v2.rva in added_v2:
            return False, "duplicate function in added"
        added_v2.add(m.fn_v2.rva)

    # Explicit pairwise disjointness across unchanged, modified, removed (v1) and added (v2)
    if unchanged_v1 & modified_v1:
        return False, "v1 overlap between unchanged and modified"
    if unchanged_v1 & removed_v1:
        return False, "v1 overlap between unchanged and removed"
    if modified_v1 & removed_v1:
        return False, "v1 overlap between modified and removed"
    if unchanged_v2 & modified_v2:
        return False, "v2 overlap between unchanged and modified"
    if unchanged_v2 & added_v2:
        return False, "v2 overlap between unchanged and added"
    if modified_v2 & added_v2:
        return False, "v2 overlap between modified and added"

    n1 = len(funcs_v1)
    n2 = len(funcs_v2)
    if (unchanged_v1 | modified_v1 | removed_v1) != set(v1_rvas):
        return False, "v1 partition does not cover exact v1 function set"
    if (unchanged_v2 | modified_v2 | added_v2) != set(v2_rvas):
        return False, "v2 partition does not cover exact v2 function set"
    if len(unchanged) + len(modified) + len(removed) != n1:
        return (
            False,
            f"v1 accounting mismatch: {len(unchanged)}+{len(modified)}+{len(removed)} != {n1}",
        )
    if len(unchanged) + len(modified) + len(added) != n2:
        return (
            False,
            f"v2 accounting mismatch: {len(unchanged)}+{len(modified)}+{len(added)} != {n2}",
        )
    if report is not None:
        if (
            report.unchanged_count != len(unchanged)
            or len(report.modified) != len(modified)
            or len(report.added) != len(added)
            or len(report.removed) != len(removed)
        ):
            return False, "report counts disagree with match_functions partition"
    return True, f"v1={n1}, v2={n2} accounted bijectively"


def verify_diff_engine() -> OracleReport:
    pairs = make_demo_patch_pairs()
    codec_v1_bytes, codec_v2_bytes = pairs["codec"]
    daemon_v1_bytes, daemon_v2_bytes = pairs["daemon"]

    gates: list[GateOutcome] = []

    # Gate 1: 0% Relocation Noise Invariant
    orig_pe = load_binary_bytes(codec_v1_bytes, name="codec_v1.dll")
    orig_funcs = analyze_binary(orig_pe)
    shifted_bytes = make_relocated_pe64_clone(
        codec_v1_bytes, text_shift=0x100, rdata_shift=0x1000, pad_bytes=64
    )
    shifted_pe = load_binary_bytes(shifted_bytes, name="codec_v1_reloc.dll")
    reloc_report = diff_binaries(orig_pe, shifted_pe)

    gate1_ok = (
        len(reloc_report.modified) == 0
        and len(reloc_report.added) == 0
        and len(reloc_report.removed) == 0
        and reloc_report.unchanged_count == len(orig_funcs)
    )
    gates.append(
        GateOutcome(
            gate="Gate 1: 0% Relocation Noise Invariant",
            passed=gate1_ok,
            detail=(
                f"unchanged={reloc_report.unchanged_count}/{len(orig_funcs)}, "
                f"modified={len(reloc_report.modified)}, "
                f"added={len(reloc_report.added)}, removed={len(reloc_report.removed)}"
            ),
        )
    )

    # Gate 2: Bijective Matching & Diff Accounting
    c1 = load_binary_bytes(codec_v1_bytes, name="codec_v1.dll")
    c2 = load_binary_bytes(codec_v2_bytes, name="codec_v2.dll")
    funcs_c1 = analyze_binary(c1)
    funcs_c2 = analyze_binary(c2)
    u_c, m_c, a_c, r_c = match_functions(funcs_c1, funcs_c2)
    codec_report = diff_binaries(c1, c2)
    ok_c, msg_c = _check_bijective(u_c, m_c, a_c, r_c, funcs_c1, funcs_c2, codec_report)

    d1 = load_binary_bytes(daemon_v1_bytes, name="daemon_v1.elf")
    d2 = load_binary_bytes(daemon_v2_bytes, name="daemon_v2.elf")
    funcs_d1 = analyze_binary(d1)
    funcs_d2 = analyze_binary(d2)
    u_d, m_d, a_d, r_d = match_functions(funcs_d1, funcs_d2)
    daemon_report = diff_binaries(d1, d2)
    ok_d, msg_d = _check_bijective(u_d, m_d, a_d, r_d, funcs_d1, funcs_d2, daemon_report)

    gates.append(
        GateOutcome(
            gate="Gate 2: Bijective Matching & Diff Accounting",
            passed=ok_c and ok_d,
            detail=f"PE32+: {msg_c}; ELF64: {msg_d}",
        )
    )

    # Gate 3: Synthetic 1-Day CVE Recall
    codec_kinds = {f.kind for f in codec_report.findings}
    daemon_kinds = {f.kind for f in daemon_report.findings}
    expected_codec = {
        FindingKind.UNSAFE_SINK_REPLACED,
        FindingKind.BOUNDS_CHECK_ADDED,
        FindingKind.INT_OVERFLOW_GUARD_ADDED,
        FindingKind.MITIGATION_HARDENED,
    }
    expected_daemon = {
        FindingKind.UNSAFE_SINK_REPLACED,
        FindingKind.BOUNDS_CHECK_ADDED,
    }
    missing_codec = expected_codec - codec_kinds
    missing_daemon = expected_daemon - daemon_kinds
    gate3_ok = not missing_codec and not missing_daemon
    gates.append(
        GateOutcome(
            gate="Gate 3: Synthetic 1-Day CVE Recall",
            passed=gate3_ok,
            detail=(
                f"PE32+ found={[k.value for k in sorted(codec_kinds, key=lambda x: x.value)]}; "
                f"ELF64 found={[k.value for k in sorted(daemon_kinds, key=lambda x: x.value)]}"
            ),
        )
    )

    return OracleReport(passed=all(g.passed for g in gates), gates=gates)
