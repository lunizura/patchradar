from __future__ import annotations

from patchradar.models import (
    SEVERITY_RANK,
    FindingKind,
    FuncMatch,
    MitigationProfile,
    NormInsn,
    SecurityFinding,
    Severity,
)

_UNSAFE_SINKS = frozenset(
    {"strcpy", "strcat", "sprintf", "vsprintf", "gets", "wcscpy", "wcscat", "scanf"}
)
_SAFE_SINKS = frozenset(
    {
        "strncpy",
        "strncat",
        "snprintf",
        "vsnprintf",
        "fgets",
        "strcpy_s",
        "strcat_s",
        "snprintf_s",
        "memcpy_s",
    }
)
_ALLOC_SINKS = frozenset(
    {"malloc", "calloc", "realloc", "HeapAlloc", "LocalAlloc", "VirtualAlloc", "_Znwm", "_Znam"}
)
_COPY_SINKS = frozenset(
    {
        "memcpy",
        "memmove",
        "wmemcpy",
        "RtlCopyMemory",
        "CopyMemory",
        "strncpy",
        "snprintf",
        "vsnprintf",
        "strcpy_s",
        "memcpy_s",
    }
)

_RISK_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 35.0,
    Severity.HIGH: 20.0,
    Severity.MEDIUM: 10.0,
    Severity.LOW: 4.0,
    Severity.INFO: 0.0,
}


def compute_risk_score(findings: list[SecurityFinding]) -> float:
    total = sum(_RISK_WEIGHTS[f.severity] for f in findings)
    return min(100.0, round(total, 2))


def _is_int_overflow_guard(insns: list[NormInsn], idx: int) -> bool:
    insn = insns[idx]
    is_ovf_jcc = insn.op_kind == "jcc_overflow"
    is_carry_jcc = (
        insn.mnemonic in ("jb", "jc", "jae", "jnc") and idx > 0 and insns[idx - 1].op_kind == "alu"
    )
    if not (is_ovf_jcc or is_carry_jcc):
        return False
    return any(insns[k].op_kind == "alu" for k in range(max(0, idx - 2), idx))


def _is_zero_or_null_test(insn: NormInsn) -> bool:
    if insn.op_kind != "cmp_test":
        return False
    if insn.mnemonic == "cmp":
        return insn.norm_sig.endswith(" imm:0x0")
    if insn.mnemonic == "test":
        body = insn.norm_sig[len("test ") :] if insn.norm_sig.startswith("test ") else ""
        operands = [op.strip() for op in body.split(",")]
        if len(operands) == 2 and operands[0] and operands[0] == operands[1]:
            return not operands[0].startswith("imm:") and not operands[0].startswith("[")
    return False


def _is_post_call_null_check(insns: list[NormInsn], idx: int) -> bool:
    if idx < 2:
        return False
    insn = insns[idx]
    if insn.op_kind != "jcc_eq" or insn.mnemonic not in ("je", "jz", "jne", "jnz"):
        return False
    if not _is_zero_or_null_test(insns[idx - 1]):
        return False
    return insns[idx - 2].op_kind == "call" or (
        idx >= 3 and insns[idx - 2].op_kind == "mov_lea" and insns[idx - 3].op_kind == "call"
    )


def classify_security_findings(
    *,
    modified: list[FuncMatch],
    added: list[FuncMatch],
    mitigations_v1: MitigationProfile,
    mitigations_v2: MitigationProfile,
) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []

    for match in modified:
        f1 = match.fn_v1
        f2 = match.fn_v2
        if f1 is None or f2 is None:
            continue

        inserted_rvas = {
            dl.v2_rva for dl in match.diff_lines if dl.tag == "insert" and dl.v2_rva is not None
        }

        # 1. UNSAFE_SINK_REPLACED (CRITICAL)
        unsafe_calls_v1 = [
            ins.callee_symbol for ins in f1.insns if ins.callee_symbol in _UNSAFE_SINKS
        ]
        unsafe_calls_v2 = [
            ins.callee_symbol for ins in f2.insns if ins.callee_symbol in _UNSAFE_SINKS
        ]
        safe_calls_v1 = [ins.callee_symbol for ins in f1.insns if ins.callee_symbol in _SAFE_SINKS]
        safe_calls_v2 = [ins.callee_symbol for ins in f2.insns if ins.callee_symbol in _SAFE_SINKS]
        safe_inserted = any(
            ins.rva in inserted_rvas and ins.callee_symbol in _SAFE_SINKS for ins in f2.insns
        )
        if len(unsafe_calls_v2) < len(unsafe_calls_v1) and (
            len(safe_calls_v2) > len(safe_calls_v1) or safe_inserted
        ):
            unsafe_v1 = [imp for imp in f1.imports_called if imp in _UNSAFE_SINKS]
            unsafe_v2 = [imp for imp in f2.imports_called if imp in _UNSAFE_SINKS]
            safe_v1 = [imp for imp in f1.imports_called if imp in _SAFE_SINKS]
            safe_v2 = [imp for imp in f2.imports_called if imp in _SAFE_SINKS]
            removed_unsafe = sorted(set(unsafe_v1) - set(unsafe_v2)) or sorted(set(unsafe_calls_v1))
            added_safe = sorted(set(safe_v2) - set(safe_v1)) or sorted(set(safe_calls_v2))
            findings.append(
                SecurityFinding(
                    kind=FindingKind.UNSAFE_SINK_REPLACED,
                    severity=Severity.CRITICAL,
                    func_name=f2.name,
                    rva_v1=f1.rva,
                    rva_v2=f2.rva,
                    summary=(
                        f"Unsafe sink(s) {', '.join(removed_unsafe)} replaced with "
                        f"{', '.join(added_safe)} in {f2.name}"
                    ),
                    evidence=[f"v1 imports: {unsafe_v1}", f"v2 imports: {safe_v2}"],
                    confidence=0.95,
                )
            )

        # 2. INT_OVERFLOW_GUARD_ADDED (HIGH)
        has_alloc = bool(set(f2.imports_called) & _ALLOC_SINKS)
        ovf_v1 = sum(1 for i in range(len(f1.insns)) if _is_int_overflow_guard(f1.insns, i))
        ovf_v2 = sum(1 for i in range(len(f2.insns)) if _is_int_overflow_guard(f2.insns, i))
        if ovf_v2 > ovf_v1:
            for idx, insn in enumerate(f2.insns):
                if insn.rva not in inserted_rvas:
                    continue
                if not _is_int_overflow_guard(f2.insns, idx):
                    continue
                followed_by_sink = any(
                    f2.insns[k].op_kind in ("mem_write", "call")
                    for k in range(idx + 1, len(f2.insns))
                )
                if has_alloc or followed_by_sink:
                    findings.append(
                        SecurityFinding(
                            kind=FindingKind.INT_OVERFLOW_GUARD_ADDED,
                            severity=Severity.HIGH,
                            func_name=f2.name,
                            rva_v1=f1.rva,
                            rva_v2=f2.rva,
                            summary=(
                                f"Integer overflow guard ({insn.norm_sig}) added after arithmetic "
                                f"in {f2.name}"
                            ),
                            evidence=[
                                f"prev: {f2.insns[idx - 1].norm_sig}",
                                f"guard: {insn.norm_sig} @ 0x{insn.rva:x}",
                            ],
                            confidence=0.90,
                        )
                    )
                    break

        # 3. BOUNDS_CHECK_ADDED (HIGH)
        bounds_v1 = sum(1 for i in f1.insns if i.op_kind == "jcc_bounds")
        bounds_v2 = sum(1 for i in f2.insns if i.op_kind == "jcc_bounds")
        has_write_or_copy = any(i.op_kind == "mem_write" for i in f2.insns) or bool(
            set(f2.imports_called) & _COPY_SINKS
        )
        if bounds_v2 > bounds_v1 and has_write_or_copy:
            for idx, insn in enumerate(f2.insns):
                if insn.op_kind != "jcc_bounds":
                    continue
                if idx == 0:
                    continue
                prev = f2.insns[idx - 1]
                if prev.op_kind == "cmp_test" and (
                    insn.rva in inserted_rvas or prev.rva in inserted_rvas
                ):
                    findings.append(
                        SecurityFinding(
                            kind=FindingKind.BOUNDS_CHECK_ADDED,
                            severity=Severity.HIGH,
                            func_name=f2.name,
                            rva_v1=f1.rva,
                            rva_v2=f2.rva,
                            summary=f"Bounds check ({prev.norm_sig}; {insn.norm_sig}) added in {f2.name}",
                            evidence=[
                                f"{prev.norm_sig} @ 0x{prev.rva:x}",
                                f"{insn.norm_sig} @ 0x{insn.rva:x}",
                            ],
                            confidence=0.90,
                        )
                    )
                    break

        # 4. NULL_CHECK_ADDED (MEDIUM)
        null_v1 = sum(1 for i in range(len(f1.insns)) if _is_post_call_null_check(f1.insns, i))
        null_v2 = sum(1 for i in range(len(f2.insns)) if _is_post_call_null_check(f2.insns, i))
        if null_v2 > null_v1:
            for idx, insn in enumerate(f2.insns):
                if not _is_post_call_null_check(f2.insns, idx):
                    continue
                prev_cmp = f2.insns[idx - 1]
                if prev_cmp.rva not in inserted_rvas and insn.rva not in inserted_rvas:
                    continue
                findings.append(
                    SecurityFinding(
                        kind=FindingKind.NULL_CHECK_ADDED,
                        severity=Severity.MEDIUM,
                        func_name=f2.name,
                        rva_v1=f1.rva,
                        rva_v2=f2.rva,
                        summary=(
                            f"Post-call NULL check ({prev_cmp.norm_sig}; {insn.norm_sig}) "
                            f"added in {f2.name}"
                        ),
                        evidence=[
                            f"{prev_cmp.norm_sig} @ 0x{prev_cmp.rva:x}",
                            f"{insn.norm_sig} @ 0x{insn.rva:x}",
                        ],
                        confidence=0.85,
                    )
                )
                break

    # 5. Mitigation regressions / hardenings
    mit_fields = (
        ("aslr", "ASLR"),
        ("nx", "NX/DEP"),
        ("cfg_or_relro", "CFG/RELRO"),
        ("stack_cookie", "Stack Cookie"),
    )
    for attr, label in mit_fields:
        v1_val = getattr(mitigations_v1, attr)
        v2_val = getattr(mitigations_v2, attr)
        if v1_val and not v2_val:
            findings.append(
                SecurityFinding(
                    kind=FindingKind.MITIGATION_REGRESSION,
                    severity=Severity.HIGH,
                    func_name="<binary>",
                    rva_v1=None,
                    rva_v2=None,
                    summary=f"Binary mitigation regression: {label} disabled in v2",
                    evidence=[f"{attr}: {v1_val} -> {v2_val}"],
                    confidence=1.0,
                )
            )
        elif not v1_val and v2_val:
            findings.append(
                SecurityFinding(
                    kind=FindingKind.MITIGATION_HARDENED,
                    severity=Severity.INFO,
                    func_name="<binary>",
                    rva_v1=None,
                    rva_v2=None,
                    summary=f"Binary mitigation hardened: {label} enabled in v2",
                    evidence=[f"{attr}: {v1_val} -> {v2_val}"],
                    confidence=1.0,
                )
            )

    # 6. Attack surface added (newly exported functions in v2)
    for match in added:
        f2 = match.fn_v2
        if f2 is not None and f2.is_exported:
            findings.append(
                SecurityFinding(
                    kind=FindingKind.ATTACK_SURFACE_ADDED,
                    severity=Severity.LOW,
                    func_name=f2.name,
                    rva_v1=None,
                    rva_v2=f2.rva,
                    summary=f"Newly exported function {f2.name} added to attack surface",
                    evidence=[f"export {f2.name} @ 0x{f2.rva:x} ({f2.size} bytes)"],
                    confidence=1.0,
                )
            )

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.func_name, f.kind.value))
    return findings
