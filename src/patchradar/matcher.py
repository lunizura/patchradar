from __future__ import annotations

from difflib import SequenceMatcher
from pathlib import Path

from patchradar.analyzer import analyze_binary
from patchradar.binary_loader import LoadedBinary, load_binary
from patchradar.errors import AnalysisError
from patchradar.models import DiffLine, FuncMatch, FunctionIR, PatchDiffReport
from patchradar.security_rules import classify_security_findings, compute_risk_score


def _is_synthetic_name(name: str) -> bool:
    return name.startswith("sub_")


def _build_diff_lines(fn1: FunctionIR, fn2: FunctionIR) -> tuple[float, list[DiffLine]]:
    sigs1 = [i.norm_sig for i in fn1.insns]
    sigs2 = [i.norm_sig for i in fn2.insns]
    sm = SequenceMatcher(None, sigs1, sigs2, autojunk=False)
    ratio = sm.ratio()
    diff_lines: list[DiffLine] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for k in range(i2 - i1):
                ins1 = fn1.insns[i1 + k]
                ins2 = fn2.insns[j1 + k]
                diff_lines.append(
                    DiffLine(
                        tag="equal",
                        v1_rva=ins1.rva,
                        v2_rva=ins2.rva,
                        v1_text=ins1.norm_sig,
                        v2_text=ins2.norm_sig,
                    )
                )
        elif tag == "delete":
            for k in range(i1, i2):
                ins1 = fn1.insns[k]
                diff_lines.append(
                    DiffLine(
                        tag="delete",
                        v1_rva=ins1.rva,
                        v2_rva=None,
                        v1_text=ins1.norm_sig,
                        v2_text="",
                    )
                )
        elif tag == "insert":
            for k in range(j1, j2):
                ins2 = fn2.insns[k]
                diff_lines.append(
                    DiffLine(
                        tag="insert",
                        v1_rva=None,
                        v2_rva=ins2.rva,
                        v1_text="",
                        v2_text=ins2.norm_sig,
                    )
                )
        elif tag == "replace":
            for k in range(i1, i2):
                ins1 = fn1.insns[k]
                diff_lines.append(
                    DiffLine(
                        tag="delete",
                        v1_rva=ins1.rva,
                        v2_rva=None,
                        v1_text=ins1.norm_sig,
                        v2_text="",
                    )
                )
            for k in range(j1, j2):
                ins2 = fn2.insns[k]
                diff_lines.append(
                    DiffLine(
                        tag="insert",
                        v1_rva=None,
                        v2_rva=ins2.rva,
                        v1_text="",
                        v2_text=ins2.norm_sig,
                    )
                )
    return ratio, diff_lines


def match_functions(
    funcs_v1: list[FunctionIR], funcs_v2: list[FunctionIR]
) -> tuple[list[FuncMatch], list[FuncMatch], list[FuncMatch], list[FuncMatch]]:
    used1: set[int] = set()
    used2: set[int] = set()
    unchanged: list[FuncMatch] = []
    modified: list[FuncMatch] = []

    # Tier 1: Exact Named Symbol / Export (preferring exact norm_hash first for duplicate static names)
    v2_by_name: dict[str, list[int]] = {}
    for j, f2 in enumerate(funcs_v2):
        if not _is_synthetic_name(f2.name):
            v2_by_name.setdefault(f2.name, []).append(j)

    for i, f1 in enumerate(funcs_v1):
        if _is_synthetic_name(f1.name):
            continue
        for j in v2_by_name.get(f1.name, []):
            if j not in used2 and funcs_v2[j].norm_hash == f1.norm_hash:
                used1.add(i)
                used2.add(j)
                unchanged.append(
                    FuncMatch(
                        status="unchanged",
                        fn_v1=f1,
                        fn_v2=funcs_v2[j],
                        similarity=1.0,
                        match_tier="tier1_symbol",
                    )
                )
                break

    for i, f1 in enumerate(funcs_v1):
        if i in used1 or _is_synthetic_name(f1.name):
            continue
        candidates = [j for j in v2_by_name.get(f1.name, []) if j not in used2]
        if not candidates:
            continue
        if len(candidates) == 1:
            j = candidates[0]
        else:
            sigs1 = [ins.norm_sig for ins in f1.insns]
            j = max(
                candidates,
                key=lambda cj: SequenceMatcher(
                    None, sigs1, [ins.norm_sig for ins in funcs_v2[cj].insns], autojunk=False
                ).ratio(),
            )
        f2 = funcs_v2[j]
        used1.add(i)
        used2.add(j)
        ratio, dlines = _build_diff_lines(f1, f2)
        modified.append(
            FuncMatch(
                status="modified",
                fn_v1=f1,
                fn_v2=f2,
                similarity=ratio,
                match_tier="tier1_symbol",
                diff_lines=dlines,
            )
        )

    # Tier 2: Exact norm_hash match on remaining unmatched functions
    v2_by_hash: dict[str, list[int]] = {}
    for j, f2 in enumerate(funcs_v2):
        if j not in used2:
            v2_by_hash.setdefault(f2.norm_hash, []).append(j)

    n1 = max(1, len(funcs_v1))
    n2 = max(1, len(funcs_v2))
    for i, f1 in enumerate(funcs_v1):
        if i in used1:
            continue
        cand_js = [j for j in v2_by_hash.get(f1.norm_hash, []) if j not in used2]
        if not cand_js:
            continue
        rel1 = i / n1
        best_j = min(cand_js, key=lambda j: (abs((j / n2) - rel1), j))
        used1.add(i)
        used2.add(best_j)
        unchanged.append(
            FuncMatch(
                status="unchanged",
                fn_v1=f1,
                fn_v2=funcs_v2[best_j],
                similarity=1.0,
                match_tier="tier2_hash",
            )
        )

    # Tier 3: String-Xref + Import Anchor Match
    tier3_pairs: list[tuple[float, int, int, float]] = []
    for i, f1 in enumerate(funcs_v1):
        if i in used1:
            continue
        s1 = set(f1.strings_used)
        im1 = set(f1.imports_called)
        if not s1 and not im1:
            continue
        sigs1 = [ins.norm_sig for ins in f1.insns]
        for j, f2 in enumerate(funcs_v2):
            if j in used2:
                continue
            s2 = set(f2.strings_used)
            im2 = set(f2.imports_called)
            if not ((s1 & s2) or (im1 & im2)):
                continue
            str_jac = (len(s1 & s2) / len(s1 | s2)) if (s1 or s2) else 0.0
            imp_jac = (len(im1 & im2) / len(im1 | im2)) if (im1 or im2) else 0.0
            anchor_score = str_jac if (s1 & s2) else imp_jac
            if (s1 & s2) and (im1 & im2):
                anchor_score = 0.6 * str_jac + 0.4 * imp_jac
            sigs2 = [ins.norm_sig for ins in f2.insns]
            seq_ratio = SequenceMatcher(None, sigs1, sigs2, autojunk=False).ratio()
            composite = 0.45 * anchor_score + 0.55 * seq_ratio
            if composite >= 0.60:
                tier3_pairs.append((composite, i, j, seq_ratio))

    tier3_pairs.sort(key=lambda x: (-x[0], x[1], x[2]))
    for _score, i, j, _seq in tier3_pairs:
        if i in used1 or j in used2:
            continue
        used1.add(i)
        used2.add(j)
        f1 = funcs_v1[i]
        f2 = funcs_v2[j]
        ratio, dlines = _build_diff_lines(f1, f2)
        modified.append(
            FuncMatch(
                status="modified",
                fn_v1=f1,
                fn_v2=f2,
                similarity=ratio,
                match_tier="tier3_anchor",
                diff_lines=dlines,
            )
        )

    # Tier 4: Instruction SequenceMatcher Similarity
    tier4_pairs: list[tuple[float, int, int]] = []
    for i, f1 in enumerate(funcs_v1):
        if i in used1:
            continue
        sigs1 = [ins.norm_sig for ins in f1.insns]
        for j, f2 in enumerate(funcs_v2):
            if j in used2:
                continue
            sigs2 = [ins.norm_sig for ins in f2.insns]
            ratio = SequenceMatcher(None, sigs1, sigs2, autojunk=False).ratio()
            if ratio >= 0.60:
                tier4_pairs.append((ratio, i, j))

    tier4_pairs.sort(key=lambda x: (-x[0], x[1], x[2]))
    for ratio, i, j in tier4_pairs:
        if i in used1 or j in used2:
            continue
        used1.add(i)
        used2.add(j)
        f1 = funcs_v1[i]
        f2 = funcs_v2[j]
        if ratio == 1.0 and f1.norm_hash == f2.norm_hash:
            unchanged.append(
                FuncMatch(
                    status="unchanged",
                    fn_v1=f1,
                    fn_v2=f2,
                    similarity=1.0,
                    match_tier="tier4_seq",
                )
            )
        else:
            exact_ratio, dlines = _build_diff_lines(f1, f2)
            modified.append(
                FuncMatch(
                    status="modified",
                    fn_v1=f1,
                    fn_v2=f2,
                    similarity=exact_ratio,
                    match_tier="tier4_seq",
                    diff_lines=dlines,
                )
            )

    removed = [
        FuncMatch(
            status="removed",
            fn_v1=f1,
            fn_v2=None,
            similarity=0.0,
            match_tier="unmatched",
        )
        for i, f1 in enumerate(funcs_v1)
        if i not in used1
    ]
    added = [
        FuncMatch(
            status="added",
            fn_v1=None,
            fn_v2=f2,
            similarity=0.0,
            match_tier="unmatched",
        )
        for j, f2 in enumerate(funcs_v2)
        if j not in used2
    ]
    return unchanged, modified, added, removed


def diff_binaries(
    v1: LoadedBinary | str | Path,
    v2: LoadedBinary | str | Path,
) -> PatchDiffReport:
    b1 = v1 if isinstance(v1, LoadedBinary) else load_binary(v1)
    b2 = v2 if isinstance(v2, LoadedBinary) else load_binary(v2)
    if b1.format != b2.format:
        raise AnalysisError(
            f"Cannot diff binaries of different formats: {b1.name} ({b1.format}) vs "
            f"{b2.name} ({b2.format})"
        )

    funcs_v1 = analyze_binary(b1)
    funcs_v2 = analyze_binary(b2)
    unchanged, modified, added, removed = match_functions(funcs_v1, funcs_v2)

    findings = classify_security_findings(
        modified=modified,
        added=added,
        mitigations_v1=b1.mitigations,
        mitigations_v2=b2.mitigations,
    )
    risk_score = compute_risk_score(findings)

    return PatchDiffReport(
        format=b2.format,
        v1_name=b1.name,
        v2_name=b2.name,
        mitigations_v1=b1.mitigations,
        mitigations_v2=b2.mitigations,
        unchanged_count=len(unchanged),
        modified=modified,
        added=added,
        removed=removed,
        findings=findings,
        risk_score=risk_score,
    )
