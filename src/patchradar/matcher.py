from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter
from difflib import SequenceMatcher
from math import ceil
from pathlib import Path

from patchradar.analyzer import analyze_binary
from patchradar.binary_loader import LoadedBinary, load_binary
from patchradar.errors import AnalysisError
from patchradar.models import DiffLine, FuncMatch, FunctionIR, PatchDiffReport
from patchradar.security_rules import classify_security_findings, compute_risk_score

# Matching budgets.  Tier 3/4 candidate evaluation is exact (upper-bound
# prefilters never drop a pair whose true ratio clears the threshold)
# until these budgets are hit; beyond them, candidates are evaluated
# best-first by upper bound and the rest are left unmatched rather than
# spending unbounded time on a heavily recompiled / crafted binary.
_MAX_MATCH_EVALS = 100_000
_EXACT_PAIR_LIMIT = 1_000_000
# Above this instruction-count product, SequenceMatcher with autojunk=False
# is quadratic on repetitive code (50k identical insns took >60s), so diffs
# switch to a prefix/suffix-trim + block alignment approximation.
_LARGE_DIFF_PRODUCT = 4_000_000
_SIMILARITY_THRESHOLD = 0.60


def _is_synthetic_name(name: str) -> bool:
    return name.startswith("sub_")


def _large_opcodes(
    sigs1: list[str], sigs2: list[str]
) -> list[tuple[str, int, int, int, int]]:
    """Approximate diff opcodes for very large functions in near-linear time.

    Trims the common prefix/suffix (patch changes are usually localized),
    then aligns fixed-size instruction blocks in the remaining middle.
    """
    len1, len2 = len(sigs1), len(sigs2)
    start = 0
    shortest = min(len1, len2)
    while start < shortest and sigs1[start] == sigs2[start]:
        start += 1
    end1, end2 = len1, len2
    while end1 > start and end2 > start and sigs1[end1 - 1] == sigs2[end2 - 1]:
        end1 -= 1
        end2 -= 1

    opcodes: list[tuple[str, int, int, int, int]] = []
    if start:
        opcodes.append(("equal", 0, start, 0, start))

    mid1 = sigs1[start:end1]
    mid2 = sigs2[start:end2]
    if mid1 or mid2:
        if len(mid1) * len(mid2) <= _LARGE_DIFF_PRODUCT:
            sm = SequenceMatcher(None, mid1, mid2, autojunk=False)
            for tag, i1, i2, j1, j2 in sm.get_opcodes():
                opcodes.append((tag, i1 + start, i2 + start, j1 + start, j2 + start))
        else:
            block = max(16, ceil(max(len(mid1), len(mid2)) / 1200))
            blocks1 = [tuple(mid1[i : i + block]) for i in range(0, len(mid1), block)]
            blocks2 = [tuple(mid2[i : i + block]) for i in range(0, len(mid2), block)]
            sm = SequenceMatcher(None, blocks1, blocks2, autojunk=False)
            for tag, bi1, bi2, bj1, bj2 in sm.get_opcodes():
                i1 = start + bi1 * block
                i2 = min(start + bi2 * block, end1)
                j1 = start + bj1 * block
                j2 = min(start + bj2 * block, end2)
                if tag == "replace" and (i2 - i1) * (j2 - j1) <= _LARGE_DIFF_PRODUCT:
                    inner = SequenceMatcher(
                        None, sigs1[i1:i2], sigs2[j1:j2], autojunk=False
                    )
                    for itag, ii1, ii2, jj1, jj2 in inner.get_opcodes():
                        opcodes.append((itag, ii1 + i1, ii2 + i1, jj1 + j1, jj2 + j1))
                elif tag == "replace":
                    if i2 > i1:
                        opcodes.append(("delete", i1, i2, j1, j1))
                    if j2 > j1:
                        opcodes.append(("insert", i2, i2, j1, j2))
                else:
                    opcodes.append((tag, i1, i2, j1, j2))

    if end1 < len1:
        opcodes.append(("equal", end1, len1, end2, len2))
    return opcodes


def _seq_opcodes(
    sigs1: list[str], sigs2: list[str]
) -> list[tuple[str, int, int, int, int]]:
    if len(sigs1) * len(sigs2) > _LARGE_DIFF_PRODUCT:
        return _large_opcodes(sigs1, sigs2)
    return SequenceMatcher(None, sigs1, sigs2, autojunk=False).get_opcodes()


def _ratio_from_opcodes(
    opcodes: list[tuple[str, int, int, int, int]], len1: int, len2: int
) -> float:
    total = len1 + len2
    if total == 0:
        return 1.0
    matched = sum(i2 - i1 for tag, i1, i2, _j1, _j2 in opcodes if tag == "equal")
    return 2.0 * matched / total


def _seq_ratio(sigs1: list[str], sigs2: list[str]) -> float:
    if len(sigs1) * len(sigs2) > _LARGE_DIFF_PRODUCT:
        return _ratio_from_opcodes(
            _large_opcodes(sigs1, sigs2), len(sigs1), len(sigs2)
        )
    return SequenceMatcher(None, sigs1, sigs2, autojunk=False).ratio()


def _ratio_upper_bound(
    len1: int, counter1: Counter[str], len2: int, counter2: Counter[str]
) -> float:
    """Exact upper bound on SequenceMatcher ratio (length + multiset)."""
    total = len1 + len2
    if total == 0:
        return 1.0
    bound = 2.0 * min(len1, len2) / total
    if len(counter1) > len(counter2):
        counter1, counter2 = counter2, counter1
    get = counter2.get
    intersection = 0
    for sig, count in counter1.items():
        other = get(sig, 0)
        intersection += count if count < other else other
    return min(bound, 2.0 * intersection / total)


def _build_diff_lines(
    fn1: FunctionIR,
    fn2: FunctionIR,
    sigs1: list[str] | None = None,
    sigs2: list[str] | None = None,
) -> tuple[float, list[DiffLine]]:
    if sigs1 is None:
        sigs1 = [i.norm_sig for i in fn1.insns]
    if sigs2 is None:
        sigs2 = [i.norm_sig for i in fn2.insns]
    opcodes = _seq_opcodes(sigs1, sigs2)
    ratio = _ratio_from_opcodes(opcodes, len(sigs1), len(sigs2))
    diff_lines: list[DiffLine] = []
    for tag, i1, i2, j1, j2 in opcodes:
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

    # Precompute per-function signatures/counters/anchors once; the tier
    # loops below previously rebuilt them for every candidate pair.
    sigs_v1 = [[ins.norm_sig for ins in f.insns] for f in funcs_v1]
    sigs_v2 = [[ins.norm_sig for ins in f.insns] for f in funcs_v2]
    counters_v1 = [Counter(sigs) for sigs in sigs_v1]
    counters_v2 = [Counter(sigs) for sigs in sigs_v2]
    strings_v1 = [set(f.strings_used) for f in funcs_v1]
    strings_v2 = [set(f.strings_used) for f in funcs_v2]
    imports_v1 = [set(f.imports_called) for f in funcs_v1]
    imports_v2 = [set(f.imports_called) for f in funcs_v2]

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
            j = max(candidates, key=lambda cj: _seq_ratio(sigs_v1[i], sigs_v2[cj]))
        f2 = funcs_v2[j]
        used1.add(i)
        used2.add(j)
        ratio, dlines = _build_diff_lines(f1, f2, sigs_v1[i], sigs_v2[j])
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

    # Tier 3: String-Xref + Import Anchor Match.  Candidates come from an
    # inverted anchor index instead of an all-pairs scan; the composite
    # upper bound (anchor score + ratio upper bound) is exact, so no
    # qualifying pair is dropped before the evaluation budget.
    anchor_index: dict[tuple[str, str], list[int]] = {}
    for j in range(len(funcs_v2)):
        if j in used2:
            continue
        for token in strings_v2[j]:
            anchor_index.setdefault(("s", token), []).append(j)
        for token in imports_v2[j]:
            anchor_index.setdefault(("i", token), []).append(j)

    tier3_candidates: list[tuple[float, int, int, float]] = []
    for i in range(len(funcs_v1)):
        if i in used1:
            continue
        s1 = strings_v1[i]
        im1 = imports_v1[i]
        if not s1 and not im1:
            continue
        candidate_js: set[int] = set()
        for token in s1:
            candidate_js.update(anchor_index.get(("s", token), ()))
        for token in im1:
            candidate_js.update(anchor_index.get(("i", token), ()))
        for j in candidate_js:
            s2 = strings_v2[j]
            im2 = imports_v2[j]
            str_jac = (len(s1 & s2) / len(s1 | s2)) if (s1 or s2) else 0.0
            imp_jac = (len(im1 & im2) / len(im1 | im2)) if (im1 or im2) else 0.0
            anchor_score = str_jac if (s1 & s2) else imp_jac
            if (s1 & s2) and (im1 & im2):
                anchor_score = 0.6 * str_jac + 0.4 * imp_jac
            ratio_bound = _ratio_upper_bound(
                len(sigs_v1[i]), counters_v1[i], len(sigs_v2[j]), counters_v2[j]
            )
            composite_bound = 0.45 * anchor_score + 0.55 * ratio_bound
            if composite_bound >= _SIMILARITY_THRESHOLD:
                tier3_candidates.append((composite_bound, i, j, anchor_score))

    tier3_candidates.sort(key=lambda x: (-x[0], x[1], x[2]))
    tier3_pairs: list[tuple[float, int, int]] = []
    for _bound, i, j, anchor_score in tier3_candidates[:_MAX_MATCH_EVALS]:
        seq_ratio = _seq_ratio(sigs_v1[i], sigs_v2[j])
        composite = 0.45 * anchor_score + 0.55 * seq_ratio
        if composite >= _SIMILARITY_THRESHOLD:
            tier3_pairs.append((composite, i, j))

    tier3_pairs.sort(key=lambda x: (-x[0], x[1], x[2]))
    for _score, i, j in tier3_pairs:
        if i in used1 or j in used2:
            continue
        used1.add(i)
        used2.add(j)
        f1 = funcs_v1[i]
        f2 = funcs_v2[j]
        ratio, dlines = _build_diff_lines(f1, f2, sigs_v1[i], sigs_v2[j])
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

    # Tier 4: Instruction SequenceMatcher Similarity.  Exact candidate
    # generation (length window + ratio upper bound) while the unmatched
    # pair count is manageable; beyond that, candidates come from rare
    # signature / shared instruction-block indexes so the scan stays
    # near-linear instead of quadratic in the function count.
    unmatched1 = [i for i in range(len(funcs_v1)) if i not in used1]
    unmatched2 = [j for j in range(len(funcs_v2)) if j not in used2]
    tier4_candidates: list[tuple[float, int, int]] = []

    def _consider(i: int, j: int) -> None:
        bound = _ratio_upper_bound(
            len(sigs_v1[i]), counters_v1[i], len(sigs_v2[j]), counters_v2[j]
        )
        if bound >= _SIMILARITY_THRESHOLD:
            tier4_candidates.append((bound, i, j))

    if len(unmatched1) * len(unmatched2) <= _EXACT_PAIR_LIMIT:
        sorted2 = sorted(unmatched2, key=lambda j: len(sigs_v2[j]))
        sorted2_lens = [len(sigs_v2[j]) for j in sorted2]
        for i in unmatched1:
            len1 = len(sigs_v1[i])
            if len1 == 0:
                lo = hi = 0
            else:
                # ratio >= 0.6 requires 3/7 <= len2/len1 <= 7/3.
                lo = ceil(3 * len1 / 7)
                hi = (7 * len1) // 3
            left = bisect_left(sorted2_lens, lo)
            right = bisect_right(sorted2_lens, hi)
            for j in sorted2[left:right]:
                _consider(i, j)
    elif unmatched1 and unmatched2:
        rare_limit = max(20, len(unmatched2) // 50)
        sig_df: Counter[str] = Counter()
        block_df: Counter[tuple[str, ...]] = Counter()
        blocks_v2: dict[int, list[tuple[str, ...]]] = {}
        for j in unmatched2:
            sig_df.update(counters_v2[j].keys())
            sigs = sigs_v2[j]
            blocks = [tuple(sigs[k : k + 8]) for k in range(0, len(sigs) - 7, 8)]
            blocks_v2[j] = blocks
            block_df.update(set(blocks))
        sig_postings: dict[str, list[int]] = {}
        block_postings: dict[tuple[str, ...], list[int]] = {}
        for j in unmatched2:
            for sig in counters_v2[j]:
                if sig_df[sig] <= rare_limit:
                    sig_postings.setdefault(sig, []).append(j)
            for block in set(blocks_v2[j]):
                if block_df[block] <= rare_limit:
                    block_postings.setdefault(block, []).append(j)
        for i in unmatched1:
            candidate_js = set()
            for sig in counters_v1[i]:
                posting = sig_postings.get(sig)
                if posting:
                    candidate_js.update(posting)
            sigs = sigs_v1[i]
            for k in range(0, len(sigs) - 7, 8):
                posting = block_postings.get(tuple(sigs[k : k + 8]))
                if posting:
                    candidate_js.update(posting)
            for j in candidate_js:
                _consider(i, j)

    tier4_candidates.sort(key=lambda x: (-x[0], x[1], x[2]))
    tier4_pairs: list[tuple[float, int, int]] = []
    for _bound, i, j in tier4_candidates[:_MAX_MATCH_EVALS]:
        ratio = _seq_ratio(sigs_v1[i], sigs_v2[j])
        if ratio >= _SIMILARITY_THRESHOLD:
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
            exact_ratio, dlines = _build_diff_lines(f1, f2, sigs_v1[i], sigs_v2[j])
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
