from __future__ import annotations

import hashlib
from bisect import bisect_right, insort

from patchradar.binary_loader import MAX_FUNC_BOUNDS, LoadedBinary, SectionInfo
from patchradar.errors import AnalysisError
from patchradar.models import FunctionIR, NormInsn
from patchradar.x86_ild import DecodedInsn, decode_stream

# Total decoded instructions per binary.  Beyond this, the in-memory IR
# (not the input file) is the resource risk, so fail with a typed error
# instead of exhausting memory on a crafted or enormous code section.
MAX_TOTAL_INSNS = 8_000_000

_SINGLE_OPERAND_KEYS = frozenset(
    {"80", "81", "82", "83", "c0", "c1", "c6", "c7", "d0", "d1", "d2", "d3", "f6", "f7", "fe", "ff"}
)
_RM_FIRST_KEYS = frozenset(
    {
        "00",
        "01",
        "08",
        "09",
        "10",
        "11",
        "18",
        "19",
        "20",
        "21",
        "28",
        "29",
        "30",
        "31",
        "38",
        "39",
        "84",
        "85",
        "86",
        "87",
        "88",
        "89",
    }
)
_REG_IN_OPCODE_KEYS = frozenset(
    {f"{op:02x}" for op in range(0x50, 0x60)} | {f"{op:02x}" for op in range(0xB0, 0xC0)}
)

_REG64 = (
    "rax",
    "rcx",
    "rdx",
    "rbx",
    "rsp",
    "rbp",
    "rsi",
    "rdi",
    "r8",
    "r9",
    "r10",
    "r11",
    "r12",
    "r13",
    "r14",
    "r15",
)
_REG32 = (
    "eax",
    "ecx",
    "edx",
    "ebx",
    "esp",
    "ebp",
    "esi",
    "edi",
    "r8d",
    "r9d",
    "r10d",
    "r11d",
    "r12d",
    "r13d",
    "r14d",
    "r15d",
)
_PLT_SECTION_NAMES = frozenset({".plt", ".plt.sec", ".plt.got"})


def _compute_image_span(binary: LoadedBinary) -> int:
    max_end = 0
    for sec in binary.sections:
        span = max(sec.vsize, sec.raw_size)
        if span > 0:
            max_end = max(max_end, sec.rva + span)
    return max_end


def _is_image_addr(val: int, image_base: int, image_span: int) -> bool:
    if image_base <= 0 or image_span <= 0:
        return False
    uval = val & 0xFFFFFFFFFFFFFFFF
    return image_base <= uval < image_base + image_span


def _format_imm(insn: DecodedInsn, image_base: int, image_span: int) -> str | None:
    if insn.imm is None or insn.imm_size <= 0:
        return None
    mask = (1 << (insn.imm_size * 8)) - 1
    uimm = insn.imm & mask
    if insn.imm_size >= 4 and _is_image_addr(uimm, image_base, image_span):
        return "imm:ADDR"
    return f"imm:0x{uimm:x}"


def _reg_name(idx: int, is_64: bool) -> str:
    regs = _REG64 if is_64 else _REG32
    return regs[idx & 0xF]


def _format_modrm_operand(insn: DecodedInsn, image_base: int, image_span: int) -> str:
    if not insn.has_modrm or insn.mod is None or insn.rm is None:
        return ""
    rm_idx = insn.rm + (8 if insn.rex_b else 0)
    if insn.mod == 3:
        return _reg_name(rm_idx, insn.op_size_64)

    addr_regs = _REG32 if insn.addr_size_32 else _REG64
    base_part: str
    if insn.rm == 4 and insn.sib is not None:
        base_raw = insn.sib & 7
        index_raw = (insn.sib >> 3) & 7
        base = base_raw + (8 if insn.rex_b else 0)
        index = index_raw + (8 if insn.rex_x else 0)
        scale = 1 << ((insn.sib >> 6) & 3)
        parts: list[str] = []
        if not (insn.mod == 0 and base_raw == 5):
            parts.append(addr_regs[base])
        if not (index_raw == 4 and not insn.rex_x):
            idx_str = addr_regs[index] if scale == 1 else f"{addr_regs[index]}*{scale}"
            parts.append(idx_str)
        base_part = "+".join(parts) if parts else "abs"
    else:
        base_part = addr_regs[rm_idx]

    if insn.disp_size > 0 and insn.disp is not None and insn.disp != 0:
        if insn.disp_size >= 4 and _is_image_addr(insn.disp, image_base, image_span):
            disp_part = "+ADDR"
        elif insn.disp >= 0:
            disp_part = f"+0x{insn.disp:x}"
        else:
            disp_part = f"-0x{-insn.disp:x}"
    else:
        disp_part = ""
    return f"[{base_part}{disp_part}]"


def _normalize_insn(
    insn: DecodedInsn, binary: LoadedBinary, image_span: int | None = None
) -> NormInsn:
    span = _compute_image_span(binary) if image_span is None else image_span
    callee_symbol: str | None = None
    string_xref: str | None = None

    if insn.is_direct_call and insn.rel_target_rva is not None:
        target = insn.rel_target_rva
        if target in binary.plt_imports:
            callee_symbol = binary.plt_imports[target]
            norm_sig = f"call import:{callee_symbol}"
        else:
            norm_sig = "call func_internal"
    elif (
        insn.is_direct_jmp
        and insn.rel_target_rva is not None
        and insn.rel_target_rva in binary.plt_imports
    ):
        callee_symbol = binary.plt_imports[insn.rel_target_rva]
        norm_sig = f"jmp import:{callee_symbol}"
    elif (insn.is_indirect_call or insn.is_indirect_jmp) and insn.is_rip_rel:
        rip_target = insn.rip_target_rva
        if rip_target is not None and rip_target in binary.iat_imports:
            callee_symbol = binary.iat_imports[rip_target]
            op = "call" if insn.is_indirect_call else "jmp"
            norm_sig = f"{op} import:{callee_symbol}"
        else:
            norm_sig = f"{insn.mnemonic} [rip+global]"
    elif insn.is_rip_rel and insn.rip_target_rva is not None:
        rip_target = insn.rip_target_rva
        s = binary.read_cstring_at_rva(rip_target)
        if s is not None:
            string_xref = s
            base_sig = f"{insn.mnemonic} [rip+str:{s!r}]"
        elif rip_target in binary.iat_imports:
            callee_symbol = binary.iat_imports[rip_target]
            base_sig = f"{insn.mnemonic} [rip+import:{callee_symbol}]"
        else:
            base_sig = f"{insn.mnemonic} [rip+global]"
        imm_str = _format_imm(insn, binary.image_base, span)
        norm_sig = f"{base_sig}, {imm_str}" if imm_str is not None else base_sig
    elif insn.is_jcc or insn.is_direct_jmp:
        norm_sig = f"{insn.mnemonic} rel_branch"
    else:
        parts: list[str] = [insn.mnemonic]
        if insn.has_modrm and insn.reg is not None:
            rm_str = _format_modrm_operand(insn, binary.image_base, span)
            # Distinguish single-operand Grp1/Grp3/Grp5 vs two-operand instructions
            if insn.opcode_key in _SINGLE_OPERAND_KEYS:
                parts.append(rm_str)
            else:
                reg_idx = insn.reg + (8 if insn.rex_r else 0)
                reg_str = _reg_name(reg_idx, insn.op_size_64)
                if insn.opcode_key in _RM_FIRST_KEYS:
                    parts.append(f"{rm_str}, {reg_str}")
                else:
                    parts.append(f"{reg_str}, {rm_str}")
        elif insn.opcode_key in _REG_IN_OPCODE_KEYS:
            op_val = int(insn.opcode_key, 16)
            reg_idx = (op_val & 7) + (8 if insn.rex_b else 0)
            parts.append(_reg_name(reg_idx, insn.op_size_64 or (0x50 <= op_val <= 0x5F)))

        imm_str = _format_imm(insn, binary.image_base, span)
        if imm_str is not None:
            parts.append(imm_str)

        if len(parts) > 2:
            norm_sig = f"{parts[0]} {', '.join(parts[1:])}"
        elif len(parts) == 2:
            norm_sig = f"{parts[0]} {parts[1]}"
        else:
            norm_sig = parts[0]

    return NormInsn(
        insn.rva,
        insn.raw.hex(),
        insn.mnemonic,
        norm_sig,
        insn.op_kind,
        callee_symbol,
        string_xref,
    )


def _is_padding_insn(insn: DecodedInsn) -> bool:
    return insn.mnemonic in ("int3", "nop") or (len(insn.raw) > 0 and all(b == 0 for b in insn.raw))


def _trim_padding_insns(decoded: list[DecodedInsn]) -> list[DecodedInsn]:
    # Strip trailing int3/nop/zero-fill alignment padding
    end = len(decoded)
    while end > 0 and _is_padding_insn(decoded[end - 1]):
        end -= 1
    if end == 0:
        return decoded
    return decoded[:end]


def _count_basic_blocks(insns: list[DecodedInsn], func_start: int, func_end: int) -> int:
    if not insns:
        return 0
    leaders: set[int] = {insns[0].rva}
    for idx, insn in enumerate(insns):
        if insn.is_jcc or insn.is_direct_jmp:
            if insn.rel_target_rva is not None and func_start <= insn.rel_target_rva < func_end:
                leaders.add(insn.rel_target_rva)
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1].rva)
        elif insn.op_kind == "ret":
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1].rva)
    return max(1, len(leaders))


def _discover_stripped_bounds(binary: LoadedBinary) -> list[tuple[int, int, str | None]]:
    code_secs: list[SectionInfo] = [
        s for s in binary.code_sections() if s.name not in _PLT_SECTION_NAMES
    ]
    if not code_secs:
        return []

    def in_code_sec(rva: int) -> SectionInfo | None:
        for s in code_secs:
            if s.rva <= rva < s.rva + min(s.vsize or s.raw_size, s.raw_size):
                return s
        return None

    starts: set[int] = set()
    if binary.entry_rva and in_code_sec(binary.entry_rva):
        starts.add(binary.entry_rva)
    for rva in binary.exports_by_rva:
        if in_code_sec(rva):
            starts.add(rva)
    for rva in binary.symbols_by_rva:
        if in_code_sec(rva):
            starts.add(rva)

    # Discover internal E8 call targets
    for sec in code_secs:
        code = binary.raw_bytes[sec.raw_offset : sec.raw_offset + sec.raw_size]
        for insn in decode_stream(code, base_rva=sec.rva):
            if insn.is_direct_call and insn.rel_target_rva is not None:
                tgt = insn.rel_target_rva
                if tgt not in binary.plt_imports and in_code_sec(tgt) is not None:
                    starts.add(tgt)

    if not starts:
        # Fallback: treat each code section start as a function if non-padding
        for sec in code_secs:
            starts.add(sec.rva)

    sorted_starts = sorted(starts)
    bounds: list[tuple[int, int, str | None]] = []
    for idx, start_rva in enumerate(sorted_starts):
        sec = in_code_sec(start_rva)
        if sec is None:
            continue
        sec_end = sec.rva + min(sec.vsize or sec.raw_size, sec.raw_size)
        limit_rva = sec_end
        if idx + 1 < len(sorted_starts):
            next_start = sorted_starts[idx + 1]
            if sec.rva <= next_start <= sec_end:
                limit_rva = next_start
        if limit_rva <= start_rva:
            continue
        code = binary.read_rva(start_rva, limit_rva - start_rva)
        if not code:
            continue
        decoded = decode_stream(code, base_rva=start_rva)
        max_tgt = start_rva
        end_rva = limit_rva
        for d_idx, insn in enumerate(decoded):
            if (insn.is_jcc or insn.is_direct_jmp) and insn.rel_target_rva is not None:
                if start_rva <= insn.rel_target_rva < limit_rva:
                    max_tgt = max(max_tgt, insn.rel_target_rva)
            if insn.op_kind == "ret" or (insn.is_direct_jmp and insn.rva >= max_tgt):
                if insn.rva >= max_tgt:
                    # Check if followed by padding or end of slice
                    nxt = decoded[d_idx + 1] if d_idx + 1 < len(decoded) else None
                    if nxt is None or _is_padding_insn(nxt):
                        end_rva = insn.rva + insn.length
                        break
        name = binary.exports_by_rva.get(start_rva) or binary.symbols_by_rva.get(start_rva)
        bounds.append((start_rva, end_rva, name))

    return bounds


class _IntervalIndex:
    """Sorted interval starts with prefix-max ends for O(log n) coverage
    checks (the previous linear scan made analysis O(functions^2))."""

    def __init__(self, bounds: list[tuple[int, int, str | None]]) -> None:
        self._bounds = list(bounds)
        self._rebuild(self._bounds)
        self._pending: list[tuple[int, int, str | None]] = []

    def _rebuild(self, bounds: list[tuple[int, int, str | None]]) -> None:
        ordered = sorted(bounds, key=lambda b: b[0])
        self._starts = [b[0] for b in ordered]
        self._prefix_max_end: list[int] = []
        running = 0
        for _start, end, _name in ordered:
            running = max(running, end)
            self._prefix_max_end.append(running)

    def add(self, bound: tuple[int, int, str | None]) -> None:
        self._pending.append(bound)
        if len(self._pending) >= 1024:
            self._bounds.extend(self._pending)
            self._pending = []
            self._rebuild(self._bounds)

    def covers(self, rva: int) -> bool:
        idx = bisect_right(self._starts, rva) - 1
        if idx >= 0 and self._prefix_max_end[idx] > rva:
            return True
        return any(start <= rva < end for start, end, _nm in self._pending)

    def next_start_after(self, rva: int) -> int | None:
        idx = bisect_right(self._starts, rva)
        candidates = [b[0] for b in self._pending if b[0] > rva]
        if idx < len(self._starts):
            candidates.append(self._starts[idx])
        return min(candidates) if candidates else None


def analyze_binary(binary: LoadedBinary) -> list[FunctionIR]:
    if binary.func_bounds:
        bounds = list(binary.func_bounds)
        index = _IntervalIndex(bounds)

        known_starts = sorted(
            {b[0] for b in bounds} | set(binary.exports_by_rva) | set(binary.symbols_by_rva)
        )

        for exp_rva, exp_name in sorted(binary.exports_by_rva.items()):
            if not index.covers(exp_rva):
                sec = binary.find_section_by_rva(exp_rva)
                if sec is not None and sec.is_exec:
                    sec_end = sec.rva + min(sec.vsize or sec.raw_size, sec.raw_size)
                    nxt_idx = bisect_right(known_starts, exp_rva)
                    nxt = known_starts[nxt_idx] if nxt_idx < len(known_starts) else None
                    end_rva = nxt if (nxt is not None and nxt <= sec_end) else sec_end
                    if end_rva > exp_rva:
                        bound = (exp_rva, end_rva, exp_name)
                        bounds.append(bound)
                        index.add(bound)
                        insort(known_starts, exp_rva)

        # Also discover any unindexed internal functions reached via E8 call targets
        # (common in stripped ELF shared objects that only list exports in .dynsym).
        stripped_candidates = _discover_stripped_bounds(binary)
        for s_start, s_end, s_name in stripped_candidates:
            if not index.covers(s_start):
                sec = binary.find_section_by_rva(s_start)
                if sec is not None and sec.is_exec:
                    next_known = index.next_start_after(s_start)
                    clamped_end = min(s_end, next_known) if next_known else s_end
                    if clamped_end > s_start:
                        bound = (s_start, clamped_end, s_name)
                        bounds.append(bound)
                        index.add(bound)

        bounds.sort(key=lambda b: b[0])
    else:
        bounds = _discover_stripped_bounds(binary)

    if len(bounds) > MAX_FUNC_BOUNDS:
        raise AnalysisError(
            f"{binary.name}: too many functions ({len(bounds)}, limit {MAX_FUNC_BOUNDS})"
        )

    image_span = _compute_image_span(binary)
    functions: list[FunctionIR] = []
    total_insns = 0
    for start_rva, end_rva, opt_name in bounds:
        sec = binary.find_section_by_rva(start_rva)
        if sec is not None and sec.raw_size > 0:
            end_rva = min(end_rva, sec.rva + sec.raw_size)
        if end_rva <= start_rva:
            continue
        code = binary.read_rva(start_rva, end_rva - start_rva)
        if not code:
            continue
        decoded = _trim_padding_insns(decode_stream(code, base_rva=start_rva))
        if not decoded:
            continue
        total_insns += len(decoded)
        if total_insns > MAX_TOTAL_INSNS:
            raise AnalysisError(
                f"{binary.name}: too many instructions to analyze "
                f"(limit {MAX_TOTAL_INSNS}); split the binary or raise the cap"
            )

        norm_insns = [_normalize_insn(d, binary, image_span) for d in decoded]
        norm_hash = hashlib.sha256(
            "\n".join(i.norm_sig for i in norm_insns).encode("utf-8")
        ).hexdigest()

        imports_called: list[str] = []
        seen_imps: set[str] = set()
        strings_used: list[str] = []
        seen_strs: set[str] = set()
        for ni in norm_insns:
            if ni.callee_symbol and ni.callee_symbol not in seen_imps:
                seen_imps.add(ni.callee_symbol)
                imports_called.append(ni.callee_symbol)
            if ni.string_xref and ni.string_xref not in seen_strs:
                seen_strs.add(ni.string_xref)
                strings_used.append(ni.string_xref)

        is_exported = start_rva in binary.exports_by_rva
        name = (
            binary.exports_by_rva.get(start_rva)
            or binary.symbols_by_rva.get(start_rva)
            or opt_name
            or f"sub_{start_rva:x}"
        )
        actual_size = (decoded[-1].rva + decoded[-1].length) - start_rva
        block_count = _count_basic_blocks(decoded, start_rva, start_rva + actual_size)

        functions.append(
            FunctionIR(
                rva=start_rva,
                size=actual_size,
                name=name,
                is_exported=is_exported,
                insns=norm_insns,
                norm_hash=norm_hash,
                imports_called=imports_called,
                strings_used=strings_used,
                block_count=block_count,
            )
        )

    return functions
