from __future__ import annotations

import struct
from typing import NamedTuple

from patchradar.models import OpKind

_LEGACY_PREFIXES = frozenset(
    {
        0xF0,  # LOCK
        0xF2,  # REPNE
        0xF3,  # REP/REPE
        0x2E,  # CS
        0x36,  # SS
        0x3E,  # DS
        0x26,  # ES
        0x64,  # FS
        0x65,  # GS
        0x66,  # Operand-size override
        0x67,  # Address-size override
    }
)

_JCC_MNEMONICS: tuple[str, ...] = (
    "jo",
    "jno",
    "jb",
    "jae",
    "je",
    "jne",
    "jbe",
    "ja",
    "js",
    "jns",
    "jp",
    "jnp",
    "jl",
    "jge",
    "jle",
    "jg",
)

_JCC_OP_KINDS: tuple[OpKind, ...] = (
    "jcc_overflow",  # 0x0 jo
    "jcc_overflow",  # 0x1 jno
    "jcc_bounds",  # 0x2 jb/jc
    "jcc_bounds",  # 0x3 jae/jnc
    "jcc_eq",  # 0x4 je/jz
    "jcc_eq",  # 0x5 jne/jnz
    "jcc_bounds",  # 0x6 jbe
    "jcc_bounds",  # 0x7 ja
    "jcc_eq",  # 0x8 js
    "jcc_eq",  # 0x9 jns
    "jcc_eq",  # 0xA jp
    "jcc_eq",  # 0xB jnp
    "jcc_bounds",  # 0xC jl
    "jcc_bounds",  # 0xD jge
    "jcc_bounds",  # 0xE jle
    "jcc_bounds",  # 0xF jg
)

_GRP1_MNEMONICS: tuple[str, ...] = (
    "add",
    "or",
    "adc",
    "sbb",
    "and",
    "sub",
    "xor",
    "cmp",
)

_ALU_ROW_MNEMONICS: tuple[str, ...] = (
    "add",
    "or",
    "adc",
    "sbb",
    "and",
    "sub",
    "xor",
    "cmp",
)

_0F_NO_MODRM = frozenset(
    {
        0x05,
        0x06,
        0x07,
        0x08,
        0x09,
        0x0B,
        0x30,
        0x31,
        0x32,
        0x33,
        0x34,
        0x35,
        0x77,
        0xA0,
        0xA1,
        0xA2,
        0xA8,
        0xA9,
        0xAA,
        0xC8,
        0xC9,
        0xCA,
        0xCB,
        0xCC,
        0xCD,
        0xCE,
        0xCF,
    }
)

_0F_IMM8 = frozenset({0x70, 0x71, 0x72, 0x73, 0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6})

# Precomputed opcode_key strings and dispatch sets: decode_one is the hot
# path for large binaries, so it avoids f-strings and linear tuple scans.
_BYTE_KEYS: tuple[str, ...] = tuple(f"{i:02x}" for i in range(256))
_0F_KEYS: tuple[str, ...] = tuple(f"0f:{i:02x}" for i in range(256))
_ALU_MODRM_OPS = frozenset(
    op
    for row in range(8)
    for op in (row * 8, row * 8 + 1, row * 8 + 2, row * 8 + 3)
)
_ALU_IMM8_OPS = frozenset({0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C})
_ALU_IMM32_OPS = frozenset({0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D})


# NamedTuple, not a frozen dataclass: one instance is built per decoded
# instruction and dataclass __init__ dominated decode time (~6x slower).
class DecodedInsn(NamedTuple):
    rva: int
    offset: int
    length: int
    raw: bytes
    opcode_key: str
    mnemonic: str
    op_kind: OpKind
    has_modrm: bool
    mod: int | None
    reg: int | None
    rm: int | None
    sib: int | None
    is_rip_rel: bool
    disp: int | None
    disp_size: int
    imm: int | None
    imm_size: int
    rel_target_rva: int | None
    rip_target_rva: int | None
    is_direct_call: bool
    is_indirect_call: bool
    is_direct_jmp: bool
    is_indirect_jmp: bool
    is_jcc: bool
    op_size_64: bool
    op_size_16: bool
    addr_size_32: bool
    rex_r: bool = False
    rex_x: bool = False
    rex_b: bool = False


def _read_signed(buf: bytes, pos: int, size: int) -> int:
    if size == 1:
        return struct.unpack_from("<b", buf, pos)[0]
    if size == 2:
        return struct.unpack_from("<h", buf, pos)[0]
    if size == 4:
        return struct.unpack_from("<i", buf, pos)[0]
    if size == 8:
        return struct.unpack_from("<q", buf, pos)[0]
    return 0


def _read_unsigned(buf: bytes, pos: int, size: int) -> int:
    if size == 1:
        return buf[pos]
    if size == 2:
        return struct.unpack_from("<H", buf, pos)[0]
    if size == 3:
        return buf[pos] | (buf[pos + 1] << 8) | (buf[pos + 2] << 16)
    if size == 4:
        return struct.unpack_from("<I", buf, pos)[0]
    if size == 8:
        return struct.unpack_from("<Q", buf, pos)[0]
    return 0


def decode_one(code: bytes, offset: int = 0, base_rva: int = 0) -> DecodedInsn:
    n = len(code)
    if offset >= n:
        raise ValueError("offset out of range")

    rva = base_rva + offset
    pos = offset
    end_limit = min(n, offset + 15)

    op_size_16 = False
    addr_size_32 = False
    has_f3 = False
    has_f2 = False
    rex_w = False
    rex_r = False
    rex_x = False
    rex_b = False
    rex_seen = False

    while pos < end_limit:
        p = code[pos]
        if p in _LEGACY_PREFIXES:
            if p == 0x66:
                op_size_16 = True
            elif p == 0x67:
                addr_size_32 = True
            elif p == 0xF3:
                has_f3 = True
            elif p == 0xF2:
                has_f2 = True
            rex_w = rex_r = rex_x = rex_b = False
            pos += 1
        elif 0x40 <= p <= 0x4F:
            rex_w = bool(p & 0x08)
            rex_r = bool(p & 0x04)
            rex_x = bool(p & 0x02)
            rex_b = bool(p & 0x01)
            rex_seen = True
            pos += 1
        else:
            break

    if pos >= end_limit:
        return _fallback_insn(code, offset, pos - offset, rva)

    vex_mode = False
    vex_map = 0
    opcode_key = ""

    b = code[pos]
    if (
        b == 0x62
        and pos == offset
        and pos + 4 < end_limit
        and (code[pos + 1] & 0x0C) == 0
        and (code[pos + 1] & 0x03) != 0
    ):
        # EVEX (AVX-512): 62 [R X B R' 00 mm] [W vvvv 1 pp] [z L' L b V' aaa]
        # opcode ModR/M...  Length decoding only, like VEX below; without
        # this, AVX-512 code desynchronizes the whole stream.
        vex_mode = True
        vex_b1 = code[pos + 1]
        vex_b2 = code[pos + 2]
        vex_map = vex_b1 & 0x03
        rex_r = not bool(vex_b1 & 0x80)
        rex_x = not bool(vex_b1 & 0x40)
        rex_b = not bool(vex_b1 & 0x20)
        rex_w = bool(vex_b2 & 0x80)
        opcode_key = f"evex:{vex_map:02x}:{vex_b2 & 0x03:02x}"
        pos += 4
    elif b == 0xC5 and not rex_seen and pos + 2 < end_limit:
        # 2-byte VEX: C5 [R vvvv L pp] opcode
        vex_mode = True
        vex_map = 1
        vex_b1 = code[pos + 1]
        rex_r = not bool(vex_b1 & 0x80)
        opcode_key = f"vex2:{vex_b1 & 0x07:02x}"
        pos += 2
    elif b == 0xC4 and not rex_seen and pos + 3 < end_limit:
        # 3-byte VEX: C4 [R X B mmmmm] [W vvvv L pp] opcode
        vex_mode = True
        vex_b1 = code[pos + 1]
        vex_b2 = code[pos + 2]
        vex_map = vex_b1 & 0x1F
        rex_r = not bool(vex_b1 & 0x80)
        rex_x = not bool(vex_b1 & 0x40)
        rex_b = not bool(vex_b1 & 0x20)
        rex_w = bool(vex_b2 & 0x80)
        opcode_key = f"vex3:{vex_map:02x}:{vex_b2 & 0x07:02x}"
        pos += 3

    if pos >= end_limit:
        return _fallback_insn(code, offset, pos - offset, rva)

    has_modrm = False
    mod: int | None = None
    reg: int | None = None
    rm: int | None = None
    sib: int | None = None
    is_rip_rel = False
    disp: int | None = None
    disp_size = 0
    imm: int | None = None
    imm_size = 0
    rel_target_rva: int | None = None
    rip_target_rva: int | None = None
    is_direct_call = False
    is_indirect_call = False
    is_direct_jmp = False
    is_indirect_jmp = False
    is_jcc = False
    mnemonic = "unknown"
    op_kind: OpKind = "other"
    signed_imm = False

    if vex_mode:
        op = code[pos]
        pos += 1
        opcode_key = f"{opcode_key}:{op:02x}"
        kind = "evex" if opcode_key.startswith("evex:") else "vex"
        if vex_map == 1 and op == 0x77 and kind == "vex":
            mnemonic = "vzeroupper"
            has_modrm = False
        elif vex_map == 3:
            has_modrm = True
            imm_size = 1
            mnemonic = f"{kind}_0f3a_{op:02x}"
        elif vex_map == 2:
            has_modrm = True
            mnemonic = f"{kind}_0f38_{op:02x}"
        else:
            has_modrm = True
            if op in (0x70, 0x71, 0x72, 0x73, 0xC2, 0xC4, 0xC5, 0xC6):
                imm_size = 1
            mnemonic = f"{kind}_{op:02x}"
    else:
        op = code[pos]
        pos += 1
        if op == 0x0F:
            if pos >= end_limit:
                return _fallback_insn(code, offset, pos - offset, rva)
            op2 = code[pos]
            pos += 1
            if op2 == 0x38:
                if pos >= end_limit:
                    return _fallback_insn(code, offset, pos - offset, rva)
                op3 = code[pos]
                pos += 1
                opcode_key = f"0f38:{op3:02x}"
                has_modrm = True
                mnemonic = f"op_0f38_{op3:02x}"
                if op3 in (0xF6,):
                    op_kind = "alu"
            elif op2 == 0x3A:
                if pos >= end_limit:
                    return _fallback_insn(code, offset, pos - offset, rva)
                op3 = code[pos]
                pos += 1
                opcode_key = f"0f3a:{op3:02x}"
                has_modrm = True
                imm_size = 1
                mnemonic = f"op_0f3a_{op3:02x}"
            elif 0x80 <= op2 <= 0x8F:
                cc = op2 & 0xF
                opcode_key = _0F_KEYS[op2]
                mnemonic = _JCC_MNEMONICS[cc]
                op_kind = _JCC_OP_KINDS[cc]
                imm_size = 4
                signed_imm = True
                is_jcc = True
            elif 0x40 <= op2 <= 0x4F:
                cc = op2 & 0xF
                opcode_key = _0F_KEYS[op2]
                mnemonic = f"cmov{_JCC_MNEMONICS[cc][1:]}"
                op_kind = "mov_lea"
                has_modrm = True
            elif 0x90 <= op2 <= 0x9F:
                cc = op2 & 0xF
                opcode_key = _0F_KEYS[op2]
                mnemonic = f"set{_JCC_MNEMONICS[cc][1:]}"
                op_kind = "mov_lea"
                has_modrm = True
            elif op2 in _0F_NO_MODRM:
                opcode_key = _0F_KEYS[op2]
                if op2 == 0x05:
                    mnemonic = "syscall"
                elif op2 == 0x0B:
                    mnemonic = "ud2"
                elif op2 in (0xA0, 0xA8):
                    mnemonic = "push"
                    op_kind = "stack"
                elif op2 in (0xA1, 0xA9):
                    mnemonic = "pop"
                    op_kind = "stack"
                elif 0xC8 <= op2 <= 0xCF:
                    mnemonic = "bswap"
                    op_kind = "alu"
                else:
                    mnemonic = f"op_0f_{op2:02x}"
            else:
                opcode_key = _0F_KEYS[op2]
                has_modrm = True
                if op2 in _0F_IMM8:
                    imm_size = 1
                if op2 == 0x1E and has_f3:
                    mnemonic = "endbr64"
                elif op2 == 0x1F:
                    mnemonic = "nop"
                elif op2 == 0xAF:
                    mnemonic = "imul"
                    op_kind = "alu"
                elif op2 in (0xB6, 0xB7):
                    mnemonic = "movzx"
                    op_kind = "mov_lea"
                elif op2 in (0xBE, 0xBF):
                    mnemonic = "movsx"
                    op_kind = "mov_lea"
                elif op2 in (0xA4, 0xA5):
                    mnemonic = "shld"
                    op_kind = "alu"
                elif op2 in (0xAC, 0xAD):
                    mnemonic = "shrd"
                    op_kind = "alu"
                elif op2 in (0xC0, 0xC1):
                    mnemonic = "xadd"
                    op_kind = "alu"
                else:
                    mnemonic = f"op_0f_{op2:02x}"
        else:
            opcode_key = _BYTE_KEYS[op]
            imm32_or_16 = 2 if (op_size_16 and not rex_w) else 4

            if op in _ALU_MODRM_OPS:
                has_modrm = True
                row = op >> 3
                mnemonic = _ALU_ROW_MNEMONICS[row]
                op_kind = "cmp_test" if row == 7 else "alu"
            elif op in _ALU_IMM8_OPS:
                imm_size = 1
                row = op >> 3
                mnemonic = _ALU_ROW_MNEMONICS[row]
                op_kind = "cmp_test" if row == 7 else "alu"
            elif op in _ALU_IMM32_OPS:
                imm_size = imm32_or_16
                row = op >> 3
                mnemonic = _ALU_ROW_MNEMONICS[row]
                op_kind = "cmp_test" if row == 7 else "alu"
            elif 0x50 <= op <= 0x57:
                mnemonic = "push"
                op_kind = "stack"
            elif 0x58 <= op <= 0x5F:
                mnemonic = "pop"
                op_kind = "stack"
            elif op == 0x63:
                has_modrm = True
                mnemonic = "movsxd"
                op_kind = "mov_lea"
            elif op == 0x68:
                imm_size = imm32_or_16
                mnemonic = "push"
                op_kind = "stack"
            elif op == 0x69:
                has_modrm = True
                imm_size = imm32_or_16
                mnemonic = "imul"
                op_kind = "alu"
            elif op == 0x6A:
                imm_size = 1
                mnemonic = "push"
                op_kind = "stack"
            elif op == 0x6B:
                has_modrm = True
                imm_size = 1
                mnemonic = "imul"
                op_kind = "alu"
            elif 0x70 <= op <= 0x7F:
                cc = op & 0xF
                mnemonic = _JCC_MNEMONICS[cc]
                op_kind = _JCC_OP_KINDS[cc]
                imm_size = 1
                signed_imm = True
                is_jcc = True
            elif op in (0x80, 0x82, 0x83):
                has_modrm = True
                imm_size = 1
                # mnemonic/op_kind refined after reading ModR/M
            elif op == 0x81:
                has_modrm = True
                imm_size = imm32_or_16
            elif op in (0x84, 0x85):
                has_modrm = True
                mnemonic = "test"
                op_kind = "cmp_test"
            elif op in (0x86, 0x87):
                has_modrm = True
                mnemonic = "xchg"
                op_kind = "mov_lea"
            elif op in (0x88, 0x89):
                has_modrm = True
                mnemonic = "mov"
                op_kind = "mov_lea"  # becomes mem_write if mod != 3
            elif op in (0x8A, 0x8B):
                has_modrm = True
                mnemonic = "mov"
                op_kind = "mov_lea"
            elif op in (0x8C, 0x8E):
                has_modrm = True
                mnemonic = "mov"
                op_kind = "mov_lea"
            elif op == 0x8D:
                has_modrm = True
                mnemonic = "lea"
                op_kind = "mov_lea"
            elif op == 0x8F:
                has_modrm = True
                mnemonic = "pop"
                op_kind = "stack"
            elif op == 0x90:
                mnemonic = "pause" if has_f3 else "nop"
            elif 0x91 <= op <= 0x97:
                mnemonic = "xchg"
                op_kind = "mov_lea"
            elif op == 0x98:
                mnemonic = "cdqe" if rex_w else ("cbw" if op_size_16 else "cwde")
            elif op == 0x99:
                mnemonic = "cqo" if rex_w else ("cwd" if op_size_16 else "cdq")
            elif op == 0x9C:
                mnemonic = "pushf"
                op_kind = "stack"
            elif op == 0x9D:
                mnemonic = "popf"
                op_kind = "stack"
            elif op in (0xA0, 0xA1):
                imm_size = 4 if addr_size_32 else 8
                mnemonic = "mov"
                op_kind = "mov_lea"
            elif op in (0xA2, 0xA3):
                imm_size = 4 if addr_size_32 else 8
                mnemonic = "mov"
                op_kind = "mem_write"
            elif op in (0xA4, 0xA5):
                mnemonic = "movs"
                op_kind = "mem_write"
            elif op in (0xA6, 0xA7):
                mnemonic = "cmps"
                op_kind = "cmp_test"
            elif op == 0xA8:
                imm_size = 1
                mnemonic = "test"
                op_kind = "cmp_test"
            elif op == 0xA9:
                imm_size = imm32_or_16
                mnemonic = "test"
                op_kind = "cmp_test"
            elif op in (0xAA, 0xAB):
                mnemonic = "stos"
                op_kind = "mem_write"
            elif op in (0xAC, 0xAD):
                mnemonic = "lods"
                op_kind = "mov_lea"
            elif op in (0xAE, 0xAF):
                mnemonic = "scas"
                op_kind = "cmp_test"
            elif 0xB0 <= op <= 0xB7:
                imm_size = 1
                mnemonic = "mov"
                op_kind = "mov_lea"
            elif 0xB8 <= op <= 0xBF:
                imm_size = 8 if rex_w else (2 if op_size_16 else 4)
                mnemonic = "mov"
                op_kind = "mov_lea"
            elif op in (0xC0, 0xC1):
                has_modrm = True
                imm_size = 1
                mnemonic = "shift"
                op_kind = "alu"
            elif op == 0xC2:
                imm_size = 2
                mnemonic = "ret"
                op_kind = "ret"
            elif op == 0xC3:
                mnemonic = "ret"
                op_kind = "ret"
            elif op == 0xC6:
                has_modrm = True
                imm_size = 1
                mnemonic = "mov"
                op_kind = "mov_lea"
            elif op == 0xC7:
                has_modrm = True
                imm_size = imm32_or_16
                mnemonic = "mov"
                op_kind = "mov_lea"
            elif op == 0xC8:
                imm_size = 3
                mnemonic = "enter"
                op_kind = "stack"
            elif op == 0xC9:
                mnemonic = "leave"
                op_kind = "stack"
            elif op == 0xCA:
                imm_size = 2
                mnemonic = "retf"
                op_kind = "ret"
            elif op == 0xCB:
                mnemonic = "retf"
                op_kind = "ret"
            elif op == 0xCC:
                mnemonic = "int3"
            elif op == 0xCD:
                imm_size = 1
                mnemonic = "int"
            elif op == 0xCF:
                mnemonic = "iret"
                op_kind = "ret"
            elif 0xD0 <= op <= 0xD3:
                has_modrm = True
                mnemonic = "shift"
                op_kind = "alu"
            elif 0xD8 <= op <= 0xDF:
                has_modrm = True
                mnemonic = "fpu"
            elif op in (0xE0, 0xE1, 0xE2, 0xE3):
                imm_size = 1
                signed_imm = True
                mnemonic = ("loopne", "loope", "loop", "jrcxz")[op - 0xE0]
                op_kind = "jcc_eq"
                is_jcc = True
            elif op in (0xE4, 0xE5, 0xE6, 0xE7):
                imm_size = 1
                mnemonic = "in" if op in (0xE4, 0xE5) else "out"
            elif op == 0xE8:
                imm_size = 4
                signed_imm = True
                mnemonic = "call"
                op_kind = "call"
                is_direct_call = True
            elif op == 0xE9:
                imm_size = 4
                signed_imm = True
                mnemonic = "jmp"
                op_kind = "jmp"
                is_direct_jmp = True
            elif op == 0xEB:
                imm_size = 1
                signed_imm = True
                mnemonic = "jmp"
                op_kind = "jmp"
                is_direct_jmp = True
            elif op in (0xF6, 0xF7):
                has_modrm = True
                # imm_size depends on ModR/M reg (/0,/1 take imm; /2../7 take none)
            elif op == 0xFE:
                has_modrm = True
                op_kind = "alu"
            elif op == 0xFF:
                has_modrm = True
            else:
                mnemonic = f"op_{op:02x}"

    if has_modrm:
        if pos >= end_limit:
            return _fallback_insn(code, offset, pos - offset, rva)
        modrm = code[pos]
        pos += 1
        mod = (modrm >> 6) & 3
        reg = (modrm >> 3) & 7
        rm = modrm & 7

        if not vex_mode:
            if opcode_key in ("80", "81", "82", "83"):
                mnemonic = _GRP1_MNEMONICS[reg]
                op_kind = "cmp_test" if reg == 7 else "alu"
            elif opcode_key in ("c0", "c1", "d0", "d1", "d2", "d3"):
                mnemonic = ("rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar")[reg]
                op_kind = "alu"
            elif opcode_key in ("88", "89", "c6", "c7") and mod != 3:
                op_kind = "mem_write"
            elif opcode_key == "f6":
                if reg in (0, 1):
                    mnemonic = "test"
                    op_kind = "cmp_test"
                    imm_size = 1
                else:
                    mnemonic = ("", "", "not", "neg", "mul", "imul", "div", "idiv")[reg]
                    op_kind = "alu"
                    imm_size = 0
            elif opcode_key == "f7":
                if reg in (0, 1):
                    mnemonic = "test"
                    op_kind = "cmp_test"
                    imm_size = 2 if (op_size_16 and not rex_w) else 4
                else:
                    mnemonic = ("", "", "not", "neg", "mul", "imul", "div", "idiv")[reg]
                    op_kind = "alu"
                    imm_size = 0
            elif opcode_key == "fe":
                if reg == 0:
                    mnemonic = "inc"
                    op_kind = "alu"
                elif reg == 1:
                    mnemonic = "dec"
                    op_kind = "alu"
                else:
                    mnemonic = "fe_invalid"
                    op_kind = "other"
            elif opcode_key == "ff":
                if reg == 0:
                    mnemonic = "inc"
                    op_kind = "alu"
                elif reg == 1:
                    mnemonic = "dec"
                    op_kind = "alu"
                elif reg in (2, 3):
                    mnemonic = "call"
                    op_kind = "call"
                    is_indirect_call = True
                elif reg in (4, 5):
                    mnemonic = "jmp"
                    op_kind = "jmp"
                    is_indirect_jmp = True
                elif reg == 6:
                    mnemonic = "push"
                    op_kind = "stack"
                else:
                    mnemonic = "ff_invalid"

        if mod != 3 and rm == 4:
            if pos >= end_limit:
                return _fallback_insn(code, offset, pos - offset, rva)
            sib = code[pos]
            pos += 1
            base = sib & 7
            if mod == 0 and base == 5:
                disp_size = 4
        elif mod == 0 and rm == 5:
            is_rip_rel = True
            disp_size = 4

        if mod == 1:
            disp_size = 1
        elif mod == 2:
            disp_size = 4

        if disp_size > 0:
            if pos + disp_size > end_limit:
                return _fallback_insn(code, offset, min(end_limit, pos + disp_size) - offset, rva)
            disp = _read_signed(code, pos, disp_size)
            pos += disp_size

    if imm_size > 0:
        if pos + imm_size > end_limit:
            return _fallback_insn(code, offset, min(end_limit, pos + imm_size) - offset, rva)
        if signed_imm:
            imm = _read_signed(code, pos, imm_size)
        else:
            imm = _read_unsigned(code, pos, imm_size)
        pos += imm_size

    length = pos - offset
    next_rva = rva + length

    if (is_direct_call or is_direct_jmp or is_jcc) and imm is not None:
        rel_target_rva = next_rva + imm
    if is_rip_rel and disp is not None:
        rip_target_rva = next_rva + disp

    if has_f2 or has_f3:
        if opcode_key in ("a4", "a5", "aa", "ab"):
            mnemonic = f"rep_{mnemonic}"

    # Positional args in DecodedInsn field order (hot path).
    return DecodedInsn(
        rva,
        offset,
        length,
        code[offset:pos],
        opcode_key,
        mnemonic,
        op_kind,
        has_modrm,
        mod,
        reg,
        rm,
        sib,
        is_rip_rel,
        disp,
        disp_size,
        imm,
        imm_size,
        rel_target_rva,
        rip_target_rva,
        is_direct_call,
        is_indirect_call,
        is_direct_jmp,
        is_indirect_jmp,
        is_jcc,
        rex_w,
        op_size_16,
        addr_size_32,
        rex_r,
        rex_x,
        rex_b,
    )


def _fallback_insn(code: bytes, offset: int, length: int, rva: int) -> DecodedInsn:
    actual_len = max(1, min(length, 15, len(code) - offset))
    raw = code[offset : offset + actual_len]
    return DecodedInsn(
        rva,
        offset,
        actual_len,
        raw,
        "db",
        "db",
        "other",
        False,
        None,
        None,
        None,
        None,
        False,
        None,
        0,
        None,
        0,
        None,
        None,
        False,
        False,
        False,
        False,
        False,
        False,
        False,
        False,
    )


def decode_stream(code: bytes, base_rva: int = 0) -> list[DecodedInsn]:
    insns: list[DecodedInsn] = []
    append = insns.append
    decode = decode_one
    pos = 0
    end = len(code)
    while pos < end:
        insn = decode(code, pos, base_rva)
        append(insn)
        pos += insn.length
    return insns
