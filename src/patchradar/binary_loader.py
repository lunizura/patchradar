from __future__ import annotations

import os
import stat
import struct
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, NamedTuple

from patchradar.errors import BinaryFormatError
from patchradar.models import MitigationProfile
from patchradar.text_safety import sanitize_display_text, sanitize_symbol_name

# Resource caps: inputs are untrusted binaries, so every count read from a
# header is bounded before it can drive allocation or looping.  The limits
# are far above real-world PE32+/ELF64 files (the PE spec itself caps
# sections at 96) while keeping a crafted header from exhausting memory.
MAX_INPUT_BYTES = 512 * 1024 * 1024
MAX_PE_SECTIONS = 96
MAX_ELF_SECTIONS = 8192
MAX_ELF_PROGRAM_HEADERS = 4096
MAX_SYMBOLS = 1_000_000
MAX_IMPORTS = 1_000_000
MAX_IMPORT_DESCRIPTORS = 8192
MAX_FUNC_BOUNDS = 1_000_000
MAX_NAME_CHARS = 4096


class SectionInfo(NamedTuple):
    name: str
    rva: int
    vsize: int
    raw_offset: int
    raw_size: int
    characteristics: int
    is_exec: bool
    is_readonly: bool


@dataclass(slots=True)
class LoadedBinary:
    name: str
    format: Literal["pe64", "elf64"]
    image_base: int
    entry_rva: int
    raw_bytes: bytes
    sections: list[SectionInfo]
    mitigations: MitigationProfile
    exports_by_rva: dict[int, str]
    iat_imports: dict[int, str]
    plt_imports: dict[int, str]
    func_bounds: list[tuple[int, int, str | None]]
    symbols_by_rva: dict[int, str]
    # Lazily built lookup caches.  ``sections`` is treated as immutable
    # after loading; mutating it after the first lookup is not supported.
    _section_index: tuple[list[int], list[SectionInfo]] | None = field(
        default=None, repr=False, compare=False
    )
    _cstring_cache: dict[int, str | None] = field(
        default_factory=dict, repr=False, compare=False
    )

    def _lookup_index(self) -> tuple[list[int], list[SectionInfo]]:
        if self._section_index is None:
            usable = [sec for sec in self.sections if max(sec.vsize, sec.raw_size) > 0]
            ordered = sorted(usable, key=lambda sec: sec.rva)
            non_overlapping = all(
                ordered[i].rva + max(ordered[i].vsize, ordered[i].raw_size)
                <= ordered[i + 1].rva
                for i in range(len(ordered) - 1)
            )
            if non_overlapping and ordered:
                self._section_index = ([sec.rva for sec in ordered], ordered)
            else:
                # Overlapping sections: keep first-match linear semantics.
                self._section_index = ([], [])
        return self._section_index

    def find_section_by_rva(self, rva: int) -> SectionInfo | None:
        starts, ordered = self._lookup_index()
        if ordered:
            idx = bisect_right(starts, rva) - 1
            if idx < 0:
                return None
            sec = ordered[idx]
            span = max(sec.vsize, sec.raw_size)
            return sec if rva < sec.rva + span else None
        for sec in self.sections:
            span = max(sec.vsize, sec.raw_size)
            if span > 0 and sec.rva <= rva < sec.rva + span:
                return sec
        return None

    def rva_to_offset(self, rva: int) -> int | None:
        if rva < 0:
            return None
        sec = self.find_section_by_rva(rva)
        if sec is None:
            return None
        rel = rva - sec.rva
        if rel < sec.raw_size and sec.raw_offset + rel < len(self.raw_bytes):
            return sec.raw_offset + rel
        return None

    def read_rva(self, rva: int, size: int) -> bytes:
        if size <= 0 or rva < 0:
            return b""
        sec = self.find_section_by_rva(rva)
        if sec is None:
            return b""
        rel = rva - sec.rva
        if rel < 0 or rel >= sec.raw_size:
            return b""
        off = sec.raw_offset + rel
        sec_end = min(len(self.raw_bytes), sec.raw_offset + sec.raw_size)
        if off >= sec_end:
            return b""
        return self.raw_bytes[off : min(sec_end, off + size)]

    def read_u16_rva(self, rva: int) -> int | None:
        chunk = self.read_rva(rva, 2)
        if len(chunk) < 2:
            return None
        return struct.unpack_from("<H", chunk, 0)[0]

    def read_u32_rva(self, rva: int) -> int | None:
        chunk = self.read_rva(rva, 4)
        if len(chunk) < 4:
            return None
        return struct.unpack_from("<I", chunk, 0)[0]

    def read_u64_rva(self, rva: int) -> int | None:
        chunk = self.read_rva(rva, 8)
        if len(chunk) < 8:
            return None
        return struct.unpack_from("<Q", chunk, 0)[0]

    def read_ascii_rva(self, rva: int, max_len: int = 256) -> str | None:
        sec = self.find_section_by_rva(rva)
        if sec is None:
            return None
        off = self.rva_to_offset(rva)
        if off is None:
            return None
        sec_end = min(len(self.raw_bytes), sec.raw_offset + sec.raw_size)
        end = min(sec_end, off + max_len)
        if end <= off:
            return None
        buf = self.raw_bytes[off:end]
        nul = buf.find(b"\x00")
        if nul != -1:
            buf = buf[:nul]
        if not buf:
            return None
        try:
            decoded = buf.decode("ascii")
        except UnicodeDecodeError:
            return None
        # Names come from the untrusted binary: strip ESC/control bytes so
        # they cannot inject terminal escapes or newlines into reports.
        cleaned = sanitize_symbol_name(decoded)
        return cleaned or None

    def read_cstring_at_rva(self, rva: int, max_len: int = 256) -> str | None:
        if max_len == 256:
            try:
                return self._cstring_cache[rva]
            except KeyError:
                pass
            result = self._read_cstring_at_rva(rva, max_len)
            if len(self._cstring_cache) < 1_000_000:
                self._cstring_cache[rva] = result
            return result
        return self._read_cstring_at_rva(rva, max_len)

    def _read_cstring_at_rva(self, rva: int, max_len: int) -> str | None:
        sec = self.find_section_by_rva(rva)
        if sec is None or not sec.is_readonly:
            return None
        off = self.rva_to_offset(rva)
        if off is None:
            return None
        sec_end = min(len(self.raw_bytes), sec.raw_offset + sec.raw_size)
        end = min(sec_end, off + max_len)
        if end <= off:
            return None
        raw = self.raw_bytes[off:end]
        nul = raw.find(b"\x00")
        if nul == -1:
            return None
        raw = raw[:nul]
        if len(raw) < 3:
            return None
        for b in raw:
            if not (0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D)):
                return None
        return raw.decode("ascii")

    def code_sections(self) -> list[SectionInfo]:
        return [s for s in self.sections if s.is_exec and s.raw_size > 0]


def load_binary(path: str | Path) -> LoadedBinary:
    p = Path(path)
    # Bounded read: never slurp an unbounded stream (e.g. /dev/zero or a
    # FIFO) into memory, and reject non-PE/ELF magic after the first chunk.
    st = os.stat(p)
    if stat.S_ISREG(st.st_mode) and st.st_size > MAX_INPUT_BYTES:
        raise BinaryFormatError(
            f"{sanitize_display_text(p.name)}: file too large "
            f"({st.st_size} bytes, limit {MAX_INPUT_BYTES})"
        )
    chunks: list[bytes] = []
    total = 0
    with open(p, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            if not chunks and len(chunk) >= 4 and chunk[:2] != b"MZ" and chunk[:4] != b"\x7fELF":
                raise BinaryFormatError(
                    f"{sanitize_display_text(p.name)}: unrecognized magic bytes {chunk[:4]!r}"
                )
            total += len(chunk)
            if total > MAX_INPUT_BYTES:
                raise BinaryFormatError(
                    f"{sanitize_display_text(p.name)}: file too large (limit {MAX_INPUT_BYTES} bytes)"
                )
            chunks.append(chunk)
    return load_binary_bytes(b"".join(chunks), name=p.name)


def load_binary_bytes(data: bytes, name: str = "<memory>") -> LoadedBinary:
    name = sanitize_display_text(name).strip() or "<memory>"
    if len(data) > MAX_INPUT_BYTES:
        raise BinaryFormatError(
            f"{name}: file too large ({len(data)} bytes, limit {MAX_INPUT_BYTES})"
        )
    if len(data) < 16:
        raise BinaryFormatError(f"{name}: file too small ({len(data)} bytes)")
    if data[:2] == b"MZ":
        return _parse_pe64(data, name)
    if data[:4] == b"\x7fELF":
        return _parse_elf64(data, name)
    raise BinaryFormatError(f"{name}: unrecognized magic bytes {data[:4]!r}")


def _parse_pe64(data: bytes, name: str) -> LoadedBinary:
    if len(data) < 64:
        raise BinaryFormatError(f"{name}: truncated DOS header")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data):
        raise BinaryFormatError(f"{name}: invalid e_lfanew 0x{e_lfanew:x}")
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise BinaryFormatError(f"{name}: missing PE signature")

    coff_off = e_lfanew + 4
    machine, num_sections, _ts, _sym_ptr, _num_syms, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    if machine != 0x8664:
        raise BinaryFormatError(f"{name}: unsupported PE machine 0x{machine:04x} (expected 0x8664)")

    opt_off = coff_off + 20
    if opt_size < 112 or opt_off + opt_size > len(data):
        raise BinaryFormatError(f"{name}: invalid optional header size {opt_size}")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x020B:
        raise BinaryFormatError(
            f"{name}: unsupported PE magic 0x{magic:04x} (expected PE32+ 0x020B)"
        )

    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]
    num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]

    aslr = bool(dll_chars & 0x0040)
    nx = bool(dll_chars & 0x0100)
    cfg_or_relro = bool(dll_chars & 0x4000)

    dd_off = opt_off + 112
    data_dirs: list[tuple[int, int]] = []
    max_dirs = min(num_rva_and_sizes, max(0, (opt_size - 112) // 8))
    for i in range(max_dirs):
        rva, sz = struct.unpack_from("<II", data, dd_off + i * 8)
        data_dirs.append((rva, sz))

    if num_sections > MAX_PE_SECTIONS:
        raise BinaryFormatError(
            f"{name}: too many PE sections ({num_sections}, limit {MAX_PE_SECTIONS})"
        )
    sec_off = opt_off + opt_size
    if sec_off + num_sections * 40 > len(data):
        raise BinaryFormatError(f"{name}: truncated section headers")

    sections: list[SectionInfo] = []
    for i in range(num_sections):
        off = sec_off + i * 40
        sec_name = sanitize_symbol_name(
            data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        )
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        characteristics = struct.unpack_from("<I", data, off + 36)[0]
        is_exec = bool(characteristics & 0x20000000)
        is_write = bool(characteristics & 0x80000000)
        is_read = bool(characteristics & 0x40000000)
        is_readonly = is_read and not is_write and not is_exec
        sections.append(
            SectionInfo(
                name=sec_name,
                rva=vaddr,
                vsize=vsize,
                raw_offset=raw_ptr,
                raw_size=raw_size,
                characteristics=characteristics,
                is_exec=is_exec,
                is_readonly=is_readonly,
            )
        )

    binary = LoadedBinary(
        name=name,
        format="pe64",
        image_base=image_base,
        entry_rva=entry_rva,
        raw_bytes=data,
        sections=sections,
        mitigations=MitigationProfile(
            aslr=aslr,
            nx=nx,
            cfg_or_relro=cfg_or_relro,
            stack_cookie=False,
        ),
        exports_by_rva={},
        iat_imports={},
        plt_imports={},
        func_bounds=[],
        symbols_by_rva={},
    )

    # Data Directory #0: Exports
    if len(data_dirs) > 0:
        exp_rva, exp_size = data_dirs[0]
        if exp_rva != 0 and exp_size >= 40:
            exp_hdr = binary.read_rva(exp_rva, 40)
            if len(exp_hdr) == 40:
                num_funcs, num_names, addr_funcs, addr_names, addr_ords = struct.unpack_from(
                    "<IIIII", exp_hdr, 20
                )
                if num_names > MAX_SYMBOLS or num_funcs > MAX_SYMBOLS:
                    raise BinaryFormatError(
                        f"{name}: export count too large "
                        f"(names={num_names}, funcs={num_funcs}, limit {MAX_SYMBOLS})"
                    )
                max_names = min(num_names, len(data) // 4)
                for idx in range(max_names):
                    name_rva = binary.read_u32_rva(addr_names + idx * 4)
                    ord_idx = binary.read_u16_rva(addr_ords + idx * 2)
                    if name_rva is None or ord_idx is None or ord_idx >= num_funcs:
                        continue
                    func_rva = binary.read_u32_rva(addr_funcs + ord_idx * 4)
                    if func_rva is None or func_rva == 0:
                        continue
                    if exp_rva <= func_rva < exp_rva + exp_size:
                        continue
                    exp_name = binary.read_ascii_rva(name_rva)
                    if exp_name:
                        binary.exports_by_rva[func_rva] = exp_name
                        binary.symbols_by_rva[func_rva] = exp_name

    # Data Directory #1: Imports
    if len(data_dirs) > 1:
        imp_rva, imp_size = data_dirs[1]
        if imp_rva != 0 and imp_size >= 20:
            desc_idx = 0
            total_thunks = 0
            while True:
                if desc_idx > MAX_IMPORT_DESCRIPTORS:
                    raise BinaryFormatError(
                        f"{name}: too many import descriptors (limit {MAX_IMPORT_DESCRIPTORS})"
                    )
                desc_bytes = binary.read_rva(imp_rva + desc_idx * 20, 20)
                if len(desc_bytes) < 20:
                    break
                orig_first_thunk, ts, fwd_chain, dll_name_rva, first_thunk = struct.unpack_from(
                    "<IIIII", desc_bytes, 0
                )
                if (
                    orig_first_thunk == 0
                    and ts == 0
                    and fwd_chain == 0
                    and dll_name_rva == 0
                    and first_thunk == 0
                ):
                    break
                lookup_rva = orig_first_thunk if orig_first_thunk != 0 else first_thunk
                if lookup_rva != 0 and first_thunk != 0:
                    t_idx = 0
                    while True:
                        total_thunks += 1
                        if total_thunks > MAX_IMPORTS:
                            raise BinaryFormatError(
                                f"{name}: too many imports (limit {MAX_IMPORTS})"
                            )
                        thunk = binary.read_u64_rva(lookup_rva + t_idx * 8)
                        if thunk is None or thunk == 0:
                            break
                        iat_slot_rva = first_thunk + t_idx * 8
                        if (thunk & (1 << 63)) == 0:
                            hint_name_rva = int(thunk & 0x7FFFFFFF)
                            imp_name = binary.read_ascii_rva(hint_name_rva + 2)
                            if imp_name:
                                binary.iat_imports[iat_slot_rva] = imp_name
                        t_idx += 1
                desc_idx += 1

    # Data Directory #3: Exception (.pdata)
    if len(data_dirs) > 3:
        pdata_rva, pdata_size = data_dirs[3]
        if pdata_rva != 0 and pdata_size >= 12:
            raw_pdata = binary.read_rva(pdata_rva, pdata_size)
            if len(raw_pdata) // 12 > MAX_FUNC_BOUNDS:
                raise BinaryFormatError(
                    f"{name}: too many .pdata entries (limit {MAX_FUNC_BOUNDS})"
                )
            pdata_bounds_map: dict[int, tuple[int, int, str | None]] = {}
            for off in range(0, len(raw_pdata) - 11, 12):
                begin_rva, end_rva, _unwind_rva = struct.unpack_from("<III", raw_pdata, off)
                if begin_rva == 0 and end_rva == 0:
                    continue
                if 0 < begin_rva < end_rva:
                    fn_name = binary.exports_by_rva.get(begin_rva)
                    prev = pdata_bounds_map.get(begin_rva)
                    if prev is None or end_rva > prev[1]:
                        pdata_bounds_map[begin_rva] = (begin_rva, end_rva, fn_name)
            binary.func_bounds = sorted(pdata_bounds_map.values(), key=lambda x: x[0])

    imp_vals = set(binary.iat_imports.values())
    stack_cookie = ("__security_check_cookie" in imp_vals) or ("__stack_chk_fail" in imp_vals)
    binary.mitigations = MitigationProfile(
        aslr=aslr,
        nx=nx,
        cfg_or_relro=cfg_or_relro,
        stack_cookie=stack_cookie,
    )
    return binary


def _read_cstr_from_blob(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    # Cap name length and strip control bytes (terminal-escape injection).
    end = min(len(blob), offset + MAX_NAME_CHARS)
    nul = blob.find(b"\x00", offset, end)
    raw = blob[offset:end] if nul == -1 else blob[offset:nul]
    return sanitize_symbol_name(raw.decode("ascii", errors="replace"))


def _parse_elf64(data: bytes, name: str) -> LoadedBinary:
    if len(data) < 64:
        raise BinaryFormatError(f"{name}: truncated ELF64 header")
    if data[4] != 2:
        raise BinaryFormatError(f"{name}: not ELF64 (EI_CLASS={data[4]})")
    if data[5] != 1:
        raise BinaryFormatError(f"{name}: not little-endian ELF64 (EI_DATA={data[5]})")

    (
        e_type,
        e_machine,
        _e_version,
        e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)

    if e_machine != 62:
        raise BinaryFormatError(
            f"{name}: unsupported ELF machine {e_machine} (expected 62 / x86-64)"
        )

    # Extended numbering: counts that do not fit in the 16-bit header
    # fields live in section header 0 (sh_size / sh_link / sh_info).
    if e_shoff > 0 and (e_shnum == 0 or e_shstrndx == 0xFFFF or e_phnum == 0xFFFF):
        if e_shentsize < 64 or e_shoff + 64 > len(data):
            raise BinaryFormatError(f"{name}: invalid ELF section headers")
        sh0 = struct.unpack_from("<IIQQQQIIQQ", data, e_shoff)
        if e_shnum == 0:
            e_shnum = sh0[5]
        if e_shstrndx == 0xFFFF:
            e_shstrndx = sh0[6]
        if e_phnum == 0xFFFF:
            e_phnum = sh0[7]
    if e_phnum > MAX_ELF_PROGRAM_HEADERS:
        raise BinaryFormatError(
            f"{name}: too many ELF program headers ({e_phnum}, limit {MAX_ELF_PROGRAM_HEADERS})"
        )
    if e_shnum > MAX_ELF_SECTIONS:
        raise BinaryFormatError(
            f"{name}: too many ELF sections ({e_shnum}, limit {MAX_ELF_SECTIONS})"
        )

    aslr = e_type == 3  # ET_DYN
    nx = False
    cfg_or_relro = False
    pt_load_vaddrs: list[int] = []

    if e_phoff > 0 and e_phnum > 0:
        if e_phentsize < 56 or e_phoff + e_phnum * e_phentsize > len(data):
            raise BinaryFormatError(f"{name}: invalid ELF program headers")
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_flags, _p_off, p_vaddr, _p_paddr, _p_fsz, _p_msz, _p_align = (
                struct.unpack_from("<IIQQQQQQ", data, off)
            )
            if p_type == 1:  # PT_LOAD
                pt_load_vaddrs.append(p_vaddr)
            elif p_type == 0x6474E551:  # PT_GNU_STACK
                nx = not bool(p_flags & 1)
            elif p_type == 0x6474E552:  # PT_GNU_RELRO
                cfg_or_relro = True

    image_base = min(pt_load_vaddrs) if pt_load_vaddrs else 0
    entry_rva = (e_entry - image_base) if e_entry >= image_base else e_entry

    shdrs: list[tuple[int, int, int, int, int, int, int, int, int, int]] = []
    if e_shoff > 0 and e_shnum > 0:
        if e_shentsize < 64 or e_shoff + e_shnum * e_shentsize > len(data):
            raise BinaryFormatError(f"{name}: invalid ELF section headers")
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            shdrs.append(struct.unpack_from("<IIQQQQIIQQ", data, off))

    shstrtab = b""
    if 0 <= e_shstrndx < len(shdrs):
        _, _, _, _, sh_off, sh_sz, _, _, _, _ = shdrs[e_shstrndx]
        if sh_off + sh_sz <= len(data):
            shstrtab = data[sh_off : sh_off + sh_sz]

    sections: list[SectionInfo] = []
    sec_names: list[str] = []
    plt_sections: list[SectionInfo] = []

    for sh_name_idx, sh_type, sh_flags, sh_addr, sh_off, sh_sz, *_rest in shdrs:
        sec_name = _read_cstr_from_blob(shstrtab, sh_name_idx)
        sec_names.append(sec_name)
        if sh_type == 8:  # SHT_NOBITS
            continue
        if sh_addr == 0 or (sh_flags & 2) == 0 or (image_base > 0 and sh_addr < image_base):
            continue
        rva = (sh_addr - image_base) if sh_addr >= image_base else sh_addr
        is_exec = bool(sh_flags & 4)
        is_write = bool(sh_flags & 1)
        is_alloc = bool(sh_flags & 2)
        is_readonly = is_alloc and not is_write and not is_exec
        sec_info = SectionInfo(
            name=sec_name,
            rva=rva,
            vsize=sh_sz,
            raw_offset=sh_off,
            raw_size=sh_sz,
            characteristics=sh_flags,
            is_exec=is_exec,
            is_readonly=is_readonly,
        )
        sections.append(sec_info)
        if sec_name in (".plt", ".plt.sec", ".plt.got") and is_exec:
            plt_sections.append(sec_info)

    exports_by_rva: dict[int, str] = {}
    symbols_by_rva: dict[int, str] = {}
    func_bounds_map: dict[int, tuple[int, int, str | None]] = {}
    symtab_names_by_sec: dict[int, dict[int, str]] = {}
    all_sym_names: set[str] = set()
    total_symbols = 0

    for idx, (
        _nm,
        sh_type,
        _fl,
        _addr,
        sh_off,
        sh_sz,
        sh_link,
        _info,
        _align,
        sh_entsz,
    ) in enumerate(shdrs):
        if sh_type not in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
            continue
        if sh_off + sh_sz > len(data) or sh_link >= len(shdrs):
            continue
        str_off, str_sz = shdrs[sh_link][4], shdrs[sh_link][5]
        if str_off + str_sz > len(data):
            continue
        strtab = data[str_off : str_off + str_sz]
        entsize = sh_entsz if sh_entsz >= 24 else 24
        count = sh_sz // entsize
        total_symbols += count
        if total_symbols > MAX_SYMBOLS:
            raise BinaryFormatError(f"{name}: too many ELF symbols (limit {MAX_SYMBOLS})")
        idx_map: dict[int, str] = {}
        for s_idx in range(count):
            soff = sh_off + s_idx * entsize
            st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", data, soff
            )
            sym_name = _read_cstr_from_blob(strtab, st_name)
            idx_map[s_idx] = sym_name
            if sym_name:
                all_sym_names.add(sym_name)
            st_type = st_info & 0xF
            st_bind = st_info >> 4
            if st_type == 2 and st_shndx != 0 and st_value > 0:  # Defined STT_FUNC
                fn_rva = (st_value - image_base) if st_value >= image_base else st_value
                if sym_name:
                    symbols_by_rva[fn_rva] = sym_name
                    if sh_type == 11 and st_bind in (1, 2):  # SHT_DYNSYM STB_GLOBAL / STB_WEAK
                        exports_by_rva[fn_rva] = sym_name
                if st_size > 0:
                    func_bounds_map[fn_rva] = (fn_rva, fn_rva + st_size, sym_name or None)
        symtab_names_by_sec[idx] = idx_map

    iat_imports: dict[int, str] = {}
    total_relocs = 0
    for _nm, sh_type, _fl, _addr, sh_off, sh_sz, sh_link, _info, _align, sh_entsz in shdrs:
        if sh_type != 4:  # SHT_RELA
            continue
        if sh_off + sh_sz > len(data):
            continue
        sym_map = symtab_names_by_sec.get(sh_link, {})
        entsize = sh_entsz if sh_entsz >= 24 else 24
        count = sh_sz // entsize
        total_relocs += count
        if total_relocs > MAX_IMPORTS:
            raise BinaryFormatError(f"{name}: too many ELF relocations (limit {MAX_IMPORTS})")
        for r_idx in range(count):
            roff = sh_off + r_idx * entsize
            r_offset, r_info, _r_addend = struct.unpack_from("<QQq", data, roff)
            sym_idx = r_info >> 32
            sym_name = sym_map.get(sym_idx, "")
            if sym_name:
                got_rva = (r_offset - image_base) if r_offset >= image_base else r_offset
                iat_imports[got_rva] = sym_name

    plt_imports: dict[int, str] = {}
    for plt_sec in plt_sections:
        if plt_sec.raw_offset + plt_sec.raw_size > len(data):
            continue
        plt_bytes = data[plt_sec.raw_offset : plt_sec.raw_offset + plt_sec.raw_size]
        pos = 0
        while pos + 6 <= len(plt_bytes):
            # Support direct FF 25, bnd F2 FF 25, endbr64 + FF 25, and endbr64 + bnd F2 FF 25
            if plt_bytes[pos : pos + 2] == b"\xff\x25" and pos + 6 <= len(plt_bytes):
                disp32 = struct.unpack_from("<i", plt_bytes, pos + 2)[0]
                stub_rva = plt_sec.rva + pos
                target_got = stub_rva + 6 + disp32
                if target_got in iat_imports:
                    plt_imports[stub_rva] = iat_imports[target_got]
                    pos += 6
                    continue
            if plt_bytes[pos : pos + 3] == b"\xf2\xff\x25" and pos + 7 <= len(plt_bytes):
                disp32 = struct.unpack_from("<i", plt_bytes, pos + 3)[0]
                stub_rva = plt_sec.rva + pos
                target_got = stub_rva + 7 + disp32
                if target_got in iat_imports:
                    plt_imports[stub_rva] = iat_imports[target_got]
                    pos += 7
                    continue
            if (
                pos + 10 <= len(plt_bytes)
                and plt_bytes[pos : pos + 4] == b"\xf3\x0f\x1e\xfa"
                and plt_bytes[pos + 4 : pos + 6] == b"\xff\x25"
            ):
                disp32 = struct.unpack_from("<i", plt_bytes, pos + 6)[0]
                stub_rva = plt_sec.rva + pos
                target_got = stub_rva + 10 + disp32
                if target_got in iat_imports:
                    plt_imports[stub_rva] = iat_imports[target_got]
                    plt_imports[stub_rva + 4] = iat_imports[target_got]
                    pos += 10
                    continue
            if (
                pos + 11 <= len(plt_bytes)
                and plt_bytes[pos : pos + 4] == b"\xf3\x0f\x1e\xfa"
                and plt_bytes[pos + 4 : pos + 7] == b"\xf2\xff\x25"
            ):
                disp32 = struct.unpack_from("<i", plt_bytes, pos + 7)[0]
                stub_rva = plt_sec.rva + pos
                target_got = stub_rva + 11 + disp32
                if target_got in iat_imports:
                    plt_imports[stub_rva] = iat_imports[target_got]
                    plt_imports[stub_rva + 4] = iat_imports[target_got]
                    pos += 11
                    continue
            pos += 1

    stack_cookie = ("__stack_chk_fail" in all_sym_names) or (
        "__security_check_cookie" in all_sym_names
    )
    func_bounds = sorted(func_bounds_map.values(), key=lambda x: x[0])

    return LoadedBinary(
        name=name,
        format="elf64",
        image_base=image_base,
        entry_rva=entry_rva,
        raw_bytes=data,
        sections=sections,
        mitigations=MitigationProfile(
            aslr=aslr,
            nx=nx,
            cfg_or_relro=cfg_or_relro,
            stack_cookie=stack_cookie,
        ),
        exports_by_rva=exports_by_rva,
        iat_imports=iat_imports,
        plt_imports=plt_imports,
        func_bounds=func_bounds,
        symbols_by_rva=symbols_by_rva,
    )
