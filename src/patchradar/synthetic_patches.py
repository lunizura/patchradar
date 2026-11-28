from __future__ import annotations

import struct
from dataclasses import dataclass

from patchradar.binary_loader import load_binary_bytes
from patchradar.x86_ild import decode_stream


@dataclass
class _CodeChunk:
    name: str
    code: bytearray
    rva: int = 0
    exported: bool = False
    relocs: list[tuple[int, str, str]] = None  # (offset_in_chunk, kind, target_name)

    def __post_init__(self) -> None:
        if self.relocs is None:
            self.relocs = []


class _MiniX64Builder:
    def __init__(self, name: str, exported: bool = False) -> None:
        self.chunk = _CodeChunk(name=name, code=bytearray(), exported=exported)

    def emit(self, raw: bytes) -> int:
        off = len(self.chunk.code)
        self.chunk.code.extend(raw)
        return off

    def push_rbp(self) -> int:
        return self.emit(b"\x55")

    def mov_rbp_rsp(self) -> int:
        return self.emit(b"\x48\x89\xe5")

    def pop_rbp(self) -> int:
        return self.emit(b"\x5d")

    def ret(self) -> int:
        return self.emit(b"\xc3")

    def xor_eax_eax(self) -> int:
        return self.emit(b"\x31\xc0")

    def add_eax_imm8(self, val: int) -> int:
        return self.emit(bytes([0x83, 0xC0, val & 0xFF]))

    def imul_ecx_edx(self) -> int:
        return self.emit(b"\x0f\xaf\xca")

    def cmp_ecx_imm32(self, val: int) -> int:
        return self.emit(b"\x81\xf9" + struct.pack("<I", val))

    def test_rax_rax(self) -> int:
        return self.emit(b"\x48\x85\xc0")

    def mov_rdi_rcx_al(self) -> int:
        # mov byte ptr [rdi + rcx], al
        return self.emit(b"\x88\x04\x0f")

    def jcc_rel8(self, opcode: int, rel8: int) -> int:
        return self.emit(struct.pack("<Bb", opcode, rel8))

    def call_internal(self, func_name: str) -> int:
        off = self.emit(b"\xe8\x00\x00\x00\x00")
        self.chunk.relocs.append((off + 1, "rel32_func", func_name))
        return off

    def call_plt(self, sym_name: str) -> int:
        off = self.emit(b"\xe8\x00\x00\x00\x00")
        self.chunk.relocs.append((off + 1, "rel32_plt", sym_name))
        return off

    def call_iat(self, sym_name: str) -> int:
        off = self.emit(b"\xff\x15\x00\x00\x00\x00")
        self.chunk.relocs.append((off + 2, "rip32_iat", sym_name))
        return off

    def lea_rax_str(self, label: str) -> int:
        off = self.emit(b"\x48\x8d\x05\x00\x00\x00\x00")
        self.chunk.relocs.append((off + 3, "rip32_str", label))
        return off

    def lea_rdi_str(self, label: str) -> int:
        off = self.emit(b"\x48\x8d\x3d\x00\x00\x00\x00")
        self.chunk.relocs.append((off + 3, "rip32_str", label))
        return off


def _align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def build_pe64_binary(
    funcs: list[_MiniX64Builder],
    imports: list[str],
    strings: dict[str, bytes],
    *,
    image_base: int = 0x140000000,
    dll_chars: int = 0x0140,
    text_prefix_pad: int = 0,
    rdata_extra_pad: int = 0,
    include_pdata: bool = True,
) -> bytes:
    # Layout:
    # Headers: 0x0000 .. 0x0400 (raw 0x400)
    # .text:   RVA 0x1000
    # .rdata:  RVA 0x2000 + rdata_extra_pad (holds strings, IAT/ILT/ImportDesc, ExportDir, .pdata)
    text_rva = 0x1000
    rdata_rva = _align_up(0x2000 + rdata_extra_pad, 0x1000)

    text_buf = bytearray(b"\xcc" * text_prefix_pad)
    func_records: list[tuple[str, int, int, bool]] = []
    func_rvas: dict[str, int] = {}

    for fb in funcs:
        # 16-byte align each function
        pad = _align_up(len(text_buf), 16) - len(text_buf)
        if pad > 0:
            text_buf.extend(b"\xcc" * pad)
        rva = text_rva + len(text_buf)
        fb.chunk.rva = rva
        func_rvas[fb.chunk.name] = rva
        text_buf.extend(fb.chunk.code)
        func_records.append((fb.chunk.name, rva, rva + len(fb.chunk.code), fb.chunk.exported))

    # Build .rdata
    rdata_buf = bytearray()
    str_rvas: dict[str, int] = {}
    for label, sbytes in strings.items():
        rva = rdata_rva + len(rdata_buf)
        str_rvas[label] = rva
        rdata_buf.extend(sbytes + b"\x00")
    while len(rdata_buf) % 8 != 0:
        rdata_buf.append(0)

    # Imports in .rdata:
    # Hint/Name entries -> ILT -> IAT -> Import Descriptor Table -> DLL name
    hint_name_rvas: dict[str, int] = {}
    for imp in imports:
        if len(rdata_buf) % 2 != 0:
            rdata_buf.append(0)
        hint_name_rvas[imp] = rdata_rva + len(rdata_buf)
        rdata_buf.extend(struct.pack("<H", 0) + imp.encode("ascii") + b"\x00")
    while len(rdata_buf) % 8 != 0:
        rdata_buf.append(0)

    dll_name_rva = rdata_rva + len(rdata_buf)
    rdata_buf.extend(b"KERNEL32.dll\x00")
    while len(rdata_buf) % 8 != 0:
        rdata_buf.append(0)

    ilt_rva = rdata_rva + len(rdata_buf)
    for imp in imports:
        rdata_buf.extend(struct.pack("<Q", hint_name_rvas[imp]))
    rdata_buf.extend(struct.pack("<Q", 0))

    iat_rva = rdata_rva + len(rdata_buf)
    iat_slot_rvas: dict[str, int] = {}
    for idx, imp in enumerate(imports):
        iat_slot_rvas[imp] = iat_rva + idx * 8
        rdata_buf.extend(struct.pack("<Q", hint_name_rvas[imp]))
    rdata_buf.extend(struct.pack("<Q", 0))

    imp_dir_rva = rdata_rva + len(rdata_buf)
    if imports:
        rdata_buf.extend(struct.pack("<IIIII", ilt_rva, 0, 0, dll_name_rva, iat_rva))
    rdata_buf.extend(b"\x00" * 20)
    imp_dir_size = (rdata_rva + len(rdata_buf)) - imp_dir_rva

    # Exports in .rdata
    exported = [(nm, rva) for nm, rva, _end, exp in func_records if exp]
    exported.sort(key=lambda x: x[0])
    exp_dir_rva = 0
    exp_dir_size = 0
    if exported:
        while len(rdata_buf) % 4 != 0:
            rdata_buf.append(0)
        exp_dir_rva = rdata_rva + len(rdata_buf)
        exp_hdr_off = len(rdata_buf)
        rdata_buf.extend(b"\x00" * 40)

        exp_dll_rva = rdata_rva + len(rdata_buf)
        rdata_buf.extend(b"module.dll\x00")
        while len(rdata_buf) % 4 != 0:
            rdata_buf.append(0)

        eat_rva = rdata_rva + len(rdata_buf)
        for _nm, frva in exported:
            rdata_buf.extend(struct.pack("<I", frva))

        name_ptrs_rva = rdata_rva + len(rdata_buf)
        name_ptr_off = len(rdata_buf)
        rdata_buf.extend(b"\x00" * (4 * len(exported)))

        ords_rva = rdata_rva + len(rdata_buf)
        for idx in range(len(exported)):
            rdata_buf.extend(struct.pack("<H", idx))

        for idx, (nm, _frva) in enumerate(exported):
            nm_rva = rdata_rva + len(rdata_buf)
            rdata_buf.extend(nm.encode("ascii") + b"\x00")
            struct.pack_into("<I", rdata_buf, name_ptr_off + idx * 4, nm_rva)

        struct.pack_into(
            "<IIHHIIIIIII",
            rdata_buf,
            exp_hdr_off,
            0,
            0,
            0,
            0,
            exp_dll_rva,
            1,
            len(exported),
            len(exported),
            eat_rva,
            name_ptrs_rva,
            ords_rva,
        )
        exp_dir_size = (rdata_rva + len(rdata_buf)) - exp_dir_rva

    # .pdata in .rdata
    pdata_rva = 0
    pdata_size = 0
    if include_pdata:
        while len(rdata_buf) % 4 != 0:
            rdata_buf.append(0)
        pdata_rva = rdata_rva + len(rdata_buf)
        for _nm, begin_rva, end_rva, _exp in func_records:
            rdata_buf.extend(struct.pack("<III", begin_rva, end_rva, 0))
        pdata_size = (rdata_rva + len(rdata_buf)) - pdata_rva

    # Resolve relocations inside .text
    for fb in funcs:
        base_off = fb.chunk.rva - text_rva
        for rel_off, kind, target_name in fb.chunk.relocs:
            insn_next_rva = fb.chunk.rva + rel_off + 4
            if kind == "rel32_func":
                target_rva = func_rvas[target_name]
            elif kind == "rip32_iat":
                target_rva = iat_slot_rvas[target_name]
            elif kind == "rip32_str":
                target_rva = str_rvas[target_name]
            else:
                raise ValueError(f"Unknown PE reloc kind {kind}")
            disp32 = target_rva - insn_next_rva
            struct.pack_into("<i", text_buf, base_off + rel_off, disp32)

    file_align = 0x200
    sec_align = 0x1000
    headers_raw_size = 0x400
    text_raw_off = headers_raw_size
    text_raw_size = _align_up(max(len(text_buf), 1), file_align)
    text_vsize = max(len(text_buf), 1)
    rdata_raw_off = text_raw_off + text_raw_size
    rdata_raw_size = _align_up(max(len(rdata_buf), 1), file_align)
    rdata_vsize = max(len(rdata_buf), 1)
    size_of_image = rdata_rva + _align_up(rdata_vsize, sec_align)

    entry_rva = func_records[0][1] if func_records else text_rva

    # Assemble PE headers
    pe = bytearray(headers_raw_size)
    pe[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", pe, 0x3C, e_lfanew)
    pe[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"

    coff_off = e_lfanew + 4
    opt_size = 240  # PE32+ standard optional header size with 16 data dirs
    struct.pack_into(
        "<HHIIIHH",
        pe,
        coff_off,
        0x8664,  # AMD64
        2,  # NumberOfSections
        0,
        0,
        0,
        opt_size,
        0x2022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL
    )

    opt_off = coff_off + 20
    struct.pack_into(
        "<HBBIIIII",
        pe,
        opt_off,
        0x020B,  # PE32+
        14,
        0,
        text_raw_size,
        rdata_raw_size,
        0,
        entry_rva,
        text_rva,
    )
    struct.pack_into("<Q", pe, opt_off + 24, image_base)
    struct.pack_into(
        "<IIHHHHHHIIIIHH",
        pe,
        opt_off + 32,
        sec_align,
        file_align,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        size_of_image,
        headers_raw_size,
        0,
        3,  # WINDOWS_CUI
        dll_chars,
    )
    struct.pack_into("<QQQQII", pe, opt_off + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)

    dd_off = opt_off + 112
    struct.pack_into("<II", pe, dd_off + 0, exp_dir_rva, exp_dir_size)
    struct.pack_into("<II", pe, dd_off + 8, imp_dir_rva, imp_dir_size)
    struct.pack_into("<II", pe, dd_off + 24, pdata_rva, pdata_size)

    sec_off = opt_off + opt_size
    # .text
    pe[sec_off : sec_off + 8] = b".text\x00\x00\x00"
    struct.pack_into(
        "<IIIIIIHHI",
        pe,
        sec_off + 8,
        text_vsize,
        text_rva,
        text_raw_size,
        text_raw_off,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    # .rdata
    sec2_off = sec_off + 40
    pe[sec2_off : sec2_off + 8] = b".rdata\x00\x00"
    struct.pack_into(
        "<IIIIIIHHI",
        pe,
        sec2_off + 8,
        rdata_vsize,
        rdata_rva,
        rdata_raw_size,
        rdata_raw_off,
        0,
        0,
        0,
        0,
        0x40000040,
    )

    out = bytearray(pe)
    out.extend(text_buf)
    out.extend(b"\x00" * (text_raw_size - len(text_buf)))
    out.extend(rdata_buf)
    out.extend(b"\x00" * (rdata_raw_size - len(rdata_buf)))
    return bytes(out)


def build_elf64_binary(
    funcs: list[_MiniX64Builder],
    imports: list[str],
    strings: dict[str, bytes],
    *,
    e_type: int = 3,  # ET_DYN
    nx: bool = True,
    relro: bool = True,
    text_prefix_pad: int = 0,
    rodata_extra_pad: int = 0,
    include_symtab: bool = True,
) -> bytes:
    # Layout:
    # 0x0000: ELF64 header (64B) + Program headers (3 or 4 * 56B)
    # 0x1000: .plt (16B per import: FF 25 <disp32> + 10B nop/padding)
    # 0x2000: .text
    # 0x3000 + rodata_extra_pad: .rodata
    # 0x4000 + rodata_extra_pad: .got.plt
    # Remaining: .dynsym, .dynstr, .rela.plt, .symtab, .strtab, .shstrtab, Section headers
    plt_rva = 0x1000
    text_rva = 0x2000
    rodata_rva = _align_up(0x3000 + rodata_extra_pad, 0x1000)
    got_rva = rodata_rva + 0x1000

    # .got.plt slots (8B per import)
    got_buf = bytearray(8 * max(1, len(imports)))
    got_slots: dict[str, int] = {}
    for idx, imp in enumerate(imports):
        got_slots[imp] = got_rva + idx * 8

    # .plt stubs (16B each: FF 25 <disp32> + 10x 90)
    plt_buf = bytearray()
    plt_stubs: dict[str, int] = {}
    for idx, imp in enumerate(imports):
        stub_rva = plt_rva + idx * 16
        plt_stubs[imp] = stub_rva
        disp32 = got_slots[imp] - (stub_rva + 6)
        plt_buf.extend(b"\xff\x25" + struct.pack("<i", disp32) + (b"\x90" * 10))
    if not plt_buf:
        plt_buf.extend(b"\x90" * 16)

    # .rodata strings
    rodata_buf = bytearray()
    str_rvas: dict[str, int] = {}
    for label, sbytes in strings.items():
        str_rvas[label] = rodata_rva + len(rodata_buf)
        rodata_buf.extend(sbytes + b"\x00")
    if not rodata_buf:
        rodata_buf.extend(b"\x00")

    # .text
    text_buf = bytearray(b"\xcc" * text_prefix_pad)
    func_records: list[tuple[str, int, int, bool]] = []
    func_rvas: dict[str, int] = {}
    for fb in funcs:
        pad = _align_up(len(text_buf), 16) - len(text_buf)
        if pad > 0:
            text_buf.extend(b"\xcc" * pad)
        rva = text_rva + len(text_buf)
        fb.chunk.rva = rva
        func_rvas[fb.chunk.name] = rva
        text_buf.extend(fb.chunk.code)
        func_records.append((fb.chunk.name, rva, len(fb.chunk.code), fb.chunk.exported))

    # Resolve relocations inside .text
    for fb in funcs:
        base_off = fb.chunk.rva - text_rva
        for rel_off, kind, target_name in fb.chunk.relocs:
            insn_next_rva = fb.chunk.rva + rel_off + 4
            if kind == "rel32_func":
                target_rva = func_rvas[target_name]
            elif kind == "rel32_plt":
                target_rva = plt_stubs[target_name]
            elif kind == "rip32_str":
                target_rva = str_rvas[target_name]
            else:
                raise ValueError(f"Unknown ELF reloc kind {kind}")
            disp32 = target_rva - insn_next_rva
            struct.pack_into("<i", text_buf, base_off + rel_off, disp32)

    # Build .dynstr & .dynsym
    dynstr = bytearray(b"\x00")
    dynsym = bytearray(24)  # STN_UNDEF
    imp_sym_indices: dict[str, int] = {}
    for imp in imports:
        nm_off = len(dynstr)
        dynstr.extend(imp.encode("ascii") + b"\x00")
        imp_sym_indices[imp] = len(dynsym) // 24
        # STB_GLOBAL (1) << 4 | STT_FUNC (2) = 0x12
        dynsym.extend(struct.pack("<IBBHQQ", nm_off, 0x12, 0, 0, 0, 0))

    for nm, rva, sz, exported in func_records:
        if exported:
            nm_off = len(dynstr)
            dynstr.extend(nm.encode("ascii") + b"\x00")
            # shndx = 2 (.text)
            dynsym.extend(struct.pack("<IBBHQQ", nm_off, 0x12, 0, 2, rva, sz))

    # Build .rela.plt
    rela_plt = bytearray()
    for imp in imports:
        sym_idx = imp_sym_indices[imp]
        r_info = (sym_idx << 32) | 7  # R_X86_64_JUMP_SLOT
        rela_plt.extend(struct.pack("<QQq", got_slots[imp], r_info, 0))

    # Build .strtab & .symtab
    strtab = bytearray(b"\x00")
    symtab = bytearray(24)
    for imp in imports:
        nm_off = len(strtab)
        strtab.extend(imp.encode("ascii") + b"\x00")
        symtab.extend(struct.pack("<IBBHQQ", nm_off, 0x12, 0, 0, 0, 0))
    for nm, rva, sz, exported in func_records:
        nm_off = len(strtab)
        strtab.extend(nm.encode("ascii") + b"\x00")
        st_info = (1 << 4 | 2) if exported else (0 << 4 | 2)
        symtab.extend(struct.pack("<IBBHQQ", nm_off, st_info, 0, 2, rva, sz))

    # Build .shstrtab
    shstr_names = [
        "",
        ".plt",
        ".text",
        ".rodata",
        ".got.plt",
        ".dynsym",
        ".dynstr",
        ".rela.plt",
    ]
    if include_symtab:
        shstr_names.extend([".symtab", ".strtab"])
    shstr_names.append(".shstrtab")

    shstrtab = bytearray()
    sh_name_offs: dict[str, int] = {}
    for sn in shstr_names:
        sh_name_offs[sn] = len(shstrtab)
        shstrtab.extend(sn.encode("ascii") + b"\x00")

    # Assemble file image
    ph_count = 3 if relro else 2
    entry_rva = func_records[0][1] if func_records else text_rva

    out = bytearray(got_rva + len(got_buf))
    out[plt_rva : plt_rva + len(plt_buf)] = plt_buf
    out[text_rva : text_rva + len(text_buf)] = text_buf
    out[rodata_rva : rodata_rva + len(rodata_buf)] = rodata_buf
    out[got_rva : got_rva + len(got_buf)] = got_buf

    def append_blob(blob: bytes) -> tuple[int, int]:
        while len(out) % 8 != 0:
            out.append(0)
        off = len(out)
        out.extend(blob)
        return off, len(blob)

    dynsym_off, dynsym_sz = append_blob(dynsym)
    dynstr_off, dynstr_sz = append_blob(dynstr)
    rela_off, rela_sz = append_blob(rela_plt)
    symtab_off, symtab_sz = (0, 0)
    strtab_off, strtab_sz = (0, 0)
    if include_symtab:
        symtab_off, symtab_sz = append_blob(symtab)
        strtab_off, strtab_sz = append_blob(strtab)
    shstr_off, shstr_sz = append_blob(shstrtab)

    while len(out) % 8 != 0:
        out.append(0)
    shoff = len(out)

    # Section headers
    # 0: NULL, 1: .plt, 2: .text, 3: .rodata, 4: .got.plt, 5: .dynsym, 6: .dynstr, 7: .rela.plt,
    # [8: .symtab, 9: .strtab], last: .shstrtab
    shdrs: list[bytes] = []
    shdrs.append(b"\x00" * 64)
    # 1: .plt
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ", sh_name_offs[".plt"], 1, 6, plt_rva, plt_rva, len(plt_buf), 0, 0, 16, 16
        )
    )
    # 2: .text
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ",
            sh_name_offs[".text"],
            1,
            6,
            text_rva,
            text_rva,
            len(text_buf),
            0,
            0,
            16,
            0,
        )
    )
    # 3: .rodata
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ",
            sh_name_offs[".rodata"],
            1,
            2,
            rodata_rva,
            rodata_rva,
            len(rodata_buf),
            0,
            0,
            8,
            0,
        )
    )
    # 4: .got.plt
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ",
            sh_name_offs[".got.plt"],
            1,
            3,
            got_rva,
            got_rva,
            len(got_buf),
            0,
            0,
            8,
            8,
        )
    )
    # 5: .dynsym (link=6 .dynstr)
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ", sh_name_offs[".dynsym"], 11, 2, 0, dynsym_off, dynsym_sz, 6, 1, 8, 24
        )
    )
    # 6: .dynstr
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ", sh_name_offs[".dynstr"], 3, 2, 0, dynstr_off, dynstr_sz, 0, 0, 1, 0
        )
    )
    # 7: .rela.plt (link=5 .dynsym)
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ", sh_name_offs[".rela.plt"], 4, 0x42, 0, rela_off, rela_sz, 5, 1, 8, 24
        )
    )
    if include_symtab:
        symtab_idx = len(shdrs)
        shdrs.append(
            struct.pack(
                "<IIQQQQIIQQ",
                sh_name_offs[".symtab"],
                2,
                0,
                0,
                symtab_off,
                symtab_sz,
                symtab_idx + 1,
                1,
                8,
                24,
            )
        )
        shdrs.append(
            struct.pack(
                "<IIQQQQIIQQ",
                sh_name_offs[".strtab"],
                3,
                0,
                0,
                strtab_off,
                strtab_sz,
                0,
                0,
                1,
                0,
            )
        )
    shstrndx = len(shdrs)
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ", sh_name_offs[".shstrtab"], 3, 0, 0, shstr_off, shstr_sz, 0, 0, 1, 0
        )
    )

    for sh in shdrs:
        out.extend(sh)

    # ELF64 header
    phoff = 64
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type,
        62,  # EM_X86_64
        1,
        entry_rva,
        phoff,
        shoff,
        0,
        64,
        56,
        ph_count,
        64,
        len(shdrs),
        shstrndx,
    )
    out[0:64] = ehdr

    # Program headers
    ph_pos = phoff
    # PT_LOAD
    filesz = got_rva + len(got_buf)
    struct.pack_into("<IIQQQQQQ", out, ph_pos, 1, 7, 0, 0, 0, filesz, filesz, 0x1000)
    ph_pos += 56
    # PT_GNU_STACK
    stack_flags = 6 if nx else 7
    struct.pack_into("<IIQQQQQQ", out, ph_pos, 0x6474E551, stack_flags, 0, 0, 0, 0, 0, 16)
    ph_pos += 56
    if relro:
        struct.pack_into(
            "<IIQQQQQQ",
            out,
            ph_pos,
            0x6474E552,
            4,
            got_rva,
            got_rva,
            got_rva,
            len(got_buf),
            len(got_buf),
            1,
        )

    return bytes(out)


def _codec_v1_builders() -> tuple[list[_MiniX64Builder], list[str], dict[str, bytes]]:
    imports = ["HeapAlloc", "sprintf", "__security_check_cookie"]
    strings = {
        "codec_ok": b"CODEC_OK",
        "banner_fmt": b"Banner: %s",
        "err_overflow": b"ERR_OVERFLOW",
    }

    leaf = _MiniX64Builder("internal_leaf", exported=False)
    leaf.push_rbp()
    leaf.mov_rbp_rsp()
    leaf.lea_rax_str("codec_ok")
    leaf.pop_rbp()
    leaf.ret()

    helper = _MiniX64Builder("unchanged_helper", exported=False)
    helper.push_rbp()
    helper.mov_rbp_rsp()
    helper.call_internal("internal_leaf")
    helper.lea_rax_str("codec_ok")
    helper.add_eax_imm8(4)
    helper.pop_rbp()
    helper.ret()

    parse_pkt = _MiniX64Builder("parse_packet", exported=True)
    parse_pkt.push_rbp()
    parse_pkt.mov_rbp_rsp()
    parse_pkt.mov_rdi_rcx_al()
    parse_pkt.xor_eax_eax()
    parse_pkt.pop_rbp()
    parse_pkt.ret()

    alloc_frm = _MiniX64Builder("alloc_frame", exported=True)
    alloc_frm.push_rbp()
    alloc_frm.mov_rbp_rsp()
    alloc_frm.imul_ecx_edx()
    alloc_frm.call_iat("HeapAlloc")
    alloc_frm.pop_rbp()
    alloc_frm.ret()

    fmt_banner = _MiniX64Builder("format_banner", exported=True)
    fmt_banner.push_rbp()
    fmt_banner.mov_rbp_rsp()
    fmt_banner.lea_rdi_str("banner_fmt")
    fmt_banner.call_iat("sprintf")
    fmt_banner.pop_rbp()
    fmt_banner.ret()

    return [leaf, helper, parse_pkt, alloc_frm, fmt_banner], imports, strings


def _codec_v2_builders() -> tuple[list[_MiniX64Builder], list[str], dict[str, bytes]]:
    imports = ["HeapAlloc", "snprintf", "__security_check_cookie"]
    strings = {
        "pad_str": b"HEADER_V2_META",
        "codec_ok": b"CODEC_OK",
        "banner_fmt": b"Banner: %s",
        "err_overflow": b"ERR_OVERFLOW",
    }

    # New exported function inserted before unchanged_helper so unchanged_helper shifts >= +0x40
    validate_hdr = _MiniX64Builder("validate_header", exported=True)
    validate_hdr.push_rbp()
    validate_hdr.mov_rbp_rsp()
    validate_hdr.cmp_ecx_imm32(0x40)
    validate_hdr.jcc_rel8(0x77, 2)  # ja +2
    validate_hdr.xor_eax_eax()
    validate_hdr.pop_rbp()
    validate_hdr.ret()

    pre_pad = _MiniX64Builder("pre_helper_pad", exported=False)
    pre_pad.push_rbp()
    pre_pad.mov_rbp_rsp()
    pre_pad.add_eax_imm8(1)
    pre_pad.add_eax_imm8(2)
    pre_pad.add_eax_imm8(3)
    pre_pad.add_eax_imm8(4)
    pre_pad.add_eax_imm8(5)
    pre_pad.add_eax_imm8(6)
    pre_pad.pop_rbp()
    pre_pad.ret()

    leaf = _MiniX64Builder("internal_leaf", exported=False)
    leaf.push_rbp()
    leaf.mov_rbp_rsp()
    leaf.lea_rax_str("codec_ok")
    leaf.pop_rbp()
    leaf.ret()

    helper = _MiniX64Builder("unchanged_helper", exported=False)
    helper.push_rbp()
    helper.mov_rbp_rsp()
    helper.call_internal("internal_leaf")
    helper.lea_rax_str("codec_ok")
    helper.add_eax_imm8(4)
    helper.pop_rbp()
    helper.ret()

    parse_pkt = _MiniX64Builder("parse_packet", exported=True)
    parse_pkt.push_rbp()
    parse_pkt.mov_rbp_rsp()
    parse_pkt.cmp_ecx_imm32(0x100)
    parse_pkt.jcc_rel8(0x77, 3)  # ja error_out
    parse_pkt.mov_rdi_rcx_al()
    parse_pkt.xor_eax_eax()
    parse_pkt.pop_rbp()
    parse_pkt.ret()

    alloc_frm = _MiniX64Builder("alloc_frame", exported=True)
    alloc_frm.push_rbp()
    alloc_frm.mov_rbp_rsp()
    alloc_frm.imul_ecx_edx()
    alloc_frm.jcc_rel8(0x70, 6)  # jo alloc_fail
    alloc_frm.call_iat("HeapAlloc")
    alloc_frm.pop_rbp()
    alloc_frm.ret()

    fmt_banner = _MiniX64Builder("format_banner", exported=True)
    fmt_banner.push_rbp()
    fmt_banner.mov_rbp_rsp()
    fmt_banner.lea_rdi_str("banner_fmt")
    fmt_banner.call_iat("snprintf")
    fmt_banner.pop_rbp()
    fmt_banner.ret()

    # Keep same original functions plus validate_header (we use validate_hdr as the new func;
    # pre_pad is omitted so added count stays clean, instead pad text_prefix_pad=0x40!)
    _ = pre_pad
    return [validate_hdr, leaf, helper, parse_pkt, alloc_frm, fmt_banner], imports, strings


def build_codec_pair() -> tuple[bytes, bytes]:
    f1, imp1, str1 = _codec_v1_builders()
    f2, imp2, str2 = _codec_v2_builders()
    v1_bytes = build_pe64_binary(f1, imp1, str1, dll_chars=0x0140)
    v2_bytes = build_pe64_binary(
        f2, imp2, str2, dll_chars=0x4140, text_prefix_pad=0x20, rdata_extra_pad=0x1000
    )
    return v1_bytes, v2_bytes


def build_daemon_pair() -> tuple[bytes, bytes]:
    imp1 = ["strcpy", "__stack_chk_fail"]
    str1 = {"msg": b"DAEMON_READY", "fmt": b"User: %s"}

    leaf1 = _MiniX64Builder("daemon_leaf", exported=False)
    leaf1.push_rbp()
    leaf1.mov_rbp_rsp()
    leaf1.lea_rax_str("msg")
    leaf1.pop_rbp()
    leaf1.ret()

    helper1 = _MiniX64Builder("daemon_helper", exported=False)
    helper1.push_rbp()
    helper1.mov_rbp_rsp()
    helper1.call_internal("daemon_leaf")
    helper1.add_eax_imm8(7)
    helper1.pop_rbp()
    helper1.ret()

    handle_req1 = _MiniX64Builder("handle_request", exported=True)
    handle_req1.push_rbp()
    handle_req1.mov_rbp_rsp()
    handle_req1.mov_rdi_rcx_al()
    handle_req1.lea_rdi_str("fmt")
    handle_req1.call_plt("strcpy")
    handle_req1.pop_rbp()
    handle_req1.ret()

    imp2 = ["snprintf", "__stack_chk_fail"]
    str2 = {"pad": b"DAEMON_V2_STR", "msg": b"DAEMON_READY", "fmt": b"User: %s"}

    leaf2 = _MiniX64Builder("daemon_leaf", exported=False)
    leaf2.push_rbp()
    leaf2.mov_rbp_rsp()
    leaf2.lea_rax_str("msg")
    leaf2.pop_rbp()
    leaf2.ret()

    helper2 = _MiniX64Builder("daemon_helper", exported=False)
    helper2.push_rbp()
    helper2.mov_rbp_rsp()
    helper2.call_internal("daemon_leaf")
    helper2.add_eax_imm8(7)
    helper2.pop_rbp()
    helper2.ret()

    handle_req2 = _MiniX64Builder("handle_request", exported=True)
    handle_req2.push_rbp()
    handle_req2.mov_rbp_rsp()
    handle_req2.cmp_ecx_imm32(0x80)
    handle_req2.jcc_rel8(0x77, 3)  # ja error
    handle_req2.mov_rdi_rcx_al()
    handle_req2.lea_rdi_str("fmt")
    handle_req2.call_plt("snprintf")
    handle_req2.pop_rbp()
    handle_req2.ret()

    v1 = build_elf64_binary([leaf1, helper1, handle_req1], imp1, str1, nx=True, relro=True)
    v2 = build_elf64_binary(
        [leaf2, helper2, handle_req2],
        imp2,
        str2,
        nx=True,
        relro=True,
        text_prefix_pad=0x40,
        rodata_extra_pad=0x1000,
    )
    return v1, v2


def make_demo_patch_pairs() -> dict[str, tuple[bytes, bytes]]:
    return {
        "codec": build_codec_pair(),
        "daemon": build_daemon_pair(),
    }


def make_relocated_pe64_clone(
    pe_bytes: bytes, text_shift: int = 0x100, rdata_shift: int = 0x1000, pad_bytes: int = 64
) -> bytes:
    """Clone a PE32+ binary shifting .text (+text_shift, plus prepending pad_bytes 0xCC)
    and .rdata (+rdata_shift), fixing up E8 rel32, [rip+disp32], .pdata, IAT/ILT/Exports."""
    loaded = load_binary_bytes(pe_bytes, name="orig.dll")
    if loaded.format != "pe64":
        raise ValueError("make_relocated_pe64_clone expects PE32+ bytes")

    buf = bytearray(pe_bytes)
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    coff_off = e_lfanew + 4
    num_sections = struct.unpack_from("<H", buf, coff_off + 2)[0]
    opt_size = struct.unpack_from("<H", buf, coff_off + 16)[0]
    opt_off = coff_off + 20
    dd_off = opt_off + 112
    sec_off = opt_off + opt_size

    text_sec = None
    rdata_sec = None
    for i in range(num_sections):
        off = sec_off + i * 40
        nm = buf[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if nm == ".text":
            text_sec = (i, off)
        elif nm == ".rdata":
            rdata_sec = (i, off)

    if text_sec is None or rdata_sec is None:
        raise ValueError("PE missing .text or .rdata")

    old_text = loaded.sections[text_sec[0]]
    old_rdata = loaded.sections[rdata_sec[0]]

    new_text_rva = old_text.rva + text_shift
    new_rdata_rva = old_rdata.rva + rdata_shift
    code_delta = text_shift + pad_bytes

    def remap_rva(rva: int) -> int:
        if old_text.rva <= rva < old_text.rva + max(old_text.vsize, old_text.raw_size):
            return rva + code_delta
        if old_rdata.rva <= rva < old_rdata.rva + max(old_rdata.vsize, old_rdata.raw_size):
            return rva + rdata_shift
        return rva

    # Update .text code (prepend pad_bytes of 0xCC and patch E8 & RIP-relative disp32)
    orig_code = bytearray(pe_bytes[old_text.raw_offset : old_text.raw_offset + old_text.vsize])
    decoded = decode_stream(bytes(orig_code), base_rva=old_text.rva)
    for insn in decoded:
        insn_off = insn.rva - old_text.rva
        if insn.is_direct_call and insn.rel_target_rva is not None:
            new_src_next = remap_rva(insn.rva) + insn.length
            new_tgt = remap_rva(insn.rel_target_rva)
            struct.pack_into("<i", orig_code, insn_off + insn.length - 4, new_tgt - new_src_next)
        elif insn.is_rip_rel and insn.rip_target_rva is not None:
            new_src_next = remap_rva(insn.rva) + insn.length
            new_tgt = remap_rva(insn.rip_target_rva)
            disp_pos = insn_off + insn.length - insn.imm_size - 4
            struct.pack_into("<i", orig_code, disp_pos, new_tgt - new_src_next)

    new_text_payload = bytearray(b"\xcc" * pad_bytes) + orig_code
    new_text_raw_size = _align_up(len(new_text_payload), 0x200)
    new_text_vsize = len(new_text_payload)

    # Update .rdata RVAs (ILT, IAT, ImportDesc, ExportDir, .pdata)
    new_rdata_payload = bytearray(
        pe_bytes[old_rdata.raw_offset : old_rdata.raw_offset + old_rdata.vsize]
    )

    def write_rva_in_rdata(rva_loc: int, new_val: int) -> None:
        rel = rva_loc - old_rdata.rva
        if 0 <= rel <= len(new_rdata_payload) - 4:
            struct.pack_into("<I", new_rdata_payload, rel, new_val)

    def write_u64_in_rdata(rva_loc: int, new_val: int) -> None:
        rel = rva_loc - old_rdata.rva
        if 0 <= rel <= len(new_rdata_payload) - 8:
            struct.pack_into("<Q", new_rdata_payload, rel, new_val)

    # Patch Imports
    imp_rva, imp_size = struct.unpack_from("<II", buf, dd_off + 8)
    if imp_rva != 0 and imp_size >= 20:
        patched_thunk_bases: set[int] = set()
        d_idx = 0
        while True:
            cur_rva = imp_rva + d_idx * 20
            rel = cur_rva - old_rdata.rva
            if rel < 0 or rel + 20 > len(new_rdata_payload):
                break
            oft, ts, fwd, dll_nm, ft = struct.unpack_from("<IIIII", new_rdata_payload, rel)
            if oft == 0 and ts == 0 and fwd == 0 and dll_nm == 0 and ft == 0:
                break
            for thk_base in (oft, ft):
                if thk_base and thk_base not in patched_thunk_bases:
                    patched_thunk_bases.add(thk_base)
                    t_idx = 0
                    while True:
                        t_rel = (thk_base + t_idx * 8) - old_rdata.rva
                        if t_rel < 0 or t_rel + 8 > len(new_rdata_payload):
                            break
                        val = struct.unpack_from("<Q", new_rdata_payload, t_rel)[0]
                        if val == 0:
                            break
                        if (val & (1 << 63)) == 0:
                            write_u64_in_rdata(thk_base + t_idx * 8, remap_rva(val))
                        t_idx += 1
            struct.pack_into(
                "<IIIII",
                new_rdata_payload,
                rel,
                remap_rva(oft) if oft else 0,
                ts,
                fwd,
                remap_rva(dll_nm) if dll_nm else 0,
                remap_rva(ft) if ft else 0,
            )
            d_idx += 1

    # Patch Exports
    exp_rva, exp_size = struct.unpack_from("<II", buf, dd_off + 0)
    if exp_rva != 0 and exp_size >= 40:
        erel = exp_rva - old_rdata.rva
        nm_rva = struct.unpack_from("<I", new_rdata_payload, erel + 12)[0]
        num_f, num_n, aof, aon, aoo = struct.unpack_from("<IIIII", new_rdata_payload, erel + 20)
        for idx in range(num_f):
            fr = struct.unpack_from("<I", new_rdata_payload, (aof - old_rdata.rva) + idx * 4)[0]
            write_rva_in_rdata(aof + idx * 4, remap_rva(fr))
        for idx in range(num_n):
            nr = struct.unpack_from("<I", new_rdata_payload, (aon - old_rdata.rva) + idx * 4)[0]
            write_rva_in_rdata(aon + idx * 4, remap_rva(nr))
        write_rva_in_rdata(exp_rva + 12, remap_rva(nm_rva))
        write_rva_in_rdata(exp_rva + 28, remap_rva(aof))
        write_rva_in_rdata(exp_rva + 32, remap_rva(aon))
        write_rva_in_rdata(exp_rva + 36, remap_rva(aoo))

    # Patch .pdata
    pdata_rva, pdata_size = struct.unpack_from("<II", buf, dd_off + 24)
    if pdata_rva != 0 and pdata_size >= 12:
        for off in range(0, pdata_size - 11, 12):
            prel = (pdata_rva + off) - old_rdata.rva
            b_rva, e_rva, u_rva = struct.unpack_from("<III", new_rdata_payload, prel)
            if b_rva == 0 and e_rva == 0:
                continue
            struct.pack_into(
                "<III",
                new_rdata_payload,
                prel,
                remap_rva(b_rva),
                remap_rva(e_rva),
                remap_rva(u_rva) if u_rva else 0,
            )

    new_rdata_raw_size = _align_up(len(new_rdata_payload), 0x200)
    new_rdata_vsize = len(new_rdata_payload)

    # Update header fields
    headers_raw_size = old_text.raw_offset
    new_hdr = bytearray(pe_bytes[:headers_raw_size])
    entry_rva = struct.unpack_from("<I", new_hdr, opt_off + 16)[0]
    struct.pack_into("<I", new_hdr, opt_off + 16, remap_rva(entry_rva))
    struct.pack_into("<I", new_hdr, opt_off + 20, new_text_rva)
    size_of_image = new_rdata_rva + _align_up(new_rdata_vsize, 0x1000)
    struct.pack_into("<I", new_hdr, opt_off + 56, size_of_image)

    for idx in range(4):
        d_rva, d_sz = struct.unpack_from("<II", new_hdr, dd_off + idx * 8)
        if d_rva != 0:
            struct.pack_into("<II", new_hdr, dd_off + idx * 8, remap_rva(d_rva), d_sz)

    text_raw_off = headers_raw_size
    rdata_raw_off = text_raw_off + new_text_raw_size
    struct.pack_into(
        "<IIII",
        new_hdr,
        text_sec[1] + 8,
        new_text_vsize,
        new_text_rva,
        new_text_raw_size,
        text_raw_off,
    )
    struct.pack_into(
        "<IIII",
        new_hdr,
        rdata_sec[1] + 8,
        new_rdata_vsize,
        new_rdata_rva,
        new_rdata_raw_size,
        rdata_raw_off,
    )

    out = bytearray(new_hdr)
    out.extend(new_text_payload)
    out.extend(b"\x00" * (new_text_raw_size - len(new_text_payload)))
    out.extend(new_rdata_payload)
    out.extend(b"\x00" * (new_rdata_raw_size - len(new_rdata_payload)))
    return bytes(out)
