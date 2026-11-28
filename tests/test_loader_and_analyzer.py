from __future__ import annotations

import pytest

from patchradar.analyzer import analyze_binary
from patchradar.binary_loader import load_binary_bytes
from patchradar.errors import BinaryFormatError
from patchradar.synthetic_patches import (
    _MiniX64Builder,
    build_elf64_binary,
    build_pe64_binary,
    make_demo_patch_pairs,
    make_relocated_pe64_clone,
)
from patchradar.x86_ild import decode_one, decode_stream


def test_pe64_loader_iat_eat_pdata_and_mitigations() -> None:
    pairs = make_demo_patch_pairs()
    v1_bytes, v2_bytes = pairs["codec"]

    b1 = load_binary_bytes(v1_bytes, name="codec_v1.dll")
    b2 = load_binary_bytes(v2_bytes, name="codec_v2.dll")

    assert b1.format == "pe64"
    assert b2.format == "pe64"

    assert set(b1.exports_by_rva.values()) == {"parse_packet", "alloc_frame", "format_banner"}
    assert set(b2.exports_by_rva.values()) == {
        "validate_header",
        "parse_packet",
        "alloc_frame",
        "format_banner",
    }

    assert set(b1.iat_imports.values()) == {"HeapAlloc", "sprintf", "__security_check_cookie"}
    assert set(b2.iat_imports.values()) == {"HeapAlloc", "snprintf", "__security_check_cookie"}
    assert len(b1.func_bounds) == 5
    assert len(b2.func_bounds) == 6

    assert b1.mitigations.aslr is True
    assert b1.mitigations.nx is True
    assert b1.mitigations.cfg_or_relro is False
    assert b1.mitigations.stack_cookie is True

    assert b2.mitigations.cfg_or_relro is True


def test_elf64_loader_plt_symtab_and_mitigations() -> None:
    pairs = make_demo_patch_pairs()
    v1_bytes, v2_bytes = pairs["daemon"]

    b1 = load_binary_bytes(v1_bytes, name="daemon_v1.elf")
    b2 = load_binary_bytes(v2_bytes, name="daemon_v2.elf")

    assert b1.format == "elf64"
    assert b2.format == "elf64"

    assert set(b1.plt_imports.values()) == {"strcpy", "__stack_chk_fail"}
    assert set(b2.plt_imports.values()) == {"snprintf", "__stack_chk_fail"}
    assert b1.mitigations.aslr is True
    assert b1.mitigations.nx is True
    assert b1.mitigations.cfg_or_relro is True
    assert b1.mitigations.stack_cookie is True
    assert len(b1.func_bounds) == 3


def test_x86_ild_critical_encodings_and_classification() -> None:
    # F6 /0 (test al, imm8 -> 2B) vs F6 /2 (not al -> 2B)
    # F7 /0 (test eax, imm32 -> 6B) vs F7 /3 (neg eax -> 2B)
    # A1 moffs64 (9B) vs 67 A1 moffs32 (6B)
    # 48 B8 imm64 (10B) vs B8 imm32 (5B)
    # VEX: C5 F8 77 (vzeroupper 3B), C4 E3 79 4A C0 10 (6B)
    stream = (
        b"\xf6\xc0\x0f"  # test al, 0x0f (3B: F6 C0 0F)
        b"\xf6\xd0"  # not al (2B: F6 D0)
        b"\xf7\xc0\x01\x02\x03\x04"  # test eax, 0x04030201 (6B)
        b"\xf7\xd8"  # neg eax (2B)
        b"\xa1\x11\x22\x33\x44\x55\x66\x77\x88"  # mov eax, moffs64 (9B)
        b"\x67\xa1\x11\x22\x33\x44"  # mov eax, moffs32 (6B)
        b"\x48\xb8\x01\x02\x03\x04\x05\x06\x07\x08"  # mov rax, imm64 (10B)
        b"\xb8\x01\x02\x03\x04"  # mov eax, imm32 (5B)
        b"\xc5\xf8\x77"  # vzeroupper (3B)
        b"\xc4\xe3\x79\x4a\xc0\x10"  # vblendvps (6B)
        b"\xc3"  # ret (1B)
    )
    decoded = decode_stream(stream, base_rva=0x1000)
    lengths = [d.length for d in decoded]
    assert lengths == [3, 2, 6, 2, 9, 6, 10, 5, 3, 6, 1]
    assert decoded[0].op_kind == "cmp_test"
    assert decoded[1].op_kind == "alu"
    assert decoded[2].op_kind == "cmp_test"
    assert decoded[3].op_kind == "alu"
    assert decoded[-1].op_kind == "ret"

    # Branch condition classification
    assert decode_one(b"\x70\x05").op_kind == "jcc_overflow"
    assert decode_one(b"\x0f\x81\x10\x00\x00\x00").op_kind == "jcc_overflow"
    assert decode_one(b"\x77\x04").op_kind == "jcc_bounds"
    assert decode_one(b"\x0f\x82\x10\x00\x00\x00").op_kind == "jcc_bounds"
    assert decode_one(b"\x74\x04").op_kind == "jcc_eq"
    assert decode_one(b"\x0f\x85\x10\x00\x00\x00").op_kind == "jcc_eq"
    # mem_write vs register mov
    assert decode_one(b"\x88\x04\x0f").op_kind == "mem_write"
    assert decode_one(b"\x89\xc1").op_kind == "mov_lea"

    # 0x67 address-size override in 64-bit mode still uses SIB and 4-byte disp32 for mod=2
    assert decode_one(b"\x67\x8b\x44\x24\x08").length == 5
    assert decode_one(b"\x67\x8b\x80\x00\x01\x00\x00").length == 7

    # REX.B / REX.R / REX.X and Grp2 shift mnemonic differentiation
    dummy = load_binary_bytes(build_pe64_binary([], [], {}), name="dummy.dll")
    from patchradar.analyzer import _normalize_insn

    assert _normalize_insn(decode_one(b"\x50"), dummy).norm_sig == "push rax"
    assert _normalize_insn(decode_one(b"\x41\x50"), dummy).norm_sig == "push r8"
    assert _normalize_insn(decode_one(b"\x48\x89\xc8"), dummy).norm_sig == "mov rax, rcx"
    assert _normalize_insn(decode_one(b"\x49\x89\xc8"), dummy).norm_sig == "mov r8, rcx"
    assert _normalize_insn(decode_one(b"\xc1\xe0\x01"), dummy).norm_sig == "shl eax, imm:0x1"
    assert _normalize_insn(decode_one(b"\xc1\xe8\x01"), dummy).norm_sig == "shr eax, imm:0x1"


def test_elf64_cet_plt_bnd_jmp_resolution() -> None:
    import struct

    caller = _MiniX64Builder("call_cet", exported=True)
    caller.push_rbp()
    caller.call_plt("strcpy")
    caller.pop_rbp()
    caller.ret()

    raw = bytearray(build_elf64_binary([caller], ["strcpy"], {}))
    # Replace .plt entry at 0x1000 with endbr64 (F3 0F 1E FA) + bnd jmp [rip+disp32] (F2 FF 25 disp32)
    # GOT slot for first import is at 0x4000; next RIP after 11-byte stub is 0x100b.
    disp32 = 0x4000 - 0x100B
    raw[0x1000:0x1010] = b"\xf3\x0f\x1e\xfa\xf2\xff\x25" + struct.pack("<i", disp32) + b"\x90" * 5
    loaded = load_binary_bytes(bytes(raw), name="cet.elf")
    assert loaded.plt_imports.get(0x1000) == "strcpy"
    funcs = analyze_binary(loaded)
    assert funcs[0].imports_called == ["strcpy"]


def test_analyzer_relocation_invariance_and_normalization() -> None:
    pairs = make_demo_patch_pairs()
    v1_bytes, v2_bytes = pairs["codec"]

    b1 = load_binary_bytes(v1_bytes, name="codec_v1.dll")
    b2 = load_binary_bytes(v2_bytes, name="codec_v2.dll")
    ir1 = analyze_binary(b1)
    ir2 = analyze_binary(b2)

    # First two functions in v1 (internal_leaf, unchanged_helper) were shifted in v2
    helper1 = ir1[1]
    helper2 = ir2[2]
    assert helper2.rva > helper1.rva
    assert helper1.norm_hash == helper2.norm_hash
    assert helper1.strings_used == ["CODEC_OK"]
    assert helper2.strings_used == ["CODEC_OK"]

    # Check normalized signatures contain no raw rel32/disp32 hex
    assert any(i.norm_sig == "call func_internal" for i in helper1.insns)
    assert any(i.norm_sig == "lea [rip+str:'CODEC_OK']" for i in helper1.insns)

    fmt1 = next(f for f in ir1 if f.name == "format_banner")
    assert fmt1.imports_called == ["sprintf"]
    assert any(i.norm_sig == "call import:sprintf" for i in fmt1.insns)

    # Relocated clone preserves norm_hash for EVERY function
    cloned = make_relocated_pe64_clone(v1_bytes, text_shift=0x100, rdata_shift=0x1000, pad_bytes=64)
    bc = load_binary_bytes(cloned, name="codec_reloc.dll")
    irc = analyze_binary(bc)
    assert [f.norm_hash for f in irc] == [f.norm_hash for f in ir1]


def test_stripped_binary_discovery_pe_and_elf() -> None:
    leaf = _MiniX64Builder("leaf", exported=False)
    leaf.push_rbp()
    leaf.lea_rax_str("ok")
    leaf.pop_rbp()
    leaf.ret()

    entry = _MiniX64Builder("entry", exported=True)
    entry.push_rbp()
    entry.call_internal("leaf")
    entry.call_iat("puts")
    entry.pop_rbp()
    entry.ret()

    pe_stripped = build_pe64_binary(
        [entry, leaf], ["puts"], {"ok": b"STRIPPED_OK"}, include_pdata=False
    )
    b_pe = load_binary_bytes(pe_stripped, name="stripped.dll")
    assert b_pe.func_bounds == []
    funcs_pe = analyze_binary(b_pe)
    assert len(funcs_pe) == 2
    assert any("puts" in f.imports_called for f in funcs_pe)
    assert any("STRIPPED_OK" in f.strings_used for f in funcs_pe)

    elf_entry = _MiniX64Builder("entry", exported=True)
    elf_entry.push_rbp()
    elf_entry.call_internal("leaf")
    elf_entry.call_plt("puts")
    elf_entry.pop_rbp()
    elf_entry.ret()

    elf_stripped = build_elf64_binary(
        [elf_entry, leaf], ["puts"], {"ok": b"STRIPPED_ELF"}, include_symtab=False
    )
    b_elf = load_binary_bytes(elf_stripped, name="stripped.elf")
    assert len(b_elf.func_bounds) == 1  # only dynsym exported entry; leaf discovered via E8!
    funcs_elf = analyze_binary(b_elf)
    assert len(funcs_elf) == 2
    assert any("STRIPPED_ELF" in f.strings_used for f in funcs_elf)


def test_invalid_binary_raises_binary_format_error() -> None:
    with pytest.raises(BinaryFormatError):
        load_binary_bytes(b"NOT_A_BINARY_AT_ALL", name="bad.bin")
    with pytest.raises(BinaryFormatError):
        load_binary_bytes(b"MZ" + b"\x00" * 30, name="trunc.dll")
    with pytest.raises(BinaryFormatError):
        load_binary_bytes(b"\x7fELF\x01\x01\x01" + b"\x00" * 57, name="elf32.elf")


def test_rip_relative_immediate_preserved_in_norm_sig() -> None:
    from patchradar.matcher import diff_binaries

    f1 = _MiniX64Builder("check_cap", exported=True)
    # cmp dword ptr [rip+0], 0x1000; mov dword ptr [rip+0], 0x200; test byte ptr [rip+0], 0x1; ret
    f1.emit(b"\x81\x3d\x00\x00\x00\x00\x00\x10\x00\x00")
    f1.emit(b"\xc7\x05\x00\x00\x00\x00\x00\x02\x00\x00")
    f1.emit(b"\xf6\x05\x00\x00\x00\x00\x01")
    f1.ret()

    f2 = _MiniX64Builder("check_cap", exported=True)
    # Tightened global limit: 0x1000 -> 0x100
    f2.emit(b"\x81\x3d\x00\x00\x00\x00\x00\x01\x00\x00")
    f2.emit(b"\xc7\x05\x00\x00\x00\x00\x00\x02\x00\x00")
    f2.emit(b"\xf6\x05\x00\x00\x00\x00\x01")
    f2.ret()

    b1 = load_binary_bytes(build_pe64_binary([f1], [], {}), name="cap_v1.dll")
    b2 = load_binary_bytes(build_pe64_binary([f2], [], {}), name="cap_v2.dll")

    ir1 = analyze_binary(b1)[0]
    ir2 = analyze_binary(b2)[0]
    assert [i.norm_sig for i in ir1.insns] == [
        "cmp [rip+global], imm:0x1000",
        "mov [rip+global], imm:0x200",
        "test [rip+global], imm:0x1",
        "ret",
    ]
    assert ir2.insns[0].norm_sig == "cmp [rip+global], imm:0x100"

    rep = diff_binaries(b1, b2)
    assert rep.unchanged_count == 0
    assert len(rep.modified) == 1


def test_elf64_tail_call_jmp_plt_and_got_resolution() -> None:
    import struct

    from patchradar.matcher import diff_binaries
    from patchradar.models import FindingKind, Severity

    # Direct E9 rel32 tail-call to PLT: strcpy@PLT -> snprintf@PLT
    f1 = _MiniX64Builder("tail_fmt", exported=True)
    off1 = f1.emit(b"\xe9\x00\x00\x00\x00")
    f1.chunk.relocs.append((off1 + 1, "rel32_plt", "strcpy"))

    f2 = _MiniX64Builder("tail_fmt", exported=True)
    off2 = f2.emit(b"\xe9\x00\x00\x00\x00")
    f2.chunk.relocs.append((off2 + 1, "rel32_plt", "snprintf"))

    b1 = load_binary_bytes(build_elf64_binary([f1], ["strcpy"], {}), name="tail_v1.elf")
    b2 = load_binary_bytes(build_elf64_binary([f2], ["snprintf"], {}), name="tail_v2.elf")

    ir1 = analyze_binary(b1)[0]
    ir2 = analyze_binary(b2)[0]
    assert ir1.insns[0].norm_sig == "jmp import:strcpy"
    assert ir1.insns[0].callee_symbol == "strcpy"
    assert ir2.insns[0].norm_sig == "jmp import:snprintf"
    assert ir2.insns[0].callee_symbol == "snprintf"

    rep = diff_binaries(b1, b2)
    assert len(rep.modified) == 1
    assert any(
        f.kind == FindingKind.UNSAFE_SINK_REPLACED and f.severity == Severity.CRITICAL
        for f in rep.findings
    )

    # Indirect FF 25 [rip+disp32] GOT tail-call (-fno-plt style)
    g1 = _MiniX64Builder("got_tail", exported=True)
    # .text at 0x2000, .got.plt at 0x4000, insn is 6 bytes -> disp = 0x4000 - 0x2006
    g1.emit(b"\xff\x25" + struct.pack("<i", 0x4000 - 0x2006))
    g2 = _MiniX64Builder("got_tail", exported=True)
    g2.emit(b"\xff\x25" + struct.pack("<i", 0x4000 - 0x2006))

    bg1 = load_binary_bytes(build_elf64_binary([g1], ["strcpy"], {}), name="got_v1.elf")
    bg2 = load_binary_bytes(build_elf64_binary([g2], ["snprintf"], {}), name="got_v2.elf")
    assert analyze_binary(bg1)[0].insns[0].norm_sig == "jmp import:strcpy"
    assert analyze_binary(bg2)[0].insns[0].norm_sig == "jmp import:snprintf"
    rep_g = diff_binaries(bg1, bg2)
    assert any(f.kind == FindingKind.UNSAFE_SINK_REPLACED for f in rep_g.findings)


def test_unindexed_adjacent_exported_leaf_functions() -> None:
    import struct

    leaf1 = _MiniX64Builder("leaf_exp1", exported=True)
    leaf1.xor_eax_eax()
    leaf1.ret()

    leaf2 = _MiniX64Builder("leaf_exp2", exported=True)
    leaf2.add_eax_imm8(1)
    leaf2.ret()

    nonleaf = _MiniX64Builder("nonleaf_fn3", exported=True)
    nonleaf.push_rbp()
    nonleaf.mov_rbp_rsp()
    nonleaf.pop_rbp()
    nonleaf.ret()

    raw = bytearray(build_pe64_binary([leaf1, leaf2, nonleaf], [], {}, include_pdata=True))
    # Zero out the first two .pdata entries so only nonleaf_fn3 remains indexed in .pdata
    loaded_full = load_binary_bytes(bytes(raw), name="full.dll")
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    dd_off = e_lfanew + 4 + 20 + 112
    pdata_rva, pdata_size = struct.unpack_from("<II", raw, dd_off + 24)
    assert pdata_size == 36
    pdata_file_off = loaded_full.rva_to_offset(pdata_rva)
    assert pdata_file_off is not None
    raw[pdata_file_off : pdata_file_off + 24] = b"\x00" * 24

    loaded = load_binary_bytes(bytes(raw), name="leaves.dll")
    assert len(loaded.func_bounds) == 1  # only nonleaf_fn3 in .pdata
    funcs = analyze_binary(loaded)
    assert [(f.name, f.rva) for f in funcs] == [
        ("leaf_exp1", 0x1000),
        ("leaf_exp2", 0x1010),
        ("nonleaf_fn3", 0x1020),
    ]
    assert funcs[0].size == 3  # xor eax, eax; ret
    assert funcs[1].size == 4  # add eax, 1; ret


def test_elf64_symtab_global_not_exported_and_shn_undef_filtered() -> None:
    import struct

    from patchradar.matcher import diff_binaries
    from patchradar.models import FindingKind

    main_fn1 = _MiniX64Builder("main_fn", exported=True)
    main_fn1.push_rbp()
    main_fn1.call_plt("strcpy")
    main_fn1.pop_rbp()
    main_fn1.ret()

    main_fn2 = _MiniX64Builder("main_fn", exported=True)
    main_fn2.push_rbp()
    main_fn2.call_plt("strcpy")
    main_fn2.pop_rbp()
    main_fn2.ret()

    internal_fn = _MiniX64Builder("internal_nonstatic", exported=False)
    internal_fn.push_rbp()
    internal_fn.add_eax_imm8(9)
    internal_fn.pop_rbp()
    internal_fn.ret()

    raw1 = bytearray(build_elf64_binary([main_fn1], ["strcpy"], {}))
    raw2 = bytearray(build_elf64_binary([main_fn2, internal_fn], ["strcpy"], {}))

    # Flip internal_nonstatic in .symtab of raw2 to STB_GLOBAL|STT_FUNC (0x12) while NOT in .dynsym
    shoff2 = struct.unpack_from("<Q", raw2, 40)[0]
    shnum2 = struct.unpack_from("<H", raw2, 60)[0]
    for i in range(shnum2):
        off = shoff2 + i * 64
        _nm, sh_type, _fl, _addr, s_off, s_sz, _lnk, _inf, _al, entsz = struct.unpack_from(
            "<IIQQQQIIQQ", raw2, off
        )
        if sh_type == 2:  # SHT_SYMTAB
            # Entry 0: UNDEF, Entry 1: strcpy, Entry 2: main_fn, Entry 3: internal_nonstatic
            sym3_off = s_off + 3 * entsz
            raw2[sym3_off + 4] = 0x12  # STB_GLOBAL | STT_FUNC

    # Also set .dynsym SHN_UNDEF 'strcpy' in raw1 to st_value=0x1000, st_size=16 (ET_EXEC PLT sym)
    shoff1 = struct.unpack_from("<Q", raw1, 40)[0]
    shnum1 = struct.unpack_from("<H", raw1, 60)[0]
    for i in range(shnum1):
        off = shoff1 + i * 64
        _nm, sh_type, _fl, _addr, s_off, s_sz, _lnk, _inf, _al, entsz = struct.unpack_from(
            "<IIQQQQIIQQ", raw1, off
        )
        if sh_type == 11:  # SHT_DYNSYM
            sym1_off = s_off + 1 * entsz  # strcpy (st_shndx == 0)
            struct.pack_into("<QQ", raw1, sym1_off + 8, 0x1000, 16)

    b1 = load_binary_bytes(bytes(raw1), name="elf_v1.elf")
    b2 = load_binary_bytes(bytes(raw2), name="elf_v2.elf")

    # SHN_UNDEF strcpy with st_value=0x1000 must NOT pollute func_bounds or symbols_by_rva
    assert 0x1000 not in [b[0] for b in b1.func_bounds]
    assert 0x1000 not in b1.symbols_by_rva
    assert 0x1000 not in b1.exports_by_rva

    # .symtab STB_GLOBAL internal_nonstatic must keep its symbol name/bounds, NOT be exported
    assert "internal_nonstatic" in b2.symbols_by_rva.values()
    assert "internal_nonstatic" not in b2.exports_by_rva.values()
    assert set(b2.exports_by_rva.values()) == {"main_fn"}

    rep = diff_binaries(b1, b2)
    assert not any(f.kind == FindingKind.ATTACK_SURFACE_ADDED for f in rep.findings)


def test_elf64_plt_scanner_no_desync_on_false_ff25() -> None:
    caller = _MiniX64Builder("call_both", exported=True)
    caller.push_rbp()
    caller.call_plt("strcpy")
    caller.call_plt("snprintf")
    caller.pop_rbp()
    caller.ret()

    raw = bytearray(build_elf64_binary([caller], ["strcpy", "snprintf"], {}))
    # Inject coincidental FF 25 bytes at +0x0E..+0x10 inside stub 0's tail padding
    raw[0x100E:0x1010] = b"\xff\x25"

    loaded = load_binary_bytes(bytes(raw), name="plt_desync.elf")
    assert loaded.plt_imports.get(0x1000) == "strcpy"
    assert loaded.plt_imports.get(0x1010) == "snprintf"
    funcs = analyze_binary(loaded)
    assert funcs[0].imports_called == ["strcpy", "snprintf"]


def test_read_rva_and_read_ascii_rva_enforce_section_raw_size() -> None:
    v1_bytes, _ = make_demo_patch_pairs()["codec"]
    pb = load_binary_bytes(v1_bytes, name="codec_v1.dll")
    text_sec = next(s for s in pb.sections if s.name == ".text")

    # Reading 16 bytes starting 4 bytes before end of .text must return only 4 bytes (no .rdata spill)
    tail = pb.read_rva(text_sec.rva + text_sec.raw_size - 4, 16)
    assert len(tail) == 4
    assert b"CODEC_OK" not in tail
    assert pb.read_rva(text_sec.rva + text_sec.raw_size, 16) == b""

    # Non-NUL bytes at the very end of .text must not spill into .rdata in read_ascii_rva
    mut = bytearray(v1_bytes)
    end_off = text_sec.raw_offset + text_sec.raw_size
    mut[end_off - 4 : end_off] = b"ABCD"
    pb_mut = load_binary_bytes(bytes(mut), name="codec_mut.dll")
    assert pb_mut.read_ascii_rva(text_sec.rva + text_sec.raw_size - 4, 64) == "ABCD"


def test_non_pie_elf64_image_span_does_not_mask_size_limits() -> None:
    import struct

    from patchradar.matcher import diff_binaries

    def _build_non_pie(limit_val: int, extra_imm_addr: int) -> bytes:
        fn = _MiniX64Builder("check_limit", exported=True)
        fn.cmp_ecx_imm32(limit_val)
        # mov eax, imm32 (pointing to .rodata absolute VA)
        fn.emit(b"\xb8" + struct.pack("<I", extra_imm_addr))
        fn.ret()
        raw = bytearray(build_elf64_binary([fn], [], {"tag": b"NONPIE"}, e_type=2))
        base = 0x400000
        # Shift entry, PT_LOAD p_vaddr/p_paddr, mapped sh_addr, and defined st_value by +base
        e_entry = struct.unpack_from("<Q", raw, 24)[0]
        struct.pack_into("<Q", raw, 24, e_entry + base)
        phoff = struct.unpack_from("<Q", raw, 32)[0]
        struct.pack_into("<QQ", raw, phoff + 16, base, base)
        shoff = struct.unpack_from("<Q", raw, 40)[0]
        shnum = struct.unpack_from("<H", raw, 60)[0]
        for i in range(shnum):
            off = shoff + i * 64
            _nm, sh_type, sh_flags, sh_addr, s_off, s_sz, _lnk, _inf, _al, entsz = (
                struct.unpack_from("<IIQQQQIIQQ", raw, off)
            )
            if sh_addr != 0:
                struct.pack_into("<Q", raw, off + 16, sh_addr + base)
            if sh_type in (2, 11):
                for s_idx in range(s_sz // (entsz or 24)):
                    soff = s_off + s_idx * (entsz or 24)
                    st_shndx = struct.unpack_from("<H", raw, soff + 6)[0]
                    st_val = struct.unpack_from("<Q", raw, soff + 8)[0]
                    if st_shndx != 0 and st_val > 0:
                        struct.pack_into("<Q", raw, soff + 8, st_val + base)
        return bytes(raw)

    b1 = load_binary_bytes(_build_non_pie(0x1000000, 0x403000), name="nonpie_v1.elf")
    b2 = load_binary_bytes(_build_non_pie(0x2000000, 0x403000), name="nonpie_v2.elf")
    assert b1.image_base == 0x400000

    ir1 = analyze_binary(b1)[0]
    ir2 = analyze_binary(b2)[0]
    assert ir1.insns[0].norm_sig == "cmp ecx, imm:0x1000000"
    assert ir1.insns[1].norm_sig == "mov eax, imm:ADDR"
    assert ir2.insns[0].norm_sig == "cmp ecx, imm:0x2000000"

    rep = diff_binaries(b1, b2)
    assert rep.unchanged_count == 0
    assert len(rep.modified) == 1


def test_x86_ild_fe_ff_inc_dec_and_15_byte_fallback_cap() -> None:
    from patchradar.analyzer import _normalize_insn
    from patchradar.matcher import diff_binaries

    dummy = load_binary_bytes(build_pe64_binary([], [], {}), name="dummy.dll")

    # 0xFE /0 (inc byte ptr [rdi]) vs 0xFE /1 (dec byte ptr [rdi])
    d_fe0 = decode_one(b"\xfe\x07")
    d_fe1 = decode_one(b"\xfe\x0f")
    assert d_fe0.mnemonic == "inc"
    assert d_fe1.mnemonic == "dec"
    assert _normalize_insn(d_fe0, dummy).norm_sig == "inc [rdi]"
    assert _normalize_insn(d_fe1, dummy).norm_sig == "dec [rdi]"

    # 0xFF /0 (inc dword ptr [rdi]) vs 0xFF /1 (dec dword ptr [rdi])
    d_ff0 = decode_one(b"\xff\x07")
    d_ff1 = decode_one(b"\xff\x0f")
    assert d_ff0.mnemonic == "inc"
    assert d_ff1.mnemonic == "dec"
    assert _normalize_insn(d_ff0, dummy).norm_sig == "inc [rdi]"
    assert _normalize_insn(d_ff1, dummy).norm_sig == "dec [rdi]"

    f1 = _MiniX64Builder("bump", exported=True)
    f1.emit(b"\xfe\x07")
    f1.ret()
    f2 = _MiniX64Builder("bump", exported=True)
    f2.emit(b"\xfe\x0f")
    f2.ret()
    rep = diff_binaries(
        load_binary_bytes(build_pe64_binary([f1], [], {}), name="inc.dll"),
        load_binary_bytes(build_pe64_binary([f2], [], {}), name="dec.dll"),
    )
    assert len(rep.modified) == 1

    # Overlong prefix stream must never exceed x86-64 architectural max 15 bytes
    overlong = b"\x66" * 12 + b"\xe8\x01\x02\x03\x04\xc3"
    fb = decode_one(overlong, 0, 0x1000)
    assert fb.mnemonic == "db"
    assert fb.length <= 15
    assert fb.length == 15


def test_stripped_binary_stops_at_trailing_zero_padding_after_ret() -> None:
    import struct

    fn = _MiniX64Builder("simple", exported=False)
    fn.push_rbp()
    fn.xor_eax_eax()
    fn.pop_rbp()
    fn.ret()

    raw = bytearray(build_pe64_binary([fn], [], {}, include_pdata=False))
    # Set .text vsize = raw_size (0x200) so trailing 0x00 bytes lie within vsize
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    opt_size = struct.unpack_from("<H", raw, e_lfanew + 4 + 16)[0]
    sec_off = e_lfanew + 4 + 20 + opt_size
    struct.pack_into("<I", raw, sec_off + 8, 0x200)

    loaded = load_binary_bytes(bytes(raw), name="zero_pad.dll")
    funcs = analyze_binary(loaded)
    assert len(funcs) == 1
    assert [i.norm_sig for i in funcs[0].insns] == [
        "push rbp",
        "xor eax, eax",
        "pop rbp",
        "ret",
    ]


def test_pe64_duplicate_pdata_deduplicated_and_elf64_unmapped_sh_addr_skipped() -> None:
    import struct

    v1_bytes, _ = make_demo_patch_pairs()["codec"]
    raw = bytearray(v1_bytes)
    orig = load_binary_bytes(v1_bytes, name="orig.dll")
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    dd_off = e_lfanew + 4 + 20 + 112
    pdata_rva, _pdata_size = struct.unpack_from("<II", raw, dd_off + 24)
    pdata_off = orig.rva_to_offset(pdata_rva)
    assert pdata_off is not None
    # Duplicate .pdata entry 0 over entry 1
    raw[pdata_off + 12 : pdata_off + 24] = raw[pdata_off : pdata_off + 12]

    dedup = load_binary_bytes(bytes(raw), name="dup_pdata.dll")
    funcs = analyze_binary(dedup)
    rvas = [f.rva for f in funcs]
    assert len(rvas) == len(set(rvas))

    # ELF64 unmapped sh_addr == 0 SHF_ALLOC sections (.dynsym/.dynstr/.rela.plt) must not map at RVA 0
    d1_bytes, _ = make_demo_patch_pairs()["daemon"]
    d1 = load_binary_bytes(d1_bytes, name="daemon_v1.elf")
    assert d1.find_section_by_rva(0) is None
    assert all(s.rva > 0 for s in d1.sections)


def test_relocated_pe64_clone_oft_equals_ft_no_double_shift() -> None:
    import struct

    v1_bytes, _ = make_demo_patch_pairs()["codec"]
    raw = bytearray(v1_bytes)
    orig = load_binary_bytes(v1_bytes, name="orig.dll")
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    dd_off = e_lfanew + 4 + 20 + 112
    imp_rva, _imp_size = struct.unpack_from("<II", raw, dd_off + 8)
    imp_off = orig.rva_to_offset(imp_rva)
    assert imp_off is not None
    _oft, _ts, _fwd, _dll, ft = struct.unpack_from("<IIIII", raw, imp_off)
    # Force OriginalFirstThunk == FirstThunk
    struct.pack_into("<I", raw, imp_off, ft)

    cloned_bytes = make_relocated_pe64_clone(
        bytes(raw), text_shift=0x100, rdata_shift=0x40, pad_bytes=64
    )
    cloned = load_binary_bytes(cloned_bytes, name="oft_eq_ft.dll")
    assert set(cloned.iat_imports.values()) == {"HeapAlloc", "sprintf", "__security_check_cookie"}
