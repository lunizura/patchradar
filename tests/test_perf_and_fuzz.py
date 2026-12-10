from __future__ import annotations

import random
import struct
import time

import pytest

import patchradar.analyzer as analyzer
from patchradar.analyzer import analyze_binary
from patchradar.binary_loader import LoadedBinary, SectionInfo, load_binary_bytes
from patchradar.errors import AnalysisError, PatchRadarError
from patchradar.exporters import render_markdown_summary, render_text_diff, render_textconv
from patchradar.matcher import _build_diff_lines, diff_binaries, match_functions
from patchradar.models import FunctionIR, MitigationProfile, NormInsn
from patchradar.report_html import generate_html_report
from patchradar.synthetic_patches import make_demo_patch_pairs
from patchradar.x86_ild import decode_one, decode_stream


def _func(name: str, sigs: list[str], rva: int = 0, norm_hash: str = "a" * 64) -> FunctionIR:
    return FunctionIR(
        rva=rva,
        size=len(sigs),
        name=name,
        is_exported=False,
        insns=[NormInsn(rva + i, "90", "nop", sig, "other") for i, sig in enumerate(sigs)],
        norm_hash=norm_hash,
        imports_called=[],
        strings_used=[],
        block_count=1,
    )


def test_evex_length_decoding_no_desync() -> None:
    # vaddps zmm0, zmm1, zmm2 / vbroadcastss (0F38) / vpermb-style 0F3A imm8
    assert decode_one(bytes.fromhex("62f1744858c2") + b"\x90" * 8).length == 6
    d = decode_one(bytes.fromhex("62f27d481800") + b"\x90" * 8)
    assert (d.length, d.mnemonic) == (6, "evex_0f38_18")
    d = decode_one(bytes.fromhex("62f37d488dc201") + b"\x90" * 8)
    assert (d.length, d.mnemonic) == (7, "evex_0f3a_8d")
    stream = decode_stream(bytes.fromhex("62f1744858c2") + b"\xc3")
    assert [i.length for i in stream] == [6, 1]
    # 0x62 with the reserved EVEX bits set is not EVEX (BOUND is invalid
    # in 64-bit mode): single-byte fallback, stream still progresses.
    assert decode_one(bytes.fromhex("62fc0000") + b"\x90" * 8).length == 1


def test_rex_prefix_ordering_rules() -> None:
    # Only the last REX before the opcode counts.
    d = decode_one(bytes.fromhex("484889d8"))
    assert (d.length, d.mnemonic, d.op_size_64) == (4, "mov", True)
    # A legacy prefix after a REX cancels the REX (Intel SDM).
    d = decode_one(bytes.fromhex("486689d8"))
    assert (d.length, d.mnemonic, d.op_size_64, d.op_size_16) == (4, "mov", False, True)
    # REX before a legacy prefix, then a fresh REX: fresh REX applies.
    d = decode_one(bytes.fromhex("48664889d8"))
    assert (d.length, d.op_size_64, d.op_size_16) == (5, True, True)


def test_large_repetitive_function_diff_is_bounded() -> None:
    # Regression: SequenceMatcher(autojunk=False) on 50k identical insns
    # took >60s.  The block-alignment path must finish quickly and keep
    # exact ratios for identical / disjoint / localized-change cases.
    start = time.monotonic()
    ratio, lines = _build_diff_lines(_func("f", ["nop"] * 50_000), _func("f", ["nop"] * 50_000))
    assert ratio == 1.0 and len(lines) == 50_000
    ratio, _lines = _build_diff_lines(_func("f", ["nop"] * 50_000), _func("f", ["ret"] * 50_000))
    assert ratio == 0.0
    changed = ["nop"] * 100_000
    changed[50_000] = "ret"
    ratio, _lines = _build_diff_lines(_func("f", ["nop"] * 100_000), _func("f", changed))
    assert ratio > 0.9999
    assert time.monotonic() - start < 20.0


def test_matcher_scales_to_thousands_of_stripped_functions() -> None:
    pool = (
        [f"mov r{r}, imm:0x{v:x}" for r in range(8) for v in range(0, 256, 17)]
        + [f"call import:api_{k}" for k in range(50)]
        + ["push rbp", "pop rbp", "ret", "xor eax, eax"]
    )

    def make(i: int, mutate: bool) -> FunctionIR:
        rng = random.Random(i)
        sigs = [rng.choice(pool) for _ in range(60)]
        if mutate:
            sigs[20] = "cmp ecx, imm:0x100"
            sigs[21] = "jae rel_branch"
        return _func(
            f"sub_{i:x}",
            sigs,
            rva=i * 0x1000,
            norm_hash=f"{i:064x}" if not mutate else f"{i + 999999:064x}",
        )

    n = 2000  # 4M candidate pairs: exercises the heuristic tier-4 path
    start = time.monotonic()
    _u, modified, added, removed = match_functions(
        [make(i, False) for i in range(n)], [make(i, True) for i in range(n)]
    )
    assert len(modified) == n and not added and not removed
    assert all(
        m.fn_v1 is not None and m.fn_v2 is not None and m.fn_v1.rva == m.fn_v2.rva for m in modified
    )
    assert time.monotonic() - start < 30.0


def test_analyze_instruction_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    v1, _ = make_demo_patch_pairs()["codec"]
    binary = load_binary_bytes(v1, name="codec.dll")
    monkeypatch.setattr(analyzer, "MAX_TOTAL_INSNS", 5)
    with pytest.raises(AnalysisError, match="too many instructions"):
        analyze_binary(binary)


def test_elf_extended_section_numbering() -> None:
    daemon_v1 = make_demo_patch_pairs()["daemon"][0]
    data = bytearray(daemon_v1)
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    assert e_shoff > 0 and e_shnum > 0
    # Move the real counts into section header 0 and use the escape values.
    struct.pack_into("<Q", data, e_shoff + 32, e_shnum)  # sh_size
    struct.pack_into("<I", data, e_shoff + 40, e_shstrndx)  # sh_link
    struct.pack_into("<H", data, 0x3C, 0)
    struct.pack_into("<H", data, 0x3E, 0xFFFF)
    binary = load_binary_bytes(bytes(data), name="daemon.elf")
    assert binary.sections
    assert analyze_binary(binary)


def test_overlapping_sections_keep_first_match() -> None:
    sections = [
        SectionInfo(".text", 0x1000, 0x100, 0x1000, 0x100, 0x60000020, True, False),
        SectionInfo(".overlap", 0x1080, 0x100, 0x2000, 0x100, 0x40000040, False, True),
    ]
    raw = bytearray(0x3000)
    raw[0x1080] = 0xAA
    raw[0x2000] = 0xBB
    binary = LoadedBinary(
        name="x.dll",
        format="pe64",
        image_base=0x140000000,
        entry_rva=0x1000,
        raw_bytes=bytes(raw),
        sections=sections,
        mitigations=MitigationProfile(True, True, True, True),
        exports_by_rva={},
        iat_imports={},
        plt_imports={},
        func_bounds=[],
        symbols_by_rva={},
    )
    found = binary.find_section_by_rva(0x1080)
    assert found is not None and found.name == ".text"
    assert binary.read_rva(0x1080, 1) == b"\xaa"


def test_render_diff_line_cap() -> None:
    f1 = _func("big", ["nop"] * 5000, norm_hash="a" * 64)
    f2 = _func("big", ["ret"] * 5000, norm_hash="b" * 64)
    _u, modified, _a, _r = match_functions([f1], [f2])
    assert len(modified) == 1
    from patchradar.models import PatchDiffReport

    report = PatchDiffReport(
        format="pe64",
        v1_name="a.dll",
        v2_name="b.dll",
        mitigations_v1=MitigationProfile(True, True, True, True),
        mitigations_v2=MitigationProfile(True, True, True, True),
        unchanged_count=0,
        modified=modified,
        added=[],
        removed=[],
        findings=[],
        risk_score=0.0,
    )
    for rendered in (
        render_text_diff(report),
        render_markdown_summary(report),
        generate_html_report(report),
    ):
        assert "more diff lines truncated" in rendered
        assert len(rendered) < 500_000


def test_mutated_binaries_never_raise_untyped_errors() -> None:
    pairs = make_demo_patch_pairs()
    samples = [pairs["codec"][0], pairs["codec"][1], pairs["daemon"][0], pairs["daemon"][1]]
    rng = random.Random(20261212)
    for trial in range(600):
        src = bytearray(rng.choice(samples))
        mode = rng.random()
        if mode < 0.5:
            for _ in range(rng.randrange(1, 60)):
                src[rng.randrange(len(src))] = rng.randrange(256)
        elif mode < 0.7:
            for _ in range(rng.randrange(1, 12)):
                off = rng.randrange(len(src) - 8)
                src[off : off + 8] = rng.getrandbits(64).to_bytes(8, "little")
        elif mode < 0.85:
            src = src[: rng.randrange(len(src))]
        else:
            other = rng.choice(samples)
            cut = rng.randrange(len(src))
            src = src[:cut] + bytearray(other[cut:])
        try:
            binary = load_binary_bytes(bytes(src), name=f"fuzz{trial}.bin")
            analyze_binary(binary)
            assert "\x1b" not in render_textconv(binary)
        except PatchRadarError:
            pass


def test_diff_render_fuzz_no_escape_leak() -> None:
    pairs = make_demo_patch_pairs()
    rng = random.Random(99)
    for trial in range(200):
        base1, base2 = pairs["codec"] if trial % 2 == 0 else pairs["daemon"]

        def mutate(data: bytes) -> bytes:
            src = bytearray(data)
            for _ in range(rng.randrange(1, 40)):
                src[rng.randrange(len(src))] = rng.randrange(256)
            return bytes(src)

        try:
            report = diff_binaries(
                load_binary_bytes(mutate(base1), name="a.bin"),
                load_binary_bytes(mutate(base2), name="b.bin"),
            )
            for rendered in (
                render_text_diff(report),
                render_markdown_summary(report),
                generate_html_report(report),
            ):
                assert "\x1b" not in rendered
        except PatchRadarError:
            pass


def test_ild_random_streams_always_progress() -> None:
    rng = random.Random(7)
    for _ in range(2000):
        code = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 300)))
        insns = decode_stream(code, base_rva=0x1000)
        assert sum(i.length for i in insns) == len(code)
        assert all(1 <= i.length <= 15 for i in insns)
