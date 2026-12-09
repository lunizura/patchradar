# patchradar

[![CI](https://github.com/lunizura/patchradar/actions/workflows/ci.yml/badge.svg)](https://github.com/lunizura/patchradar/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-HTML5%20Inspector-38bdf8)](https://lunizura.github.io/patchradar/)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-brightgreen.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

**`patchradar`** is a zero-dependency PE32+ (`.exe`/`.dll`/`.sys`) and ELF64 semantic binary patch differ, Git `textconv` driver, silent vulnerability-patch ("1-day") detector, CI SARIF 2.1.0 security gate, and standalone dark-mode HTML5 side-by-side disassembly diff inspector — built purely on the Python standard library.

**[Launch Live Interactive HTML5 Demo ->](https://lunizura.github.io/patchradar/)**

<p align="center">
  <a href="https://lunizura.github.io/patchradar/">
    <img src="docs/preview.png" alt="patchradar Interactive HTML5 Inspector" width="100%">
  </a>
</p>

---

## Features

- **Pure-Stdlib PE32+ & ELF64 Loader:** Parses PE32+ EAT/IAT/`.pdata`/DllCharacteristics (`ASLR`, `NX`, `CFG`, `/GS`) and ELF64 `.dynsym`/`.symtab`/`.rela.plt`/`.plt` stubs (`ET_DYN`, `PT_GNU_STACK`, `PT_GNU_RELRO`, `__stack_chk_fail`).
- **Zero-Desync x86-64 ILD & Relocation-Normalized IR:** Decodes legacy prefixes, REX, 2/3-byte VEX, `F6`/`F7` Grp3 `TEST` vs unary encodings, `moffs64`, `REX.W` `imm64`, ModR/M+SIB, and normalizes `E8` calls, IAT/PLT thunks, `[rip+str:...]` string xrefs, and relative branches for **0% relocation noise** on untouched shifted functions.
- **4-Tier Bipartite Function Matcher:** Matches by symbol/export, exact `norm_hash` (resilient to stripped binaries & RVA shifts), string-xref + import anchors, and `SequenceMatcher` instruction similarity.
- **Silent 1-Day CVE Patch Triage:** Detects `UNSAFE_SINK_REPLACED` (`CRITICAL`), `BOUNDS_CHECK_ADDED` (`HIGH`), `INT_OVERFLOW_GUARD_ADDED` (`HIGH`), `MITIGATION_REGRESSION` (`HIGH`), `NULL_CHECK_ADDED` (`MEDIUM`), `ATTACK_SURFACE_ADDED` (`LOW`), and `MITIGATION_HARDENED` (`INFO`).
- **Git `textconv` Driver, SARIF 2.1.0 & Dark-Mode HTML5 Inspector:** Integrate directly into `git diff`, GitHub Code Scanning, PR comments, and standalone HTML5 side-by-side disassembly reviews.
- **Batch Patch-Drop Triage:** `patchradar batch <old_dir> <new_dir>` pairs every PE32+/ELF64 binary by relative path across two directory trees (extensionless ELF/PE detected by magic), diffs each pair, and ranks files by risk so the most security-relevant silent patches surface first — with text/JSON/Markdown output and a `--fail-on` CI gate.
- **Hardened Against Hostile Binaries:** Symbol/import/file names are sanitized before they reach a terminal or report (no ANSI/OSC escape or Markdown fence injection), header-driven counts and input size are capped, and matcher/diff complexity is bounded so crafted or enormous binaries cannot exhaust memory or time.

---

## Installation

```bash
pip install git+https://github.com/lunizura/patchradar.git
# Or install from a local clone:
pip install -e .
```

For development (testing and linting):

```bash
pip install -e ".[dev]"
```

---

## Git `diff` Integration (`textconv`)

Configure Git to automatically turn binary `.dll`, `.exe`, and `.elf` diffs into clean, relocation-immune semantic disassembly diffs:

```bash
git config diff.patchradar.textconv "patchradar textconv"
```

Add the driver mapping to `.gitattributes`:

```text
*.dll diff=patchradar
*.exe diff=patchradar
*.elf diff=patchradar
```

Now running `git diff` across binary commits displays **only** the semantically modified functions and mitigation changes.

---

## CLI Quickstart

Generate the included synthetic PE32+ and ELF64 demo binaries:

```bash
python examples/generate_demo_patches.py
```

Run semantic diff, 1-day CVE triage, SARIF export, 3-Gate verification, and HTML5 inspection:

```bash
# Terminal semantic diff
patchradar diff examples/samples/codec_v1.dll examples/samples/codec_v2.dll

# Security triage sorted by severity
patchradar triage examples/samples/codec_v1.dll examples/samples/codec_v2.dll --min-severity medium

# CI SARIF 2.1.0 security gate (exits 2 if >= high findings exist)
patchradar diff examples/samples/codec_v1.dll examples/samples/codec_v2.dll --format sarif --fail-on high -o results.sarif

# Standalone dark-mode HTML5 side-by-side disassembly inspector
patchradar inspect examples/samples/codec_v1.dll examples/samples/codec_v2.dll -o report.html

# Run 3-Gate Relocation-Immunity & CVE-Recall Oracle
patchradar verify

# Batch-triage a whole patch drop: pair binaries by relative path,
# rank by risk, fail CI on high-or-above findings
patchradar batch ./before ./after --format markdown --fail-on high -o batch.md
```

Text output is colorized on a TTY (`--color auto|always|never`, honors `NO_COLOR`).

## Limits

Inputs are treated as untrusted: files over 512 MiB, PE section counts over the spec maximum (96), and symbol/import/function/instruction counts beyond generous caps are rejected with a typed error instead of exhausting resources. Function matching is exact while candidate budgets allow; for very large stripped binaries (over ~1M unmatched candidate pairs) tier-4 matching switches to rare-signature/shared-block candidate generation, and diffs of huge repetitive functions use block alignment — both keep runtime near-linear at a small, documented accuracy cost in pathological cases. Rendered text/Markdown/HTML diffs cap at 2000 lines per function; JSON/SARIF output is always complete.

---

## Running tests

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT License — see [LICENSE](LICENSE).

---

## Related tools by lunizura

Part of a small ecosystem of free, open-source tools — if this one helped, these might too:

| Tool | What it does | Demo |
| :--- | :--- | :---: |
| [binscope](https://github.com/lunizura/binscope) | Zero-dependency binary triage: PE/ELF/Mach-O/Wasm/DEX parsing, entropy, strings, diffing, YARA-lite, HTML reports | — |
| **patchradar** | Semantic PE/ELF patch differ for spotting silent security fixes between builds | [Live](https://lunizura.github.io/patchradar/) |
| [sigforge](https://github.com/lunizura/sigforge) | Synthesises x86-64 AOB signatures that survive recompiles, with generated C++20 scanners | [Live](https://lunizura.github.io/sigforge/) |
| [structforge](https://github.com/lunizura/structforge) | Recovers C++ class/struct layouts from RTTI, vtables and heap dumps | [Live](https://lunizura.github.io/structforge/) |
| [codecforge](https://github.com/lunizura/codecforge) | Infers unknown binary formats from samples and generates round-trip-verified codecs | [Live](https://lunizura.github.io/codecforge/) |
| [wirespec](https://github.com/lunizura/wirespec) | Reverse-engineers wire protocols from pcap captures into Wireshark/Kaitai/C++ dissectors | [Live](https://lunizura.github.io/wirespec/) |
| [dllshim](https://github.com/lunizura/dllshim) | Generates proxy DLLs and live API tracers for x64 Windows binaries | [Live](https://lunizura.github.io/dllshim/) |
| [glbdiff](https://github.com/lunizura/glbdiff) | Semantic diff and CI budget gate for glTF/GLB 3D assets | [Live](https://lunizura.github.io/glbdiff/) |

Also by lunizura: [stardew-save-studio](https://github.com/lunizura/stardew-save-studio) (in-browser Stardew Valley save editor) and [gachaforge](https://github.com/lunizura/gachaforge) (gacha pity simulator, [live](https://lunizura.github.io/gachaforge/)).
