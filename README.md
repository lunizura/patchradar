# patchradar

[![CI](https://github.com/lunizura/patchradar/actions/workflows/ci.yml/badge.svg)](https://github.com/lunizura/patchradar/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-brightgreen.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

**`patchradar`** is a zero-dependency PE32+ (`.exe`/`.dll`/`.sys`) and ELF64 semantic binary patch differ, Git `textconv` driver, silent vulnerability-patch ("1-day") detector, CI SARIF 2.1.0 security gate, and standalone dark-mode HTML5 side-by-side disassembly diff inspector — built purely on the Python standard library.

---

## Features

- **Pure-Stdlib PE32+ & ELF64 Loader:** Parses PE32+ EAT/IAT/`.pdata`/DllCharacteristics (`ASLR`, `NX`, `CFG`, `/GS`) and ELF64 `.dynsym`/`.symtab`/`.rela.plt`/`.plt` stubs (`ET_DYN`, `PT_GNU_STACK`, `PT_GNU_RELRO`, `__stack_chk_fail`).
- **Zero-Desync x86-64 ILD & Relocation-Normalized IR:** Decodes legacy prefixes, REX, 2/3-byte VEX, `F6`/`F7` Grp3 `TEST` vs unary encodings, `moffs64`, `REX.W` `imm64`, ModR/M+SIB, and normalizes `E8` calls, IAT/PLT thunks, `[rip+str:...]` string xrefs, and relative branches for **0% relocation noise** on untouched shifted functions.
- **4-Tier Bipartite Function Matcher:** Matches by symbol/export, exact `norm_hash` (resilient to stripped binaries & RVA shifts), string-xref + import anchors, and `SequenceMatcher` instruction similarity.
- **Silent 1-Day CVE Patch Triage:** Detects `UNSAFE_SINK_REPLACED` (`CRITICAL`), `BOUNDS_CHECK_ADDED` (`HIGH`), `INT_OVERFLOW_GUARD_ADDED` (`HIGH`), `MITIGATION_REGRESSION` (`HIGH`), `NULL_CHECK_ADDED` (`MEDIUM`), `ATTACK_SURFACE_ADDED` (`LOW`), and `MITIGATION_HARDENED` (`INFO`).
- **Git `textconv` Driver, SARIF 2.1.0 & Dark-Mode HTML5 Inspector:** Integrate directly into `git diff`, GitHub Code Scanning, PR comments, and standalone HTML5 side-by-side disassembly reviews.

---

## Installation

```bash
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
```

---

## License

MIT License — see [LICENSE](LICENSE).
