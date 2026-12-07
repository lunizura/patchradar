# Changelog

## 0.2.0 — 2026-12-12

### Added
- `patchradar batch <v1_dir> <v2_dir>`: diff two directory trees of
  PE32+/ELF64 binaries paired by relative path (extensionless files
  detected by magic), ranked by risk, with text/JSON/Markdown output
  and a `--fail-on` CI gate. Symlinks are never followed.
- `--color auto|always|never` for `diff` and `batch` text output
  (auto = TTY only, honors `NO_COLOR`).
- EVEX (AVX-512) instruction-length decoding; ELF extended section /
  program-header numbering.

### Fixed (security)
- Terminal-escape injection: crafted export/import/symbol/file names
  containing ESC/OSC sequences reached text, textconv, Markdown and
  HTML output verbatim. All display strings are now sanitized.
- Markdown injection: embedded newlines in an import name broke out of
  the diff code fence; fences are now longer than any backtick run in
  the content, and table cells escape raw HTML/links.
- SARIF artifact URIs could contain `../` traversal; now a quoted
  basename. HTML reports carry a restrictive CSP.
- Resource exhaustion: bounded file reads (no unbounded slurp of
  special files), 512 MiB input cap, and caps on sections, exports,
  imports, symbols, relocations, functions and decoded instructions.

### Fixed (performance / DoS)
- Matcher tier 3/4 was quadratic with a full `SequenceMatcher` ratio
  per pair (1000 stripped functions ≈ 34s). Exact upper-bound
  prefilters, an anchor index, evaluation budgets and a heuristic
  candidate path for very large unmatched sets bring that to ≈ 6s,
  with 10000 anchored functions diffing in ≈ 8s.
- Diffs of huge repetitive functions hung in `SequenceMatcher`
  (50k identical instructions > 60s); block alignment finishes in
  ~0.15s with exact ratios for identical/disjoint/localized changes.
- Decode ≈ 2.8× faster (NamedTuple IR, precomputed opcode tables);
  analysis of 20k functions 7.6s → 2.8s (bisect interval index,
  indexed section lookup, cached string xrefs).
- Intel REX ordering: last REX wins, legacy prefix after REX cancels it.

## 0.1.0

- Initial release: PE32+/ELF64 loader, x86-64 ILD, relocation-normalized
  IR, 4-tier function matcher, silent CVE patch rules, Git textconv
  driver, SARIF/Markdown/JSON exporters, HTML5 inspector, 3-Gate Oracle.
