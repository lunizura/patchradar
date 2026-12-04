from __future__ import annotations

import json
from urllib.parse import quote

from patchradar import __version__
from patchradar.analyzer import analyze_binary
from patchradar.binary_loader import LoadedBinary
from patchradar.models import (
    FINDING_SEVERITY,
    MAX_RENDER_DIFF_LINES,
    FindingKind,
    FunctionIR,
    PatchDiffReport,
    Severity,
)
from patchradar.text_safety import sanitize_display_text


_SARIF_RULES_META: dict[FindingKind, tuple[str, str]] = {
    FindingKind.UNSAFE_SINK_REPLACED: (
        "UnsafeSinkReplaced",
        "Unsafe memory/string sink replaced with bounded alternative.",
    ),
    FindingKind.BOUNDS_CHECK_ADDED: (
        "BoundsCheckAdded",
        "Silent bounds check added before memory write or copy operation.",
    ),
    FindingKind.INT_OVERFLOW_GUARD_ADDED: (
        "IntOverflowGuardAdded",
        "Integer overflow guard added after arithmetic prior to allocation or sink.",
    ),
    FindingKind.MITIGATION_REGRESSION: (
        "MitigationRegression",
        "Binary exploit mitigation disabled between v1 and v2.",
    ),
    FindingKind.NULL_CHECK_ADDED: (
        "NullCheckAdded",
        "Post-call NULL pointer check added in patched function.",
    ),
    FindingKind.ATTACK_SURFACE_ADDED: (
        "AttackSurfaceAdded",
        "New exported function added to binary attack surface.",
    ),
    FindingKind.MITIGATION_HARDENED: (
        "MitigationHardened",
        "Binary exploit mitigation enabled in v2.",
    ),
}


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _canonical_func_label(fn: FunctionIR) -> str:
    if fn.name.startswith("sub_"):
        return f"func_{fn.norm_hash[:12]}"
    return fn.name


def render_textconv(binary: LoadedBinary) -> str:
    funcs = analyze_binary(binary)
    m = binary.mitigations
    lines: list[str] = [
        f"; patchradar textconv ({binary.format})",
        (
            f"; mitigations: ASLR={int(m.aslr)} NX={int(m.nx)} "
            f"CFG_RELRO={int(m.cfg_or_relro)} STACK_COOKIE={int(m.stack_cookie)}"
        ),
        "",
    ]

    def _sort_key(fn: FunctionIR) -> tuple[int, str, str, int]:
        is_anon = 1 if fn.name.startswith("sub_") else 0
        return (is_anon, _canonical_func_label(fn), fn.norm_hash, fn.rva)

    for fn in sorted(funcs, key=_sort_key):
        label = _canonical_func_label(fn)
        exp_tag = " [export]" if fn.is_exported else ""
        lines.append(
            f"func {sanitize_display_text(label)}{exp_tag} (hash:{fn.norm_hash[:12]}):"
        )
        for insn in fn.insns:
            lines.append(f"  {sanitize_display_text(insn.norm_sig)}")
        lines.append("")

    return "\n".join(lines)


def render_text_diff(report: PatchDiffReport, color: bool = False) -> str:
    red = "\033[31m" if color else ""
    green = "\033[32m" if color else ""
    cyan = "\033[36m" if color else ""
    yellow = "\033[33m" if color else ""
    bold = "\033[1m" if color else ""
    reset = "\033[0m" if color else ""

    lines: list[str] = [
        f"{bold}patchradar diff: {sanitize_display_text(report.v1_name)} -> "
        f"{sanitize_display_text(report.v2_name)} ({report.format}){reset}",
        (
            f"Summary: {report.unchanged_count} unchanged, {len(report.modified)} modified, "
            f"{len(report.added)} added, {len(report.removed)} removed | "
            f"Risk Score: {report.risk_score:.1f}/100.0"
        ),
        "",
        f"{bold}Mitigations:{reset}",
        f"  ASLR:         {report.mitigations_v1.aslr} -> {report.mitigations_v2.aslr}",
        f"  NX/DEP:       {report.mitigations_v1.nx} -> {report.mitigations_v2.nx}",
        (
            f"  CFG/RELRO:    {report.mitigations_v1.cfg_or_relro} -> "
            f"{report.mitigations_v2.cfg_or_relro}"
        ),
        (
            f"  Stack Cookie: {report.mitigations_v1.stack_cookie} -> "
            f"{report.mitigations_v2.stack_cookie}"
        ),
        "",
    ]

    if report.findings:
        lines.append(f"{bold}Security Findings ({len(report.findings)}):{reset}")
        for f in report.findings:
            sev_color = red if f.severity in (Severity.CRITICAL, Severity.HIGH) else yellow
            lines.append(
                f"  {sev_color}[{f.severity.value.upper()}]{reset} {f.kind.value} "
                f"({sanitize_display_text(f.func_name)}): {sanitize_display_text(f.summary)}"
            )
        lines.append("")

    if report.modified:
        lines.append(f"{bold}Modified Functions ({len(report.modified)}):{reset}")
        for m in report.modified:
            nm = m.fn_v2.name if m.fn_v2 else (m.fn_v1.name if m.fn_v1 else "<unknown>")
            lines.append(
                f"  {cyan}@@ {sanitize_display_text(nm)} "
                f"(tier={sanitize_display_text(m.match_tier)}, sim={m.similarity:.2%}) @@{reset}"
            )
            for dl in m.diff_lines[:MAX_RENDER_DIFF_LINES]:
                if dl.tag == "equal":
                    lines.append(f"    {sanitize_display_text(dl.v2_text)}")
                elif dl.tag == "delete":
                    lines.append(
                        f"  {red}- [0x{dl.v1_rva or 0:x}] "
                        f"{sanitize_display_text(dl.v1_text)}{reset}"
                    )
                elif dl.tag == "insert":
                    lines.append(
                        f"  {green}+ [0x{dl.v2_rva or 0:x}] "
                        f"{sanitize_display_text(dl.v2_text)}{reset}"
                    )
            if len(m.diff_lines) > MAX_RENDER_DIFF_LINES:
                lines.append(
                    f"    ... ({len(m.diff_lines) - MAX_RENDER_DIFF_LINES} more diff lines "
                    "truncated; use --format json for the full diff)"
                )
            lines.append("")

    if report.added:
        lines.append(f"{bold}Added Functions ({len(report.added)}):{reset}")
        for m in report.added:
            if m.fn_v2 is not None:
                lines.append(
                    f"  {green}+ {sanitize_display_text(m.fn_v2.name)} "
                    f"@ 0x{m.fn_v2.rva:x} ({m.fn_v2.size}B){reset}"
                )
        lines.append("")

    if report.removed:
        lines.append(f"{bold}Removed Functions ({len(report.removed)}):{reset}")
        for m in report.removed:
            if m.fn_v1 is not None:
                lines.append(
                    f"  {red}- {sanitize_display_text(m.fn_v1.name)} "
                    f"@ 0x{m.fn_v1.rva:x} ({m.fn_v1.size}B){reset}"
                )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _escape_md_cell(text: str) -> str:
    # Plain table cell: neutralize controls, raw HTML, links, code spans
    # and table pipes so untrusted names/summaries cannot inject markup
    # into a PR comment.
    cleaned = sanitize_display_text(text)
    cleaned = cleaned.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    cleaned = cleaned.replace("`", "\\`").replace("[", "\\[").replace("]", "\\]")
    return cleaned.replace("|", "\\|")


def _escape_md_code_cell(text: str) -> str:
    # Inside a `code span`: only pipes, backticks and controls matter.
    cleaned = sanitize_display_text(text)
    return cleaned.replace("|", "\\|").replace("`", "'")


def render_markdown_summary(report: PatchDiffReport) -> str:
    v1_label = _escape_md_code_cell(report.v1_name)
    v2_label = _escape_md_code_cell(report.v2_name)
    lines: list[str] = [
        f"## PatchRadar Binary Diff: `{v1_label}` -> `{v2_label}`",
        "",
        (
            f"- **Format:** `{report.format}` | **Risk Score:** `{report.risk_score:.1f}/100.0`\n"
            f"- **Functions:** `{report.unchanged_count}` unchanged, "
            f"`{len(report.modified)}` modified, `{len(report.added)}` added, "
            f"`{len(report.removed)}` removed"
        ),
        "",
        "### Exploit Mitigations",
        "",
        "| Mitigation | v1 | v2 |",
        "| --- | --- | --- |",
        f"| ASLR | `{report.mitigations_v1.aslr}` | `{report.mitigations_v2.aslr}` |",
        f"| NX/DEP | `{report.mitigations_v1.nx}` | `{report.mitigations_v2.nx}` |",
        (
            f"| CFG/RELRO | `{report.mitigations_v1.cfg_or_relro}` | "
            f"`{report.mitigations_v2.cfg_or_relro}` |"
        ),
        (
            f"| Stack Cookie | `{report.mitigations_v1.stack_cookie}` | "
            f"`{report.mitigations_v2.stack_cookie}` |"
        ),
        "",
        "### Security Findings",
        "",
    ]

    if report.findings:
        lines.extend(
            [
                "| Severity | Kind | Function | Summary |",
                "| --- | --- | --- | --- |",
            ]
        )
        for f in report.findings:
            lines.append(
                f"| `{_escape_md_code_cell(f.severity.value.upper())}` | "
                f"`{_escape_md_code_cell(f.kind.value)}` | "
                f"`{_escape_md_code_cell(f.func_name)}` | {_escape_md_cell(f.summary)} |"
            )
    else:
        lines.append("_No security-relevant findings detected._")

    if report.modified:
        lines.extend(["", "### Modified Functions", ""])
        for m in report.modified:
            nm = _escape_md_code_cell(m.fn_v2.name if m.fn_v2 else "<unknown>")
            tier = _escape_md_code_cell(m.match_tier)
            lines.append(f"#### `{nm}` (similarity: `{m.similarity:.2%}`, tier: `{tier}`)")
            rendered: list[str] = []
            for dl in m.diff_lines[:MAX_RENDER_DIFF_LINES]:
                if dl.tag == "equal":
                    rendered.append(f"  {sanitize_display_text(dl.v2_text)}")
                elif dl.tag == "delete":
                    rendered.append(f"- {sanitize_display_text(dl.v1_text)}")
                elif dl.tag == "insert":
                    rendered.append(f"+ {sanitize_display_text(dl.v2_text)}")
            if len(m.diff_lines) > MAX_RENDER_DIFF_LINES:
                rendered.append(
                    f"  ... ({len(m.diff_lines) - MAX_RENDER_DIFF_LINES} more diff lines "
                    "truncated; use --format json for the full diff)"
                )
            # Fence longer than any backtick run in the content, so a
            # crafted string xref / import name cannot break out of the
            # code block and inject Markdown.
            longest_run = 0
            for line in rendered:
                run = 0
                for ch in line:
                    run = run + 1 if ch == "`" else 0
                    longest_run = max(longest_run, run)
            fence = "`" * max(3, longest_run + 1)
            lines.append(f"{fence}diff")
            lines.extend(rendered)
            lines.append(fence)
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_sarif(report: PatchDiffReport) -> str:
    rules = []
    for kind in FindingKind:
        rule_name, short_desc = _SARIF_RULES_META[kind]
        sev = FINDING_SEVERITY[kind]
        rules.append(
            {
                "id": kind.value,
                "name": rule_name,
                "shortDescription": {"text": short_desc},
                "defaultConfiguration": {"level": _sarif_level(sev)},
            }
        )

    # Basename only, fully quoted: a crafted name like "../../etc/passwd"
    # must not become a traversing artifact URI in SARIF consumers.
    base_name = sanitize_display_text(report.v2_name).replace("\\", "/").rsplit("/", 1)[-1]
    artifact_uri = quote(base_name or "binary", safe="")
    results = []
    for finding in report.findings:
        rva = finding.rva_v2 if finding.rva_v2 is not None else (finding.rva_v1 or 0)
        results.append(
            {
                "ruleId": finding.kind.value,
                "level": _sarif_level(finding.severity),
                "message": {"text": sanitize_display_text(finding.summary)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"byteOffset": rva},
                        },
                        "logicalLocations": [
                            {
                                "name": sanitize_display_text(finding.func_name),
                                "kind": "function",
                            }
                        ],
                    }
                ],
                "properties": {
                    "severity": finding.severity.value,
                    "confidence": finding.confidence,
                    "rva_v1": finding.rva_v1,
                    "rva_v2": finding.rva_v2,
                    "evidence": [sanitize_display_text(e) for e in finding.evidence],
                    "risk_score": report.risk_score,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "patchradar",
                        "version": __version__,
                        "informationUri": "https://github.com/lunizura/patchradar",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
