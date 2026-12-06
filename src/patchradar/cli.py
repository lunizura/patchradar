from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from patchradar import __version__
from patchradar.batch import diff_directories, render_batch_markdown, render_batch_text
from patchradar.binary_loader import load_binary
from patchradar.errors import PatchRadarError
from patchradar.exporters import (
    render_markdown_summary,
    render_sarif,
    render_text_diff,
    render_textconv,
)
from patchradar.matcher import diff_binaries
from patchradar.models import SEVERITY_RANK, Severity
from patchradar.oracle import verify_diff_engine
from patchradar.report_html import generate_html_report
from patchradar.text_safety import sanitize_display_text


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="patchradar",
        description="Zero-dependency PE32+/ELF64 semantic binary patch differ & silent CVE hunter",
    )
    parser.add_argument("--version", action="version", version=f"patchradar {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # diff
    p_diff = sub.add_parser("diff", help="Diff two PE32+ or ELF64 binaries")
    p_diff.add_argument("v1", help="Path to baseline binary (v1)")
    p_diff.add_argument("v2", help="Path to patched binary (v2)")
    p_diff.add_argument(
        "--format",
        choices=["text", "json", "sarif", "markdown"],
        default="text",
        help="Output format (default: text)",
    )
    p_diff.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit with code 2 if any finding meets or exceeds this severity",
    )
    p_diff.add_argument("-o", "--output", default=None, help="Write output to file")
    p_diff.add_argument(
        "--color",
        choices=["auto", "always", "never"],
        default="auto",
        help="Colorize text output (default: auto = tty only, honors NO_COLOR)",
    )

    # triage
    p_triage = sub.add_parser("triage", help="List security patch triage findings")
    p_triage.add_argument("v1", help="Path to baseline binary (v1)")
    p_triage.add_argument("v2", help="Path to patched binary (v2)")
    p_triage.add_argument(
        "--min-severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="medium",
        help="Minimum finding severity to display (default: medium)",
    )
    p_triage.add_argument("--json", action="store_true", help="Output findings as JSON")

    # textconv
    p_tc = sub.add_parser("textconv", help="Emit deterministic Git textconv disassembly")
    p_tc.add_argument("binary", help="Path to PE32+ or ELF64 binary")

    # verify
    sub.add_parser("verify", help="Run the 3-Gate Relocation-Immunity & CVE-Recall Oracle")

    # inspect
    p_ins = sub.add_parser("inspect", help="Generate standalone dark-mode HTML5 diff report")
    p_ins.add_argument("v1", help="Path to baseline binary (v1)")
    p_ins.add_argument("v2", help="Path to patched binary (v2)")
    p_ins.add_argument(
        "-o",
        "--output",
        default="patchradar_report.html",
        help="Output HTML file path (default: patchradar_report.html)",
    )

    # batch
    p_batch = sub.add_parser(
        "batch", help="Diff two directory trees of binaries (patch-drop triage)"
    )
    p_batch.add_argument("v1_dir", help="Baseline directory tree (v1)")
    p_batch.add_argument("v2_dir", help="Patched directory tree (v2)")
    p_batch.add_argument(
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output format (default: text)",
    )
    p_batch.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit with code 2 if any finding meets or exceeds this severity",
    )
    p_batch.add_argument("-o", "--output", default=None, help="Write output to file")
    p_batch.add_argument(
        "--color",
        choices=["auto", "always", "never"],
        default="auto",
        help="Colorize text output (default: auto = tty only, honors NO_COLOR)",
    )

    return parser


def _write_output(text: str, out_path: str | None) -> None:
    if out_path is not None:
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


def _use_color(choice: str, output: str | None) -> bool:
    if choice == "always":
        return True
    if choice == "never" or output is not None:
        return False
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ


def _cmd_diff(args: argparse.Namespace) -> int:
    report = diff_binaries(args.v1, args.v2)
    if args.format == "text":
        rendered = render_text_diff(report, color=_use_color(args.color, args.output))
    elif args.format == "json":
        rendered = report.to_json() + "\n"
    elif args.format == "sarif":
        rendered = render_sarif(report) + "\n"
    elif args.format == "markdown":
        rendered = render_markdown_summary(report)
    else:
        rendered = render_text_diff(report, color=_use_color(args.color, args.output))

    _write_output(rendered, args.output)

    if args.fail_on is not None:
        thresh = SEVERITY_RANK[Severity(args.fail_on)]
        if any(SEVERITY_RANK[f.severity] >= thresh for f in report.findings):
            return 2
    return 0


def _cmd_batch(args: argparse.Namespace) -> int:
    report = diff_directories(args.v1_dir, args.v2_dir)
    if args.format == "json":
        rendered = json.dumps(report.to_dict(), indent=2) + "\n"
    elif args.format == "markdown":
        rendered = render_batch_markdown(report)
    else:
        rendered = render_batch_text(report, color=_use_color(args.color, args.output))
    _write_output(rendered, args.output)
    if args.fail_on is not None and report.has_finding_at_least(Severity(args.fail_on)):
        return 2
    return 0


def _cmd_triage(args: argparse.Namespace) -> int:
    report = diff_binaries(args.v1, args.v2)
    min_rank = SEVERITY_RANK[Severity(args.min_severity)]
    filtered = [f for f in report.findings if SEVERITY_RANK[f.severity] >= min_rank]

    if args.json:
        payload = {
            "v1_name": report.v1_name,
            "v2_name": report.v2_name,
            "format": report.format,
            "risk_score": round(report.risk_score, 2),
            "findings": [f.to_dict() for f in filtered],
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    sys.stdout.write(
        f"Triage: {sanitize_display_text(report.v1_name)} -> "
        f"{sanitize_display_text(report.v2_name)} | "
        f"Risk Score: {report.risk_score:.1f}/100.0 | "
        f"Findings (>={args.min_severity}): {len(filtered)}\n"
    )
    for f in filtered:
        rva_s = f"0x{f.rva_v2:x}" if f.rva_v2 is not None else "-"
        sys.stdout.write(
            f"  [{f.severity.value.upper()}] {f.kind.value} @ "
            f"{sanitize_display_text(f.func_name)} ({rva_s}): "
            f"{sanitize_display_text(f.summary)}\n"
        )
    return 0


def _cmd_textconv(args: argparse.Namespace) -> int:
    binary = load_binary(args.binary)
    sys.stdout.write(render_textconv(binary))
    return 0


def _cmd_verify() -> int:
    oracle = verify_diff_engine()
    for gate in oracle.gates:
        tag = "PASS" if gate.passed else "FAIL"
        sys.stdout.write(f"[{tag}] {gate.gate}: {gate.detail}\n")
    return 0 if oracle.passed else 1


def _cmd_inspect(args: argparse.Namespace) -> int:
    report = diff_binaries(args.v1, args.v2)
    html_text = generate_html_report(report)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html_text, encoding="utf-8")
    sys.stdout.write(f"Wrote HTML report to {sanitize_display_text(out)}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "diff":
            return _cmd_diff(args)
        if args.command == "triage":
            return _cmd_triage(args)
        if args.command == "textconv":
            return _cmd_textconv(args)
        if args.command == "verify":
            return _cmd_verify()
        if args.command == "inspect":
            return _cmd_inspect(args)
        if args.command == "batch":
            return _cmd_batch(args)
        parser.print_help()
        return 1
    except BrokenPipeError:
        # Downstream closed the pipe (e.g. `patchradar diff ... | head`).
        try:
            sys.stdout.close()
        except OSError:
            pass
        return 1
    except (PatchRadarError, OSError, UnicodeError) as exc:
        sys.stderr.write(f"patchradar error: {sanitize_display_text(exc)}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
