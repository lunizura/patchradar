"""Batch directory diff: triage a whole vendor patch drop at once.

Pairs binaries by relative path between two directory trees (e.g. last
month's ``System32`` snapshot vs this month's), diffs each pair, and
aggregates the security findings so the riskiest silently-patched files
surface first.  Symlinks are never followed: a link inside an untrusted
artifact tree must not pull files from outside the tree into the report.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from patchradar.errors import AnalysisError, PatchRadarError
from patchradar.matcher import diff_binaries
from patchradar.models import SEVERITY_RANK, PatchDiffReport, Severity
from patchradar.text_safety import sanitize_display_text

MAX_BATCH_FILES = 5000
_BINARY_SUFFIXES = frozenset(
    {".dll", ".exe", ".sys", ".elf", ".so", ".ocx", ".cpl", ".drv", ".efi"}
)
_SKIP_DIRS = frozenset({".git"})


@dataclass(slots=True)
class BatchEntry:
    rel_path: str
    status: Literal["diffed", "added", "removed", "error"]
    report: PatchDiffReport | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, object]:
        entry: dict[str, object] = {"path": self.rel_path, "status": self.status}
        if self.error is not None:
            entry["error"] = self.error
        if self.report is not None:
            report = self.report
            entry["format"] = report.format
            entry["unchanged"] = report.unchanged_count
            entry["modified"] = len(report.modified)
            entry["added_functions"] = len(report.added)
            entry["removed_functions"] = len(report.removed)
            entry["risk_score"] = round(report.risk_score, 2)
            entry["findings"] = [f.to_dict() for f in report.findings]
        return entry


@dataclass(slots=True)
class BatchReport:
    v1_dir: str
    v2_dir: str
    entries: list[BatchEntry]

    @property
    def findings_by_severity(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for entry in self.entries:
            if entry.report is not None:
                for finding in entry.report.findings:
                    counts[finding.severity.value] += 1
        return counts

    @property
    def max_risk_score(self) -> float:
        scores = [e.report.risk_score for e in self.entries if e.report is not None]
        return max(scores) if scores else 0.0

    def has_finding_at_least(self, severity: Severity) -> bool:
        threshold = SEVERITY_RANK[severity]
        return any(
            SEVERITY_RANK[finding.severity] >= threshold
            for entry in self.entries
            if entry.report is not None
            for finding in entry.report.findings
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "v1_dir": self.v1_dir,
            "v2_dir": self.v2_dir,
            "summary": {
                "files_diffed": sum(1 for e in self.entries if e.status == "diffed"),
                "files_added": sum(1 for e in self.entries if e.status == "added"),
                "files_removed": sum(1 for e in self.entries if e.status == "removed"),
                "files_error": sum(1 for e in self.entries if e.status == "error"),
                "findings_by_severity": self.findings_by_severity,
                "max_risk_score": round(self.max_risk_score, 2),
            },
            "entries": [entry.to_dict() for entry in self.entries],
        }


def _is_binary_candidate(path: Path) -> bool:
    if path.suffix.lower() in _BINARY_SUFFIXES:
        return True
    # Extensionless ELF/PE (common for Linux daemons): sniff the magic.
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
    except OSError:
        return False
    return magic[:2] == b"MZ" or magic == b"\x7fELF"


def _candidate_files(root: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))
        )
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            try:
                mode = os.lstat(path).st_mode
            except OSError:
                continue
            if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
                continue
            if not _is_binary_candidate(path):
                continue
            rel = path.relative_to(root).as_posix()
            found[rel] = path
            if len(found) > MAX_BATCH_FILES:
                raise AnalysisError(
                    f"{sanitize_display_text(root)}: too many binary files "
                    f"(limit {MAX_BATCH_FILES})"
                )
    return found


def diff_directories(v1_dir: str | Path, v2_dir: str | Path) -> BatchReport:
    root1 = Path(v1_dir)
    root2 = Path(v2_dir)
    for root in (root1, root2):
        if not root.is_dir():
            raise AnalysisError(f"not a directory: {sanitize_display_text(root)}")

    files1 = _candidate_files(root1)
    files2 = _candidate_files(root2)

    entries: list[BatchEntry] = []
    for rel in sorted(set(files1) | set(files2)):
        display_rel = sanitize_display_text(rel)
        if rel not in files1:
            entries.append(BatchEntry(rel_path=display_rel, status="added"))
        elif rel not in files2:
            entries.append(BatchEntry(rel_path=display_rel, status="removed"))
        else:
            try:
                report = diff_binaries(files1[rel], files2[rel])
            except (PatchRadarError, OSError) as exc:
                entries.append(
                    BatchEntry(
                        rel_path=display_rel,
                        status="error",
                        error=sanitize_display_text(exc),
                    )
                )
            else:
                entries.append(
                    BatchEntry(rel_path=display_rel, status="diffed", report=report)
                )
    return BatchReport(
        v1_dir=sanitize_display_text(root1),
        v2_dir=sanitize_display_text(root2),
        entries=entries,
    )


def _sorted_entries(report: BatchReport) -> list[BatchEntry]:
    """Diffed files by descending risk, then added/removed/error by path."""
    diffed = [e for e in report.entries if e.status == "diffed"]
    diffed.sort(
        key=lambda e: (-(e.report.risk_score if e.report else 0.0), e.rel_path)
    )
    rest = [e for e in report.entries if e.status != "diffed"]
    rest.sort(key=lambda e: (e.status, e.rel_path))
    return diffed + rest


def render_batch_text(report: BatchReport, color: bool = False) -> str:
    red = "\033[31m" if color else ""
    yellow = "\033[33m" if color else ""
    bold = "\033[1m" if color else ""
    reset = "\033[0m" if color else ""
    counts = report.findings_by_severity
    summary = report.to_dict()["summary"]
    assert isinstance(summary, dict)
    lines = [
        f"{bold}patchradar batch: {report.v1_dir} -> {report.v2_dir}{reset}",
        (
            f"Files: {summary['files_diffed']} diffed, {summary['files_added']} added, "
            f"{summary['files_removed']} removed, {summary['files_error']} errors | "
            f"Max Risk Score: {report.max_risk_score:.1f}/100.0"
        ),
        (
            "Findings: "
            + ", ".join(f"{counts[s.value]} {s.value}" for s in Severity)
        ),
        "",
    ]
    for entry in _sorted_entries(report):
        if entry.status == "diffed" and entry.report is not None:
            rep = entry.report
            lines.append(
                f"{entry.rel_path} ({rep.format}): risk {rep.risk_score:.1f}, "
                f"{rep.unchanged_count} unchanged, {len(rep.modified)} modified, "
                f"{len(rep.added)} added, {len(rep.removed)} removed"
            )
            for finding in rep.findings:
                sev_color = (
                    red
                    if finding.severity in (Severity.CRITICAL, Severity.HIGH)
                    else yellow
                )
                lines.append(
                    f"  {sev_color}[{finding.severity.value.upper()}]{reset} "
                    f"{finding.kind.value} ({sanitize_display_text(finding.func_name)}): "
                    f"{sanitize_display_text(finding.summary)}"
                )
        elif entry.status == "error":
            lines.append(f"{entry.rel_path}: ERROR {entry.error}")
        else:
            lines.append(f"{entry.rel_path}: {entry.status}")
    return "\n".join(lines).rstrip() + "\n"


def _escape_md_code_cell(text: str) -> str:
    cleaned = sanitize_display_text(text)
    return cleaned.replace("|", "\\|").replace("`", "'")


def _escape_md_cell(text: str) -> str:
    cleaned = sanitize_display_text(text)
    cleaned = cleaned.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    cleaned = cleaned.replace("`", "\\`").replace("[", "\\[").replace("]", "\\]")
    return cleaned.replace("|", "\\|")


def render_batch_markdown(report: BatchReport) -> str:
    counts = report.findings_by_severity
    lines = [
        f"## PatchRadar Batch Diff: `{_escape_md_code_cell(report.v1_dir)}` -> "
        f"`{_escape_md_code_cell(report.v2_dir)}`",
        "",
        f"- **Max Risk Score:** `{report.max_risk_score:.1f}/100.0`",
        "- **Findings:** " + ", ".join(f"`{counts[s.value]}` {s.value}" for s in Severity),
        "",
        "| File | Status | Risk | Modified | Findings |",
        "| --- | --- | --- | --- | --- |",
    ]
    for entry in _sorted_entries(report):
        if entry.status == "diffed" and entry.report is not None:
            rep = entry.report
            lines.append(
                f"| `{_escape_md_code_cell(entry.rel_path)}` | diffed | "
                f"`{rep.risk_score:.1f}` | `{len(rep.modified)}` | "
                f"`{len(rep.findings)}` |"
            )
        else:
            lines.append(
                f"| `{_escape_md_code_cell(entry.rel_path)}` | {entry.status} | - | - | - |"
            )

    finding_lines: list[str] = []
    for entry in _sorted_entries(report):
        if entry.report is None:
            continue
        for finding in entry.report.findings:
            finding_lines.append(
                f"| `{_escape_md_code_cell(entry.rel_path)}` | "
                f"`{finding.severity.value.upper()}` | `{finding.kind.value}` | "
                f"`{_escape_md_code_cell(finding.func_name)}` | "
                f"{_escape_md_cell(finding.summary)} |"
            )
    if finding_lines:
        lines.extend(
            [
                "",
                "### Security Findings",
                "",
                "| File | Severity | Kind | Function | Summary |",
                "| --- | --- | --- | --- | --- |",
                *finding_lines,
            ]
        )
    errors = [e for e in report.entries if e.status == "error"]
    if errors:
        lines.extend(["", "### Errors", ""])
        for entry in errors:
            lines.append(f"- `{_escape_md_code_cell(entry.rel_path)}`: {_escape_md_cell(entry.error or '')}")
    return "\n".join(lines).rstrip() + "\n"
