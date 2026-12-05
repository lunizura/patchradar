from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal, NamedTuple


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Cap rendered diff lines per function in text/Markdown/HTML reports so a
# huge modified function cannot produce an unbounded report.  JSON/SARIF
# output stays complete.
MAX_RENDER_DIFF_LINES = 2000

SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class FindingKind(str, Enum):
    UNSAFE_SINK_REPLACED = "unsafe_sink_replaced"
    BOUNDS_CHECK_ADDED = "bounds_check_added"
    INT_OVERFLOW_GUARD_ADDED = "int_overflow_guard_added"
    MITIGATION_REGRESSION = "mitigation_regression"
    NULL_CHECK_ADDED = "null_check_added"
    ATTACK_SURFACE_ADDED = "attack_surface_added"
    MITIGATION_HARDENED = "mitigation_hardened"


FINDING_SEVERITY: dict[FindingKind, Severity] = {
    FindingKind.UNSAFE_SINK_REPLACED: Severity.CRITICAL,
    FindingKind.BOUNDS_CHECK_ADDED: Severity.HIGH,
    FindingKind.INT_OVERFLOW_GUARD_ADDED: Severity.HIGH,
    FindingKind.MITIGATION_REGRESSION: Severity.HIGH,
    FindingKind.NULL_CHECK_ADDED: Severity.MEDIUM,
    FindingKind.ATTACK_SURFACE_ADDED: Severity.LOW,
    FindingKind.MITIGATION_HARDENED: Severity.INFO,
}


class MitigationProfile(NamedTuple):
    aslr: bool
    nx: bool
    cfg_or_relro: bool
    stack_cookie: bool

    def to_dict(self) -> dict[str, bool]:
        return {
            "aslr": self.aslr,
            "nx": self.nx,
            "cfg_or_relro": self.cfg_or_relro,
            "stack_cookie": self.stack_cookie,
        }


OpKind = Literal[
    "alu",
    "cmp_test",
    "jcc_bounds",
    "jcc_overflow",
    "jcc_eq",
    "jmp",
    "call",
    "ret",
    "mem_write",
    "mov_lea",
    "stack",
    "other",
]


class NormInsn(NamedTuple):
    rva: int
    raw_hex: str
    mnemonic: str
    norm_sig: str
    op_kind: OpKind
    callee_symbol: str | None = None
    string_xref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rva": self.rva,
            "raw_hex": self.raw_hex,
            "mnemonic": self.mnemonic,
            "norm_sig": self.norm_sig,
            "op_kind": self.op_kind,
            "callee_symbol": self.callee_symbol,
            "string_xref": self.string_xref,
        }


@dataclass(slots=True)
class FunctionIR:
    rva: int
    size: int
    name: str
    is_exported: bool
    insns: list[NormInsn]
    norm_hash: str
    imports_called: list[str]
    strings_used: list[str]
    block_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "rva": self.rva,
            "size": self.size,
            "name": self.name,
            "is_exported": self.is_exported,
            "insns": [i.to_dict() for i in self.insns],
            "norm_hash": self.norm_hash,
            "imports_called": list(self.imports_called),
            "strings_used": list(self.strings_used),
            "block_count": self.block_count,
        }


@dataclass(slots=True)
class DiffLine:
    tag: Literal["equal", "delete", "insert"]
    v1_rva: int | None
    v2_rva: int | None
    v1_text: str
    v2_text: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "tag": self.tag,
            "v1_rva": self.v1_rva,
            "v2_rva": self.v2_rva,
            "v1_text": self.v1_text,
            "v2_text": self.v2_text,
        }


@dataclass(slots=True)
class FuncMatch:
    status: Literal["unchanged", "modified", "added", "removed"]
    fn_v1: FunctionIR | None
    fn_v2: FunctionIR | None
    similarity: float
    match_tier: str
    diff_lines: list[DiffLine] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "fn_v1": self.fn_v1.to_dict() if self.fn_v1 else None,
            "fn_v2": self.fn_v2.to_dict() if self.fn_v2 else None,
            "similarity": round(self.similarity, 4),
            "match_tier": self.match_tier,
            "diff_lines": [dl.to_dict() for dl in self.diff_lines],
        }


@dataclass(slots=True)
class SecurityFinding:
    kind: FindingKind
    severity: Severity
    func_name: str
    rva_v1: int | None
    rva_v2: int | None
    summary: str
    evidence: list[str]
    confidence: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "severity": self.severity.value,
            "func_name": self.func_name,
            "rva_v1": self.rva_v1,
            "rva_v2": self.rva_v2,
            "summary": self.summary,
            "evidence": list(self.evidence),
            "confidence": round(self.confidence, 4),
        }


@dataclass(slots=True)
class PatchDiffReport:
    format: Literal["pe64", "elf64"]
    v1_name: str
    v2_name: str
    mitigations_v1: MitigationProfile
    mitigations_v2: MitigationProfile
    unchanged_count: int
    modified: list[FuncMatch]
    added: list[FuncMatch]
    removed: list[FuncMatch]
    findings: list[SecurityFinding]
    risk_score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "v1_name": self.v1_name,
            "v2_name": self.v2_name,
            "mitigations_v1": self.mitigations_v1.to_dict(),
            "mitigations_v2": self.mitigations_v2.to_dict(),
            "unchanged_count": self.unchanged_count,
            "modified": [m.to_dict() for m in self.modified],
            "added": [m.to_dict() for m in self.added],
            "removed": [m.to_dict() for m in self.removed],
            "findings": [f.to_dict() for f in self.findings],
            "risk_score": round(self.risk_score, 2),
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
