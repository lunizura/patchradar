from __future__ import annotations


class PatchRadarError(Exception):
    """Base exception for all patchradar errors."""


class BinaryFormatError(PatchRadarError):
    """Raised when an input file is not a supported PE32+ or ELF64 binary."""


class AnalysisError(PatchRadarError):
    """Raised when disassembly or semantic patch analysis fails."""
