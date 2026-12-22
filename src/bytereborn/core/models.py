from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class InputFormat(str, Enum):
    PYC = "pyc"
    PYO = "pyo"
    ZIP = "zip"
    WHEEL = "wheel"
    PYZ = "python-zipapp"
    PYINSTALLER = "pyinstaller"
    PE = "pe-executable"
    ELF = "elf-executable"
    MACHO = "macho-executable"
    DIRECTORY = "directory"
    RAW_MARSHAL = "raw-marshal-candidate"
    UNKNOWN = "unknown"


class ModuleStatus(str, Enum):
    RECOVERED = "recovered-and-syntax-validated"
    PARTIAL = "partially-recovered"
    DISASSEMBLY = "disassembly-only"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"


@dataclass(slots=True)
class Detection:
    path: str
    format: InputFormat
    confidence: float
    evidence: list[str] = field(default_factory=list)
    python_version: str | None = None
    packaging: str | None = None
    architecture: str | None = None
    magic: str | None = None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["format"] = self.format.value
        return data


@dataclass(slots=True)
class ModuleResult:
    input_path: str
    status: ModuleStatus
    python_version: str | None = None
    magic: str | None = None
    engine: str | None = None
    output_path: str | None = None
    syntax_valid: bool | None = None
    disassembly_path: str | None = None
    diagnostics: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


@dataclass(slots=True)
class RecoveryReport:
    input_path: str
    sha256: str
    input_size: int
    started_at: str
    duration_seconds: float
    detection: Detection
    modules: list[ModuleResult] = field(default_factory=list)
    extracted_count: int = 0
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    output_directory: str | None = None
    syntax_is_not_behavioral_equivalence: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "input_path": self.input_path,
            "sha256": self.sha256,
            "input_size": self.input_size,
            "started_at": self.started_at,
            "duration_seconds": self.duration_seconds,
            "detection": self.detection.to_dict(),
            "extracted_count": self.extracted_count,
            "modules": [module.to_dict() for module in self.modules],
            "errors": self.errors,
            "warnings": self.warnings,
            "output_directory": self.output_directory,
            "syntax_is_not_behavioral_equivalence": self.syntax_is_not_behavioral_equivalence,
        }


def json_safe_path(path: Path) -> str:
    return str(path)
