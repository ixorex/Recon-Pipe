"""Common data shapes shared across phases."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    title: str
    severity: str
    host: str
    phase: str
    description: str = ""
    evidence: str = ""
    url: str | None = None
    remediation: str = ""
    tags: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.severity = self.severity.lower()
        if self.severity not in SEV_RANK:
            self.severity = "info"
        # Cap evidence: it may contain response data copied from the target.
        self.evidence = (self.evidence or "")[:2000]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
