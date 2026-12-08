"""Module interface contract — every scanner module must implement this."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional

from app.core.scope import ScopeAllowlist


@dataclass
class RawFinding:
    """
    What every module returns. The normalizer converts these to Finding ORM rows.
    Keep all fields Optional except the minimum required ones.
    """
    module: str
    title: str
    category: str
    severity: str                           # critical/high/medium/low/info
    url: Optional[str] = None
    param: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    port: Optional[int] = None
    cwe_ids: List[int] = field(default_factory=list)
    cve_ids: List[str] = field(default_factory=list)
    owasp_top10: Optional[str] = None
    confirmed: bool = False
    remediation_summary: Optional[str] = None
    remediation_references: List[str] = field(default_factory=list)
    raw_output: Optional[str] = None
    source_tool: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def dedup_key(self) -> str:
        """Fingerprint for deduplication: category + location."""
        location = "|".join(filter(None, [
            self.url or "",
            self.param or "",
            self.file_path or "",
            str(self.port) if self.port else "",
        ]))
        return f"{self.module}:{self.category}:{location}"


class ScanMode:
    PASSIVE = "passive"
    ACTIVE = "active"


class BaseModule(ABC):
    """
    Abstract base class for all scanner modules.

    Orchestrator calls:
      1. can_run(mode)  → bool
      2. run(target_url, scope, mode, config) → Iterator[RawFinding]

    Modules MUST NOT make HTTP/network calls outside ScopeEnforcingClient.
    """

    name: str = "base"
    description: str = ""

    @abstractmethod
    def can_run(self, mode: str) -> bool:
        """
        Return True if this module supports the requested scan mode.
        Passive modules return True for 'passive' and 'active'.
        Active-only modules return True only for 'active'.
        """
        ...

    @abstractmethod
    def run(
        self,
        target_url: str,
        scope: ScopeAllowlist,
        mode: str,
        config: Dict[str, Any],
    ) -> Iterator[RawFinding]:
        """
        Execute the module. Yields RawFinding objects as they are produced.
        Must be a synchronous generator (async support via run_async wrapper below).
        """
        ...

    def run_async(self, *args, **kwargs):
        """Optional async entrypoint — override in async modules."""
        raise NotImplementedError("This module has no async entrypoint.")
