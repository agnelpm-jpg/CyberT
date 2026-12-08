"""
M8 Compliance Mapping Table (Phase 8).

Maps finding category / CWE -> OWASP Top 10 (2021), OWASP ASVS 4.0, and NIST SP 800-53.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class ComplianceMapping:
    owasp_top10: str
    asvs_refs: List[str]
    nist_controls: List[str]


_CATEGORY_MAP: Dict[str, ComplianceMapping] = {
    "xss": ComplianceMapping("A03:2021", ["V5.3.3", "V5.3.6"], ["SI-10", "SC-18"]),
    "sqli": ComplianceMapping("A03:2021", ["V5.3.4", "V5.3.5"], ["SI-10", "AC-3"]),
    "path-traversal": ComplianceMapping("A01:2021", ["V12.3.1", "V12.3.2"], ["AC-3", "SI-10"]),
    "csrf": ComplianceMapping("A01:2021", ["V4.2.2"], ["SC-23", "AC-3"]),
    "idor-bola": ComplianceMapping("A01:2021", ["V4.1.1", "V4.2.1"], ["AC-3", "AC-6"]),
    "broken-authz": ComplianceMapping("A01:2021", ["V4.1.1", "V4.1.3"], ["AC-3", "IA-2"]),
    "cors-misconfig": ComplianceMapping("A01:2021", ["V14.5.3"], ["AC-3", "SC-7"]),
    "missing-header": ComplianceMapping("A05:2021", ["V14.4.1", "V14.4.3"], ["SC-8", "CM-6"]),
    "cleartext-http": ComplianceMapping("A02:2021", ["V9.1.1", "V9.1.2"], ["SC-8", "SC-13"]),
    "tls-weakness": ComplianceMapping("A02:2021", ["V9.1.3", "V9.2.1"], ["SC-8", "SC-13"]),
    "tls-cert-invalid": ComplianceMapping("A02:2021", ["V9.2.2"], ["SC-12", "SC-17"]),
    "insecure-cookie": ComplianceMapping("A05:2021", ["V3.4.1", "V3.4.2", "V3.4.3"], ["SC-23", "IA-5"]),
    "weak-token-entropy": ComplianceMapping("A02:2021", ["V3.2.1", "V6.3.1"], ["IA-5", "SC-13"]),
    "missing-rate-limit": ComplianceMapping("A04:2021", ["V2.2.1", "V11.1.4"], ["SC-5", "AC-7"]),
    "secret": ComplianceMapping("A07:2021", ["V2.10.4", "V6.4.1"], ["IA-5", "SC-12"]),
    "vulnerable-dependency": ComplianceMapping("A06:2021", ["V14.2.1", "V14.2.3"], ["SI-2", "CM-8"]),
    "outdated-js-library": ComplianceMapping("A06:2021", ["V14.2.1"], ["SI-2", "CM-8"]),
    "cve": ComplianceMapping("A06:2021", ["V14.2.1"], ["SI-2", "RA-5"]),
    "exposed-service": ComplianceMapping("A05:2021", ["V1.14.1"], ["CM-7", "SC-7"]),
    "unauthenticated-db": ComplianceMapping("A01:2021", ["V4.1.1"], ["AC-3", "IA-2"]),
    "sast": ComplianceMapping("A03:2021", ["V5.2.1", "V5.3.1"], ["SA-11", "SI-10"]),
    "obfuscated-js": ComplianceMapping("A03:2021", ["V14.2.4"], ["SI-3", "SI-7"]),
    "hidden-iframe": ComplianceMapping("A05:2021", ["V14.4.7"], ["SC-18", "SI-10"]),
}

_CWE_FALLBACK: Dict[int, ComplianceMapping] = {
    79: _CATEGORY_MAP["xss"],
    89: _CATEGORY_MAP["sqli"],
    22: _CATEGORY_MAP["path-traversal"],
    352: _CATEGORY_MAP["csrf"],
    639: _CATEGORY_MAP["idor-bola"],
    942: _CATEGORY_MAP["cors-misconfig"],
    798: _CATEGORY_MAP["secret"],
    1104: _CATEGORY_MAP["vulnerable-dependency"],
}


def map_compliance(category: str, cwe_ids: List[int] | None = None) -> ComplianceMapping:
    """Resolve OWASP Top 10, ASVS, and NIST SP 800-53 controls for a finding."""
    cat = (category or "").lower()
    if cat in _CATEGORY_MAP:
        return _CATEGORY_MAP[cat]
    for cwe in cwe_ids or []:
        if cwe in _CWE_FALLBACK:
            return _CWE_FALLBACK[cwe]
    return ComplianceMapping("A05:2021", ["V1.1.1"], ["CM-6", "RA-5"])
