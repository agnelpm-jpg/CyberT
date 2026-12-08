"""
Unified strict input & output validators for CyberT API and CLI.

Prevents null/empty/literal-placeholder inputs, path traversal, obfuscated SSRF URLs,
malformed ports/CIDRs/cron expressions, invalid enums/pagination, and terminal ANSI
escape injection from untrusted target responses.
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_REPORT_SAFE_CHARS_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_NULL_LITERALS = {"null", "none", "nil", "undefined", "nan"}

_CRON_BOUNDS: Tuple[Tuple[str, int, int], ...] = (
    ("minute", 0, 59),
    ("hour", 0, 23),
    ("day-of-month", 1, 31),
    ("month", 1, 12),
    ("day-of-week", 0, 7),
)


class ValidationError(ValueError):
    """Raised when user-supplied CLI or API input fails validation."""


def sanitize_terminal_text(text: Optional[str], *, max_len: int = 240) -> str:
    """
    Strip ANSI escape sequences and C0/C1 control characters from untrusted
    remote data (headers, HTML titles, URLs, banners) before terminal output.
    """
    if not text:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", str(text))
    cleaned = _CTRL_CHARS_RE.sub(" ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if max_len > 0 and len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def validate_non_empty(
    value: Optional[str],
    field: str,
    *,
    max_len: int = 500,
    reject_null_words: bool = False,
) -> str:
    """Reject None, empty/whitespace strings, null bytes, or control characters."""
    if value is None or not isinstance(value, str):
        raise ValidationError(f"{field} cannot be null or empty.")
    if "\x00" in value or _CTRL_CHARS_RE.search(value):
        raise ValidationError(f"{field} contains invalid control characters.")
    cleaned = value.strip()
    if not cleaned:
        raise ValidationError(f"{field} cannot be empty or whitespace.")
    if reject_null_words and cleaned.lower() in _NULL_LITERALS:
        raise ValidationError(f"{field} cannot be a placeholder null literal ({cleaned!r}).")
    if len(cleaned) > max_len:
        raise ValidationError(f"{field} exceeds maximum length ({max_len} characters).")
    return cleaned


def _check_obfuscated_ip(hostname: str) -> None:
    if hostname.isdigit():
        raise ValidationError(f"Obfuscated decimal IP hostname {hostname!r} is not allowed.")
    if hostname.lower().startswith("0x"):
        raise ValidationError(f"Obfuscated hexadecimal IP hostname {hostname!r} is not allowed.")
    parts = hostname.split(".")
    if parts and all(p.isdigit() or p.lower().startswith("0x") for p in parts):
        raise ValidationError(f"Obfuscated or non-canonical IP literal {hostname!r} is not allowed.")


def validate_url(
    value: Optional[str],
    *,
    allow_credentials: bool = False,
    allow_fragments: bool = False,
) -> str:
    """Validate an http:// or https:// URL strictly using urlsplit."""
    cleaned = validate_non_empty(value, "Target URL", max_len=2048, reject_null_words=True)
    if any(ch.isspace() for ch in cleaned) or "\\" in cleaned:
        raise ValidationError("Target URL must not contain whitespace or backslashes.")
    if cleaned.startswith("-"):
        raise ValidationError("Target URL cannot start with '-'.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise ValidationError(f"Malformed URL: {exc}") from exc

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValidationError("Target URL must start with http:// or https://.")
    if not parsed.netloc or not parsed.hostname:
        raise ValidationError("Target URL must include a valid host.")
    if not allow_fragments and parsed.fragment:
        raise ValidationError("Target URL fragments (#...) are not permitted.")
    if not allow_credentials and (parsed.username is not None or parsed.password is not None):
        raise ValidationError("Embedded credentials in URL are not permitted.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError(f"Invalid port in URL: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValidationError("URL port must be between 1 and 65535.")

    validate_domain(parsed.hostname)
    return cleaned


def validate_domain(value: Optional[str], *, allow_wildcard: bool = True) -> str:
    """Validate a hostname or canonical IP literal (rejecting obfuscated IP notations)."""
    cleaned = validate_non_empty(value, "Domain/Host", max_len=253, reject_null_words=True).lower().rstrip(".")
    if any(ch in cleaned for ch in ("/", "\\", "@", " ", "?", "#", ":")):
        # IPv6 addresses may contain ':', only allow if valid IPv6 literal
        try:
            ipaddress.IPv6Address(cleaned)
            return cleaned
        except ValueError:
            raise ValidationError(f"Invalid hostname {value!r}.")

    try:
        addr = ipaddress.ip_address(cleaned)
        return str(addr)
    except ValueError:
        pass

    _check_obfuscated_ip(cleaned)

    if len(cleaned) > 253 or ".." in cleaned:
        raise ValidationError(f"Invalid hostname {value!r}.")

    labels = cleaned.split(".")
    if labels == ["*"]:
        raise ValidationError("Bare '*' wildcard domain is not allowed.")
    for idx, label in enumerate(labels):
        if allow_wildcard and idx == 0 and label == "*":
            continue
        if not _HOSTNAME_LABEL_RE.match(label):
            raise ValidationError(f"Invalid hostname label {label!r} in {value!r}.")
    return cleaned


def validate_host_allowlist(hosts: Iterable[str]) -> List[str]:
    cleaned_hosts: List[str] = []
    for h in hosts:
        norm = validate_domain(h, allow_wildcard=True)
        if norm not in cleaned_hosts:
            cleaned_hosts.append(norm)
    return cleaned_hosts


def validate_ip_cidr_list(cidrs: Iterable[str]) -> List[str]:
    cleaned: List[str] = []
    for raw in cidrs:
        s = validate_non_empty(raw, "Allowed IP/CIDR", max_len=64)
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError as exc:
            raise ValidationError(f"Invalid IP/CIDR range {raw!r}: {exc}") from exc
        norm = str(net)
        if norm not in cleaned:
            cleaned.append(norm)
    return cleaned


def validate_port_list(ports: Iterable[int], *, max_count: int = 200) -> List[int]:
    unique: List[int] = []
    for p in ports:
        if isinstance(p, bool) or not isinstance(p, int):
            raise ValidationError(f"Invalid port {p!r}; expected integer 1-65535.")
        if not (1 <= p <= 65535):
            raise ValidationError(f"Port {p} out of range (must be 1-65535).")
        if p not in unique:
            unique.append(p)
    if len(unique) > max_count:
        raise ValidationError(f"Too many ports specified (max {max_count}).")
    return sorted(unique)


def validate_report_name(value: Optional[str]) -> str:
    """Validate output folder name, blocking null values, traversal, and path separators."""
    cleaned = validate_non_empty(value, "Report folder name", max_len=100, reject_null_words=True)
    if "/" in cleaned or "\\" in cleaned or ".." in cleaned or cleaned in (".", ".."):
        raise ValidationError("Report folder name cannot contain path separators or '..'.")
    sanitized = _REPORT_SAFE_CHARS_RE.sub("-", cleaned).strip("-.")
    if not sanitized or not any(ch.isalnum() for ch in sanitized):
        raise ValidationError("Report folder name must contain at least one alphanumeric character.")
    return sanitized


def validate_ports(value: Optional[str]) -> List[int]:
    """Validate a comma-separated list of TCP ports (1..65535)."""
    cleaned = validate_non_empty(value, "Ports", max_len=1000)
    ports: List[int] = []
    for raw_part in cleaned.split(","):
        part = raw_part.strip()
        if not part:
            raise ValidationError("Ports list contains an empty entry.")
        if not part.isdigit():
            raise ValidationError(f"Invalid port {part!r}; expected integer 1-65535.")
        num = int(part)
        if not (1 <= num <= 65535):
            raise ValidationError(f"Port {num} out of range (must be 1-65535).")
        if num not in ports:
            ports.append(num)
    if not ports:
        raise ValidationError("At least one valid port is required.")
    return sorted(ports)


def _validate_cron_token(token: str, field_name: str, lo: int, hi: int) -> None:
    if token == "*":
        return
    if token.startswith("*/"):
        step_str = token[2:]
        if not step_str.isdigit() or int(step_str) < 1 or int(step_str) > hi:
            raise ValidationError(f"Invalid step {token!r} in cron {field_name}.")
        return
    if "-" in token:
        parts = token.split("-")
        if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
            raise ValidationError(f"Invalid range {token!r} in cron {field_name}.")
        a, b = int(parts[0]), int(parts[1])
        if a > b or a < lo or b > hi:
            raise ValidationError(f"Cron {field_name} range {token!r} out of bounds ({lo}-{hi}).")
        return
    if not token.isdigit():
        raise ValidationError(f"Invalid token {token!r} in cron {field_name}.")
    val = int(token)
    if not (lo <= val <= hi):
        raise ValidationError(f"Cron {field_name} value {val} out of bounds ({lo}-{hi}).")


def validate_cron(value: Optional[str]) -> str:
    """Validate a 5-field cron expression including numeric field bounds."""
    cleaned = validate_non_empty(value, "Cron expression", max_len=100)
    parts = cleaned.split()
    if len(parts) != 5:
        raise ValidationError("Cron expression must have exactly 5 fields: min hour day month weekday.")
    for part, (name, lo, hi) in zip(parts, _CRON_BOUNDS):
        subparts = part.split(",")
        if any(not s.strip() for s in subparts):
            raise ValidationError(f"Empty token in cron {name} field.")
        for sub in subparts:
            _validate_cron_token(sub.strip(), name, lo, hi)
    return " ".join(parts)


def validate_path_safe(value: Optional[str], field: str = "Path") -> Path:
    """Reject empty paths or embedded null bytes."""
    cleaned = validate_non_empty(value, field, max_len=1024)
    return Path(cleaned)
