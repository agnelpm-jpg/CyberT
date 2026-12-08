"""
Client Report & Export Generator (CyberT 1.0 Dark-First Security Report).

Formats:
  - HTML client report (dark-first charcoal + restrained emerald theme, scan status &
    module breakdown, M7 risk scores, OWASP/ASVS/NIST mapping, multi-stack remediation,
    verification method provenance badge, and retest checklist)
  - PDF client report (WeasyPrint when available; pure-Python PDF 1.4 fallback)
  - SARIF v2.1.0 export
  - JSON export
"""
from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from app.services.remediation import get_remediation

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_COLORS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#38bdf8",
    "info": "#64748b",
}
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
_SCAN_STATUS_STYLE = {
    "completed": ("#22c55e", "COMPLETED"),
    "partially_completed": ("#eab308", "PARTIALLY COMPLETED"),
    "failed": ("#ef4444", "FAILED"),
    "cancelled": ("#94a3b8", "CANCELLED"),
    "running": ("#38bdf8", "RUNNING"),
    "queued": ("#94a3b8", "QUEUED"),
}

_CYBERT_SVG_MARK = """<svg width="34" height="34" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <rect x="2" y="2" width="32" height="32" rx="8" fill="#121517" stroke="#22C55E" stroke-width="1.5"/>
  <path d="M18 7L27 11V18.2C27 23.8 23.1 28.4 18 29.8C12.9 28.4 9 23.8 9 18.2V11L18 7Z" stroke="#22C55E" stroke-width="1.6"/>
  <path d="M14 16H22M18 16V24" stroke="#E5E7EB" stroke-width="1.8" stroke-linecap="round"/>
</svg>"""


def render_html_report(
    *,
    target_name: str,
    target_url: str,
    scan_id: str,
    mode: str,
    depth: str,
    findings: Iterable[Any],
    generated_at: Optional[datetime] = None,
    scan_status: str = "completed",
    module_results: Optional[Dict[str, Any]] = None,
    error_message: Optional[str] = None,
    verification_method: Optional[str] = None,
) -> str:
    """Render a self-contained dark-first CyberT HTML security assessment report."""
    now = (generated_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    items = sorted(
        list(findings),
        key=lambda f: (
            _SEV_ORDER.get(_get(f, "severity_raw", "info").lower(), 9),
            -float(_get(f, "risk_score", 0) or 0),
        ),
    )
    counts = Counter(_get(f, "severity_raw", "info").lower() for f in items)
    st_color, st_label = _SCAN_STATUS_STYLE.get(scan_status, ("#94a3b8", scan_status.upper()))

    summary_cards = "".join(
        f'<div class="card" style="border-top:3px solid {_SEV_COLORS[s]}">'
        f'<div class="count">{counts.get(s, 0)}</div>'
        f'<div class="label">{s.upper()}</div></div>'
        for s in ("critical", "high", "medium", "low", "info")
    )

    banner_parts: List[str] = []
    if scan_status in ("partially_completed", "failed", "cancelled"):
        banner_parts.append(
            f'<div class="notice warn"><strong>Scan Outcome: {html.escape(st_label)}</strong>'
            + (f" — {html.escape(str(error_message))}" if error_message else "")
            + "</div>"
        )
    if verification_method == "operator_attestation":
        banner_parts.append(
            '<div class="notice attest"><strong>Verification Provenance:</strong> '
            "Executed under <strong>Operator Attestation (Non-Cryptographic Domain Verification)</strong>.</div>"
        )

    module_rows_html = ""
    if module_results:
        m_items = []
        for mod_name, info in module_results.items():
            m_st = str((info or {}).get("status", "unknown")).upper()
            m_eng = str((info or {}).get("engine") or "-")
            m_cnt = int((info or {}).get("findings", 0))
            m_err = (info or {}).get("error") or (info or {}).get("reason") or "-"
            m_items.append(
                f"<tr><td class='mono'>{html.escape(str(mod_name))}</td>"
                f"<td>{html.escape(m_st)}</td>"
                f"<td class='mono'>{html.escape(m_eng)}</td>"
                f"<td>{m_cnt}</td>"
                f"<td class='meta'>{html.escape(str(m_err))}</td></tr>"
            )
        module_rows_html = (
            "<h2>Module Execution Breakdown</h2>"
            "<table><thead><tr><th>Module</th><th>Status</th><th>Engine</th><th>Raw Findings</th><th>Notes</th></tr></thead>"
            f"<tbody>{''.join(m_items)}</tbody></table>"
        )

    rows = []
    checklist_items = []
    for idx, f in enumerate(items, 1):
        sev = _get(f, "severity_raw", "info").lower()
        color = _SEV_COLORS.get(sev, "#64748b")
        cat = str(_get(f, "category", ""))
        cwe_list = _get(f, "cwe_ids", []) or []
        cwe_str = ", ".join(f"CWE-{c}" for c in cwe_list) or "-"
        owasp = _get(f, "owasp_top10", None) or "-"
        asvs = ", ".join(_get(f, "asvs_refs", []) or []) or "-"
        nist = ", ".join(_get(f, "nist_controls", []) or []) or "-"
        risk = _get(f, "risk_score", None)
        risk_str = f"{float(risk):.1f}/10" if risk is not None else "-"
        loc = _get(f, "url", None) or _get(f, "file_path", None) or "-"
        param = _get(f, "param", None)
        if param:
            loc = f"{loc} (param: {param})"
        raw_out = _get(f, "raw_output", None)
        raw_block = f'<pre class="raw">{html.escape(str(raw_out)[:600])}</pre>' if raw_out else ""
        rem = _get(f, "remediation_summary", None) or "Review and remediate according to security best practices."

        rem_lib = get_remediation(cat)
        snippets_html = ""
        snippets = rem_lib.get("snippets") if isinstance(rem_lib, dict) else None
        if isinstance(snippets, dict) and snippets:
            first_stack, first_code = next(iter(snippets.items()))
            snippets_html = f'<div class="meta"><strong>Example ({html.escape(str(first_stack))}):</strong></div><pre class="raw">{html.escape(str(first_code))}</pre>'

        title = str(_get(f, "title", ""))
        rows.append(
            f"<tr>"
            f"<td class='mono'>{idx}</td>"
            f'<td><span class="badge" style="background:{color}">{html.escape(sev.upper())}</span>'
            f'<div class="meta">Risk {html.escape(risk_str)}</div></td>'
            f"<td><strong>{html.escape(title)}</strong>"
            f"<div class='meta'>{html.escape(cat)} &middot; {html.escape(cwe_str)} &middot; OWASP {html.escape(str(owasp))} &middot; ASVS {html.escape(asvs)} &middot; NIST {html.escape(nist)}</div>"
            f"<div class='loc mono'>{html.escape(str(loc))}</div>{raw_block}</td>"
            f"<td>{html.escape(str(rem))}{snippets_html}</td>"
            f"</tr>"
        )
        if sev in ("critical", "high", "medium"):
            checklist_items.append(
                f"<li>&#9744; <strong>[{html.escape(sev.upper())}]</strong> "
                f"{html.escape(title)} <span class='mono meta'>({html.escape(str(loc))})</span></li>"
            )

    table_body = "".join(rows) or '<tr><td colspan="4" style="text-align:center;color:#9ca3af">No findings detected.</td></tr>'
    checklist_html = f"<h2>Retest Checklist</h2><ul>{''.join(checklist_items)}</ul>" if checklist_items else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CyberT Report — {html.escape(target_name)}</title>
<style>
  :root {{
    --bg: #0b0d0e;
    --panel: #121517;
    --panel-alt: #171b1e;
    --border: #22272b;
    --text: #f3f4f6;
    --muted: #9ca3af;
    --accent: #22c55e;
  }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 28px; background: var(--bg); color: var(--text); }}
  .container {{ max-width: 1200px; margin: 0 auto; background: var(--panel); padding: 30px; border-radius: 10px; border: 1px solid var(--border); }}
  .brand {{ display: flex; align-items: center; justify-content: space-between; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 20px; flex-wrap: wrap; }}
  .brand-left {{ display: flex; align-items: center; gap: 12px; }}
  h1 {{ margin: 0; font-size: 22px; letter-spacing: -.01em; }}
  .tagline {{ color: var(--accent); font-size: 13px; margin-top: 2px; }}
  h2 {{ margin-top: 28px; font-size: 16px; color: #e5e7eb; border-bottom: 1px solid var(--border); padding-bottom: 8px; }}
  .sub {{ color: var(--muted); font-size: 13px; margin-bottom: 20px; line-height: 1.6; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
  .grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }}
  .card {{ background: var(--panel-alt); padding: 14px; border-radius: 8px; text-align: center; border: 1px solid var(--border); }}
  .count {{ font-size: 26px; font-weight: 700; color: var(--text); }}
  .label {{ font-size: 11px; color: var(--muted); letter-spacing: .06em; margin-top: 4px; }}
  .notice {{ padding: 12px 14px; border-radius: 8px; margin-bottom: 16px; font-size: 13px; border: 1px solid var(--border); }}
  .notice.warn {{ background: rgba(234, 179, 8, 0.12); border-color: rgba(234, 179, 8, 0.35); color: #fde68a; }}
  .notice.attest {{ background: rgba(56, 189, 248, 0.10); border-color: rgba(56, 189, 248, 0.3); color: #bae6fd; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; margin-top: 8px; }}
  th, td {{ text-align: left; padding: 12px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: var(--panel-alt); font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); }}
  .badge {{ display: inline-block; color: #fff; font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 4px; }}
  .meta {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
  .loc {{ font-size: 12px; color: #cbd5e1; margin-top: 4px; word-break: break-all; }}
  .raw {{ background: #07090a; color: #e5e7eb; padding: 10px; border-radius: 6px; border: 1px solid var(--border); font-size: 12px; overflow-x: auto; margin-top: 6px; white-space: pre-wrap; }}
  ul {{ padding-left: 18px; line-height: 1.7; font-size: 13.5px; }}
</style>
</head>
<body>
<div class="container">
  <div class="brand">
    <div class="brand-left">
      {_CYBERT_SVG_MARK}
      <div>
        <h1>CyberT Security Assessment Report</h1>
        <div class="tagline">Every Website Has Secrets. We're Here for the Tea.</div>
      </div>
    </div>
    <span class="badge" style="background:{st_color}">{html.escape(st_label)}</span>
  </div>
  <div class="sub">
    <strong>Target:</strong> {html.escape(target_name)} (<span class="mono">{html.escape(target_url)}</span>) &nbsp;|&nbsp;
    <strong>Mode:</strong> {html.escape(mode)} ({html.escape(depth)}) &nbsp;|&nbsp;
    <strong>Scan ID:</strong> <span class="mono">{html.escape(scan_id)}</span> &nbsp;|&nbsp;
    <strong>Generated:</strong> {html.escape(now)}
  </div>
  {"".join(banner_parts)}
  <div class="grid">{summary_cards}</div>
  {module_rows_html}
  <h2>Findings</h2>
  <table>
    <thead>
      <tr>
        <th style="width:40px">#</th>
        <th style="width:95px">Severity</th>
        <th>Finding, Compliance &amp; Evidence</th>
        <th style="width:34%">Remediation</th>
      </tr>
    </thead>
    <tbody>{table_body}</tbody>
  </table>
  {checklist_html}
</div>
</body>
</html>
"""


def render_sarif_report(
    *,
    target_url: str,
    findings: Iterable[Any],
    scan_status: str = "completed",
) -> Dict[str, Any]:
    """Render findings as SARIF v2.1.0 JSON."""
    results = []
    rules = {}
    for f in findings:
        cat = str(_get(f, "category", "finding"))
        sev = _get(f, "severity_raw", "info").lower()
        title = str(_get(f, "title", ""))
        loc = str(_get(f, "file_path", None) or _get(f, "url", None) or target_url)
        line = _get(f, "line_number", None) or 1

        if cat not in rules:
            rules[cat] = {
                "id": cat,
                "shortDescription": {"text": title[:120]},
                "properties": {"owasp": _get(f, "owasp_top10", None)},
            }
        results.append({
            "ruleId": cat,
            "level": _SARIF_LEVEL.get(sev, "note"),
            "message": {"text": f"{title} — {_get(f, 'remediation_summary', '')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": loc},
                    "region": {"startLine": int(line)},
                }
            }],
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CyberT",
                    "version": "1.0.0",
                    "rules": list(rules.values()),
                }
            },
            "invocations": [{
                "executionSuccessful": scan_status in ("completed", "partially_completed"),
                "properties": {"scan_status": scan_status},
            }],
            "results": results,
        }],
    }


def render_pdf_report(
    *,
    target_name: str,
    target_url: str,
    scan_id: str,
    mode: str,
    depth: str,
    findings: Iterable[Any],
    scan_status: str = "completed",
    module_results: Optional[Dict[str, Any]] = None,
    error_message: Optional[str] = None,
    verification_method: Optional[str] = None,
) -> bytes:
    """Render a PDF report (WeasyPrint when installed, else valid minimal PDF 1.4)."""
    items = list(findings)
    try:
        import weasyprint  # type: ignore

        html_doc = render_html_report(
            target_name=target_name,
            target_url=target_url,
            scan_id=scan_id,
            mode=mode,
            depth=depth,
            findings=items,
            scan_status=scan_status,
            module_results=module_results,
            error_message=error_message,
            verification_method=verification_method,
        )
        return weasyprint.HTML(string=html_doc).write_pdf()
    except Exception:
        lines = [
            "CyberT Security Assessment Report",
            "Every Website Has Secrets. We're Here for the Tea.",
            f"Target: {target_name} ({target_url})",
            f"Scan ID: {scan_id} | Mode: {mode} ({depth}) | Status: {scan_status.upper()}",
            f"Total Findings: {len(items)}",
            "-" * 72,
        ]
        if error_message:
            lines.append(f"Notice: {str(error_message)[:85]}")
        for idx, f in enumerate(items[:40], 1):
            sev = str(_get(f, "severity_raw", "info")).upper()
            title = str(_get(f, "title", ""))[:80]
            lines.append(f"{idx}. [{sev}] {title}")
        return _build_minimal_pdf(lines)


def _build_minimal_pdf(lines: List[str]) -> bytes:
    """Pure-Python valid PDF 1.4 generator for environments without WeasyPrint."""
    escaped = [
        line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        for line in lines
    ]
    text_cmds = ["BT", "/F1 10 Tf", "50 760 Td", "14 TL"]
    for line in escaped:
        text_cmds.append(f"({line}) Tj T*")
    text_cmds.append("ET")
    stream_data = "\n".join(text_cmds).encode("latin-1", errors="replace")

    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode() + stream_data + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(pdf))
        pdf.extend(obj)
    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode())
    pdf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
    )
    return bytes(pdf)


def save_report_bundle(
    *,
    output_dir: Path,
    target_name: str,
    target_url: str,
    scan_id: str,
    mode: str,
    depth: str,
    findings: List[Any],
    scan_status: str = "completed",
    module_results: Optional[Dict[str, Any]] = None,
    error_message: Optional[str] = None,
    verification_method: Optional[str] = None,
) -> Dict[str, str]:
    """Write report.html, report.pdf, report.sarif.json, and findings.json."""
    output_dir.mkdir(parents=True, exist_ok=True)
    html_content = render_html_report(
        target_name=target_name,
        target_url=target_url,
        scan_id=scan_id,
        mode=mode,
        depth=depth,
        findings=findings,
        scan_status=scan_status,
        module_results=module_results,
        error_message=error_message,
        verification_method=verification_method,
    )
    html_path = output_dir / "report.html"
    html_path.write_text(html_content, encoding="utf-8")

    pdf_path = output_dir / "report.pdf"
    pdf_path.write_bytes(render_pdf_report(
        target_name=target_name,
        target_url=target_url,
        scan_id=scan_id,
        mode=mode,
        depth=depth,
        findings=findings,
        scan_status=scan_status,
        module_results=module_results,
        error_message=error_message,
        verification_method=verification_method,
    ))

    sarif_path = output_dir / "report.sarif.json"
    sarif_path.write_text(
        json.dumps(
            render_sarif_report(target_url=target_url, findings=findings, scan_status=scan_status),
            indent=2,
        ),
        encoding="utf-8",
    )

    json_payload = [
        {
            "title": _get(f, "title", ""),
            "category": _get(f, "category", ""),
            "severity": _get(f, "severity_raw", "info"),
            "risk_score": _get(f, "risk_score", None),
            "cwe_ids": _get(f, "cwe_ids", []),
            "cve_ids": _get(f, "cve_ids", []),
            "owasp_top10": _get(f, "owasp_top10", None),
            "asvs_refs": _get(f, "asvs_refs", []),
            "nist_controls": _get(f, "nist_controls", []),
            "url": _get(f, "url", None),
            "param": _get(f, "param", None),
            "remediation": _get(f, "remediation_summary", None),
            "raw_output": _get(f, "raw_output", None),
        }
        for f in findings
    ]
    json_path = output_dir / "findings.json"
    json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")

    return {
        "html_path": str(html_path),
        "pdf_path": str(pdf_path),
        "sarif_path": str(sarif_path),
        "json_path": str(json_path),
    }


def _get(obj: Any, attr: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(attr, default)
    return getattr(obj, attr, default)
