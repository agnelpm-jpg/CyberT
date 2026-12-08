# 01 — Overview & Scope

## Goal
A security assessment platform used by you on client websites. Produces prioritized, evidence-backed findings mapped to OWASP/NIST with fix guidance.

## Principle: orchestrate, don't reinvent
Wrap proven engines behind one normalized finding model. Build your value in: orchestration, dedup, scoring, reporting.

| Capability | Engine (wrap) | Custom work |
|---|---|---|
| Headers / TLS / redirects | own code (httpx) + testssl.sh | rules, scoring |
| Ports / services | nmap or naabu | scheduling, diffing |
| Crawl + DAST (SQLi, XSS, authz) | OWASP ZAP (headless, API) + Nuclei templates | auth session handling, dedupe |
| DB exposure | nmap scripts, Nuclei, banner checks | safe-check logic |
| SAST | Semgrep | rule packs |
| Secrets | Gitleaks / TruffleHog | allowlists |
| SCA / CVE | OSV-Scanner / Trivy + EPSS + CISA KEV | prioritization |
| API / fuzz / rate limit / token entropy | own repeater + fuzzer (httpx) | entropy stats, logic tests |
| URL detonation | Playwright in ephemeral container | isolation, capture |
| WHOIS / history | RDAP + passive DNS API (SecurityTrails / VirusTotal) | age/risk heuristics |

## Non-negotiable guardrails (build in from day 1)
1. **Authorization gate**: no active scan without a Target record + proof of ownership (DNS TXT / file token) or uploaded signed authorization.
2. **Scope allowlist**: scanner refuses any host/IP/port outside declared scope; re-checked on every redirect and crawl link.
3. **Modes**: `passive` (headers, TLS, DNS, WHOIS, crawl read-only) vs `active` (fuzzing, injection probes). Active requires explicit per-scan confirmation.
4. **Non-destructive checks**: detection-only probes (error/time/boolean differentials, benign markers). No data extraction, no writes, no DoS-level load. Rate limit per target.
5. **Audit log**: who scanned what, when, with which mode.
6. **Evidence handling**: client data/secrets found are redacted in storage and reports.

## Out of scope (v1)
Exploitation frameworks, credential brute force at scale, anything that modifies client data.

## Users & output
Single operator (you) first; multi-tenant later. Output: web dashboard + PDF/HTML client report + JSON/SARIF export.
