# 03 — Scan Modules

## M1 Recon / Passive
- Headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CORS, cookie flags (Secure/HttpOnly/SameSite), server banner leaks
- TLS: protocol/cipher/cert expiry/chain (testssl.sh)
- Redirects: full chain, HTTP->HTTPS, open redirect param candidates, mixed content, cross-domain hops
- DNS/WHOIS: RDAP age, registrar, nameservers, SPF/DKIM/DMARC, passive DNS history, subdomain takeover candidates

## M2 Ports & Services
- nmap/naabu top ports then service/version on open ones
- Flag exposed DB/admin services: MySQL 3306, Postgres 5432, MongoDB 27017, Redis 6379, Elasticsearch 9200, MSSQL 1433, etc.
- Safe DB checks: unauthenticated access detection, default-credential *presence of auth* check, version -> CVE lookup. No data reads.
- Diff against previous scan (new open port = alert)

## M3 Crawl + DAST
- ZAP spider + AJAX spider (headless), authenticated via recorded login/context
- Active rules (active mode only): SQLi, XSS (reflected/stored/DOM), path traversal, SSRF indicators, CSRF, IDOR/authz checks, auth bypass checks (forced browsing, session fixation)
- Nuclei for known-CVE/misconfig templates
- Detection via differentials/markers only; record request/response as evidence

## M4 API & Business Logic
- Import OpenAPI/Postman/HAR -> endpoint inventory
- Request repeater (edit/replay), fuzzer (type/length/boundary/format mutations, nothing destructive)
- Rate-limit test: capped burst, detect 429/lockout presence
- Session tokens: collect N tokens, compute entropy/length/pattern/sequence stats; flag predictable
- AuthZ matrix: role A vs role B access to same objects (IDOR/BOLA)

## M5 Code & Dependencies (internal/source)
- Input: git URL / zip upload
- Semgrep (OWASP rule packs), Gitleaks (secrets, history too), OSV-Scanner/Trivy (lockfiles, containers)
- Frontend lib detection on live sites (retire.js-style fingerprinting) for outdated JS frameworks
- Enrich CVEs with CVSS, EPSS, CISA KEV

## M6 Sandbox & Network/DOM Inspection
- See architecture sandbox design
- Outputs: redirect chain, third-party script list + hashes, suspicious indicators (obfuscated JS, hidden iframes, auto-downloads, newly registered domains), HAR, PCAP

## M7 Contextual Risk Scoring
```
risk = base_severity(CVSS/rule)
     x confirmation (confirmed runtime > unconfirmed)
     x exploitability (EPSS, KEV, auth required?, network reachable?)
     x exposure (internet-facing, authenticated area, internal)
     x asset_criticality (user-set per target/endpoint)
```
Dedup by (category, location, param). Suppress/low-rank unreachable code paths and unconfirmed low-severity. Track false-positive marks per target.

## M8 Compliance & Remediation
- Mapping table: finding category -> CWE -> OWASP Top 10 (2021) -> OWASP ASVS -> NIST SP 800-53 / CSF
- Remediation library: per category, short explanation + fix snippets per stack (PHP, Node, Python, Java, nginx/Apache header config)
- Report: executive summary, risk-ranked findings, evidence, mapping, fix steps, retest checklist
