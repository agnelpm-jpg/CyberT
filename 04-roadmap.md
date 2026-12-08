# CyberT Roadmap

Some phases in the original implementation plan have since been delivered, so that phase plan is no longer an accurate feature checklist. See the [usage guide](docs/USAGE.md) and [architecture guide](docs/ARCHITECTURE.md) for current capabilities and limitations.

## Planned work

- Evaluate a dashboard and multi-user deployment model; the current product is CLI/API-first.
- Expand the automated Python-version and platform matrix as dependencies permit.
- Continue improving test coverage and review scanner behavior against intentionally vulnerable local targets such as OWASP Juice Shop, DVWA, WebGoat, and crAPI.
- Add built-in URL dorking and scoped URL discovery for explicitly authorized assets.
- Add bounded, non-destructive URL parameter checks for SQL injection indicators and input-handling edge cases, including query parsing, boolean behavior, null bytes, and type coercion.
- Add rate-limited directory and path enumeration, including checks for exposed backup/configuration files and path traversal behavior.
- Add access-control checks for insecure direct object references, including sequential identifier cases, using only authorized test accounts and objects.
- Add safe reflected cross-site scripting and open-redirect detection using inert markers and strict scope enforcement.
- Arrange an independent security review before making stronger production-security claims.

All active checks are planned to require explicit authorization, remain within declared scope, and use non-destructive, rate-limited validation. The roadmap is indicative, not a promise of delivery dates or support for every optional scanner integration.
