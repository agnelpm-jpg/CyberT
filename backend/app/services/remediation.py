"""
M8 Multi-Stack Remediation Library (Phase 8).

Provides actionable remediation guidance and code/config snippets across stacks
(nginx, Python, Node.js, Java, PHP) keyed by finding category.
"""
from __future__ import annotations

from typing import Dict, List

REMEDIATION_LIBRARY: Dict[str, Dict[str, object]] = {
    "missing-header": {
        "summary": "Configure strict HTTP security headers at the reverse proxy or web framework.",
        "snippets": {
            "nginx": "add_header Content-Security-Policy \"default-src 'self'\" always;\nadd_header X-Frame-Options \"DENY\" always;\nadd_header X-Content-Type-Options \"nosniff\" always;\nadd_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
            "node": "import helmet from 'helmet';\napp.use(helmet());",
            "python": "@app.middleware('http')\nasync def sec_headers(req, call_next):\n    resp = await call_next(req)\n    resp.headers['X-Content-Type-Options'] = 'nosniff'\n    return resp",
        },
        "references": ["https://owasp.org/www-project-secure-headers/"],
    },
    "xss": {
        "summary": "Contextually encode all untrusted output and enforce a strict Content-Security-Policy.",
        "snippets": {
            "python": "from markupsafe import escape\nsafe_html = escape(user_input)",
            "node": "// React/JSX escapes by default; avoid dangerouslySetInnerHTML without DOMPurify.sanitize()",
            "php": "echo htmlspecialchars($userInput, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');",
        },
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"],
    },
    "sqli": {
        "summary": "Use parameterized queries / prepared statements for all database operations.",
        "snippets": {
            "python": "cursor.execute('SELECT * FROM items WHERE id = %s', (item_id,))",
            "node": "await pool.query('SELECT * FROM items WHERE id = $1', [itemId]);",
            "php": "$stmt = $pdo->prepare('SELECT * FROM items WHERE id = ?');\n$stmt->execute([$id]);",
            "java": "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM items WHERE id = ?\");\nps.setInt(1, id);",
        },
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
    },
    "idor-bola": {
        "summary": "Verify object ownership and role permissions server-side on every object lookup.",
        "snippets": {
            "python": "order = await db.get(Order, order_id)\nif order.owner_id != current_user.id:\n    raise HTTPException(status_code=403)",
            "node": "if (order.ownerId !== req.user.id) return res.status(403).end();",
        },
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"],
    },
    "secret": {
        "summary": "Revoke and rotate the exposed secret immediately, purge from git history, and load via env/secret manager.",
        "snippets": {
            "python": "import os\nAPI_KEY = os.environ['API_KEY']",
        },
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"],
    },
}


def get_remediation(category: str) -> Dict[str, object]:
    """Return remediation entry for a category, or empty dict if not in library."""
    return REMEDIATION_LIBRARY.get((category or "").lower(), {})
