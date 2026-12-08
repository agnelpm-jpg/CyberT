#!/usr/bin/env python3
"""
CyberT Plug-and-Play CLI entrypoint wrapper.

Backward-compatible shortcut:
  python scan.py https://example.com --depth standard --name my-audit --authorized
  python scan.py                       (interactive launcher)
  python scan.py targets list          (any `cybert` subcommand)
"""
from __future__ import annotations

import sys

from app.cli import cli, scan_cmd


def main() -> None:
    argv = sys.argv[1:]
    known_subcommands = {
        "scan", "targets", "scans", "findings",
        "code-scan", "api-test", "schedules", "signers", "auth", "audit", "doctor",
    }
    if argv and argv[0] not in known_subcommands and not argv[0].startswith("-") or (argv and argv[0].startswith("http")):
        # Legacy invocation: `python scan.py <url> --depth ... --name ...`
        sys.argv = [sys.argv[0], "scan", *argv]
    cli()


if __name__ == "__main__":
    main()
