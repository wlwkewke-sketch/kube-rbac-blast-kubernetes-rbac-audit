"""Output rendering: plain-text tables and JSON, standard library only."""

from __future__ import annotations

import hashlib
import json
import sys
from collections.abc import Sequence
from typing import TextIO

__all__ = [
    "format_json",
    "format_sarif",
    "format_table",
    "print_json",
    "print_table",
]

_SARIF_LEVELS = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
                 "LOW": "note", "INFO": "note"}


def _cell(value: object) -> str:
    if value is None:
        return ""
    return "".join(ch if " " <= ch != "\x7f" else " " for ch in str(value))


def format_table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    """Render headers + rows as an aligned plain-text table (no borders)."""
    header_cells = [_cell(header) for header in headers]
    body = [[_cell(value) for value in row] for row in rows]
    widths = [len(header) for header in header_cells]
    for row in body:
        for index, value in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(value))

    def render(cells: Sequence[str]) -> str:
        padded = [
            cells[index].ljust(widths[index]) if index < len(widths) else cells[index]
            for index in range(max(len(widths), len(cells)))
        ]
        return "  ".join(padded).rstrip()

    lines = [render(header_cells), "  ".join("-" * width for width in widths)]
    lines.extend(render(row) for row in body)
    return "\n".join(lines)


def format_json(payload: object) -> str:
    """Render a payload as indented JSON text."""
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def format_sarif(findings: Sequence, version: str) -> str:
    """Render findings as a SARIF 2.1.0 log (one run, rules deduplicated)."""
    rules_by_code: dict[str, dict] = {}
    results = []
    for finding in findings:
        code = str(finding.code)
        if code not in rules_by_code:
            help_text = finding.remediation or finding.message
            rules_by_code[code] = {
                "id": code,
                "name": code,
                "shortDescription": {"text": code},
                "fullDescription": {"text": str(finding.message)},
                "help": {"text": str(help_text)},
            }
        fingerprint = hashlib.sha256(
            f"{code}\x00{finding.subject}\x00{finding.message}".encode()
        ).hexdigest()[:16]
        evidence = [str(item) for item in finding.evidence]
        location: dict = {
            "physicalLocation": {
                "artifactLocation": {"uri": str(finding.subject) or "rbac-export"},
            }
        }
        if evidence:
            location["physicalLocation"]["region"] = {
                "snippet": {"text": "\n".join(evidence)}
            }
        results.append(
            {
                "ruleId": code,
                "level": _SARIF_LEVELS.get(str(finding.severity).upper(), "note"),
                "message": {"text": f"{finding.subject}: {finding.message}"},
                "locations": [location],
                "partialFingerprints": {"kubeRbacBlast/v1": fingerprint},
                "properties": {
                    "severity": str(finding.severity),
                    "subject": str(finding.subject),
                    "evidence": evidence,
                    "fix": str(finding.remediation),
                },
            }
        )
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "kube-rbac-blast",
                        "version": version,
                        "rules": [rules_by_code[c] for c in sorted(rules_by_code)],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def print_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[object]],
    file: TextIO | None = None,
) -> None:
    print(format_table(headers, rows), file=file or sys.stdout)


def print_json(payload: object, file: TextIO | None = None) -> None:
    print(format_json(payload), file=file or sys.stdout)
