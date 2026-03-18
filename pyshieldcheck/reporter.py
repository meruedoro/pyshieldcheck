"""Generate SARIF 2.1.0 reports from findings."""

import json
from typing import Dict, List

from .rules import Finding

_SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/"
    "errata01/os/schemas/sarif-schema-2.1.0.json"
)
_TOOL_NAME = "pyshieldcheck"
_TOOL_VERSION = "0.1.0"


def to_sarif(findings: List[Finding]) -> Dict:
    """Convert findings to a SARIF 2.1.0 dict."""
    rule_ids = sorted({f.rule_id for f in findings})
    rules = [
        {"id": rid, "shortDescription": {"text": rid}}
        for rid in rule_ids
    ]

    results = []
    for f in findings:
        results.append({
            "ruleId": f.rule_id,
            "level": f.severity,
            "message": {"text": f.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.location.get("file", "")},
                    "region": {
                        "startLine": f.location.get("start_line", 1),
                        "endLine": f.location.get("end_line", 1),
                    },
                }
            }],
            "properties": {"confidence": f.confidence},
        })

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": _TOOL_NAME,
                    "version": _TOOL_VERSION,
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }


def to_json(sarif: Dict, indent: int = 2) -> str:
    """Serialize SARIF dict to deterministic JSON string."""
    return json.dumps(sarif, indent=indent, sort_keys=True)


def validate_sarif(sarif: Dict) -> List[str]:
    """Basic structural validation. Returns error strings (empty = valid)."""
    errors = []
    if sarif.get("version") != "2.1.0":
        errors.append("Missing or wrong SARIF version")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or len(runs) == 0:
        errors.append("Missing 'runs' array")
    else:
        run = runs[0]
        if "tool" not in run:
            errors.append("Missing 'tool' in run")
        if "results" not in run:
            errors.append("Missing 'results' in run")
    return errors
