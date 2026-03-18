"""Scan engine: runs registered rules against a parsed AST."""

from typing import List, Optional

from .parser import ASTNode
from .rules import Finding, get_rules

# Force rule modules to self-register on import
from .rules import hardcoded_secrets   # noqa: F401
from .rules import dangerous_calls     # noqa: F401
from .rules import bare_except         # noqa: F401
from .rules import shell_injection     # noqa: F401


def scan(root: ASTNode, rule_ids: Optional[List[str]] = None) -> List[Finding]:
    """Run all (or selected) rules against a normalized AST tree."""
    rules = get_rules()
    if rule_ids is not None:
        rules = {rid: fn for rid, fn in rules.items() if rid in rule_ids}

    findings: List[Finding] = []
    for rule_id, rule_fn in sorted(rules.items()):
        findings.extend(rule_fn(root))

    # Stable sort: file, line, rule_id
    findings.sort(key=lambda f: (
        f.location.get("file", ""),
        f.location.get("start_line", 0),
        f.rule_id,
    ))
    return findings
