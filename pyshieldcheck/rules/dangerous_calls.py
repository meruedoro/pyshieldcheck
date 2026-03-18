"""PSC-002: Detect dangerous function calls (eval, exec)."""

from . import Finding, rule

_DANGEROUS = {"eval", "exec"}


@rule("PSC-002")
def detect_dangerous_calls(root):
    """Flag calls to eval() and exec() which allow arbitrary code execution."""
    findings = []
    for node in root.walk():
        if node.kind == "call":
            for child in node.children:
                if child.kind == "name" and child.name in _DANGEROUS:
                    findings.append(Finding(
                        rule_id="PSC-002",
                        severity="error",
                        message=f"Call to {child.name}() allows arbitrary code execution",
                        location=node.location,
                        confidence="high",
                    ))
    return findings
