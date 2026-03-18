"""PSC-003: Detect bare except clauses."""

from . import Finding, rule


@rule("PSC-003")
def detect_bare_except(root):
    """Flag except: clauses with no exception type specified."""
    findings = []
    for node in root.walk():
        if node.meta.get("python_type") == "ExceptHandler":
            if not node.meta.get("has_type", True):
                findings.append(Finding(
                    rule_id="PSC-003",
                    severity="warning",
                    message="Bare 'except:' catches all exceptions including "
                            "SystemExit and KeyboardInterrupt",
                    location=node.location,
                    confidence="high",
                ))
    return findings
