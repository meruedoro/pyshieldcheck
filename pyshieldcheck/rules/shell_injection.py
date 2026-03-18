"""PSC-004: Detect subprocess calls with shell=True."""

from . import Finding, rule

_SUBPROCESS_CALLS = {"call", "run", "Popen", "check_output", "check_call"}


@rule("PSC-004")
def detect_shell_injection(root):
    """Flag subprocess calls using shell=True which enable command injection."""
    findings = []
    for node in root.walk():
        if node.kind == "call":
            _check_subprocess(node, findings)
    return findings


def _check_subprocess(node, findings):
    for child in node.children:
        if child.kind == "attribute" and child.name in _SUBPROCESS_CALLS:
            # Verify it's subprocess.X()
            for grandchild in child.children:
                if grandchild.kind == "name" and grandchild.name == "subprocess":
                    if _has_shell_true(node):
                        findings.append(Finding(
                            rule_id="PSC-004",
                            severity="error",
                            message=f"subprocess.{child.name}() with shell=True "
                                    f"enables command injection",
                            location=node.location,
                            confidence="high",
                        ))


def _has_shell_true(call_node):
    """Check if call has keyword argument shell=True."""
    for child in call_node.walk():
        if child.kind == "keyword" and child.name == "shell":
            for c in child.children:
                if c.kind == "constant" and c.name == "True":
                    return True
    return False
