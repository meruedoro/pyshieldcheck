"""PSC-001: Detect hardcoded secrets in source code."""

import re

from . import Finding, rule

# Variable names that suggest secrets
_SECRET_NAMES = re.compile(
    r"(password|passwd|secret|api_key|apikey|access_key|token|private_key|auth_token)",
    re.IGNORECASE,
)

# Values that are obviously placeholders, not real secrets
_PLACEHOLDER = re.compile(
    r"^(xxx|changeme|TODO|FIXME|your[_-]?\w*|example|test|dummy|placeholder|none)$",
    re.IGNORECASE,
)


@rule("PSC-001")
def detect_hardcoded_secrets(root):
    """Flag assignments where a secret-named variable gets a string literal."""
    findings = []
    for node in root.walk():
        if node.kind == "assign":
            _check_assign(node, findings)
    return findings


def _check_assign(node, findings):
    names = [c for c in node.children if c.kind == "name"]
    constants = [c for c in node.children if c.kind == "constant"]

    for name_node in names:
        if not _SECRET_NAMES.search(name_node.name):
            continue
        for const_node in constants:
            raw = const_node.name  # repr() of the value
            # Only flag string constants
            if raw.startswith("'") or raw.startswith('"'):
                value = raw.strip("'\"")
                # Skip empty strings and known placeholders
                if value and not _PLACEHOLDER.match(value):
                    findings.append(Finding(
                        rule_id="PSC-001",
                        severity="error",
                        message=f"Hardcoded secret in variable '{name_node.name}': "
                                f"avoid embedding credentials in source code",
                        location=node.location,
                        confidence="high",
                    ))
