"""Rule registry for pyshieldcheck."""

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

_RULES: Dict[str, Callable] = {}


@dataclass
class Finding:
    """A single security finding."""

    rule_id: str
    severity: str       # "error" | "warning" | "note"
    message: str
    location: Dict[str, Any]
    confidence: str = "high"  # "high" | "medium" | "low"

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "location": self.location,
            "confidence": self.confidence,
        }


def rule(rule_id: str):
    """Decorator to register a detection rule."""
    def decorator(fn: Callable) -> Callable:
        _RULES[rule_id] = fn
        return fn
    return decorator


def get_rules() -> Dict[str, Callable]:
    """Return all registered rules."""
    return dict(_RULES)


def list_rule_ids() -> List[str]:
    """Return sorted list of registered rule IDs."""
    return sorted(_RULES.keys())
