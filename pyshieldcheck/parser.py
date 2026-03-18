"""Lightweight Python AST parser producing a normalized tree."""

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List


@dataclass
class ASTNode:
    """Language-agnostic normalized AST node."""

    kind: str
    name: str
    location: Dict[str, Any]
    children: List["ASTNode"] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)

    def walk(self):
        """Yield all nodes depth-first (pre-order)."""
        yield self
        for child in self.children:
            yield from child.walk()

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "name": self.name,
            "location": self.location,
            "meta": self.meta,
            "children": [c.to_dict() for c in self.children],
        }


# Python AST type -> normalized kind string
_KIND_MAP = {
    ast.Module: "module",
    ast.FunctionDef: "function",
    ast.AsyncFunctionDef: "async_function",
    ast.ClassDef: "class",
    ast.If: "if",
    ast.For: "for",
    ast.While: "while",
    ast.Try: "try",
    ast.With: "with",
    ast.Return: "return",
    ast.Raise: "raise",
    ast.Assert: "assert",
    ast.Import: "import",
    ast.ImportFrom: "import_from",
    ast.Assign: "assign",
    ast.AugAssign: "aug_assign",
    ast.AnnAssign: "ann_assign",
    ast.Expr: "expr_stmt",
    ast.Call: "call",
    ast.Attribute: "attribute",
    ast.Name: "name",
    ast.Constant: "constant",
}


def _location(node: ast.AST, filename: str) -> Dict[str, Any]:
    return {
        "file": filename,
        "start_line": getattr(node, "lineno", 0),
        "end_line": getattr(node, "end_lineno", 0),
        "col_offset": getattr(node, "col_offset", 0),
    }


def _get_name(node: ast.AST) -> str:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Constant):
        return repr(node.value)
    if isinstance(node, ast.Import):
        return ", ".join(a.name for a in node.names)
    if isinstance(node, ast.ImportFrom):
        return node.module or ""
    if isinstance(node, ast.keyword):
        return node.arg or ""
    return ""


def _build_meta(node: ast.AST) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"python_type": type(node).__name__}
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        meta["arg_count"] = len(node.args.args)
        meta["decorator_count"] = len(node.decorator_list)
    if isinstance(node, ast.ClassDef):
        meta["base_count"] = len(node.bases)
    if isinstance(node, ast.ExceptHandler):
        meta["has_type"] = node.type is not None
    return meta


def _normalize(node: ast.AST, filename: str) -> ASTNode:
    kind = _KIND_MAP.get(type(node), type(node).__name__.lower())
    children = []
    for child in ast.iter_child_nodes(node):
        children.append(_normalize(child, filename))
    return ASTNode(
        kind=kind,
        name=_get_name(node),
        location=_location(node, filename),
        children=children,
        meta=_build_meta(node),
    )


def parse_source(source: str, filename: str = "<stdin>") -> ASTNode:
    """Parse Python source string into normalized AST."""
    tree = ast.parse(source, filename=filename)
    return _normalize(tree, filename)


def parse_file(path: str) -> ASTNode:
    """Parse a Python file into normalized AST."""
    p = Path(path)
    source = p.read_text(encoding="utf-8")
    return parse_source(source, filename=str(p))
