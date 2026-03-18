"""CLI entry point: python -m pyshieldcheck <path> [--json] [--rules PSC-001,PSC-002]"""

import sys
import argparse
from pathlib import Path

from .parser import parse_file
from .analyzer import scan
from .reporter import to_sarif, to_json


def main():
    parser = argparse.ArgumentParser(
        prog="pyshieldcheck",
        description="Lightweight Python security scanner",
    )
    parser.add_argument("paths", nargs="+", help="Files or directories to scan")
    parser.add_argument("--json", action="store_true", help="Output SARIF JSON")
    parser.add_argument("--rules", help="Comma-separated rule IDs to run")
    args = parser.parse_args()

    rule_ids = None
    if args.rules:
        rule_ids = [r.strip() for r in args.rules.split(",")]

    # Collect all .py files
    files = []
    for p in args.paths:
        path = Path(p)
        if path.is_file() and path.suffix == ".py":
            files.append(path)
        elif path.is_dir():
            files.extend(sorted(path.rglob("*.py")))

    if not files:
        print("No Python files found.", file=sys.stderr)
        sys.exit(2)

    all_findings = []
    for f in sorted(set(files)):
        try:
            root = parse_file(str(f))
            findings = scan(root, rule_ids=rule_ids)
            all_findings.extend(findings)
        except SyntaxError as e:
            print(f"Syntax error in {f}: {e}", file=sys.stderr)
        except Exception as e:
            print(f"Error scanning {f}: {e}", file=sys.stderr)

    if args.json:
        sarif = to_sarif(all_findings)
        print(to_json(sarif))
    else:
        if not all_findings:
            print(f"OK: {len(files)} file(s) scanned, no findings")
        else:
            for finding in all_findings:
                loc = finding.location
                print(
                    f"{loc.get('file', '?')}:{loc.get('start_line', '?')} "
                    f"[{finding.rule_id}] {finding.severity}: {finding.message}"
                )
            print(f"\n{len(all_findings)} finding(s) in {len(files)} file(s)")

    sys.exit(1 if all_findings else 0)


if __name__ == "__main__":
    main()
