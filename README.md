# pyshieldcheck

Lightweight Python security scanner. Catches common vulnerabilities before they ship.

## What it does

Scans Python source files and reports security anti-patterns:

| Rule | What it catches | Severity |
|------|----------------|----------|
| `PSC-001` | Hardcoded secrets (passwords, API keys, tokens in source) | error |
| `PSC-002` | Dangerous calls (`eval()`, `exec()`) that allow code injection | error |
| `PSC-003` | Bare `except:` clauses that silently swallow security exceptions | warning |
| `PSC-004` | `subprocess` calls with `shell=True` enabling command injection | error |

## Install

```bash
pip install .
```

Or run directly from source:

```bash
python -m pyshieldcheck <file_or_directory>
```

## Usage

Scan a file:
```bash
pyshieldcheck app.py
```

Scan a directory:
```bash
pyshieldcheck src/
```

Output SARIF JSON (for CI integration):
```bash
pyshieldcheck src/ --json
```

Run specific rules only:
```bash
pyshieldcheck src/ --rules PSC-001,PSC-004
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | No findings — code is clean |
| `1` | Findings detected |
| `2` | Error (no files found, etc.) |

## Requirements

- Python 3.9+
- **Zero dependencies** — stdlib only

## How this project is built

This project is developed using an **AI-human collaboration workflow**. A human developer drives all decisions — architecture, scope, what to build, what to ship — while AI assists with implementation, analysis, and code generation.

This way of working is still evolving. Some things to know:

- **Human owns:** purpose, design decisions, review, and final approval of every commit
- **AI assists with:** code generation, test writing, static analysis, documentation drafting
- **Every change is human-reviewed** before it enters the repo
- **AI does not push code, merge PRs, or make ship decisions**

This is mentioned for transparency. The code quality and security standards are the same regardless of how it was written — all code passes the same tests and reviews.

## License

MIT
