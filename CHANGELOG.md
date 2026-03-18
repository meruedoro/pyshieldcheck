# Changelog

All notable changes to pyshieldcheck will be documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/).

## [0.1.0] - 2026-03-18

### Added
- AST parser for Python source files (stdlib only)
- Rule registry with decorator-based registration
- 4 security detection rules:
  - `PSC-001` — Hardcoded secrets (passwords, API keys, tokens)
  - `PSC-002` — Dangerous calls (`eval()`, `exec()`)
  - `PSC-003` — Bare `except:` clauses
  - `PSC-004` — `subprocess` with `shell=True`
- Analyzer engine that runs all rules against parsed AST
- SARIF 2.1.0 JSON reporter with validation
- CLI entry point: `python -m pyshieldcheck <path>`
- Text and JSON output modes
- 48 unit tests, all passing
- Zero external dependencies
