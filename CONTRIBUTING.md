# Contributing to pyshieldcheck

Thanks for your interest in contributing. This project is small and focused — contributions that keep it that way are welcome.

## What we accept

- **New detection rules** — if you've found a common Python security anti-pattern not yet covered
- **False positive fixes** — if a rule flags safe code, that's a bug
- **Test cases** — especially edge cases for existing rules
- **Documentation improvements** — clearer explanations, better examples

## What we don't accept

- Runtime dependencies (this project is stdlib-only)
- Style/formatting rules (this is a security scanner, not a linter)
- Changes that break existing tests

## How to contribute

1. Fork the repo
2. Create a branch: `git checkout -b my-fix`
3. Make your change
4. Run tests: `python -m unittest discover -s tests -v`
5. All 48+ tests must pass
6. Open a PR with a clear description of what and why

## Adding a new rule

1. Create `pyshieldcheck/rules/your_rule.py`
2. Use the `@register("PSC-XXX")` decorator (next available ID)
3. Add tests in `tests/test_rules.py`
4. Update `README.md` rule table

## Code style

- Python 3.9+ compatible
- Type hints on all function signatures
- No external dependencies — stdlib only
