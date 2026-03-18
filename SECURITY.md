# Security Policy

## Reporting a vulnerability

If you discover a security issue in pyshieldcheck itself, please report it responsibly.

**Do not open a public issue.**

Instead, email the maintainer directly or use GitHub's private vulnerability reporting feature (Security tab > Report a vulnerability).

## What counts as a security issue

- A rule that produces dangerous output
- A way to execute arbitrary code through the scanner
- Path traversal or file access beyond the intended scan target

## What doesn't count

- False negatives (a rule missing a pattern) — open a normal issue
- False positives (a rule flagging safe code) — open a normal issue

## Response time

This is a solo project. Expect a response within 7 days. Critical issues will be patched and released as soon as possible.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |
