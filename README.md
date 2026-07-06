# Firewall v0 — AI Code Security Gate

Blocks risky AI-generated patches before they reach production.

## What It Does

Firewall scans every code change for violations and blocks dangerous patches:

| Zone | Files | Requirement |
|------|-------|-------------|
| **Red** | Dependencies, auth, payments, secrets, migrations, CI/CD | Approval plan + rollback command |
| **Yellow** | API routes, state, integrations, databases | Acceptance test or test command |
| **Green** | UI, text, isolated logic | Root cause stated |

## Security Scans

Content-based detection regardless of file path:

- `eval()`, `Function()`, `setTimeout(string)` — arbitrary code execution
- `innerHTML`, `document.write` — XSS injection
- `exec()`, `execSync()`, `spawn()` — command injection
- SQL string concatenation — SQL injection
- `try/catch` + `return null` + `console.error` — symptom patching

## Diff Limits

- Maximum 15 changed lines per commit
- Oversized diffs must be split or request a `[REFACTOR EXCEPTION]`

## Installation

```bash
node cli.js install-hook