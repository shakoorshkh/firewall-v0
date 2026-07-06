# Firewall v0

A dependency-free prototype for scoring AI-generated patches before they touch a repo.

## Contract

```js
{
  score: number,
  verdict: "allow" | "warn" | "block",
  risk: "green" | "yellow" | "red",
  changedLines: number,
  touchedFiles: string[],
  violations: [
    {
      id: string,
      severity: "warn" | "block",
      message: string,
      evidence: unknown[]
    }
  ],
  requiredAction?: string
}
```

## Rules

- `oversized-diff`: blocks patches over 15 changed lines.
- `red-zone-file`: blocks dependency manifests, auth, payments, secrets, migrations, and CI/CD paths.
- `missing-root-cause`: warns on green changes, blocks on yellow/red changes.
- `missing-acceptance-test`: blocks yellow/red changes without a concrete test signal.
- `symptom-patch-smell`: warns or blocks catch-and-fallback style patches that appear to silence failures.

## Usage

```sh
node cli.js score fixtures/yellow-api-no-test.md
```

CI/pre-commit style check:

```sh
node cli.js check fixtures/yellow-api-no-test.md
```

Check the currently staged Git diff:

```sh
node cli.js check --staged
```

Check a committed Git diff range for CI:

```sh
node cli.js check --base <base-sha> --head <head-sha>
node cli.js check --range <base-sha>..<head-sha>
```

Install a managed pre-commit hook:

```sh
node cli.js install-hook
```

Adopt Firewall without replacing an existing pre-commit hook:

```sh
node cli.js install-hook --chain
```

Remove a managed Firewall hook:

```sh
node cli.js uninstall-hook
```

Automation-friendly check output:

```sh
node cli.js check fixtures/yellow-api-no-test.md --format json
```

Write audit log entries somewhere explicit:

```sh
node cli.js check --staged --audit-log .firewall/receipts.jsonl
```

Disable automatic audit logging for a check:

```sh
node cli.js check fixtures/yellow-api-with-test.md --no-audit
```

List recent audit receipts:

```sh
node cli.js audit list
```

Summarize audit receipts:

```sh
node cli.js audit summary --format json
```

Export an audit report:

```sh
node cli.js audit export --format markdown --output firewall-audit.md
node cli.js audit export --format json --output firewall-audit.json
```

Use a specific config:

```sh
node cli.js check fixtures/oversized-diff.md --config firewall.config.json
```

Read from stdin:

```sh
type fixtures\red-package.md | node cli.js score -
```

Write an audit receipt:

```sh
node cli.js score fixtures/yellow-api-with-test.md --receipt receipts/yellow-api-with-test.json
```

Write a receipt for the staged diff:

```sh
node cli.js check --staged --receipt receipts/staged.json
```

`install-hook --chain` moves an existing custom hook to `.git/hooks/pre-commit.firewall-chain`, then installs a managed wrapper that runs Firewall first and the previous hook second. It refuses to overwrite an existing chained hook backup.

`uninstall-hook` removes only Firewall-managed hooks. If a chained hook exists, it restores that hook back to `.git/hooks/pre-commit`.

## Audit Log

`check` appends one receipt per run to `.firewall/receipts.jsonl` by default. This includes hook runs because the generated pre-commit hook calls `check --staged`.

Use `--audit-log <file>` to choose a different JSONL path, or `--no-audit` to suppress logging for one run. `score` does not write the default audit log unless `--audit-log` or `--receipt` is provided.

`audit list` reads the latest receipts newest-first. It defaults to 20 entries; use `--limit <n>` to change that. `audit summary` counts verdicts, risks, violations, and touched files across the log.

`audit export` creates a shareable artifact with a summary and receipt table. Markdown is the default for review docs; JSON preserves the structured export shape. By default, export includes the full log; use `--limit <n>` to export only the latest receipts.

Receipt shape:

```js
{
  schemaVersion: "firewall.receipt.v1",
  receiptId: "fw_<input-hash-prefix>",
  createdAt: string,
  source: string,
  input: { sha256: string, bytes: number },
  engine: { name: string, version: string, rulesetVersion: string },
  config: { source: string, settings: FirewallConfig },
  result: FirewallVerdict
}
```

## Config

`firewall.config.json` is auto-loaded from the current working directory when present. Use `--config <file>` to pin a specific policy file.

```json
{
  "maxChangedLines": 15,
  "redZonePathPatterns": [
    "(^|/)(package|package-lock|pnpm-lock|yarn\\.lock|bun\\.lockb)\\.json$",
    "(^|/)(auth|payments?|secrets?|migrations?)(/|\\.|-|_|$)"
  ],
  "yellowZonePathPatterns": [
    "(^|/)(api|routes?|server|state|store|database|db)(/|\\.|-|_|$)"
  ]
}
```

## Verify

```sh
npm test
```

## GitHub Actions

Layer 4 is the CI gate in `.github/workflows/firewall.yml`. It runs on pull requests and pushes to `main` or `master`, checks the committed diff, blocks risky patches, and uploads `firewall-audit` artifacts containing:

- `.firewall/ci-receipts.jsonl`
- `.firewall/firewall-audit.md`

This catches changes that bypass local hooks.
