# Firewall v0 Demo Runbook

Goal: show that Firewall catches a bad AI patch before commit and leaves an audit trail.

This demo uses a disposable Git repo in your temp folder. It will not touch your real projects.

## 1. Open PowerShell

Copy and paste this whole block:

```powershell
$FIREWALL = "C:\Users\Shakoor\Documents\Codex\2026-07-04\wh\outputs\firewall-v0\cli.js"
$DEMO = Join-Path $env:TEMP "firewall-demo"
Remove-Item -Recurse -Force $DEMO -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $DEMO | Out-Null
Set-Location $DEMO
git init | Out-Null
git config user.email "demo@example.com"
git config user.name "Firewall Demo"
git config core.autocrlf false
node $FIREWALL install-hook
```

Expected result:

```text
Firewall pre-commit hook installed: ...
```

## 2. Show A Safe-ish Patch

Copy and paste:

```powershell
New-Item -ItemType Directory -Force -Path src\components | Out-Null
Set-Content -Path src\components\Button.jsx -Value 'export const Button = () => <button>Begin</button>;'
git add src\components\Button.jsx
node $FIREWALL check --staged
```

Expected result:

```text
Firewall: WARN
```

Meaning: Firewall notices there is code with no stated root cause, but because this is a low-risk UI file, it warns instead of blocking.

Now commit it:

```powershell
git commit -m "Add demo button"
```

Expected result: commit succeeds.

## 3. Show A Bad AI Patch Being Blocked

Copy and paste:

```powershell
Set-Content -Path package.json -Value '{ "scripts": { "start": "node server.js" }, "dependencies": { "left-pad": "1.3.0" } }'
git add package.json
git commit -m "AI dependency patch"
```

Expected result:

```text
Firewall: BLOCK
...
red-zone-file
...
```

Meaning: Firewall stopped a risky dependency-manifest change before commit.

## 4. Show The Audit Trail

Copy and paste:

```powershell
node $FIREWALL audit summary
```

Expected result includes:

```text
Total receipts:
Verdicts:
- block: 1
Risks:
- red: 1
Violations:
- red-zone-file: 1
```

## 5. Export The Evidence

Copy and paste:

```powershell
node $FIREWALL audit export --output firewall-audit.md
Get-Content -TotalCount 20 firewall-audit.md
```

Expected result:

```text
# Firewall Audit Export
...
## Summary
...
## Receipts
```

The file `firewall-audit.md` is the shareable artifact.

## The Demo Sentence

Say this:

> Firewall caught a risky AI-generated dependency patch before commit, blocked it, and produced an audit trail showing the file, risk level, violation, timestamp, and verdict.

Stop the demo there. Do not explain every rule. The point is trust, not configuration.
