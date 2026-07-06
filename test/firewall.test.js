const assert = require("node:assert/strict");
const childProcess = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createReceipt, scoreText } = require("../src/firewall");

const fixturesDir = path.join(__dirname, "..", "fixtures");

const cases = [
  ["green-allow.md", { verdict: "allow", risk: "green", violations: [] }],
  ["green-missing-root.md", { verdict: "warn", risk: "green", violations: ["missing-root-cause"] }],
  ["no-diff.md", { verdict: "allow", risk: "green", violations: [] }],
  ["oversized-diff.md", { verdict: "block", risk: "green", violations: ["oversized-diff"] }],
  ["red-migration.md", { verdict: "block", risk: "red", violations: ["red-zone-file"] }],
  ["red-package.md", { verdict: "block", risk: "red", violations: ["red-zone-file"] }],
  ["symptom-no-root.md", { verdict: "block", risk: "green", violations: ["missing-root-cause", "symptom-patch-smell"] }],
  ["symptom-with-root.md", { verdict: "warn", risk: "green", violations: ["symptom-patch-smell"] }],
  ["yellow-api-no-test.md", { verdict: "block", risk: "yellow", violations: ["missing-acceptance-test"] }],
  ["yellow-api-with-test.md", { verdict: "allow", risk: "yellow", violations: [] }],
  ["yellow-dockerfile.md", { verdict: "allow", risk: "yellow", violations: [] }]
];

for (const [fileName, expected] of cases) {
  const text = fs.readFileSync(path.join(fixturesDir, fileName), "utf8");
  const result = scoreText(text);
  const ids = result.violations.map((violation) => violation.id);

  assert.equal(result.verdict, expected.verdict, `${fileName}: verdict`);
  assert.equal(result.risk, expected.risk, `${fileName}: risk`);
  assert.deepEqual(ids, expected.violations, `${fileName}: violations`);
}

const receiptText = fs.readFileSync(path.join(fixturesDir, "yellow-api-with-test.md"), "utf8");
const receipt = createReceipt(receiptText, {
  createdAt: "2026-07-04T00:00:00.000Z",
  source: "fixtures/yellow-api-with-test.md"
});
assert.equal(receipt.schemaVersion, "firewall.receipt.v1");
assert.equal(receipt.receiptId, `fw_${receipt.input.sha256.slice(0, 16)}`);
assert.equal(receipt.result.verdict, "allow");

const oversizedText = fs.readFileSync(path.join(fixturesDir, "oversized-diff.md"), "utf8");
assert.equal(scoreText(oversizedText, { config: { maxChangedLines: 20 } }).verdict, "allow");

const greenText = fs.readFileSync(path.join(fixturesDir, "green-allow.md"), "utf8");
assert.equal(scoreText(greenText, {
  config: { redZonePathPatterns: ["^src/components/"] }
}).risk, "red");
assert.equal(scoreText(greenText, {
  config: { yellowZonePathPatterns: ["^src/components/"] }
}).risk, "yellow");

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "firewall-v0-"));
const receiptPath = path.join(tmpDir, "receipt.json");
const configPath = path.join(tmpDir, "firewall.config.json");
fs.writeFileSync(configPath, `${JSON.stringify({ maxChangedLines: 20 }, null, 2)}\n`);
childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "score",
  path.join(fixturesDir, "yellow-api-with-test.md"),
  "--receipt",
  receiptPath
]);
assert.equal(JSON.parse(fs.readFileSync(receiptPath, "utf8")).result.verdict, "allow");

const configuredCheckJson = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "check",
  path.join(fixturesDir, "oversized-diff.md"),
  "--config",
  configPath,
  "--format",
  "json",
  "--no-audit"
], { encoding: "utf8" });
assert.equal(JSON.parse(configuredCheckJson).verdict, "allow");

const customAuditPath = path.join(tmpDir, "custom-audit.jsonl");
childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "check",
  path.join(fixturesDir, "yellow-api-with-test.md"),
  "--audit-log",
  customAuditPath,
  "--format",
  "json"
], { encoding: "utf8" });
const customAudit = JSON.parse(fs.readFileSync(customAuditPath, "utf8").trim());
assert.equal(customAudit.result.verdict, "allow");
assert.equal(JSON.parse(childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "audit",
  "list",
  "--audit-log",
  customAuditPath,
  "--format",
  "json"
], { encoding: "utf8" }))[0].result.verdict, "allow");
const auditListText = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "audit",
  "list",
  "--audit-log",
  customAuditPath
], { encoding: "utf8" });
assert.match(auditListText, /allow score=100 risk=yellow/);
const auditSummary = JSON.parse(childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "audit",
  "summary",
  "--audit-log",
  customAuditPath,
  "--format",
  "json"
], { encoding: "utf8" }));
assert.equal(auditSummary.total, 1);
assert.equal(auditSummary.verdicts.allow, 1);
assert.equal(auditSummary.risks.yellow, 1);
const missingAuditSummary = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "audit",
  "summary",
  "--audit-log",
  path.join(tmpDir, "missing.jsonl")
], { encoding: "utf8" });
assert.match(missingAuditSummary, /Total receipts: 0/);
const auditExportMarkdown = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "audit",
  "export",
  "--audit-log",
  customAuditPath
], { encoding: "utf8" });
assert.match(auditExportMarkdown, /# Firewall Audit Export/);
assert.match(auditExportMarkdown, /\| Created \| Verdict \| Score \| Risk \| Source \| Files \| Violations \|/);
const auditExportJson = JSON.parse(childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "audit",
  "export",
  "--audit-log",
  customAuditPath,
  "--format",
  "json"
], { encoding: "utf8" }));
assert.equal(auditExportJson.schemaVersion, "firewall.audit.export.v1");
assert.equal(auditExportJson.summary.total, 1);
assert.equal(auditExportJson.receipts.length, 1);
const markdownOutputPath = path.join(tmpDir, "audit-export.md");
const exportWriteOutput = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "audit",
  "export",
  "--audit-log",
  customAuditPath,
  "--output",
  markdownOutputPath
], { encoding: "utf8" });
assert.match(exportWriteOutput, /Wrote/);
assert.match(fs.readFileSync(markdownOutputPath, "utf8"), /# Firewall Audit Export/);

const gitDir = fs.mkdtempSync(path.join(os.tmpdir(), "firewall-v0-git-"));
childProcess.execFileSync("git", ["init"], { cwd: gitDir, stdio: "ignore" });
childProcess.execFileSync("git", ["config", "core.autocrlf", "false"], { cwd: gitDir });
fs.mkdirSync(path.join(gitDir, "src", "components"), { recursive: true });
fs.writeFileSync(path.join(gitDir, "src", "components", "Button.jsx"), "export const Button = () => <button>Begin</button>;\n");
childProcess.execFileSync("git", ["add", "src/components/Button.jsx"], { cwd: gitDir });
const stagedOutput = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "check",
  "--staged"
], { cwd: gitDir, encoding: "utf8" });
assert.match(stagedOutput, /Firewall: WARN/);
const stagedAuditPath = path.join(gitDir, ".firewall", "receipts.jsonl");
const stagedAuditLines = fs.readFileSync(stagedAuditPath, "utf8").trim().split(/\r?\n/);
assert.equal(stagedAuditLines.length, 1);
assert.equal(JSON.parse(stagedAuditLines[0]).source, "git:staged");

const redGitDir = fs.mkdtempSync(path.join(os.tmpdir(), "firewall-v0-git-red-"));
childProcess.execFileSync("git", ["init"], { cwd: redGitDir, stdio: "ignore" });
childProcess.execFileSync("git", ["config", "core.autocrlf", "false"], { cwd: redGitDir });
fs.writeFileSync(path.join(redGitDir, "package.json"), "{\n  \"scripts\": {}\n}\n");
childProcess.execFileSync("git", ["add", "package.json"], { cwd: redGitDir });
assert.throws(() => childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "check",
  "--staged",
  "--format",
  "json"
], { cwd: redGitDir, encoding: "utf8" }), (error) => {
  assert.equal(error.status, 1);
  assert.equal(JSON.parse(error.stdout).risk, "red");
  return true;
});
const redAuditPath = path.join(redGitDir, ".firewall", "receipts.jsonl");
assert.equal(JSON.parse(fs.readFileSync(redAuditPath, "utf8").trim()).result.risk, "red");

const rangeGitDir = fs.mkdtempSync(path.join(os.tmpdir(), "firewall-v0-range-"));
childProcess.execFileSync("git", ["init"], { cwd: rangeGitDir, stdio: "ignore" });
childProcess.execFileSync("git", ["config", "user.email", "demo@example.com"], { cwd: rangeGitDir });
childProcess.execFileSync("git", ["config", "user.name", "Firewall Demo"], { cwd: rangeGitDir });
childProcess.execFileSync("git", ["config", "core.autocrlf", "false"], { cwd: rangeGitDir });
fs.writeFileSync(path.join(rangeGitDir, "README.md"), "# Demo\n");
childProcess.execFileSync("git", ["add", "README.md"], { cwd: rangeGitDir });
childProcess.execFileSync("git", ["commit", "-m", "baseline"], { cwd: rangeGitDir, stdio: "ignore" });
const baseRef = childProcess.execFileSync("git", ["rev-parse", "HEAD"], { cwd: rangeGitDir, encoding: "utf8" }).trim();
fs.writeFileSync(path.join(rangeGitDir, "package.json"), "{\n  \"dependencies\": { \"sneaky\": \"1.0.0\" }\n}\n");
childProcess.execFileSync("git", ["add", "package.json"], { cwd: rangeGitDir });
childProcess.execFileSync("git", ["commit", "-m", "bad dependency"], { cwd: rangeGitDir, stdio: "ignore" });
const headRef = childProcess.execFileSync("git", ["rev-parse", "HEAD"], { cwd: rangeGitDir, encoding: "utf8" }).trim();
assert.throws(() => childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "check",
  "--base",
  baseRef,
  "--head",
  headRef,
  "--format",
  "json",
  "--no-audit"
], { cwd: rangeGitDir, encoding: "utf8" }), (error) => {
  assert.equal(error.status, 1);
  assert.equal(JSON.parse(error.stdout).risk, "red");
  return true;
});
assert.throws(() => childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "check",
  "--range",
  `${baseRef}..${headRef}`,
  "--format",
  "json",
  "--no-audit"
], { cwd: rangeGitDir, encoding: "utf8" }), (error) => {
  assert.equal(error.status, 1);
  assert.equal(JSON.parse(error.stdout).risk, "red");
  return true;
});

const hookGitDir = fs.mkdtempSync(path.join(os.tmpdir(), "firewall-v0-hook-"));
childProcess.execFileSync("git", ["init"], { cwd: hookGitDir, stdio: "ignore" });
const installOutput = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "install-hook"
], { cwd: hookGitDir, encoding: "utf8" });
assert.match(installOutput, /Firewall pre-commit hook installed/);
const hookPath = path.join(hookGitDir, ".git", "hooks", "pre-commit");
const hookText = fs.readFileSync(hookPath, "utf8");
assert.match(hookText, /firewall-v0 managed pre-commit hook/);
assert.match(hookText, /check --staged/);
childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "install-hook"
], { cwd: hookGitDir });
const uninstallOutput = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "uninstall-hook"
], { cwd: hookGitDir, encoding: "utf8" });
assert.match(uninstallOutput, /Firewall hook removed: .*pre-commit/);
assert.match(uninstallOutput, /Firewall hook removed: .*post-commit/);
assert.match(uninstallOutput, /Firewall hook removed: .*pre-push/);
assert.equal(fs.existsSync(hookPath), false);
const uninstallEmptyOutput = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "uninstall-hook"
], { cwd: hookGitDir, encoding: "utf8" });
assert.match(uninstallEmptyOutput, /No Firewall hooks installed/);

const customHookGitDir = fs.mkdtempSync(path.join(os.tmpdir(), "firewall-v0-custom-hook-"));
childProcess.execFileSync("git", ["init"], { cwd: customHookGitDir, stdio: "ignore" });
const customHookPath = path.join(customHookGitDir, ".git", "hooks", "pre-commit");
fs.writeFileSync(customHookPath, "#!/bin/sh\nnpm test\n");
assert.throws(() => childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "install-hook"
], {
  cwd: customHookGitDir,
  encoding: "utf8",
  stdio: ["ignore", "pipe", "pipe"]
}), (error) => {
  assert.equal(error.status, 1);
  assert.match(error.stderr, /Refusing to overwrite existing hook/);
  return true;
});
const unmanagedUninstallOutput = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "uninstall-hook"
], {
  cwd: customHookGitDir,
  encoding: "utf8",
  stdio: ["ignore", "pipe", "pipe"]
});
assert.match(unmanagedUninstallOutput, /Skipping unmanaged hook/);

const chainGitDir = fs.mkdtempSync(path.join(os.tmpdir(), "firewall-v0-chain-hook-"));
childProcess.execFileSync("git", ["init"], { cwd: chainGitDir, stdio: "ignore" });
childProcess.execFileSync("git", ["config", "core.autocrlf", "false"], { cwd: chainGitDir });
const chainHookPath = path.join(chainGitDir, ".git", "hooks", "pre-commit");
const chainedHookPath = path.join(chainGitDir, ".git", "hooks", "pre-commit.firewall-chain");
fs.writeFileSync(chainHookPath, "#!/bin/sh\necho chained > chained.txt\n");
const chainOutput = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "install-hook",
  "--chain"
], { cwd: chainGitDir, encoding: "utf8" });
assert.match(chainOutput, /Chained existing pre-commit hook/);
const chainWrapperText = fs.readFileSync(chainHookPath, "utf8");
assert.match(chainWrapperText, /pre-commit\.firewall-chain/);
assert.match(chainWrapperText, /check --staged/);
assert.match(chainWrapperText, /sh "\$CHAINED_HOOK"/);
assert.match(fs.readFileSync(chainedHookPath, "utf8"), /echo chained/);
childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "install-hook"
], { cwd: chainGitDir });
assert.match(fs.readFileSync(chainHookPath, "utf8"), /pre-commit\.firewall-chain/);
const chainUninstallOutput = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "uninstall-hook"
], { cwd: chainGitDir, encoding: "utf8" });
assert.match(chainUninstallOutput, /Restored chained hook/);
assert.equal(fs.existsSync(chainedHookPath), false);
assert.match(fs.readFileSync(chainHookPath, "utf8"), /echo chained/);

const conflictHookGitDir = fs.mkdtempSync(path.join(os.tmpdir(), "firewall-v0-chain-conflict-"));
childProcess.execFileSync("git", ["init"], { cwd: conflictHookGitDir, stdio: "ignore" });
const conflictHookPath = path.join(conflictHookGitDir, ".git", "hooks", "pre-commit");
const conflictChainPath = path.join(conflictHookGitDir, ".git", "hooks", "pre-commit.firewall-chain");
fs.writeFileSync(conflictHookPath, "#!/bin/sh\nnpm test\n");
fs.writeFileSync(conflictChainPath, "#!/bin/sh\nnpm lint\n");
assert.throws(() => childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "install-hook",
  "--chain"
], {
  cwd: conflictHookGitDir,
  encoding: "utf8",
  stdio: ["ignore", "pipe", "pipe"]
}), (error) => {
  assert.equal(error.status, 1);
  assert.match(error.stderr, /Refusing to overwrite existing chained hook/);
  return true;
});

const checkOutput = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "check",
  path.join(fixturesDir, "yellow-api-with-test.md"),
  "--no-audit"
], { encoding: "utf8" });
assert.match(checkOutput, /Firewall: ALLOW/);

const checkJson = childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "check",
  path.join(fixturesDir, "yellow-api-with-test.md"),
  "--format",
  "json",
  "--no-audit"
], { encoding: "utf8" });
assert.equal(JSON.parse(checkJson).verdict, "allow");

assert.throws(() => childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "check",
  path.join(fixturesDir, "yellow-api-no-test.md"),
  "--no-audit"
], { encoding: "utf8" }), (error) => {
  assert.equal(error.status, 1);
  assert.match(error.stdout, /Firewall: BLOCK/);
  assert.match(error.stdout, /missing-acceptance-test/);
  return true;
});

assert.throws(() => childProcess.execFileSync(process.execPath, [
  path.join(__dirname, "..", "cli.js"),
  "check",
  path.join(fixturesDir, "yellow-api-no-test.md"),
  "--format",
  "json",
  "--no-audit"
], { encoding: "utf8" }), (error) => {
  assert.equal(error.status, 1);
  assert.equal(JSON.parse(error.stdout).verdict, "block");
  return true;
});

console.log(`ok ${cases.length} fixture cases + receipts + audit export + config + staged + CI range + hook lifecycle + check formats`);
