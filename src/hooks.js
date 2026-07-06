const fs = require("node:fs");
const path = require("node:path");
const childProcess = require("node:child_process");

const MANAGED_HOOK_MARKER = "firewall-v0 managed pre-commit hook";
const CHAINED_HOOK_NAME = "pre-commit.firewall-chain";
const POST_COMMIT_MARKER = "firewall-v0 managed post-commit hook";
const PRE_PUSH_MARKER = "firewall-v0 managed pre-push hook";

function readStagedDiff() {
  try {
    return childProcess.execFileSync("git", ["diff", "--cached", "--no-ext-diff"], {
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024
    });
  } catch (error) {
    const detail = error.stderr ? error.stderr.toString().trim() : error.message;
    throw new Error(`Unable to read staged diff: ${detail}`);
  }
}

function readGitDiffRange(range) {
  try {
    return childProcess.execFileSync("git", ["diff", "--no-ext-diff", range], {
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024
    });
  } catch (error) {
    const detail = error.stderr ? error.stderr.toString().trim() : error.message;
    throw new Error(`Unable to read git diff range ${range}: ${detail}`);
  }
}

function readGitDiffRefs(base, head) {
  try {
    return childProcess.execFileSync("git", ["diff", "--no-ext-diff", base, head], {
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024
    });
  } catch (error) {
    const detail = error.stderr ? error.stderr.toString().trim() : error.message;
    throw new Error(`Unable to read git diff ${base}..${head}: ${detail}`);
  }
}

function installHook(options = {}) {
  const preCommitPath = resolveGitHookPath("pre-commit");
  installSingleHook(preCommitPath, MANAGED_HOOK_MARKER, buildPreCommitScript, options, options.chain);

  const postCommitPath = resolveGitHookPath("post-commit");
  installSingleHook(postCommitPath, POST_COMMIT_MARKER, buildPostCommitScript, options, false);

  const prePushPath = resolveGitHookPath("pre-push");
  installSingleHook(prePushPath, PRE_PUSH_MARKER, buildPrePushScript, options, false);

  console.log("Firewall hooks installed: pre-commit, post-commit, pre-push");
}

function installSingleHook(hookPath, marker, buildScript, options, chain) {
  const hookDir = path.dirname(hookPath);
  const chainedHookName = path.basename(hookPath) + ".firewall-chain";
  const chainedHookPath = path.join(hookDir, chainedHookName);
  let chainedHook = fs.existsSync(chainedHookPath) ? chainedHookPath : null;

  if (fs.existsSync(hookPath)) {
    const existing = fs.readFileSync(hookPath, "utf8");
    if (!existing.includes(marker)) {
      if (!chain) {
        throw new Error(`Refusing to overwrite existing hook at ${hookPath}`);
      }
      if (fs.existsSync(chainedHookPath)) {
        throw new Error(`Refusing to overwrite existing chained hook at ${chainedHookPath}`);
      }
      fs.renameSync(hookPath, chainedHookPath);
      chainedHook = chainedHookPath;
    }
  }

  fs.mkdirSync(hookDir, { recursive: true });
  fs.writeFileSync(hookPath, buildScript(options.cliPath, chainedHook), { mode: 0o755 });
  fs.chmodSync(hookPath, 0o755);
  
  const hookName = path.basename(hookPath);
  console.log(`Firewall ${hookName} hook installed: ${hookPath}`);
  if (chainedHook) console.log(`Chained existing ${hookName} hook: ${chainedHook}`);
}

function uninstallHook() {
  const hooks = [
    { path: resolveGitHookPath("pre-commit"), marker: MANAGED_HOOK_MARKER },
    { path: resolveGitHookPath("post-commit"), marker: POST_COMMIT_MARKER },
    { path: resolveGitHookPath("pre-push"), marker: PRE_PUSH_MARKER }
  ];

  let removed = 0;
  for (const hook of hooks) {
    const hookPath = hook.path;
    const chainedHookPath = path.join(path.dirname(hookPath), path.basename(hookPath) + ".firewall-chain");

    if (!fs.existsSync(hookPath)) {
      continue;
    }

    const existing = fs.readFileSync(hookPath, "utf8");
    if (!existing.includes(hook.marker)) {
      console.log(`Skipping unmanaged hook: ${hookPath}`);
      continue;
    }

    fs.unlinkSync(hookPath);
    console.log(`Firewall hook removed: ${hookPath}`);
    removed++;

    if (fs.existsSync(chainedHookPath)) {
      fs.renameSync(chainedHookPath, hookPath);
      fs.chmodSync(hookPath, 0o755);
      console.log(`Restored chained hook: ${hookPath}`);
    }
  }

  if (removed === 0) {
    console.log("No Firewall hooks installed.");
  }
}

function resolveGitHookPath(hookName = "pre-commit") {
  const hookPath = childProcess.execFileSync("git", ["rev-parse", "--git-path", `hooks/${hookName}`], {
    encoding: "utf8"
  }).trim();
  return path.isAbsolute(hookPath) ? hookPath : path.resolve(process.cwd(), hookPath);
}

function shellPath(filePath) {
  return filePath.replace(/\\/g, "/").replace(/'/g, "'\"'\"'");
}

function buildPreCommitScript(cliPath, chainedHookPath = null) {
  const lines = [
    "#!/bin/sh",
    `# ${MANAGED_HOOK_MARKER}`,
    "set -eu",
    "",
    `NODE_BIN='${shellPath(process.execPath)}'`,
    `FIREWALL_CLI='${shellPath(cliPath)}'`,
    "",
    "\"$NODE_BIN\" \"$FIREWALL_CLI\" check --staged"
  ];

  if (chainedHookPath) {
    lines.push("");
    lines.push(`CHAINED_HOOK='${shellPath(chainedHookPath)}'`);
    lines.push("if [ -x \"$CHAINED_HOOK\" ]; then");
    lines.push("  \"$CHAINED_HOOK\" \"$@\"");
    lines.push("else");
    lines.push("  sh \"$CHAINED_HOOK\" \"$@\"");
    lines.push("fi");
  }

  lines.push("");
  return lines.join("\n");
}

function buildPostCommitScript(cliPath, chainedHookPath = null) {
  const lines = [
    "#!/bin/sh",
    `# ${POST_COMMIT_MARKER}`,
    "set -eu",
    "",
    `NODE_BIN='${shellPath(process.execPath)}'`,
    `COMMIT=$(git rev-parse HEAD)`,
    `RECEIPT_FILE=".firewall/receipts.jsonl"`,
    "",
    `if [ -f "$RECEIPT_FILE" ]; then`,
    `  "$NODE_BIN" -e "`,
    `    const fs = require('fs');`,
    `    const file = process.argv[1];`,
    `    const commit = process.argv[2];`,
    `    const lines = fs.readFileSync(file, 'utf8').trim().split('\\n');`,
    `    const last = JSON.parse(lines[lines.length - 1]);`,
    `    if (!last.commit) {`,
    `      last.commit = commit;`,
    `      lines[lines.length - 1] = JSON.stringify(last);`,
    `      fs.writeFileSync(file, lines.join('\\n') + '\\n');`,
    `    }`,
    `  " "$RECEIPT_FILE" "$COMMIT"`,
    `fi`
  ];

  if (chainedHookPath) {
    lines.push("");
    lines.push(`CHAINED_HOOK='${shellPath(chainedHookPath)}'`);
    lines.push("if [ -x \"$CHAINED_HOOK\" ]; then");
    lines.push("  \"$CHAINED_HOOK\" \"$@\"");
    lines.push("else");
    lines.push("  sh \"$CHAINED_HOOK\" \"$@\"");
    lines.push("fi");
  }

  lines.push("");
  return lines.join("\n");
}

function buildPrePushScript(cliPath, chainedHookPath = null) {
  const lines = [
    "#!/bin/sh",
    `# ${PRE_PUSH_MARKER}`,
    "set -eu",
    "",
    `echo "Firewall: Checking push for unverified commits..."`,
    `commits=$(git log --format="%H" origin/master..HEAD 2>/dev/null || git log --format="%H" --all)`,
    `missing=0`,
    `for commit in $commits; do`,
    `  if ! grep -q "\\"commit\\":\\"$commit\\"" .firewall/receipts.jsonl 2>/dev/null; then`,
    `    msg=$(git log --format="%h %s" -1 $commit)`,
    `    echo "Firewall: UNVERIFIED COMMIT: $msg"`,
    `    missing=1`,
    `  fi`,
    `done`,
    ``,
    `if [ $missing -eq 1 ]; then`,
    `  echo ""`,
    `  echo "Firewall: BLOCK — Push contains commits without firewall verification."`,
    `  exit 1`,
    `fi`,
    ``,
    `echo "Firewall: PASS — All commits verified."`,
    `exit 0`
  ];

  if (chainedHookPath) {
    lines.push("");
    lines.push(`CHAINED_HOOK='${shellPath(chainedHookPath)}'`);
    lines.push("if [ -x \"$CHAINED_HOOK\" ]; then");
    lines.push("  \"$CHAINED_HOOK\" \"$@\"");
    lines.push("else");
    lines.push("  sh \"$CHAINED_HOOK\" \"$@\"");
    lines.push("fi");
  }

  lines.push("");
  return lines.join("\n");
}

module.exports = {
  installHook,
  uninstallHook,
  readGitDiffRefs,
  readGitDiffRange,
  readStagedDiff
};
