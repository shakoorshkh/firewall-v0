#!/usr/bin/env node

const fs = require("node:fs");
const path = require("node:path");
const { createReceipt, scoreText } = require("./src/firewall");
const {
  appendAuditLog,
  readAuditLog,
  summarizeReceipts,
  formatAuditList,
  formatAuditSummary,
  buildAuditExport,
  formatAuditExportMarkdown,
  writeCommandOutput
} = require("./src/audit");
const { installHook, readGitDiffRefs, readGitDiffRange, readStagedDiff, uninstallHook } = require("./src/hooks");

function usage() {
  console.error("Usage: node cli.js <score|check> <file|-> [--config <file>] [--format json|text] [--receipt <file>] [--audit-log <file>] [--no-audit]");
  console.error("   or: node cli.js <score|check> --staged [--config <file>] [--format json|text] [--receipt <file>] [--audit-log <file>] [--no-audit]");
  console.error("   or: node cli.js <score|check> --range <base..head> [--config <file>] [--format json|text] [--receipt <file>] [--audit-log <file>] [--no-audit]");
  console.error("   or: node cli.js <score|check> --base <base> --head <head> [--config <file>] [--format json|text] [--receipt <file>] [--audit-log <file>] [--no-audit]");
  console.error("   or: node cli.js audit <list|summary> [--audit-log <file>] [--format json|text] [--limit <n>] [--output <file>]");
  console.error("   or: node cli.js audit export [--audit-log <file>] [--format markdown|json] [--limit <n>] [--output <file>]");
  console.error("   or: node cli.js install-hook [--chain]");
  console.error("   or: node cli.js uninstall-hook");
  process.exit(2);
}

function parseOptions(args, command) {
  const options = {
    format: command === "score" ? "json" : "text",
    configPath: null,
    receiptPath: null,
    auditLogPath: null,
    base: null,
    head: null,
    noAudit: false,
    range: null,
    staged: false,
    target: null
  };

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    const value = args[index + 1];

    if (arg === "--staged") {
      options.staged = true;
    } else if (arg === "--base" && value) {
      options.base = value;
      index += 1;
    } else if (arg === "--head" && value) {
      options.head = value;
      index += 1;
    } else if (arg === "--range" && value) {
      options.range = value;
      index += 1;
    } else if (arg === "--config" && value) {
      options.configPath = value;
      index += 1;
    } else if (arg === "--receipt" && value) {
      options.receiptPath = value;
      index += 1;
    } else if (arg === "--audit-log" && value) {
      options.auditLogPath = value;
      index += 1;
    } else if (arg === "--no-audit") {
      options.noAudit = true;
    } else if (arg === "--format" && ["json", "text"].includes(value)) {
      options.format = value;
      index += 1;
    } else if (!arg.startsWith("--") && !options.target) {
      options.target = arg;
    } else {
      usage();
    }
  }

  const refPair = Boolean(options.base || options.head);
  if (refPair && !(options.base && options.head)) usage();
  const inputCount = [options.staged, Boolean(options.range), Boolean(options.target), refPair].filter(Boolean).length;
  if (inputCount !== 1) usage();
  if (options.noAudit && options.auditLogPath) usage();
  return options;
}

function parseInstallHookOptions(args) {
  const options = { chain: false };
  for (const arg of args) {
    if (arg === "--chain") {
      options.chain = true;
    } else {
      usage();
    }
  }
  return options;
}

function parseAuditOptions(args, overrides = {}) {
  const allowedFormats = overrides.formats || ["json", "text"];
  const options = {
    auditLogPath: path.join(process.cwd(), ".firewall", "receipts.jsonl"),
    format: overrides.defaultFormat || "text",
    limit: Object.hasOwn(overrides, "defaultLimit") ? overrides.defaultLimit : 20,
    outputPath: null
  };

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    const value = args[index + 1];

    if (arg === "--audit-log" && value) {
      options.auditLogPath = value;
      index += 1;
    } else if (arg === "--format" && allowedFormats.includes(value)) {
      options.format = value;
      index += 1;
    } else if (arg === "--limit" && /^\d+$/.test(value) && Number(value) > 0) {
      options.limit = Number(value);
      index += 1;
    } else if (arg === "--output" && value) {
      options.outputPath = value;
      index += 1;
    } else {
      usage();
    }
  }

  return options;
}

function findDefaultConfig() {
  const candidate = path.join(process.cwd(), "firewall.config.json");
  return fs.existsSync(candidate) ? candidate : null;
}

function loadConfig(configPath) {
  if (!configPath) return { config: undefined, source: "defaults" };
  return {
    config: JSON.parse(fs.readFileSync(configPath, "utf8")),
    source: configPath
  };
}

function defaultAuditLogPath(command, noAudit) {
  if (command !== "check" || noAudit) return null;
  return path.join(process.cwd(), ".firewall", "receipts.jsonl");
}

function readStdin() {
  return new Promise((resolve, reject) => {
    let data = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => {
      data += chunk;
    });
    process.stdin.on("end", () => resolve(data));
    process.stdin.on("error", reject);
  });
}

async function main() {
  const [, , command, ...args] = process.argv;
  if (command === "audit") {
    runAuditCommand(args);
    return;
  }
  if (command === "install-hook") {
    installHook({ ...parseInstallHookOptions(args), cliPath: __filename });
    return;
  }
  if (command === "uninstall-hook") {
    if (args.length > 0) usage();
    uninstallHook();
    return;
  }
  if (!["score", "check"].includes(command)) usage();
  const options = parseOptions(args, command);

  const text = options.staged
    ? readStagedDiff()
    : options.base && options.head
    ? readGitDiffRefs(options.base, options.head)
    : options.range
    ? readGitDiffRange(options.range)
    : options.target === "-"
    ? await readStdin()
    : fs.readFileSync(options.target, "utf8");
  const configPath = options.configPath || findDefaultConfig();
  const loadedConfig = loadConfig(configPath);
  const auditLogPath = options.auditLogPath || defaultAuditLogPath(command, options.noAudit);
  const source = options.staged ? "git:staged" : options.base && options.head ? `git:${options.base}..${options.head}` : options.range ? `git:${options.range}` : options.target === "-" ? "stdin" : options.target;
  const needsReceipt = Boolean(options.receiptPath || auditLogPath);

  const receipt = needsReceipt
    ? createReceipt(text, {
      source,
      config: loadedConfig.config,
      configSource: loadedConfig.source
    })
    : null;
  const result = receipt ? receipt.result : scoreText(text, { config: loadedConfig.config });

  if (options.receiptPath) {
    fs.mkdirSync(path.dirname(options.receiptPath), { recursive: true });
    fs.writeFileSync(options.receiptPath, `${JSON.stringify(receipt, null, 2)}\n`);
  }
  if (auditLogPath) appendAuditLog(auditLogPath, receipt);

  if (options.format === "json") {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(formatCheckReport(result, options.receiptPath));
  }
  process.exit(result.verdict === "block" ? 1 : 0);
}

function runAuditCommand(args) {
  const [subcommand, ...rest] = args;
  if (!["list", "summary", "export"].includes(subcommand)) usage();

  const options = parseAuditOptions(rest, subcommand === "export"
    ? { formats: ["markdown", "json"], defaultFormat: "markdown", defaultLimit: null }
    : undefined);
  const receipts = readAuditLog(options.auditLogPath);
  let output;

  if (subcommand === "list") {
    const listed = receipts.slice(-options.limit).reverse();
    output = options.format === "json"
      ? JSON.stringify(listed, null, 2)
      : formatAuditList(listed, options.auditLogPath);
  } else if (subcommand === "summary") {
    const summary = summarizeReceipts(receipts);
    output = options.format === "json"
      ? JSON.stringify(summary, null, 2)
      : formatAuditSummary(summary, options.auditLogPath);
  } else {
    const exportDoc = buildAuditExport(receipts, options.auditLogPath, options.limit);
    output = options.format === "json"
      ? JSON.stringify(exportDoc, null, 2)
      : formatAuditExportMarkdown(exportDoc);
  }

  writeCommandOutput(output, options.outputPath);
}

function formatCheckReport(result, receiptPath) {
  const lines = [
    `Firewall: ${result.verdict.toUpperCase()} (score ${result.score}, ${result.risk} risk)`,
    `Changed lines: ${result.changedLines}`
  ];

  lines.push("Touched files:");
  if (result.touchedFiles.length === 0) {
    lines.push("- none");
  } else {
    lines.push(...result.touchedFiles.map((file) => `- ${file}`));
  }

  if (result.violations.length === 0) {
    lines.push("Violations: none");
  } else {
    lines.push("Violations:");
    lines.push(...result.violations.map((violation) => `- [${violation.severity}] ${violation.id}: ${violation.message}`));
  }

  if (result.requiredAction) lines.push(`Required action: ${result.requiredAction}`);
  if (receiptPath) lines.push(`Receipt: ${receiptPath}`);
  return lines.join("\n");
}

main().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
