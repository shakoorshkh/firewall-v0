const fs = require("node:fs");
const path = require("node:path");

function appendAuditLog(auditLogPath, receipt) {
  fs.mkdirSync(path.dirname(auditLogPath), { recursive: true });
  fs.appendFileSync(auditLogPath, `${JSON.stringify(receipt)}\n`);
}

function readAuditLog(auditLogPath) {
  if (!fs.existsSync(auditLogPath)) return [];
  return fs.readFileSync(auditLogPath, "utf8")
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line, index) => {
      try {
        return JSON.parse(line);
      } catch (error) {
        throw new Error(`Invalid JSONL at ${auditLogPath}:${index + 1}`);
      }
    });
}

function incrementCounter(counter, key) {
  counter[key] = (counter[key] || 0) + 1;
}

function summarizeReceipts(receipts) {
  const summary = {
    total: receipts.length,
    firstSeen: receipts[0]?.createdAt || null,
    latestSeen: receipts.at(-1)?.createdAt || null,
    verdicts: {},
    risks: {},
    violations: {},
    touchedFiles: {}
  };

  for (const receipt of receipts) {
    const result = receipt.result || {};
    if (result.verdict) incrementCounter(summary.verdicts, result.verdict);
    if (result.risk) incrementCounter(summary.risks, result.risk);
    for (const violation of result.violations || []) incrementCounter(summary.violations, violation.id);
    for (const file of result.touchedFiles || []) incrementCounter(summary.touchedFiles, file);
  }

  return summary;
}

function formatAuditList(receipts, auditLogPath) {
  if (receipts.length === 0) return `No audit receipts found: ${auditLogPath}`;
  return receipts.map((receipt) => {
    const result = receipt.result || {};
    const files = (result.touchedFiles || []).join(", ") || "none";
    return `${receipt.createdAt} ${result.verdict || "unknown"} score=${result.score ?? "?"} risk=${result.risk || "unknown"} source=${receipt.source || "unknown"} files=${files}`;
  }).join("\n");
}

function formatCounter(counter) {
  const entries = Object.entries(counter).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  return entries.length === 0 ? "- none" : entries.map(([key, count]) => `- ${key}: ${count}`).join("\n");
}

function formatAuditSummary(summary, auditLogPath) {
  return [
    `Audit log: ${auditLogPath}`,
    `Total receipts: ${summary.total}`,
    `First seen: ${summary.firstSeen || "none"}`,
    `Latest seen: ${summary.latestSeen || "none"}`,
    "Verdicts:",
    formatCounter(summary.verdicts),
    "Risks:",
    formatCounter(summary.risks),
    "Violations:",
    formatCounter(summary.violations),
    "Touched files:",
    formatCounter(summary.touchedFiles)
  ].join("\n");
}

function buildAuditExport(receipts, auditLogPath, limit = null) {
  const exportedReceipts = limit ? receipts.slice(-limit) : receipts;
  return {
    schemaVersion: "firewall.audit.export.v1",
    generatedAt: new Date().toISOString(),
    auditLog: auditLogPath,
    sourceReceipts: receipts.length,
    exportedReceipts: exportedReceipts.length,
    summary: summarizeReceipts(exportedReceipts),
    receipts: exportedReceipts
  };
}

function markdownCell(value) {
  return String(value ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function formatAuditExportMarkdown(exportDoc) {
  const lines = [
    "# Firewall Audit Export",
    "",
    `Generated at: ${exportDoc.generatedAt}`,
    `Audit log: ${exportDoc.auditLog}`,
    `Source receipts: ${exportDoc.sourceReceipts}`,
    `Exported receipts: ${exportDoc.exportedReceipts}`,
    "",
    "## Summary",
    "",
    `Total receipts: ${exportDoc.summary.total}`,
    `First seen: ${exportDoc.summary.firstSeen || "none"}`,
    `Latest seen: ${exportDoc.summary.latestSeen || "none"}`,
    "",
    "## Verdicts",
    "",
    formatCounter(exportDoc.summary.verdicts),
    "",
    "## Risks",
    "",
    formatCounter(exportDoc.summary.risks),
    "",
    "## Violations",
    "",
    formatCounter(exportDoc.summary.violations),
    "",
    "## Touched Files",
    "",
    formatCounter(exportDoc.summary.touchedFiles),
    "",
    "## Receipts",
    ""
  ];

  if (exportDoc.receipts.length === 0) {
    lines.push("No receipts exported.");
    return lines.join("\n");
  }

  lines.push("| Created | Verdict | Score | Risk | Source | Files | Violations |");
  lines.push("| --- | --- | ---: | --- | --- | --- | --- |");
  for (const receipt of exportDoc.receipts.slice().reverse()) {
    const result = receipt.result || {};
    const files = (result.touchedFiles || []).join(", ") || "none";
    const violations = (result.violations || []).map((violation) => violation.id).join(", ") || "none";
    lines.push(`| ${markdownCell(receipt.createdAt)} | ${markdownCell(result.verdict || "unknown")} | ${markdownCell(result.score ?? "?")} | ${markdownCell(result.risk || "unknown")} | ${markdownCell(receipt.source || "unknown")} | ${markdownCell(files)} | ${markdownCell(violations)} |`);
  }

  return lines.join("\n");
}

function writeCommandOutput(output, outputPath = null) {
  if (!outputPath) {
    console.log(output);
    return;
  }
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, `${output}\n`);
  console.log(`Wrote ${outputPath}`);
}

module.exports = {
  appendAuditLog,
  readAuditLog,
  summarizeReceipts,
  formatAuditList,
  formatAuditSummary,
  buildAuditExport,
  formatAuditExportMarkdown,
  writeCommandOutput
};
