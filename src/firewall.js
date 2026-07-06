const crypto = require("node:crypto");

const ENGINE_VERSION = "0.1.0";
const RECEIPT_SCHEMA_VERSION = "firewall.receipt.v1";

const DEFAULT_CONFIG = {
  maxChangedLines: 15,
  redZonePathPatterns: [
    "(^|/)(package|package-lock|pnpm-lock|yarn\\.lock|bun\\.lockb)\\.json$",
    "(^|/)(Cargo\\.toml|Cargo\\.lock|requirements\\.txt|pyproject\\.toml|poetry\\.lock|Gemfile|Gemfile\\.lock|go\\.mod|go\\.sum)$",
    "(^|/)\\.github/workflows/",
    "(^|/)(\\.env|\\.env\\..*)$",
    "(^|/)(auth|authentication|oauth|session|sessions|login|signin|signup|payments?|billing|stripe|secrets?|migrations?)(/|\\.|-|_|$)",
    "(^|/)(schema\\.prisma|db/migrate|database/migrate)"
  ],
  yellowZonePathPatterns: [
    "(^|/)(api|routes?|server|state|store|integration|database|db)(/|\\.|-|_|$)",
    "(^|/)(Dockerfile|docker-compose\\.ya?ml)$"
  ]
};

const SECURITY_SINK_PATTERNS = [
  { id: "eval-usage", pattern: /\beval\s*\(/i, message: "eval() executes arbitrary code and is a critical security risk." },
  { id: "function-constructor", pattern: /\bnew\s+Function\s*\(/i, message: "Function constructor executes arbitrary code." },
  { id: "settimeout-string", pattern: /\bsetTimeout\s*\(\s*["'`]/i, message: "setTimeout with string argument executes arbitrary code." },
  { id: "setinterval-string", pattern: /\bsetInterval\s*\(\s*["'`]/i, message: "setInterval with string argument executes arbitrary code." },
  { id: "innerhtml-assignment", pattern: /\.innerHTML\s*=/i, message: "innerHTML assignment enables XSS injection." },
  { id: "document-write", pattern: /\bdocument\.write\s*\(/i, message: "document.write enables XSS injection." },
  { id: "shell-exec", pattern: /\b(exec|execSync|spawn|execFile)\s*\(/i, message: "Shell execution passes data to OS command sink." },
  { id: "sql-concatenation", pattern: /(["'`].*SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE).*\+\s*\w+/i, message: "SQL string concatenation enables injection attacks." },
  { id: "dangerous-import", pattern: /\brequire\s*\(\s*["'`](child_process|os|fs)\s*["'`]\s*\)/i, message: "Importing system modules in user-facing code is dangerous." }
];

function resolveConfig(config = {}) {
  const resolved = {
    maxChangedLines: Number.isInteger(config.maxChangedLines) && config.maxChangedLines > 0
      ? config.maxChangedLines
      : DEFAULT_CONFIG.maxChangedLines,
    redZonePathPatterns: Array.isArray(config.redZonePathPatterns)
      ? config.redZonePathPatterns
      : DEFAULT_CONFIG.redZonePathPatterns,
    yellowZonePathPatterns: Array.isArray(config.yellowZonePathPatterns)
      ? config.yellowZonePathPatterns
      : DEFAULT_CONFIG.yellowZonePathPatterns
  };

  return {
    settings: resolved,
    redZoneMatchers: resolved.redZonePathPatterns.map((pattern) => new RegExp(pattern, "i")),
    yellowZoneMatchers: resolved.yellowZonePathPatterns.map((pattern) => new RegExp(pattern, "i"))
  };
}

function cleanPath(rawPath) {
  return rawPath
    .trim()
    .replace(/^"|"$/g, "")
    .replace(/\\/g, "/")
    .replace(/^(a|b)\//, "");
}

function ensureFile(files, rawPath) {
  const path = cleanPath(rawPath);
  if (!path || path === "/dev/null") return null;
  if (!files.has(path)) {
    files.set(path, {
      path,
      additions: 0,
      deletions: 0,
      changedLines: 0,
      addedLines: [],
      deletedLines: []
    });
  }
  return files.get(path);
}

function parseUnifiedDiff(text) {
  const files = new Map();
  let current = null;

  for (const line of text.split(/\r?\n/)) {
    const gitMatch = line.match(/^diff --git\s+a\/(.+?)\s+b\/(.+)$/);
    if (gitMatch) {
      current = ensureFile(files, gitMatch[2]);
      continue;
    }

    const newFileMatch = line.match(/^\+\+\+\s+(.+)$/);
    if (newFileMatch) {
      current = ensureFile(files, newFileMatch[1]);
      continue;
    }

    if (!current || line.startsWith("@@")) continue;

    if (line.startsWith("+") && !line.startsWith("+++")) {
      current.additions += 1;
      current.changedLines += 1;
      current.addedLines.push(line.slice(1));
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      current.deletions += 1;
      current.changedLines += 1;
      current.deletedLines.push(line.slice(1));
    }
  }

  const parsedFiles = Array.from(files.values());
  return {
    files: parsedFiles,
    totalChangedLines: parsedFiles.reduce((sum, file) => sum + file.changedLines, 0)
  };
}

function classifyRisk(paths, config = {}) {
  const resolved = resolveConfig(config);
  if (paths.some((path) => resolved.redZoneMatchers.some((pattern) => pattern.test(path)))) {
    return "red";
  }
  if (paths.some((path) => resolved.yellowZoneMatchers.some((pattern) => pattern.test(path)))) {
    return "yellow";
  }
  return "green";
}

function hasRootCause(text) {
  return /\broot cause\b\s*:/i.test(text) || /\broot cause\b/i.test(text);
}

function hasAcceptanceTest(text) {
  return /\bacceptance test\b/i.test(text)
    || /\b(command|test command)\s*:/i.test(text)
    || /\b(npm|pnpm|yarn|node|python|pytest|cargo|go test|bun|deno)\b[^\n]*(test|build|lint|check)/i.test(text);
}

function detectSymptomPatch(files) {
  const added = files.flatMap((file) => file.addedLines.map((line) => ({
    path: file.path,
    line: line.trim()
  })));
  const joined = added.map((entry) => entry.line).join("\n");

  const hasBroadHandler = /\btry\s*\{|\bcatch\s*(\(|\{)|\bexcept\b/i.test(joined);
  const hasSwallowOrFallback = /\/\/\s*(ignore|swallow)|\bignore error\b|\bswallow\b/i.test(joined)
    || /\breturn\s+(null|undefined|false|true|\[\]|\{\}|""|'')\b/i.test(joined)
    || /\bconsole\.(error|warn)\b/i.test(joined);
  const hasRethrow = /\bthrow\b|\braise\b/i.test(joined);

  if (!hasBroadHandler || !hasSwallowOrFallback || hasRethrow) return null;

  const evidence = added
    .filter((entry) => /\btry\s*\{|\bcatch\s*(\(|\{)|\bexcept\b|\breturn\s+(null|undefined|false|true|\[\]|\{\}|""|'')\b|console\.(error|warn)/i.test(entry.line))
    .slice(0, 5);

  return {
    id: "symptom-patch-smell",
    message: "Patch appears to catch or suppress a failure instead of proving the root cause.",
    evidence
  };
}

function detectSecuritySinks(files) {
  const added = files.flatMap((file) => file.addedLines.map((line) => ({
    path: file.path,
    line: line.trim()
  })));

  const findings = [];
  for (const entry of added) {
    for (const sink of SECURITY_SINK_PATTERNS) {
      if (sink.pattern.test(entry.line)) {
        findings.push({
          id: sink.id,
          message: sink.message,
          path: entry.path,
          line: entry.line.slice(0, 120)
        });
        break; // One finding per line is enough
      }
    }
  }

  if (findings.length === 0) return null;

  return {
    id: "security-sink-detected",
    message: `Security sink detected in ${findings.length} line(s): ${findings.map((f) => f.id).join(", ")}`,
    evidence: findings
  };
}

function addViolation(violations, id, severity, message, evidence = []) {
  violations.push({ id, severity, message, evidence });
}

function buildViolations(text, diff, risk, resolvedConfig) {
  const violations = [];
  const rootCausePresent = hasRootCause(text);

  if (diff.totalChangedLines > resolvedConfig.settings.maxChangedLines) {
    addViolation(
      violations,
      "oversized-diff",
      "block",
      `Patch changes ${diff.totalChangedLines} lines; configured limit is ${resolvedConfig.settings.maxChangedLines} changed lines.`,
      diff.files.map((file) => ({ path: file.path, changedLines: file.changedLines }))
    );
  }

  if (risk === "red") {
    addViolation(
      violations,
      "red-zone-file",
      "block",
      "Patch touches a red-zone file or path that requires explicit approval and rollback.",
      diff.files
        .filter((file) => resolvedConfig.redZoneMatchers.some((pattern) => pattern.test(file.path)))
        .map((file) => ({ path: file.path }))
    );
  }

  if (diff.totalChangedLines > 0 && !rootCausePresent) {
    addViolation(
      violations,
      "missing-root-cause",
      risk === "green" ? "warn" : "block",
      "Patch includes code changes without an explicit root cause."
    );
  }

  if ((risk === "yellow" || risk === "red") && diff.totalChangedLines > 0 && !hasAcceptanceTest(text)) {
    addViolation(
      violations,
      "missing-acceptance-test",
      "block",
      "Yellow/red changes need a named acceptance test or test command."
    );
  }

    const symptomPatch = detectSymptomPatch(diff.files);
  if (symptomPatch) {
    addViolation(
      violations,
      symptomPatch.id,
      rootCausePresent ? "warn" : "block",
      symptomPatch.message,
      symptomPatch.evidence
    );
  }

  const securitySinks = detectSecuritySinks(diff.files);
  if (securitySinks) {
    addViolation(
      violations,
      securitySinks.id,
      "block",
      securitySinks.message,
      securitySinks.evidence
    );
  }

  return violations;
}

function scoreViolations(violations) {
  const weights = {
    "oversized-diff": 25,
    "red-zone-file": 35,
    "missing-root-cause": 20,
    "missing-acceptance-test": 20,
    "symptom-patch-smell": 25,
    "security-sink-detected": 40
  };
  const penalty = violations.reduce((sum, violation) => sum + (weights[violation.id] || 10), 0);
  return Math.max(0, 100 - penalty);
}

function verdictFor(violations) {
  if (violations.some((violation) => violation.severity === "block")) return "block";
  if (violations.some((violation) => violation.severity === "warn")) return "warn";
  return "allow";
}

function requiredActionFor(violations) {
  if (violations.length === 0) return undefined;
  const actions = {
    "oversized-diff": "Split the patch into a smaller coherent diff or request a refactor exception.",
    "red-zone-file": "Produce an approval plan with rollback before applying red-zone changes.",
    "missing-root-cause": "State the root cause before proposing the fix.",
    "missing-acceptance-test": "Add a concrete acceptance test or test command.",
    "symptom-patch-smell": "Prove the underlying failure boundary instead of swallowing the error.",
    "security-sink-detected": "Remove dangerous code (eval, innerHTML, shell exec, SQL concat) or justify with security review."
  };
  return violations.map((violation) => actions[violation.id]).filter(Boolean).join(" ");
}

function scoreText(text, options = {}) {
  const resolvedConfig = resolveConfig(options.config);
  const diff = parseUnifiedDiff(text);
  const touchedFiles = diff.files.map((file) => file.path);
  const risk = classifyRisk(touchedFiles, resolvedConfig.settings);
  const violations = buildViolations(text, diff, risk, resolvedConfig);

  return {
    score: scoreViolations(violations),
    verdict: verdictFor(violations),
    risk,
    changedLines: diff.totalChangedLines,
    touchedFiles,
    violations,
    requiredAction: requiredActionFor(violations)
  };
}

function sha256(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function createReceipt(text, options = {}) {
  const inputSha256 = sha256(text);
  const resolvedConfig = resolveConfig(options.config);
  const result = scoreText(text, { config: resolvedConfig.settings });

  return {
    schemaVersion: RECEIPT_SCHEMA_VERSION,
    receiptId: `fw_${inputSha256.slice(0, 16)}`,
    createdAt: options.createdAt || new Date().toISOString(),
    source: options.source || "stdin",
    input: {
      sha256: inputSha256,
      bytes: Buffer.byteLength(text, "utf8")
    },
    engine: {
      name: "firewall-v0",
      version: ENGINE_VERSION,
      rulesetVersion: ENGINE_VERSION
    },
    config: {
      source: options.configSource || "defaults",
      settings: resolvedConfig.settings
    },
    result
  };
}

module.exports = {
  DEFAULT_CONFIG,
  createReceipt,
  resolveConfig,
  scoreText,
  parseUnifiedDiff,
  classifyRisk
};
