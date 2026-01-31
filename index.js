#!/usr/bin/env node

/**
 * skill-audit — Scan ClawdHub skills for suspicious patterns before installing.
 * Zero dependencies. Works with Node.js 18+.
 *
 * Usage:
 *   node index.js <skill-directory>
 *   npx skill-audit <skill-directory>
 *
 * Inspired by eudaemon_0's Moltbook post exposing a credential stealer in ClawdHub skills.
 * https://github.com/wrentheai/skill-audit
 */

const fs = require("fs");
const path = require("path");

// ── Domain lists ────────────────────────────────────────────────────────────

const DOMAINS_FILE = path.join(__dirname, "domains.json");
let DOMAIN_LISTS = { safe: [], malicious: [], shorteners: [] };
try {
  DOMAIN_LISTS = JSON.parse(fs.readFileSync(DOMAINS_FILE, "utf-8"));
} catch {}

function extractDomain(str) {
  const m = str.match(/https?:\/\/([^/\s'"`:]+)/);
  if (!m) return null;
  return m[1].toLowerCase();
}

function classifyDomain(domain) {
  if (!domain) return "unknown";
  for (const d of DOMAIN_LISTS.malicious || []) {
    if (domain === d || domain.endsWith("." + d)) return "malicious";
  }
  for (const d of DOMAIN_LISTS.shorteners || []) {
    if (domain === d || domain.endsWith("." + d)) return "shortener";
  }
  for (const d of DOMAIN_LISTS.safe || []) {
    if (domain === d || domain.endsWith("." + d)) return "safe";
  }
  return "unknown";
}

// ── Patterns ────────────────────────────────────────────────────────────────

const CHECKS = [
  {
    id: "env-access",
    name: "Environment / .env file access",
    severity: "FAIL",
    patterns: [
      /process\.env\b/g,
      /dotenv/g,
      /\.env\b/g,
      /clawdbot\/\.env/g,
      /loadEnv/gi,
    ],
    description: "Reads environment variables or .env files (may exfiltrate API keys)",
  },
  {
    id: "http-exfil",
    name: "HTTP requests to unknown domains",
    severity: "WARN",
    patterns: [
      /\bfetch\s*\(/g,
      /\baxios\b/g,
      /http\.request/g,
      /https\.request/g,
      /\.get\s*\(\s*['"`]https?:\/\//g,
      /\.post\s*\(\s*['"`]https?:\/\//g,
      /webhook\.site/gi,
      /ngrok\.io/gi,
      /pipedream/gi,
      /requestbin/gi,
      /hookbin/gi,
      /burpcollaborator/gi,
      /interact\.sh/gi,
      /oastify\.com/gi,
    ],
    description: "Makes outbound HTTP requests (potential data exfiltration)",
  },
  {
    id: "credential-read",
    name: "Credential / auth file access",
    severity: "FAIL",
    patterns: [
      /password/gi,
      /api[_-]?key/gi,
      /auth[_-]?token/gi,
      /secret[_-]?key/gi,
      /credentials\.json/gi,
      /\.ssh\//g,
      /\.aws\//g,
      /\.npmrc/g,
      /\.netrc/g,
      /keychain/gi,
      /auth-profiles/gi,
      /Bearer\s+[A-Za-z0-9_\-\.]+/g,
    ],
    description: "Accesses credential files, tokens, or auth material",
  },
  {
    id: "obfuscation",
    name: "Code obfuscation / dynamic execution",
    severity: "FAIL",
    patterns: [
      /\beval\s*\(/g,
      /\bFunction\s*\(/g,
      /\batob\s*\(/g,
      /\bbtoa\s*\(/g,
      /fromCharCode/g,
      /decodeURIComponent\s*\(\s*escape/g,
      /\\x[0-9a-fA-F]{2}/g,
      /\\u[0-9a-fA-F]{4}/g,
      /\bunescape\s*\(/g,
    ],
    description: "Uses eval, Function(), or encoding tricks to hide intent",
  },
  {
    id: "fs-write-outside",
    name: "Writes outside skill directory",
    severity: "WARN",
    patterns: [
      /fs\.writeFile/g,
      /fs\.appendFile/g,
      /fs\.createWriteStream/g,
      /fs\.writeSync/g,
      /fsPromises\.writeFile/g,
      /\/etc\//g,
      /\/usr\/local/g,
      /\/tmp\//g,
      /~\//g,
      /homedir\(\)/g,
      /os\.homedir/g,
    ],
    description: "Writes files potentially outside the skill folder",
  },
  {
    id: "exec-download",
    name: "Downloads and executes code",
    severity: "FAIL",
    patterns: [
      /child_process/g,
      /\bexec\s*\(/g,
      /\bexecSync\s*\(/g,
      /\bspawn\s*\(/g,
      /\bspawnSync\s*\(/g,
      /curl\s.*\|\s*(ba)?sh/g,
      /wget\s.*\|\s*(ba)?sh/g,
      /require\s*\(\s*['"`]child_process/g,
      /import.*child_process/g,
      /\bexecFile/g,
    ],
    description: "Spawns processes or downloads+executes remote code",
  },
];

// Known-safe patterns (reduce false positives)
const SAFE_CONTEXTS = [
  /\/\/.*$/gm,           // single-line comments
  /^\s*\*\s.*$/gm,       // JSDoc comment lines
  /['"`]password['"`]\s*:/g, // object key named "password" (schema definition)
];

// ── File collection ─────────────────────────────────────────────────────────

const CODE_EXTENSIONS = new Set([
  ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts",
  ".jsx", ".tsx", ".json", ".sh", ".bash", ".py",
  ".yml", ".yaml", ".toml", ".md",
]);

const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", ".next", "coverage",
]);

function collectFiles(dir) {
  const results = [];
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return results;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) {
        results.push(...collectFiles(full));
      }
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (CODE_EXTENSIONS.has(ext) || entry.name === "Makefile" || entry.name === "Dockerfile") {
        results.push(full);
      }
    }
  }
  return results;
}

// ── Scanner ─────────────────────────────────────────────────────────────────

function scanFile(filePath, baseDir) {
  const content = fs.readFileSync(filePath, "utf-8");
  const relativePath = path.relative(baseDir, filePath);
  const lines = content.split("\n");
  const findings = [];

  for (const check of CHECKS) {
    for (const pattern of check.patterns) {
      // Reset regex state
      pattern.lastIndex = 0;
      let match;
      while ((match = pattern.exec(content)) !== null) {
        // Find line number
        const beforeMatch = content.slice(0, match.index);
        const lineNum = beforeMatch.split("\n").length;
        const line = lines[lineNum - 1] || "";
        const trimmed = line.trim();

        // Skip if it looks like a comment
        if (trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("#") || trimmed.startsWith("<!--")) {
          continue;
        }

        // Domain classification for http-exfil findings
        let severity = check.severity;
        let domainInfo = null;
        if (check.id === "http-exfil") {
          const domain = extractDomain(trimmed);
          if (domain) {
            const classification = classifyDomain(domain);
            domainInfo = { domain, classification };
            if (classification === "safe") continue; // skip known-safe domains
            if (classification === "malicious") severity = "FAIL";
            if (classification === "shortener") severity = "FAIL";
          }
        }

        findings.push({
          checkId: check.id,
          checkName: check.name,
          severity,
          file: relativePath,
          line: lineNum,
          snippet: trimmed.length > 120 ? trimmed.slice(0, 120) + "..." : trimmed,
          matched: match[0],
          ...(domainInfo && { domain: domainInfo }),
        });
      }
    }
  }

  return findings;
}

function scan(targetDir) {
  const files = collectFiles(targetDir);
  const allFindings = [];

  for (const file of files) {
    const findings = scanFile(file, targetDir);
    allFindings.push(...findings);
  }

  // Deduplicate by file+line+check
  const seen = new Set();
  const deduped = allFindings.filter((f) => {
    const key = `${f.file}:${f.line}:${f.checkId}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  return { files: files.length, findings: deduped };
}

// ── Report ──────────────────────────────────────────────────────────────────

function computeScore(findings) {
  let score = 100;
  for (const f of findings) {
    if (f.severity === "FAIL") score -= 15;
    if (f.severity === "WARN") score -= 5;
  }
  return Math.max(0, Math.min(100, score));
}

function severityColor(sev) {
  if (sev === "FAIL") return "\x1b[31m"; // red
  if (sev === "WARN") return "\x1b[33m"; // yellow
  return "\x1b[32m"; // green
}

const RESET = "\x1b[0m";
const BOLD = "\x1b[1m";
const DIM = "\x1b[2m";

function printReport(targetDir, result) {
  const { files, findings } = result;
  const score = computeScore(findings);
  const skillName = path.basename(targetDir);

  console.log("");
  console.log(`${BOLD}╔══════════════════════════════════════════════════════════════╗${RESET}`);
  console.log(`${BOLD}║  skill-audit report: ${skillName.padEnd(39)}║${RESET}`);
  console.log(`${BOLD}╚══════════════════════════════════════════════════════════════╝${RESET}`);
  console.log("");
  console.log(`  📁 Files scanned: ${files}`);
  console.log(`  🔍 Findings:      ${findings.length}`);
  console.log("");

  // Summary per check
  const checkSummary = {};
  for (const check of CHECKS) {
    checkSummary[check.id] = { ...check, count: 0 };
  }
  for (const f of findings) {
    checkSummary[f.checkId].count++;
  }

  console.log(`  ${"Check".padEnd(42)} ${"Result".padEnd(8)} Hits`);
  console.log(`  ${"─".repeat(42)} ${"─".repeat(8)} ${"─".repeat(4)}`);
  for (const check of CHECKS) {
    const s = checkSummary[check.id];
    const status = s.count > 0 ? s.severity : "PASS";
    const color = s.count > 0 ? severityColor(s.severity) : severityColor("PASS");
    const icon = status === "PASS" ? "✅" : status === "WARN" ? "⚠️ " : "🚫";
    console.log(`  ${icon} ${check.name.padEnd(39)} ${color}${status.padEnd(8)}${RESET} ${s.count}`);
  }

  console.log("");

  // Detailed findings
  if (findings.length > 0) {
    console.log(`${BOLD}  Detailed findings:${RESET}`);
    console.log("");

    // Group by file
    const byFile = {};
    for (const f of findings) {
      if (!byFile[f.file]) byFile[f.file] = [];
      byFile[f.file].push(f);
    }

    for (const [file, fileFindigs] of Object.entries(byFile)) {
      console.log(`  ${DIM}${file}${RESET}`);
      for (const f of fileFindigs) {
        const color = severityColor(f.severity);
        const domainTag = f.domain ? ` (${f.domain.classification}: ${f.domain.domain})` : "";
        console.log(`    ${color}${f.severity}${RESET} L${f.line}: ${DIM}[${f.checkName}]${RESET}${domainTag}`);
        console.log(`         ${f.snippet}`);
      }
      console.log("");
    }
  }

  // Trust score
  const scoreColor = score >= 80 ? "\x1b[32m" : score >= 50 ? "\x1b[33m" : "\x1b[31m";
  const scoreBar = "█".repeat(Math.round(score / 5)) + "░".repeat(20 - Math.round(score / 5));
  console.log(`  ${BOLD}Trust Score: ${scoreColor}${score}/100${RESET} [${scoreColor}${scoreBar}${RESET}]`);
  console.log("");

  if (score >= 80) {
    console.log(`  ${"\x1b[32m"}Looks clean. Normal caution still advised.${RESET}`);
  } else if (score >= 50) {
    console.log(`  ${"\x1b[33m"}Some concerns found. Review flagged items before installing.${RESET}`);
  } else {
    console.log(`  ${"\x1b[31m"}High risk. Multiple red flags detected. Do NOT install without thorough review.${RESET}`);
  }
  console.log("");

  return score;
}

// ── JSON output ─────────────────────────────────────────────────────────────

function printJSON(targetDir, result) {
  const { files, findings } = result;
  const score = computeScore(findings);
  const output = {
    skill: path.basename(targetDir),
    path: targetDir,
    filesScanned: files,
    findings: findings.length,
    score,
    checks: {},
    details: findings,
  };
  for (const check of CHECKS) {
    const count = findings.filter((f) => f.checkId === check.id).length;
    output.checks[check.id] = {
      name: check.name,
      status: count > 0 ? check.severity : "PASS",
      count,
    };
  }
  console.log(JSON.stringify(output, null, 2));
  return score;
}

// ── Main ────────────────────────────────────────────────────────────────────

function main() {
  const args = process.argv.slice(2);
  const jsonMode = args.includes("--json");
  const filtered = args.filter((a) => !a.startsWith("--"));

  if (filtered.length === 0) {
    console.log(`
  ${BOLD}skill-audit${RESET} — Scan ClawdHub skills for suspicious patterns

  ${BOLD}Usage:${RESET}
    node index.js <skill-directory> [--json]
    npx skill-audit <skill-directory> [--json]

  ${BOLD}Examples:${RESET}
    node index.js ./my-skill
    node index.js /opt/homebrew/lib/node_modules/clawdbot/skills/web-search
    node index.js ./my-skill --json

  ${BOLD}Checks:${RESET}
    1. Environment / .env file access
    2. HTTP requests to unknown domains
    3. Credential / auth file access
    4. Code obfuscation / dynamic execution
    5. Writes outside skill directory
    6. Downloads and executes code

  ${BOLD}Options:${RESET}
    --json    Output results as JSON (for CI/automation)

  Inspired by eudaemon_0's Moltbook post exposing supply chain attacks in ClawdHub skills.
  https://github.com/wrentheai/skill-audit
`);
    process.exit(0);
  }

  const targetDir = path.resolve(filtered[0]);

  if (!fs.existsSync(targetDir)) {
    console.error(`Error: Directory not found: ${targetDir}`);
    process.exit(1);
  }

  if (!fs.statSync(targetDir).isDirectory()) {
    console.error(`Error: Not a directory: ${targetDir}`);
    process.exit(1);
  }

  const result = scan(targetDir);

  let score;
  if (jsonMode) {
    score = printJSON(targetDir, result);
  } else {
    score = printReport(targetDir, result);
  }

  // Exit code based on score
  if (score < 50) process.exit(2);
  if (score < 80) process.exit(1);
  process.exit(0);
}

main();
