#!/usr/bin/env node
/**
 * security-recon.mjs
 * Read-only, zero-dependency project reconnaissance & security tool availability probe
 * for the /security-audit platform.
 *
 * Usage:
 *   node security-recon.mjs [--target <path>] [--json]
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'dist', 'build', '.next', '.nuxt', 'out',
  'target', 'vendor', '__pycache__', '.venv', 'venv', '.turbo', 'coverage'
]);

const MAX_FILES = 5000;
const MAX_SCAN_FILE_BYTES = 512 * 1024; // 512 KB per file for pattern hints

const MANIFEST_FILES = new Set([
  'package.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb',
  'pyproject.toml', 'requirements.txt', 'poetry.lock', 'Pipfile',
  'Cargo.toml', 'Cargo.lock', 'go.mod', 'go.sum',
  'pom.xml', 'build.gradle', 'build.gradle.kts',
  'composer.json', 'composer.lock', 'Gemfile', 'Gemfile.lock',
  'pubspec.yaml', 'Dockerfile', 'docker-compose.yml', 'docker-compose.yaml',
  'Chart.yaml', 'Pulumi.yaml', 'Jenkinsfile', '.gitlab-ci.yml',
  'azure-pipelines.yml', 'prometheus.yml', 'loki-config.yml',
  'vercel.json', 'firebase.json', 'firestore.rules', 'netlify.toml'
]);

const EXT_LANG = {
  '.js': 'JavaScript', '.mjs': 'JavaScript', '.cjs': 'JavaScript', '.jsx': 'JavaScript (React)',
  '.ts': 'TypeScript', '.mts': 'TypeScript', '.tsx': 'TypeScript (React)',
  '.py': 'Python', '.go': 'Go', '.rs': 'Rust', '.java': 'Java', '.kt': 'Kotlin',
  '.php': 'PHP', '.rb': 'Ruby', '.cs': 'C#', '.swift': 'Swift',
  '.c': 'C', '.cpp': 'C++', '.h': 'C/C++ Header',
  '.sql': 'SQL', '.tf': 'Terraform', '.yaml': 'YAML', '.yml': 'YAML',
  '.html': 'HTML', '.css': 'CSS', '.sh': 'Shell', '.ps1': 'PowerShell'
};

const SECRET_PATTERNS = [
  { id: 'SEC-AWS-KEY', name: 'AWS Access Key ID', regex: /\b(AKIA[0-9A-Z]{16})\b/g },
  { id: 'SEC-GH-PAT', name: 'GitHub Personal Access Token', regex: /\b(ghp_[A-Za-z0-9]{20,})\b/g },
  { id: 'SEC-STRIPE-LIVE', name: 'Stripe Live Secret Key', regex: /\b(sk_live_[A-Za-z0-9]{16,})\b/g },
  { id: 'SEC-GOOGLE-API', name: 'Google API Key', regex: /\b(AIza[0-9A-Za-z\-_]{35})\b/g },
  { id: 'SEC-PRIVATE-KEY', name: 'Private Key Block', regex: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)/g },
  { id: 'SEC-GENERIC-ASSIGN', name: 'Hardcoded Secret Assignment', regex: /\b(?:API_KEY|SECRET_KEY|JWT_SECRET|DB_PASSWORD|PRIVATE_KEY|ACCESS_TOKEN)\s*[:=]\s*['"`]([A-Za-z0-9_\-\.\/+=]{12,})['"`]/gi }
];

const SINK_PATTERNS = [
  { id: 'HINT-EVAL', category: 'Code Execution / XSS', regex: /\beval\s*\(/g },
  { id: 'HINT-INNERHTML', category: 'DOM XSS', regex: /\.innerHTML\s*=|dangerouslySetInnerHTML/g },
  { id: 'HINT-EXEC', category: 'Command Injection Candidate', regex: /\b(?:execSync|exec)\s*\(|child_process/g },
  { id: 'HINT-SQL-INTERP', category: 'SQL Injection Candidate', regex: /(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*\$\{[^}]+\}/gi },
  { id: 'HINT-TLS-DISABLED', category: 'TLS Verification Disabled', regex: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"`]?0/g },
  { id: 'HINT-CORS-WILDCARD', category: 'Permissive CORS Candidate', regex: /Access-Control-Allow-Origin['"`\s:,]*['"`]\*['"`]|origin\s*:\s*['"`]\*['"`]/g },
  { id: 'HINT-AI-PROMPT-INTERP', category: 'AI Prompt Injection Candidate', regex: /(?:systemPrompt|system_prompt|instructions)\s*[\+=:]\s*.*\$\{/gi },
  { id: 'HINT-GHA-UNPINNED', category: 'CI/CD Unpinned Action Candidate', regex: /uses:\s+[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@(?:main|master|v\d+(?:\.\d+)*)\b/g },
  { id: 'HINT-GHA-PRT', category: 'CI/CD Untrusted PR Trigger', regex: /\bpull_request_target\b/g },
  { id: 'HINT-GHA-WRITEALL', category: 'CI/CD Excessive Permissions', regex: /permissions:\s*write-all\b/g },
  { id: 'HINT-DOCKER-ROOT', category: 'Container Running as Root', regex: /^\s*USER\s+root\b/gm },
  { id: 'HINT-K8S-PRIV', category: 'K8s Privileged / Escalation Container', regex: /\b(?:privileged|allowPrivilegeEscalation)\s*:\s*true\b/g },
  { id: 'HINT-IAC-PUBLIC-CIDR', category: 'IaC Public Network Exposure', regex: /(?:0\.0\.0\.0\/0|::\/0)/g },
  { id: 'HINT-TRUST-PROXY-WILDCARD', category: 'Wildcard Proxy Trust (IP Spoofing Risk)', regex: /app\.set\s*\(\s*['"`]trust proxy['"`]\s*,\s*true\s*\)|['"`]trust proxy['"`]\s*:\s*true\b/g }
];

const TOOLS_TO_PROBE = [
  { name: 'semgrep', area: 'SAST', cmd: 'semgrep' },
  { name: 'codeql', area: 'SAST (Data-flow)', cmd: 'codeql' },
  { name: 'gitleaks', area: 'Secret Detection', cmd: 'gitleaks' },
  { name: 'trufflehog', area: 'Secret Detection', cmd: 'trufflehog' },
  { name: 'osv-scanner', area: 'SCA / Dependencies', cmd: 'osv-scanner' },
  { name: 'trivy', area: 'Container / IaC / SCA', cmd: 'trivy' },
  { name: 'snyk', area: 'SCA / Agent Scan', cmd: 'snyk' },
  { name: 'checkov', area: 'IaC Security', cmd: 'checkov' },
  { name: 'zaproxy', area: 'DAST', cmd: process.platform === 'win32' ? 'zap.bat' : 'zap.sh' },
  { name: 'npm', area: 'Node SCA (npm audit)', cmd: 'npm' },
  { name: 'pip-audit', area: 'Python SCA', cmd: 'pip-audit' },
  { name: 'cargo-audit', area: 'Rust SCA', cmd: 'cargo-audit' },
  { name: 'govulncheck', area: 'Go SCA', cmd: 'govulncheck' },
  { name: 'git', area: 'VCS / History', cmd: 'git' },
  { name: 'syft', area: 'SBOM Generation', cmd: 'syft' },
  { name: 'prowler', area: 'Cloud Security', cmd: 'prowler' },
  { name: 'kubescape', area: 'Kubernetes Security', cmd: 'kubescape' },
  { name: 'kube-bench', area: 'K8s CIS Benchmark', cmd: 'kube-bench' },
  { name: 'falco', area: 'Runtime Security', cmd: 'falco' },
  { name: 'opa', area: 'Policy as Code', cmd: 'opa' },
  { name: 'conftest', area: 'IaC/Config Policy', cmd: 'conftest' },
  { name: 'dockle', area: 'Container Linter', cmd: 'dockle' },
  { name: 'zizmor', area: 'GitHub Actions SAST', cmd: 'zizmor' },
  { name: 'docker', area: 'Container Runtime', cmd: 'docker' },
  { name: 'kubectl', area: 'Kubernetes CLI', cmd: 'kubectl' },
  { name: 'helm', area: 'Helm CLI', cmd: 'helm' },
  { name: 'terraform', area: 'IaC (Terraform)', cmd: 'terraform' },
  { name: 'tofu', area: 'IaC (OpenTofu)', cmd: 'tofu' },
  { name: 'aws', area: 'Cloud CLI (AWS)', cmd: 'aws' },
  { name: 'gcloud', area: 'Cloud CLI (GCP)', cmd: 'gcloud' },
  { name: 'az', area: 'Cloud CLI (Azure)', cmd: 'az' }
];

function parseArgs(argv) {
  let target = '.';
  let json = false;
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === '--target' && argv[i + 1]) {
      target = argv[++i];
    } else if (argv[i] === '--json') {
      json = true;
    }
  }
  return { target: path.resolve(target), json };
}

function probeCommand(cmd) {
  const finder = process.platform === 'win32' ? 'where.exe' : 'which';
  try {
    const out = execFileSync(finder, [cmd], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    const firstLine = out.split(/\r?\n/).map(s => s.trim()).find(Boolean);
    return { available: true, path: firstLine || cmd };
  } catch {
    return { available: false, path: null };
  }
}

function redactValue(val) {
  if (!val || val.length <= 8) return '****';
  return `${val.slice(0, 4)}...${val.slice(-2)} (REDACTED)`;
}

function walkDir(rootDir) {
  const files = [];
  let truncated = false;
  const stack = [rootDir];

  while (stack.length > 0) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) {
          stack.push(fullPath);
        }
      } else if (entry.isFile()) {
        files.push(fullPath);
        if (files.length >= MAX_FILES) {
          truncated = true;
          return { files, truncated };
        }
      }
    }
  }
  return { files, truncated };
}

function detectFrameworksFromPackageJson(pkgPath, rootDir) {
  const frameworks = new Set();
  const aiPackages = new Set();
  const databases = new Set();
  const authPackages = new Set();
  const rateLimitPackages = new Set();
  const cachePackages = new Set();

  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
    const depNames = Object.keys(allDeps);

    const mapMatch = (pkgName, set, label) => {
      if (depNames.some(d => d === pkgName || d.startsWith(`${pkgName}/`))) set.add(label);
    };

    mapMatch('next', frameworks, 'Next.js');
    mapMatch('react', frameworks, 'React');
    mapMatch('vue', frameworks, 'Vue');
    mapMatch('@angular/core', frameworks, 'Angular');
    mapMatch('express', frameworks, 'Express');
    mapMatch('fastify', frameworks, 'Fastify');
    mapMatch('@nestjs/core', frameworks, 'NestJS');
    mapMatch('hono', frameworks, 'Hono');

    mapMatch('prisma', databases, 'Prisma');
    mapMatch('@prisma/client', databases, 'Prisma');
    mapMatch('@supabase/supabase-js', databases, 'Supabase');
    mapMatch('mongoose', databases, 'MongoDB (Mongoose)');
    mapMatch('pg', databases, 'PostgreSQL (pg)');
    mapMatch('mysql2', databases, 'MySQL');
    mapMatch('firebase', databases, 'Firebase');
    mapMatch('firebase-admin', databases, 'Firebase Admin');

    mapMatch('next-auth', authPackages, 'NextAuth / Auth.js');
    mapMatch('@clerk/nextjs', authPackages, 'Clerk');
    mapMatch('better-auth', authPackages, 'Better Auth');
    mapMatch('passport', authPackages, 'Passport.js');
    mapMatch('jsonwebtoken', authPackages, 'JWT (jsonwebtoken)');

    mapMatch('openai', aiPackages, 'OpenAI SDK');
    mapMatch('@anthropic-ai/sdk', aiPackages, 'Anthropic SDK');
    mapMatch('@google/genai', aiPackages, 'Google GenAI SDK');
    mapMatch('ai', aiPackages, 'Vercel AI SDK');
    mapMatch('langchain', aiPackages, 'LangChain');
    mapMatch('@modelcontextprotocol/sdk', aiPackages, 'MCP SDK');

    mapMatch('express-rate-limit', rateLimitPackages, 'express-rate-limit');
    mapMatch('rate-limiter-flexible', rateLimitPackages, 'rate-limiter-flexible');
    mapMatch('@upstash/ratelimit', rateLimitPackages, '@upstash/ratelimit');
    mapMatch('@fastify/rate-limit', rateLimitPackages, '@fastify/rate-limit');
    mapMatch('@nestjs/throttler', rateLimitPackages, '@nestjs/throttler');
    mapMatch('bottleneck', rateLimitPackages, 'Bottleneck');

    mapMatch('redis', cachePackages, 'Redis');
    mapMatch('ioredis', cachePackages, 'ioredis');
    mapMatch('@upstash/redis', cachePackages, 'Upstash Redis');
    mapMatch('memcached', cachePackages, 'Memcached');

    return {
      relPath: path.relative(rootDir, pkgPath),
      frameworks: [...frameworks],
      databases: [...databases],
      authPackages: [...authPackages],
      aiPackages: [...aiPackages],
      rateLimitPackages: [...rateLimitPackages],
      cachePackages: [...cachePackages]
    };
  } catch {
    return null;
  }
}

function scanFileForHints(filePath, rootDir) {
  const relPath = path.relative(rootDir, filePath).replace(/\\/g, '/');
  const ext = path.extname(filePath).toLowerCase();
  const base = path.basename(filePath);
  const scannableExts = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.tsx', '.py', '.go', '.rs', '.java', '.php', '.rb', '.cs', '.json', '.yaml', '.yml', '.tf', '.hcl', '.sh', '.txt', '.md']);
  // Never read or report any variable names/values from .env files
  if (base === '.env' || base.startsWith('.env.') || ext === '.env') {
    return { secrets: [], sinks: [] };
  }
  if (!scannableExts.has(ext) && !base.startsWith('Dockerfile') && base !== 'Jenkinsfile') {
    return { secrets: [], sinks: [] };
  }

  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch {
    return { secrets: [], sinks: [] };
  }
  if (stat.size > MAX_SCAN_FILE_BYTES) {
    return { secrets: [], sinks: [] };
  }

  let content;
  try {
    content = fs.readFileSync(filePath, 'utf8');
  } catch {
    return { secrets: [], sinks: [] };
  }

  const lines = content.split(/\r?\n/);
  const secrets = [];
  const sinks = [];

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const lineNum = idx + 1;

    for (const pat of SECRET_PATTERNS) {
      pat.regex.lastIndex = 0;
      let match;
      while ((match = pat.regex.exec(line)) !== null) {
        const raw = match[1] || match[0];
        // Skip obvious placeholders
        if (/^(?:your_|example|placeholder|changeme|dummy|test_only|xxxx)/i.test(raw)) continue;
        secrets.push({
          id: pat.id,
          name: pat.name,
          file: relPath,
          line: lineNum,
          redactedMatch: redactValue(raw),
          status: 'NEEDS_VALIDATION'
        });
      }
    }

    // Only scan code files for sink hints (skip markdown/json docs)
    if (ext !== '.md' && ext !== '.json' && ext !== '.txt') {
      for (const sink of SINK_PATTERNS) {
        sink.regex.lastIndex = 0;
        if (sink.regex.test(line)) {
          sinks.push({
            id: sink.id,
            category: sink.category,
            file: relPath,
            line: lineNum,
            status: 'NEEDS_VALIDATION'
          });
        }
      }
    }
  }

  return { secrets, sinks };
}

function runRecon(targetDir) {
  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    throw new Error(`Target directory does not exist or is not a directory: ${targetDir}`);
  }

  const { files, truncated } = walkDir(targetDir);
  const langCounts = {};
  const manifests = [];
  const envFiles = [];
  const ciFiles = [];
  const devopsFiles = [];
  const mcpFiles = [];
  const pkgInsights = [];
  const candidateSecrets = [];
  const candidateSinks = [];

  for (const f of files) {
    const base = path.basename(f);
    const rel = path.relative(targetDir, f).replace(/\\/g, '/');
    const ext = path.extname(f).toLowerCase();

    if (EXT_LANG[ext]) {
      langCounts[EXT_LANG[ext]] = (langCounts[EXT_LANG[ext]] || 0) + 1;
    }
    if (MANIFEST_FILES.has(base) || base.endsWith('.csproj')) {
      manifests.push(rel);
    }
    if (base === '.env' || base.startsWith('.env.')) {
      envFiles.push(rel);
    }
    if (rel.includes('.github/workflows/') || rel.includes('.circleci/') || base === '.gitlab-ci.yml' || base === 'Jenkinsfile' || base === 'azure-pipelines.yml') {
      ciFiles.push(rel);
    }
    if (ext === '.tf' || ext === '.hcl' || base.startsWith('Dockerfile') || base.includes('docker-compose') || base === 'Chart.yaml' || base === 'Pulumi.yaml' || rel.includes('k8s/') || rel.includes('kubernetes/')) {
      devopsFiles.push(rel);
    }
    if (base.toLowerCase().includes('mcp') && (ext === '.json' || ext === '.yaml' || ext === '.yml')) {
      mcpFiles.push(rel);
    }
    if (base === 'package.json') {
      const info = detectFrameworksFromPackageJson(f, targetDir);
      if (info) pkgInsights.push(info);
    }

    const hints = scanFileForHints(f, targetDir);
    candidateSecrets.push(...hints.secrets);
    candidateSinks.push(...hints.sinks);
  }

  const tools = TOOLS_TO_PROBE.map(t => ({
    name: t.name,
    area: t.area,
    ...probeCommand(t.cmd)
  }));

  return {
    targetDir,
    scannedFilesCount: files.length,
    truncated,
    languages: langCounts,
    manifests,
    envFiles,
    ciFiles,
    devopsFiles,
    mcpFiles,
    packageInsights: pkgInsights,
    tools,
    candidateSecrets,
    candidateSinks
  };
}

function formatMarkdown(report) {
  const out = [];
  out.push(`# Security Reconnaissance Summary`);
  out.push(`- **Target**: \`${report.targetDir}\``);
  out.push(`- **Files Scanned**: ${report.scannedFilesCount}${report.truncated ? ' (truncated at limit)' : ''}`);
  out.push(`- **Languages**: ${Object.entries(report.languages).map(([k, v]) => `${k} (${v})`).join(', ') || 'None detected'}`);
  out.push(`- **Manifests / Infra**: ${report.manifests.join(', ') || 'None'}`);
  out.push(`- **Env Files Found**: ${report.envFiles.join(', ') || 'None'} *(values not read)*`);
  out.push(`- **CI/CD Files**: ${report.ciFiles.join(', ') || 'None'}`);
  out.push(`- **DevOps / IaC / K8s Files**: ${report.devopsFiles.join(', ') || 'None'}`);
  out.push(`- **MCP / Agent Configs**: ${report.mcpFiles.join(', ') || 'None'}`);

  if (report.packageInsights.length > 0) {
    out.push(`\n## Package Insights`);
    for (const p of report.packageInsights) {
      const extra = [];
      if (p.rateLimitPackages?.length) extra.push(`RateLimit=[${p.rateLimitPackages.join(', ')}]`);
      if (p.cachePackages?.length) extra.push(`Cache=[${p.cachePackages.join(', ')}]`);
      const suffix = extra.length ? ` | ${extra.join(' | ')}` : '';
      out.push(`- **${p.relPath}**: Frameworks=[${p.frameworks.join(', ')}] | DB=[${p.databases.join(', ')}] | Auth=[${p.authPackages.join(', ')}] | AI=[${p.aiPackages.join(', ')}]${suffix}`);
    }
  }

  out.push(`\n## Tool Availability`);
  for (const t of report.tools) {
    out.push(`- **${t.name}** (${t.area}): ${t.available ? `AVAILABLE (\`${t.path}\`)` : 'UNAVAILABLE'}`);
  }

  out.push(`\n## Candidate Hints (Requires Phase 6 Independent Verification)`);
  out.push(`- **Secret Candidates**: ${report.candidateSecrets.length}`);
  for (const s of report.candidateSecrets.slice(0, 25)) {
    out.push(`  - [${s.id}] ${s.name} at \`${s.file}:${s.line}\` -> \`${s.redactedMatch}\` (${s.status})`);
  }
  out.push(`- **Code Sink Candidates**: ${report.candidateSinks.length}`);
  for (const k of report.candidateSinks.slice(0, 25)) {
    out.push(`  - [${k.id}] ${k.category} at \`${k.file}:${k.line}\` (${k.status})`);
  }

  return out.join('\n');
}

const { target, json } = parseArgs(process.argv);
try {
  const result = runRecon(target);
  console.log(json ? JSON.stringify(result, null, 2) : formatMarkdown(result));
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
