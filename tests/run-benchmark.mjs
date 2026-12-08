#!/usr/bin/env node
/**
 * run-benchmark.mjs
 * Repeatable validation & benchmark suite for the /security-audit skill.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const skillRoot = path.resolve(__dirname, '..');
const reconScript = path.join(skillRoot, 'scripts', 'security-recon.mjs');
const vulnDir = path.join(__dirname, 'fixtures', 'vuln-app');
const secureDir = path.join(__dirname, 'fixtures', 'secure-app');

const requiredFiles = [
  'SKILL.md',
  'README.md',
  'scripts/security-recon.mjs',
  'scripts/cvss-engine.mjs',
  'tests/cvss-engine.test.mjs',
  'references/project-intelligence.md',
  'references/tool-orchestration.md',
  'references/audit-categories.md',
  'references/ai-llm-security.md',
  'references/verification-and-risk.md',
  'references/cvss-finding.schema.json',
  'references/specialists.md',
  'references/api-resource-exhaustion.md',
  'references/modes-and-mentorship.md',
  'references/devops-devsecops.md',
  'references/report-template.md'
];

let passed = 0;
let failed = 0;

function check(name, fn) {
  try {
    fn();
    console.log(`PASS: ${name}`);
    passed++;
  } catch (err) {
    console.error(`FAIL: ${name} -> ${err.message}`);
    failed++;
  }
}

// 1. Structural & Frontmatter Checks
check('Required plugin files exist', () => {
  for (const rel of requiredFiles) {
    const p = path.join(skillRoot, rel);
    assert.ok(fs.existsSync(p), `Missing file: ${rel}`);
  }
});

check('SKILL.md preserves name: security-audit frontmatter', () => {
  const content = fs.readFileSync(path.join(skillRoot, 'SKILL.md'), 'utf8');
  assert.match(content, /^---\r?\nname:\s*security-audit\r?\n/);
});

check('Three-tier API resource exhaustion docs & report template section exist', () => {
  const apiDoc = fs.readFileSync(path.join(skillRoot, 'references', 'api-resource-exhaustion.md'), 'utf8');
  assert.ok(apiDoc.includes('CASE 01') && apiDoc.includes('CASE 02') && apiDoc.includes('CASE 03'));
  assert.ok(apiDoc.includes('Fail-Open') && apiDoc.includes('Fail-Closed'));
  const tpl = fs.readFileSync(path.join(skillRoot, 'references', 'report-template.md'), 'utf8');
  assert.ok(tpl.includes('API Resource Exhaustion & Rate-Limiting Assessment'));
});

// 2. Benchmark on vuln-app
const t0 = Date.now();
const vulnRaw = execFileSync(process.execPath, [reconScript, '--target', vulnDir, '--json'], { encoding: 'utf8' });
const vulnMs = Date.now() - t0;
const vulnReport = JSON.parse(vulnRaw);

check('vuln-app: detects Express, Supabase, OpenAI SDK, and mcp.json', () => {
  assert.equal(vulnReport.packageInsights.length, 1);
  const pkg = vulnReport.packageInsights[0];
  assert.ok(pkg.frameworks.includes('Express'));
  assert.ok(pkg.databases.includes('Supabase'));
  assert.ok(pkg.aiPackages.includes('OpenAI SDK'));
  assert.ok(vulnReport.mcpFiles.includes('mcp.json'));
});

check('vuln-app: detects expected secret candidates and redacts raw values', () => {
  const ids = vulnReport.candidateSecrets.map(s => s.id);
  assert.ok(ids.includes('SEC-GH-PAT'), 'Expected SEC-GH-PAT');
  assert.ok(ids.includes('SEC-GENERIC-ASSIGN'), 'Expected SEC-GENERIC-ASSIGN');
  assert.ok(!vulnRaw.includes('ghp_TESTFAKE1234567890abcdefghij'), 'Raw GitHub token leaked in output!');
  assert.ok(!vulnRaw.includes('demo_secret_token_9876543210'), 'Raw API key leaked in output!');
});

check('vuln-app: detects .env presence without leaking any .env variable names or values', () => {
  assert.ok(vulnReport.envFiles.includes('.env'), 'Expected .env in envFiles');
  assert.ok(!vulnRaw.includes('TEST_ENV_VAR_DO_NOT_LEAK'), '.env variable name leaked in output!');
  assert.ok(!vulnRaw.includes('secret_val_12345'), '.env variable value leaked in output!');
});

check('vuln-app: detects expected sink candidates (SQLi, CORS, AI prompt, exec, DevOps)', () => {
  const ids = vulnReport.candidateSinks.map(s => s.id);
  assert.ok(ids.includes('HINT-SQL-INTERP'), 'Expected HINT-SQL-INTERP');
  assert.ok(ids.includes('HINT-CORS-WILDCARD'), 'Expected HINT-CORS-WILDCARD');
  assert.ok(ids.includes('HINT-AI-PROMPT-INTERP'), 'Expected HINT-AI-PROMPT-INTERP');
  assert.ok(ids.includes('HINT-EXEC'), 'Expected HINT-EXEC');
  assert.ok(ids.includes('HINT-GHA-UNPINNED'), 'Expected HINT-GHA-UNPINNED');
  assert.ok(ids.includes('HINT-GHA-PRT'), 'Expected HINT-GHA-PRT');
  assert.ok(ids.includes('HINT-GHA-WRITEALL'), 'Expected HINT-GHA-WRITEALL');
  assert.ok(ids.includes('HINT-DOCKER-ROOT'), 'Expected HINT-DOCKER-ROOT');
  assert.ok(ids.includes('HINT-K8S-PRIV'), 'Expected HINT-K8S-PRIV');
  assert.ok(ids.includes('HINT-IAC-PUBLIC-CIDR'), 'Expected HINT-IAC-PUBLIC-CIDR');
  assert.ok(vulnReport.ciFiles.includes('.github/workflows/ci.yml'), 'Expected CI workflow discovery');
  assert.ok(vulnReport.devopsFiles.includes('Dockerfile') && vulnReport.devopsFiles.includes('main.tf'), 'Expected DevOps/IaC discovery');
});

// 3. Benchmark on secure-app (false-positive check)
const t1 = Date.now();
const secureRaw = execFileSync(process.execPath, [reconScript, '--target', secureDir, '--json'], { encoding: 'utf8' });
const secureMs = Date.now() - t1;
const secureReport = JSON.parse(secureRaw);

check('secure-app: detects Express and PostgreSQL (pg)', () => {
  assert.equal(secureReport.packageInsights.length, 1);
  const pkg = secureReport.packageInsights[0];
  assert.ok(pkg.frameworks.includes('Express'));
  assert.ok(pkg.databases.includes('PostgreSQL (pg)'));
});

check('secure-app: zero false-positive secrets or sinks', () => {
  assert.equal(secureReport.candidateSecrets.length, 0, `Unexpected secrets: ${JSON.stringify(secureReport.candidateSecrets)}`);
  assert.equal(secureReport.candidateSinks.length, 0, `Unexpected sinks: ${JSON.stringify(secureReport.candidateSinks)}`);
});

// 4. Tool probe sanity check
check('Tool probe returns availability status for all configured tools', () => {
  assert.ok(Array.isArray(vulnReport.tools) && vulnReport.tools.length >= 10);
  for (const t of vulnReport.tools) {
    assert.equal(typeof t.available, 'boolean');
  }
});

const cvssTestOut = execFileSync(process.execPath, [path.join(__dirname, 'cvss-engine.test.mjs')], { encoding: 'utf8' });
check('CVSS engine test suite passes', () => {
  assert.match(cvssTestOut, /CVSS Engine Tests:\s+\d+\s+passed,\s+0\s+failed/);
});

console.log('\n=== Benchmark Summary ===');
console.log(`Checks: ${passed} passed, ${failed} failed`);
console.log(`vuln-app:   ${vulnReport.candidateSecrets.length} secret hints, ${vulnReport.candidateSinks.length} sink hints (${vulnMs} ms)`);
console.log(`secure-app: ${secureReport.candidateSecrets.length} secret hints, ${secureReport.candidateSinks.length} sink hints (${secureMs} ms)`);
console.log('Available tools:', vulnReport.tools.filter(t => t.available).map(t => t.name).join(', ') || 'None');
console.log('Unavailable tools:', vulnReport.tools.filter(t => !t.available).map(t => t.name).join(', ') || 'None');
console.log('Limitations: Static recon & pattern hints only; external SAST/DAST/SCA scanners not installed in current environment.');

if (failed > 0) process.exit(1);
