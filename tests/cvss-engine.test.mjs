#!/usr/bin/env node
/**
 * cvss-engine.test.mjs
 * Comprehensive test suite for scripts/cvss-engine.mjs
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  calculateCvss,
  parseVector,
  scoreFinding,
  severityFromScore,
  validateFindingResult
} from '../scripts/cvss-engine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const schemaPath = path.resolve(__dirname, '..', 'references', 'cvss-finding.schema.json');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    console.log(`PASS: ${name}`);
    passed++;
  } catch (err) {
    console.error(`FAIL: ${name} -> ${err.message}`);
    failed++;
  }
}

function makeFullV4Justifications(overrides = {}) {
  const keys = ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA'];
  const out = {};
  for (const k of keys) {
    out[k] = {
      value: 'verified',
      justification: `Verified ${k} from code trace`,
      evidence_references: ['server.js:16'],
      component_affected: 'api-handler',
      assessment_source: 'VERIFIED',
      ...(overrides[k] || {})
    };
  }
  return out;
}

// 1. FIRST CVSS v4.0 reference examples
test('CVSS v4.0 FIRST reference vectors match official scores', () => {
  const c1 = calculateCvss('4.0', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
  assert.equal(c1.score, 9.3);
  assert.equal(c1.severity, 'Critical');
  assert.equal(c1.score_type, 'CVSS-B');

  const c2 = calculateCvss('4.0', 'CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
  assert.equal(c2.score, 8.5);
  assert.equal(c2.severity, 'High');

  const c3 = calculateCvss('4.0', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N');
  assert.equal(c3.score, 0.0);
  assert.equal(c3.severity, 'None');
});

// 2. FIRST CVSS v3.1 reference examples
test('CVSS v3.1 FIRST reference vectors match official scores', () => {
  const c1 = calculateCvss('3.1', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
  assert.equal(c1.score, 9.8);
  assert.equal(c1.severity, 'Critical');
  assert.equal(c1.score_type, 'BASE');

  const c2 = calculateCvss('3.1', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N');
  assert.equal(c2.score, 6.1);
  assert.equal(c2.severity, 'Medium');
});

// 3. Valid & invalid vector parsing + cross-version rejection
test('Invalid vectors, missing Base metrics, and cross-version mixing are rejected', () => {
  assert.throws(() => parseVector('CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P'));
  assert.throws(() => parseVector('CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'));
  assert.throws(() => parseVector('CVSS:4.0/AV:N/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'));
  assert.throws(() => parseVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/RL:O'));
  assert.throws(() => parseVector('CVSS:3.1/AV:N/AC:L/AT:N/PR:N/UI:N/S:U/C:H/I:H/A:H'));
  assert.throws(() => calculateCvss('4.0', 'CVSS:4.0/AV:N/AC:L'));
});

// 4. Severity boundaries
test('Official severity classification boundaries', () => {
  assert.equal(severityFromScore(0.0), 'None');
  assert.equal(severityFromScore(0.1), 'Low');
  assert.equal(severityFromScore(3.9), 'Low');
  assert.equal(severityFromScore(4.0), 'Medium');
  assert.equal(severityFromScore(6.9), 'Medium');
  assert.equal(severityFromScore(7.0), 'High');
  assert.equal(severityFromScore(8.9), 'High');
  assert.equal(severityFromScore(9.0), 'Critical');
  assert.equal(severityFromScore(10.0), 'Critical');
});

// 5. Threat, Environmental, and Supplemental metrics (CVSS-B / BT / BE / BTE)
test('CVSS v4.0 Threat, Environmental nomenclature and Supplemental non-scoring behavior', () => {
  const baseVec = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';
  const base = calculateCvss('4.0', baseVec);
  const bt = calculateCvss('4.0', `${baseVec}/E:U`);
  const be = calculateCvss('4.0', `${baseVec}/CR:L/IR:L/AR:L`);
  const bte = calculateCvss('4.0', `${baseVec}/E:A/CR:H`);
  const supp = calculateCvss('4.0', `${baseVec}/S:P/AU:Y/R:A/V:C/RE:H/U:Red`);

  assert.equal(bt.score_type, 'CVSS-BT');
  assert.ok(bt.score < base.score, 'Unproven exploit maturity should lower CVSS-BT score');
  assert.equal(be.score_type, 'CVSS-BE');
  assert.equal(bte.score_type, 'CVSS-BTE');
  assert.equal(supp.score, base.score, 'Supplemental metrics must not alter numerical score');
  assert.equal(supp.score_type, 'CVSS-B');
});

// 6. v3.1 Temporal & Environmental support
test('CVSS v3.1 Temporal and Environmental calculations', () => {
  const res = calculateCvss('3.1', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C');
  assert.equal(res.score_type, 'TEMPORAL');
  assert.equal(res.score, 8.8);
  assert.equal(res.severity, 'High');
});

// 7. Finding statuses & scoring statuses
test('Finding status vs. scoring status & evidence justification validation', () => {
  const baseMetrics = { AV: 'N', AC: 'L', AT: 'N', PR: 'N', UI: 'N', VC: 'H', VI: 'H', VA: 'H', SC: 'N', SI: 'N', SA: 'N' };

  const confirmedVerified = scoreFinding({
    finding_id: 'SEC-001',
    verification_status: 'CONFIRMED',
    cvss: { version: '4.0', metrics: baseMetrics, justifications: makeFullV4Justifications() },
    evidence_confidence: 'HIGH',
    business_risk: 'High business impact',
    remediation_priority: 'P0'
  });
  assert.equal(confirmedVerified.cvss.calculation_status, 'CALCULATED');
  assert.equal(confirmedVerified.cvss.score, 9.3);
  assert.deepEqual(validateFindingResult(confirmedVerified), []);

  const confirmedIncomplete = scoreFinding({
    finding_id: 'SEC-002',
    verification_status: 'CONFIRMED',
    cvss: { version: '4.0', metrics: { ...baseMetrics, AV: 'UNKNOWN' } },
    evidence_confidence: 'MEDIUM',
    business_risk: 'Medium',
    remediation_priority: 'P1'
  });
  assert.equal(confirmedIncomplete.cvss.calculation_status, 'INCOMPLETE');
  assert.equal(confirmedIncomplete.cvss.score, null);
  assert.ok(confirmedIncomplete.cvss.missing_metrics.includes('AV'));

  const provisional = scoreFinding({
    finding_id: 'SEC-003',
    verification_status: 'NEEDS_VALIDATION',
    cvss: { version: '4.0', metrics: baseMetrics, justifications: makeFullV4Justifications({ AV: { assessment_source: 'ASSUMED' } }) },
    evidence_confidence: 'LOW',
    business_risk: 'Medium',
    remediation_priority: 'P2'
  });
  assert.equal(provisional.cvss.calculation_status, 'PROVISIONAL');
  assert.equal(provisional.cvss.score, 9.3);

  const rejected = scoreFinding({ finding_id: 'SEC-004', verification_status: 'REJECTED' });
  assert.equal(rejected.cvss.calculation_status, 'REJECTED');
  assert.equal(rejected.cvss.score, null);

  const nonCvss = scoreFinding({ finding_id: 'SEC-005', verification_status: 'CONFIRMED', applicable: false });
  assert.equal(nonCvss.cvss.calculation_status, 'NON_CVSS');
  assert.equal(nonCvss.cvss.score, null);
});

// 8. Determinism, schema check, and Business Risk independence
test('Deterministic repeated calculations & Business Risk independence', () => {
  const schema = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  assert.ok(Array.isArray(schema.required));

  const metrics = { AV: 'N', AC: 'L', AT: 'N', PR: 'N', UI: 'N', VC: 'H', VI: 'H', VA: 'H', SC: 'N', SI: 'N', SA: 'N' };
  const r1 = scoreFinding({
    finding_id: 'SEC-010',
    verification_status: 'CONFIRMED',
    cvss: { version: '4.0', metrics, justifications: makeFullV4Justifications() },
    evidence_confidence: 'HIGH',
    business_risk: 'Low impact on internal test system',
    remediation_priority: 'P3'
  });
  const r2 = scoreFinding({
    finding_id: 'SEC-010',
    verification_status: 'CONFIRMED',
    cvss: { version: '4.0', metrics, justifications: makeFullV4Justifications() },
    evidence_confidence: 'HIGH',
    business_risk: 'Critical customer PII & regulatory exposure',
    remediation_priority: 'P0'
  });

  assert.equal(r1.cvss.score, r2.cvss.score);
  assert.equal(r1.cvss.vector, r2.cvss.vector);
  assert.notEqual(r1.business_risk, r2.business_risk);
  for (const field of schema.required) {
    assert.ok(field in r1, `Missing schema field ${field}`);
  }
});

// 9. CLI invocation with relative path (Windows casing / realpath regression test)
test('CLI outputs JSON when invoked with relative path', () => {
  const repoRoot = path.resolve(__dirname, '..');
  const out = execFileSync(
    process.execPath,
    ['scripts/cvss-engine.mjs', '--vector', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'],
    { cwd: repoRoot, encoding: 'utf8' }
  );
  const parsed = JSON.parse(out);
  assert.equal(parsed.score, 9.3);
  assert.equal(parsed.severity, 'Critical');
});

console.log(`\nCVSS Engine Tests: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
