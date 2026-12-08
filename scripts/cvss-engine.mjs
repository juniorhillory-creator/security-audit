#!/usr/bin/env node
/**
 * cvss-engine.mjs
 * Centralized, evidence-driven CVSS v4.0 (primary) & v3.1 (compatibility) scoring engine
 * backed by ae-cvss-calculator (official FIRST specification implementation).
 */

import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { Cvss4P0, Cvss3P1 } = require('ae-cvss-calculator');

const V4_BASE = {
  AV: ['N', 'A', 'L', 'P'],
  AC: ['L', 'H'],
  AT: ['N', 'P'],
  PR: ['N', 'L', 'H'],
  UI: ['N', 'P', 'A'],
  VC: ['H', 'L', 'N'],
  VI: ['H', 'L', 'N'],
  VA: ['H', 'L', 'N'],
  SC: ['H', 'L', 'N'],
  SI: ['H', 'L', 'N'],
  SA: ['H', 'L', 'N']
};

const V4_THREAT = { E: ['X', 'A', 'P', 'U'] };
const V4_ENV = {
  CR: ['X', 'H', 'M', 'L'],
  IR: ['X', 'H', 'M', 'L'],
  AR: ['X', 'H', 'M', 'L'],
  MAV: ['X', 'N', 'A', 'L', 'P'],
  MAC: ['X', 'L', 'H'],
  MAT: ['X', 'N', 'P'],
  MPR: ['X', 'N', 'L', 'H'],
  MUI: ['X', 'N', 'P', 'A'],
  MVC: ['X', 'H', 'L', 'N'],
  MVI: ['X', 'H', 'L', 'N'],
  MVA: ['X', 'H', 'L', 'N'],
  MSC: ['X', 'H', 'L', 'N'],
  MSI: ['X', 'H', 'L', 'N', 'S'],
  MSA: ['X', 'H', 'L', 'N', 'S']
};
const V4_SUPP = {
  S: ['X', 'N', 'P'],
  AU: ['X', 'N', 'Y'],
  R: ['X', 'A', 'U', 'I'],
  V: ['X', 'D', 'C'],
  RE: ['X', 'L', 'M', 'H'],
  U: ['X', 'Clear', 'Green', 'Amber', 'Red']
};

const V3_BASE = {
  AV: ['N', 'A', 'L', 'P'],
  AC: ['L', 'H'],
  PR: ['N', 'L', 'H'],
  UI: ['N', 'R'],
  S: ['U', 'C'],
  C: ['H', 'L', 'N'],
  I: ['H', 'L', 'N'],
  A: ['H', 'L', 'N']
};
const V3_TEMPORAL = {
  E: ['X', 'U', 'P', 'F', 'H'],
  RL: ['X', 'O', 'T', 'W', 'U'],
  RC: ['X', 'U', 'R', 'C']
};
const V3_ENV = {
  CR: ['X', 'L', 'M', 'H'],
  IR: ['X', 'L', 'M', 'H'],
  AR: ['X', 'L', 'M', 'H'],
  MAV: ['X', 'N', 'A', 'L', 'P'],
  MAC: ['X', 'L', 'H'],
  MPR: ['X', 'N', 'L', 'H'],
  MUI: ['X', 'N', 'R'],
  MS: ['X', 'U', 'C'],
  MC: ['X', 'H', 'L', 'N'],
  MI: ['X', 'H', 'L', 'N'],
  MA: ['X', 'H', 'L', 'N']
};

const V4_ALL = { ...V4_BASE, ...V4_THREAT, ...V4_ENV, ...V4_SUPP };
const V3_ALL = { ...V3_BASE, ...V3_TEMPORAL, ...V3_ENV };

export function severityFromScore(score) {
  if (score === null || score === undefined || Number.isNaN(score)) return null;
  if (score === 0) return 'None';
  if (score <= 3.9) return 'Low';
  if (score <= 6.9) return 'Medium';
  if (score <= 8.9) return 'High';
  return 'Critical';
}

export function parseVector(vector) {
  if (typeof vector !== 'string' || !vector.trim()) {
    throw new Error('Vector must be a non-empty string');
  }
  const trimmed = vector.trim();
  const parts = trimmed.split('/');
  const prefix = parts[0];
  let version;
  if (prefix === 'CVSS:4.0') version = '4.0';
  else if (prefix === 'CVSS:3.1') version = '3.1';
  else throw new Error(`Unsupported or invalid CVSS vector prefix: ${prefix}`);

  const schema = version === '4.0' ? V4_ALL : V3_ALL;
  const baseSchema = version === '4.0' ? V4_BASE : V3_BASE;
  const metrics = {};

  for (let i = 1; i < parts.length; i++) {
    const seg = parts[i];
    const colonIdx = seg.indexOf(':');
    if (colonIdx <= 0) throw new Error(`Malformed vector segment: ${seg}`);
    const key = seg.slice(0, colonIdx);
    const val = seg.slice(colonIdx + 1);
    if (!Object.prototype.hasOwnProperty.call(schema, key)) {
      throw new Error(`Invalid CVSS ${version} metric '${key}' (possible cross-version mixing)`);
    }
    if (Object.prototype.hasOwnProperty.call(metrics, key)) {
      throw new Error(`Duplicate metric '${key}' in vector`);
    }
    if (!schema[key].includes(val)) {
      throw new Error(`Invalid value '${val}' for CVSS ${version} metric '${key}'`);
    }
    metrics[key] = val;
  }

  const missingBase = Object.keys(baseSchema).filter(k => !metrics[k]);
  return { version, metrics, missingBase };
}

function buildVector(version, metrics) {
  const order = version === '4.0'
    ? [...Object.keys(V4_BASE), ...Object.keys(V4_THREAT), ...Object.keys(V4_ENV), ...Object.keys(V4_SUPP)]
    : [...Object.keys(V3_BASE), ...Object.keys(V3_TEMPORAL), ...Object.keys(V3_ENV)];
  const baseKeys = version === '4.0' ? V4_BASE : V3_BASE;
  const segments = [`CVSS:${version}`];
  for (const k of order) {
    const v = metrics[k];
    if (!v) continue;
    if (!Object.prototype.hasOwnProperty.call(baseKeys, k) && (v === 'X' || v === 'NOT_APPLICABLE' || v === 'UNKNOWN')) {
      continue;
    }
    segments.push(`${k}:${v}`);
  }
  return segments.join('/');
}

function resolveScoreType(version, metrics) {
  if (version === '4.0') {
    const hasThreat = metrics.E && metrics.E !== 'X' && metrics.E !== 'UNKNOWN' && metrics.E !== 'NOT_APPLICABLE';
    const hasEnv = Object.keys(V4_ENV).some(k => metrics[k] && metrics[k] !== 'X' && metrics[k] !== 'UNKNOWN' && metrics[k] !== 'NOT_APPLICABLE');
    if (hasThreat && hasEnv) return 'CVSS-BTE';
    if (hasThreat) return 'CVSS-BT';
    if (hasEnv) return 'CVSS-BE';
    return 'CVSS-B';
  }
  const hasTemporal = Object.keys(V3_TEMPORAL).some(k => metrics[k] && metrics[k] !== 'X' && metrics[k] !== 'UNKNOWN' && metrics[k] !== 'NOT_APPLICABLE');
  const hasEnv = Object.keys(V3_ENV).some(k => metrics[k] && metrics[k] !== 'X' && metrics[k] !== 'UNKNOWN' && metrics[k] !== 'NOT_APPLICABLE');
  if (hasEnv) return 'ENVIRONMENTAL';
  if (hasTemporal) return 'TEMPORAL';
  return 'BASE';
}

export function calculateCvss(version, metricsOrVector) {
  const parsed = typeof metricsOrVector === 'string'
    ? parseVector(metricsOrVector)
    : validateMetricsObject(version, metricsOrVector);

  if (parsed.missingBase.length > 0) {
    throw new Error(`Missing required Base metrics for CVSS ${parsed.version}: ${parsed.missingBase.join(', ')}`);
  }

  const cleanVector = buildVector(parsed.version, parsed.metrics);
  const scoreType = resolveScoreType(parsed.version, parsed.metrics);

  let score;
  if (parsed.version === '4.0') {
    const calc = new Cvss4P0(cleanVector);
    const scores = calc.calculateScores();
    score = Number(scores.overall);
  } else {
    const calc = new Cvss3P1(cleanVector);
    const scores = calc.calculateScores();
    score = Number(scores.overall);
  }

  return {
    version: parsed.version,
    score_type: scoreType,
    score,
    severity: severityFromScore(score),
    vector: cleanVector,
    metrics: parsed.metrics
  };
}

function validateMetricsObject(version, metricsObj) {
  if (version !== '4.0' && version !== '3.1') {
    throw new Error(`Unsupported CVSS version: ${version}`);
  }
  if (!metricsObj || typeof metricsObj !== 'object') {
    throw new Error('metrics must be an object');
  }
  const schema = version === '4.0' ? V4_ALL : V3_ALL;
  const baseSchema = version === '4.0' ? V4_BASE : V3_BASE;
  const normalized = {};
  const missingBase = [];

  for (const [k, rawVal] of Object.entries(metricsObj)) {
    if (!Object.prototype.hasOwnProperty.call(schema, k)) {
      throw new Error(`Invalid metric '${k}' for CVSS ${version}`);
    }
    const val = String(rawVal);
    if (val === 'UNKNOWN' || val === 'NOT_APPLICABLE') {
      if (Object.prototype.hasOwnProperty.call(baseSchema, k)) {
        missingBase.push(k);
      }
      continue;
    }
    if (!schema[k].includes(val)) {
      throw new Error(`Invalid value '${val}' for CVSS ${version} metric '${k}'`);
    }
    normalized[k] = val;
  }

  for (const bk of Object.keys(baseSchema)) {
    if (!normalized[bk] && !missingBase.includes(bk)) {
      missingBase.push(bk);
    }
  }
  return { version, metrics: normalized, missingBase };
}

export function scoreFinding(input) {
  const {
    finding_id,
    title = '',
    affected_component = '',
    affected_location = '',
    verification_status = 'NEEDS_VALIDATION',
    applicable = true,
    cvss: cvssInput = {},
    evidence_confidence = 'LOW',
    business_risk = null,
    remediation_priority = null
  } = input || {};

  if (!finding_id) throw new Error('finding_id is required');
  if (!['CONFIRMED', 'NEEDS_VALIDATION', 'REJECTED'].includes(verification_status)) {
    throw new Error(`Invalid verification_status: ${verification_status}`);
  }

  const baseResult = {
    finding_id,
    ...(title ? { title } : {}),
    ...(affected_component ? { affected_component } : {}),
    ...(affected_location ? { affected_location } : {}),
    verification_status,
    cvss: {
      version: cvssInput.version ?? null,
      score_type: null,
      score: null,
      severity: null,
      vector: null,
      metrics: cvssInput.metrics || {},
      justifications: cvssInput.justifications || {},
      calculation_status: 'INCOMPLETE',
      missing_metrics: [],
      validation_errors: []
    },
    evidence_confidence,
    business_risk,
    remediation_priority
  };

  if (applicable === false) {
    baseResult.cvss.calculation_status = 'NON_CVSS';
    return baseResult;
  }
  if (verification_status === 'REJECTED') {
    baseResult.cvss.calculation_status = 'REJECTED';
    return baseResult;
  }

  const version = cvssInput.version || (cvssInput.vector?.startsWith('CVSS:3.1') ? '3.1' : '4.0');
  baseResult.cvss.version = version;

  let parsed;
  try {
    parsed = cvssInput.vector
      ? parseVector(cvssInput.vector)
      : validateMetricsObject(version, cvssInput.metrics || {});
  } catch (err) {
    baseResult.cvss.calculation_status = 'INCOMPLETE';
    baseResult.cvss.validation_errors.push(err.message);
    return baseResult;
  }

  if (parsed.missingBase.length > 0) {
    baseResult.cvss.calculation_status = 'INCOMPLETE';
    baseResult.cvss.missing_metrics = parsed.missingBase;
    return baseResult;
  }

  const justifications = cvssInput.justifications || {};
  const baseKeys = Object.keys(version === '4.0' ? V4_BASE : V3_BASE);
  let hasAssumedOrMissingJustification = false;

  for (const k of baseKeys) {
    const j = justifications[k];
    if (!j || !j.justification || !Array.isArray(j.evidence_references) || j.evidence_references.length === 0 || !j.component_affected) {
      hasAssumedOrMissingJustification = true;
      baseResult.cvss.validation_errors.push(`Missing complete justification/evidence for Base metric '${k}'`);
    } else if (j.assessment_source === 'ASSUMED' || j.assessment_source === 'UNKNOWN') {
      hasAssumedOrMissingJustification = true;
    }
  }

  const calc = calculateCvss(version, parsed.metrics);
  baseResult.cvss.score_type = calc.score_type;
  baseResult.cvss.score = calc.score;
  baseResult.cvss.severity = calc.severity;
  baseResult.cvss.vector = calc.vector;
  baseResult.cvss.metrics = calc.metrics;
  baseResult.cvss.calculation_status =
    verification_status === 'CONFIRMED' && !hasAssumedOrMissingJustification
      ? 'CALCULATED'
      : 'PROVISIONAL';

  return baseResult;
}

export function validateFindingResult(result) {
  const errors = [];
  if (!result || typeof result !== 'object') return ['Result must be an object'];
  for (const reqField of ['finding_id', 'verification_status', 'cvss', 'evidence_confidence', 'business_risk', 'remediation_priority']) {
    if (!(reqField in result)) errors.push(`Missing required top-level field: ${reqField}`);
  }
  if (!['CONFIRMED', 'NEEDS_VALIDATION', 'REJECTED'].includes(result.verification_status)) {
    errors.push(`Invalid verification_status: ${result.verification_status}`);
  }
  const c = result.cvss;
  if (!c || typeof c !== 'object') {
    errors.push('cvss must be an object');
  } else {
    if (!['CALCULATED', 'INCOMPLETE', 'PROVISIONAL', 'REJECTED', 'NON_CVSS'].includes(c.calculation_status)) {
      errors.push(`Invalid calculation_status: ${c.calculation_status}`);
    }
    if ((c.calculation_status === 'CALCULATED' || c.calculation_status === 'PROVISIONAL') && (typeof c.score !== 'number' || !c.vector || !c.severity)) {
      errors.push('CALCULATED/PROVISIONAL result must include numeric score, severity, and vector');
    }
    if (c.calculation_status === 'CALCULATED' && result.verification_status !== 'CONFIRMED') {
      errors.push('Only CONFIRMED findings may have calculation_status CALCULATED');
    }
  }
  return errors;
}

// CLI entry point
const isMain = (() => {
  if (!process.argv[1]) return false;
  const argvPath = fs.realpathSync(path.resolve(process.argv[1]));
  const selfPath = fs.realpathSync(fileURLToPath(import.meta.url));
  return process.platform === 'win32'
    ? argvPath.toLowerCase() === selfPath.toLowerCase()
    : argvPath === selfPath;
})();

if (isMain) {
  const args = process.argv.slice(2);
  const vecIdx = args.indexOf('--vector');
  const fileIdx = args.indexOf('--file');
  const useStdin = args.includes('--stdin');

  try {
    if (vecIdx !== -1 && args[vecIdx + 1]) {
      const parsed = parseVector(args[vecIdx + 1]);
      const res = calculateCvss(parsed.version, args[vecIdx + 1]);
      console.log(JSON.stringify(res, null, 2));
    } else if (fileIdx !== -1 && args[fileIdx + 1]) {
      const payload = JSON.parse(fs.readFileSync(args[fileIdx + 1], 'utf8'));
      const res = scoreFinding(payload);
      const schemaErrors = validateFindingResult(res);
      if (schemaErrors.length) throw new Error(schemaErrors.join('; '));
      console.log(JSON.stringify(res, null, 2));
    } else if (useStdin) {
      const raw = fs.readFileSync(0, 'utf8');
      const payload = JSON.parse(raw);
      const res = scoreFinding(payload);
      const schemaErrors = validateFindingResult(res);
      if (schemaErrors.length) throw new Error(schemaErrors.join('; '));
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.error('Usage: node cvss-engine.mjs --vector <CVSS_VECTOR> | --file <finding.json> | --stdin');
      process.exit(1);
    }
  } catch (err) {
    console.error(`CVSS Engine Error: ${err.message}`);
    process.exit(1);
  }
}
