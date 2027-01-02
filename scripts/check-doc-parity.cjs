#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { assessControls } = require('../lib/controls.cjs');
const { SKIP_REASONS } = require('../lib/workspace.cjs');
const { NEXT_LEGAL_STEPS } = require('./pg-defense.cjs');
const installer = require('./install-host.cjs');

const SCHEMA = 'node-pg-defense/doc-code-parity/v1';
const AUDIT_REPORT_SCHEMA = 'node-pg-defense/security-audit-report/v1';

const CLI_SCRIPTS = Object.freeze({
  'pg-defense.cjs': 'scripts/pg-defense.cjs',
  'install.cjs': 'scripts/install.cjs',
  'verify-postgres.cjs': 'scripts/verify-postgres.cjs',
  'verify-postgres-pqc.cjs': 'scripts/verify-postgres-pqc.cjs',
  'verify-pqc.cjs': 'scripts/verify-pqc.cjs',
  'verify-evidence.cjs': 'scripts/verify-evidence.cjs',
  'accept-evidence.cjs': 'scripts/accept-evidence.cjs',
  'check-doc-parity.cjs': 'scripts/check-doc-parity.cjs',
});

// Internal skip exceptions caught inside scanProject() and converted to SKIP_REASONS.
const INTERNAL_SKIP_ERROR_CODES = new Set([
  'BINARY_FILE',
  'INVALID_UTF8',
  'OVERSIZED_FILE',
  'UNREADABLE_FILE',
]);

const REQUIRED_SECURITY_MODULES = Object.freeze([
  'lib/workspace.cjs',
  'lib/refactor.cjs',
  'lib/controls.cjs',
  'lib/operation-input.cjs',
  'lib/operation-signature.cjs',
  'lib/readiness.cjs',
  'lib/request-shield.cjs',
  'lib/unicode.cjs',
  'lib/js-scan.cjs',
  'lib/js-parse.cjs',
  'lib/sql-scan.cjs',
  'lib/config-scan.cjs',
  'lib/conninfo.cjs',
  'lib/advisories.cjs',
  'lib/pqc-scan.cjs',
  'lib/pqc-kit.cjs',
  'lib/pqc-transparency.cjs',
  'lib/contracts.cjs',
  'lib/evidence-triangulation.cjs',
  'lib/evidence-receipt.cjs',
  'scripts/verify-evidence.cjs',
  'scripts/accept-evidence.cjs',
  'lib/report-coverage.cjs',
  'lib/warning-kind.cjs',
  'lib/report-text.cjs',
  'lib/sarif.cjs',
  'lib/tls-groups.cjs',
  'lib/sql-sites.cjs',
  'lib/site-findings.cjs',
  'lib/test-file.cjs',
  'lib/sites/project.cjs',
  'lib/sites/parse.cjs',
  'lib/sites/values.cjs',
  'lib/sites/interp.cjs',
  'lib/sites/library.cjs',
  'lib/sites/validators.cjs',
  'lib/sites/guards.cjs',
  'lib/sites/entries.cjs',
  'lib/sites/events.cjs',
  'lib/sites/graphql.cjs',
  'lib/sites/lodash.cjs',
  'lib/sites/replace.cjs',
  'lib/sites/pg-promise.cjs',
  'lib/sites/marks.cjs',
  'lib/sites/text-safety.cjs',
  'lib/sites/judge.cjs',
  'lib/sites/plpgsql.cjs',
  'lib/mlkem-kat.cjs',
  'lib/cctv-kat.cjs',
  'lib/xwing-kat.cjs',
  'lib/mldsa-kat.cjs',
  'lib/hpke-kat.cjs',
  'lib/pqc-runtime-evidence.cjs',
  'vendor/acorn.cjs',
  'vendor/babel-parser.cjs',
  'skills/node-pg-defense/SKILL.md',
  'scripts/verify-pqc.cjs',
  'scripts/verify-postgres-pqc.cjs',
  'scripts/check-doc-parity.cjs',
]);

const FINDING_FIVE_ELEMENTS = Object.freeze([
  'adversary_and_input',
  'guard',
  'trust_boundary',
  'broken_goal',
  'observed_result',
]);

const VALID_SEVERITIES = new Set(['blocking', 'major', 'minor']);
const VALID_STATUSES = new Set(['open', 'fixed']);
const VALID_VERDICTS = new Set(['PASS', 'FAIL']);

function readText(filePath) {
  return fs.readFileSync(filePath, 'utf8');
}

function extractCliFlagsFromScript(source) {
  const flags = new Set(['--help']);
  const re = /['"](--[a-z][a-z0-9-]*)['"]/g;
  for (const m of source.matchAll(re)) {
    flags.add(m[1]);
  }
  return flags;
}

function iterFencedBlocks(markdown) {
  const blocks = [];
  const lines = markdown.split(/\r?\n/);
  let openFence = null;
  let openLang = '';
  let current = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!openFence) {
      const m = trimmed.match(/^([`~]{3,})(.*)$/);
      if (m) {
        openFence = m[1];
        openLang = m[2].trim().toLowerCase();
        current = [];
      }
    } else if (
      trimmed.startsWith(openFence[0].repeat(openFence.length)) &&
      trimmed.replaceAll(openFence[0], '') === ''
    ) {
      blocks.push({ lang: openLang, lines: current });
      openFence = null;
      current = [];
    } else {
      current.push({ line: i + 1, text: lines[i] });
    }
  }
  return blocks;
}

function activeDocs(root) {
  const out = [];
  for (const rel of ['README.md', 'README.en.md', 'SECURITY.md', 'CONTRIBUTING.md', 'skills/node-pg-defense/SKILL.md']) {
    const p = path.join(root, rel);
    if (fs.existsSync(p)) out.push({ rel, full: p });
  }
  const docsDir = path.join(root, 'docs');
  if (fs.existsSync(docsDir)) {
    for (const name of fs.readdirSync(docsDir).sort()) {
      if (name.endsWith('.md')) {
        out.push({ rel: 'docs/' + name, full: path.join(docsDir, name) });
      }
    }
  }
  return out;
}

function checkCliFlagParity(root) {
  const scriptFlags = new Map();
  const missingScripts = [];
  for (const [base, rel] of Object.entries(CLI_SCRIPTS)) {
    const full = path.join(root, rel);
    if (!fs.existsSync(full)) {
      missingScripts.push(rel);
      continue;
    }
    scriptFlags.set(base, extractCliFlagsFromScript(readText(full)));
  }

  const docs = activeDocs(root).map((d) => ({ ...d, text: readText(d.full) }));
  const combinedText = docs.map((d) => d.text).join('\n');

  const undocumentedFlags = [];
  for (const [base, rel] of Object.entries(CLI_SCRIPTS)) {
    const flags = scriptFlags.get(base);
    if (!flags) continue;
    for (const flag of [...flags].sort()) {
      if (flag === '--help') continue;
      if (!combinedText.includes(flag)) {
        undocumentedFlags.push({ script: rel, flag });
      }
    }
  }

  const phantomDocFlags = [];
  let invocationsChecked = 0;
  const shellLangs = new Set(['', 'sh', 'bash', 'shell', 'zsh', 'console', 'text', 'powershell', 'pwsh']);
  const scriptCallRe = /(?:^|[\s/\\"'])([a-z0-9_-]+\.cjs)(?=[\s"']|$)/g;
  const flagRe = /(?<![\w-])(--[a-z][a-z0-9-]*)/g;

  function inspectCommandLine(docRel, lineNum, cmdText) {
    const trimmed = cmdText.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    for (const seg of trimmed.split(/\s*(?:&&|\|\||;|\|)\s*/)) {
      const knownMatches = [...seg.matchAll(scriptCallRe)].filter((m) => scriptFlags.has(m[1]));
      if (!knownMatches.length) continue;
      for (let idx = 0; idx < knownMatches.length; idx++) {
        const cur = knownMatches[idx];
        const scriptName = cur[1];
        const allowed = scriptFlags.get(scriptName);
        const tailEnd = idx + 1 < knownMatches.length ? knownMatches[idx + 1].index : seg.length;
        const tail = seg.slice(cur.index + cur[0].length, tailEnd);
        const foundFlags = [...tail.matchAll(flagRe)].map((m) => m[1]);
        if (!foundFlags.length) continue;
        invocationsChecked++;
        for (const fl of foundFlags) {
          if (!allowed.has(fl)) {
            phantomDocFlags.push({
              doc: docRel,
              line: lineNum,
              script: scriptName,
              flag: fl,
            });
          }
        }
      }
    }
  }

  for (const doc of docs) {
    const fencedLines = new Set();
    for (const block of iterFencedBlocks(doc.text)) {
      for (const entry of block.lines) fencedLines.add(entry.line);
      if (!shellLangs.has(block.lang)) continue;
      for (const entry of block.lines) {
        inspectCommandLine(doc.rel, entry.line, entry.text);
      }
    }
    // Also inspect inline backtick invocations outside fenced blocks (e.g., SKILL.md / README.md).
    const rawLines = doc.text.split(/\r?\n/);
    for (let i = 0; i < rawLines.length; i++) {
      if (fencedLines.has(i + 1)) continue;
      for (const m of rawLines[i].matchAll(/`([^`]+)`/g)) {
        inspectCommandLine(doc.rel, i + 1, m[1]);
      }
    }
  }

  return {
    ok: !missingScripts.length && !undocumentedFlags.length && !phantomDocFlags.length,
    scriptsChecked: scriptFlags.size,
    docsChecked: docs.length,
    invocationsChecked,
    missingScripts,
    undocumentedFlags,
    phantomDocFlags,
  };
}

function checkErrorCodeParity(root) {
  const emitted = new Set();
  for (const rel of ['lib/workspace.cjs', 'scripts/pg-defense.cjs', 'lib/operation-input.cjs', 'lib/operation-signature.cjs']) {
    const src = readText(path.join(root, rel));
    // Include explicit rethrows from the provider even though the kit defines
    // many other internal errors that do not cross the CLI boundary.
    for (const m of src.matchAll(/if \((\w+)\?\.code === '([A-Z][A-Z0-9_]+)'\) throw \1;/g)) {
      emitted.add(m[2]);
    }
    for (const m of src.matchAll(/(?<!\bfunction\s+)\bcodedError\([^)]*?,\s*['"]([A-Z][A-Z0-9_]+)['"]/g)) {
      emitted.add(m[1]);
    }
    for (const m of src.matchAll(/\.code\s*=\s*['"]([A-Z][A-Z0-9_]+)['"]/g)) {
      emitted.add(m[1]);
    }
  }

  const publicEmitted = new Set([...emitted].filter((c) => !INTERNAL_SKIP_ERROR_CODES.has(c)));
  const documentedSteps = new Set(Object.keys(NEXT_LEGAL_STEPS));
  const missingInNextSteps = [...publicEmitted].filter((c) => !documentedSteps.has(c)).sort();
  const deadNextSteps = [...documentedSteps].filter((c) => !publicEmitted.has(c)).sort();

  const protocolDoc = path.join(root, 'docs', 'security-audit-protocol.md');
  const protocolText = fs.existsSync(protocolDoc) ? readText(protocolDoc) : '';
  const missingInProtocolDoc = [...publicEmitted]
    .filter((c) => !protocolText.includes('`' + c + '`'))
    .sort();
  const missingSkipReasons = Object.keys(SKIP_REASONS)
    .filter((r) => !protocolText.includes('`' + r + '`'))
    .sort();

  return {
    ok:
      !missingInNextSteps.length &&
      !deadNextSteps.length &&
      !missingInProtocolDoc.length &&
      !missingSkipReasons.length,
    emittedPublicCount: publicEmitted.size,
    nextLegalStepsCount: documentedSteps.size,
    skipReasonsCount: Object.keys(SKIP_REASONS).length,
    missingInNextSteps,
    deadNextSteps,
    missingInProtocolDoc,
    missingSkipReasons,
  };
}

function checkControlCatalogueParity(root) {
  const controls = assessControls([]);
  const controlsMd = readText(path.join(root, 'docs', 'controls.md'));
  const [controlsSection, categoriesSection = ''] = controlsMd.split(/^##\s+분류별 번호/m);
  const docRows = new Map();
  for (const line of controlsSection.split(/\r?\n/)) {
    const m = line.match(/^\|\s*(\d{2})\s*\|\s*([^|]+?)\s*\|\s*(?:제한적 자동 수정|코드 검토|외부 증거)\s*\|/);
    if (m) docRows.set(m[1], m[2].trim());
  }

  const missingInDoc = [];
  const titleMismatches = [];
  for (const c of controls) {
    if (!docRows.has(c.id)) {
      missingInDoc.push(c.id);
    } else if (docRows.get(c.id) !== c.title) {
      titleMismatches.push({ id: c.id, codeTitle: c.title, docTitle: docRows.get(c.id) });
    }
  }
  const codeIds = new Set(controls.map((c) => c.id));
  const extraInDoc = [...docRows.keys()].filter((id) => !codeIds.has(id)).sort();

  const docCategories = new Map();
  for (const line of categoriesSection.split(/\r?\n/)) {
    const m = line.match(/^\|\s*(\d+)\s*\|\s*([^|]+?)\s*\|\s*\d{2}[–-]\d{2}\s*\|\s*(\d+)\s*\|/);
    if (m) docCategories.set(Number(m[1]), { name: m[2].trim(), count: Number(m[3]) });
  }
  const codeCategories = new Map();
  for (const c of controls) {
    const prev = codeCategories.get(c.categoryId) || { name: c.category, count: 0 };
    prev.count += 1;
    codeCategories.set(c.categoryId, prev);
  }
  const categoryMismatches = [];
  for (const [cid, info] of codeCategories.entries()) {
    const docInfo = docCategories.get(cid);
    if (!docInfo || docInfo.name !== info.name || docInfo.count !== info.count) {
      categoryMismatches.push({ categoryId: cid, code: info, doc: docInfo || null });
    }
  }
  for (const cid of docCategories.keys()) {
    if (!codeCategories.has(cid)) {
      categoryMismatches.push({ categoryId: cid, code: null, doc: docCategories.get(cid) });
    }
  }

  return {
    ok:
      !missingInDoc.length &&
      !extraInDoc.length &&
      !titleMismatches.length &&
      !categoryMismatches.length,
    controlsChecked: controls.length,
    categoriesChecked: codeCategories.size,
    missingInDoc,
    extraInDoc,
    titleMismatches,
    categoryMismatches,
  };
}

function checkHostControlParity(root) {
  const expectedControls = assessControls([]).length;
  const issues = [];
  // Match count claims in the shared skill, manifests and launch prompts. Ignore
  // individual control IDs, ranges, version numbers and unrelated test counts.
  const claim = /\b(\d+)(?:-controls?\b|\s+(?:Node\.js\s+(?:and\s+)?PostgreSQL\s+)?(?:defense\s+)?controls?\b|개\s*(?:방어\s*)?(?:항목|통제))/gi;
  function check(source, value, required = true) {
    const texts = Array.isArray(value) ? value : [value];
    const counts = texts.flatMap((text) =>
      typeof text === 'string' ? Array.from(text.matchAll(claim), (m) => Number(m[1])) : [],
    );
    if ((required && !counts.length) || counts.some((n) => n !== expectedControls)) {
      issues.push({ source, counts });
    }
  }

  for (const host of ['agy', 'claude', 'codex']) {
    check('scripts/install-host.cjs#' + host, installer.reviewPrompt(host));
  }
  for (const rel of ['README.md', 'README.en.md', 'skills/node-pg-defense/SKILL.md']) {
    check(rel, readText(path.join(root, rel)));
  }
  for (const rel of ['plugin.json', '.claude-plugin/plugin.json', '.codex-plugin/plugin.json',
    '.claude-plugin/marketplace.json']) {
    const manifest = JSON.parse(readText(path.join(root, rel)));
    check(rel + '#description', manifest.description);
    if (rel === 'plugin.json') {
      check(rel + '#suggestedPrompts', manifest.suggestedPrompts);
    } else if (rel === '.codex-plugin/plugin.json') {
      check(rel + '#interface.shortDescription', manifest.interface?.shortDescription);
      check(rel + '#interface.defaultPrompt', manifest.interface?.defaultPrompt, false);
    } else if (rel === '.claude-plugin/marketplace.json') {
      check(rel + '#plugins[0].description', manifest.plugins?.[0]?.description);
    }
  }
  return { ok: !issues.length, expectedControls, issues };
}

function checkSecurityClaimsParity(root) {
  const secPath = path.join(root, 'SECURITY.md');
  if (!fs.existsSync(secPath)) {
    return {
      ok: false,
      checkedPaths: 0,
      brokenSecurityPaths: ['SECURITY.md'],
      missingModuleDocs: [],
      missingModuleTests: [],
    };
  }
  const secText = readText(secPath);
  const tokens = [...new Set([...secText.matchAll(/`([^`\s]+)`/g)].map((m) => m[1]))].sort();
  let checkedPaths = 0;
  const brokenSecurityPaths = [];
  for (const tok of tokens) {
    if (tok.startsWith('http') || tok.startsWith('refs/') || tok.startsWith('.')) continue;
    const isRepoRef =
      /^(?:lib|scripts|skills|test|docs|vendor)\//.test(tok) || tok === 'SECURITY.md';
    if (!isRepoRef) continue;
    checkedPaths++;
    if (!fs.existsSync(path.join(root, tok))) {
      brokenSecurityPaths.push(tok);
    }
  }

  const testDir = path.join(root, 'test');
  const allTestText = fs.existsSync(testDir)
    ? fs
        .readdirSync(testDir)
        .filter((n) => n.endsWith('.test.cjs'))
        .sort()
        .map((n) => readText(path.join(testDir, n)))
        .join('\n')
    : '';

  const missingModuleDocs = [];
  const missingModuleTests = [];
  for (const rel of REQUIRED_SECURITY_MODULES) {
    if (!fs.existsSync(path.join(root, rel))) {
      brokenSecurityPaths.push(rel);
      continue;
    }
    const base = path.basename(rel);
    if (!secText.includes(rel) && !secText.includes(base)) {
      missingModuleDocs.push(rel);
    }
    if (!allTestText.includes(rel) && !allTestText.includes(base)) {
      missingModuleTests.push(rel);
    }
  }

  return {
    ok:
      !brokenSecurityPaths.length && !missingModuleDocs.length && !missingModuleTests.length,
    checkedPaths,
    modulesChecked: REQUIRED_SECURITY_MODULES.length,
    brokenSecurityPaths: [...new Set(brokenSecurityPaths)].sort(),
    missingModuleDocs,
    missingModuleTests,
  };
}

function checkBadgeParity(root) {
  const pkg = JSON.parse(readText(path.join(root, 'package.json')));
  const releaseBadge = readText(path.join(root, 'docs', 'art', 'badge-release.svg'));
  const controlsSvg = readText(path.join(root, 'docs', 'art', 'controls-by-category.svg'));
  const expectedControls = String(assessControls([]).length);
  const issues = [];
  if (!releaseBadge.includes('v' + pkg.version)) {
    issues.push('badge_release_version_mismatch');
  }
  if (!controlsSvg.includes(expectedControls)) {
    issues.push('controls_svg_missing_' + expectedControls);
  }
  return { ok: issues.length === 0, version: pkg.version, expectedControls: Number(expectedControls), issues };
}

function isNonEmptyString(val) {
  return typeof val === 'string' && val.trim().length > 0;
}

function normalizeCoveragePath(raw) {
  const norm = raw.trim().replace(/\\/g, '/').replace(/^(?:\.\/)+/, '').replace(/\/+$/, '');
  return norm || raw.trim();
}

function parseStringArray(val) {
  if (!Array.isArray(val)) return null;
  const out = [];
  for (const item of val) {
    if (!isNonEmptyString(item)) return null;
    out.push(item.trim());
  }
  return out;
}

function validateAuditReport(report) {
  const errors = [];
  if (!report || typeof report !== 'object' || Array.isArray(report)) {
    return { ok: false, errors: ['report_must_be_object'] };
  }
  if (report.schema !== AUDIT_REPORT_SCHEMA) errors.push('invalid_schema');
  const verdict = report.verdict;
  if (!VALID_VERDICTS.has(verdict)) errors.push('invalid_verdict');

  if (!report.claims_checked || typeof report.claims_checked !== 'object') {
    errors.push('missing_claims_checked');
  } else {
    if (report.claims_checked.forward_checked !== true) errors.push('forward_claims_not_checked');
    if (report.claims_checked.reverse_checked !== true) errors.push('reverse_claims_not_checked');
  }

  let readCleanCount = 0;
  if (!report.coverage || typeof report.coverage !== 'object') {
    errors.push('missing_coverage_matrix');
  } else {
    const sets = {};
    for (const bucket of ['read_clean', 'not_read', 'out_of_scope']) {
      const parsed = parseStringArray(report.coverage[bucket]);
      if (!parsed) {
        errors.push('invalid_coverage_' + bucket);
      } else {
        sets[bucket] = new Set(parsed.map(normalizeCoveragePath));
        if (bucket === 'read_clean') readCleanCount = sets[bucket].size;
      }
    }
    if (Object.keys(sets).length === 3) {
      if (verdict === 'PASS' && sets.read_clean.size === 0) {
        errors.push('pass_requires_nonempty_read_clean');
      }
      for (const [a, b] of [
        ['read_clean', 'not_read'],
        ['read_clean', 'out_of_scope'],
        ['not_read', 'out_of_scope'],
      ]) {
        for (const item of sets[a]) {
          if (sets[b].has(item)) {
            errors.push(`overlapping_coverage:${a}&${b}`);
            break;
          }
        }
      }
    }
  }

  let openHighSeverity = 0;
  if (!Array.isArray(report.findings)) {
    errors.push('findings_must_be_array');
  } else {
    report.findings.forEach((f, idx) => {
      if (!f || typeof f !== 'object' || Array.isArray(f)) {
        errors.push(`finding_${idx}_not_object`);
        return;
      }
      if (!VALID_SEVERITIES.has(f.severity)) errors.push(`finding_${idx}_invalid_severity`);
      if (!VALID_STATUSES.has(f.status)) errors.push(`finding_${idx}_invalid_status`);
      if ((f.severity === 'blocking' || f.severity === 'major') && f.status === 'open') {
        openHighSeverity++;
      }
      for (const field of FINDING_FIVE_ELEMENTS) {
        if (!isNonEmptyString(f[field])) errors.push(`finding_${idx}_missing_${field}`);
      }
      if (f.refutation_attempted !== true) errors.push(`finding_${idx}_missing_self_refutation`);
      if (!isNonEmptyString(f.refutation_summary)) {
        errors.push(`finding_${idx}_missing_refutation_summary`);
      }
      const variants = parseStringArray(f.variant_hunt_paths);
      if (!variants || !variants.length) errors.push(`finding_${idx}_missing_variant_hunt_paths`);
    });
  }

  if (verdict === 'PASS' && openHighSeverity > 0) {
    errors.push('pass_with_open_blocking_or_major_finding');
  }

  return {
    ok: errors.length === 0,
    verdict: VALID_VERDICTS.has(verdict) ? verdict : null,
    readCleanCount,
    findingCount: Array.isArray(report.findings) ? report.findings.length : 0,
    openHighSeverity,
    errors,
  };
}

function runParityChecks(root, options = {}) {
  const cliFlagParity = checkCliFlagParity(root);
  const errorCodeParity = checkErrorCodeParity(root);
  const controlCatalogueParity = checkControlCatalogueParity(root);
  const hostControlParity = checkHostControlParity(root);
  const securityClaimsParity = checkSecurityClaimsParity(root);
  const badgeParity = checkBadgeParity(root);
  let auditReport = null;
  if (options.auditReportPath) {
    const parsed = JSON.parse(readText(options.auditReportPath));
    auditReport = validateAuditReport(parsed);
  }
  const ok =
    cliFlagParity.ok &&
    errorCodeParity.ok &&
    controlCatalogueParity.ok &&
    hostControlParity.ok &&
    securityClaimsParity.ok &&
    badgeParity.ok &&
    (auditReport === null || (auditReport.ok && auditReport.verdict === 'PASS'));
  return {
    schema: SCHEMA,
    status: ok ? 'pass' : 'fail',
    cliFlagParity,
    errorCodeParity,
    controlCatalogueParity,
    hostControlParity,
    securityClaimsParity,
    badgeParity,
    auditReport,
  };
}

function main(argv) {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(
      'node scripts/check-doc-parity.cjs [--root <repo-directory>] [--audit-report <report.json>] [--json]',
    );
    return;
  }
  let root = path.resolve(__dirname, '..');
  let auditReportPath = null;
  let asJson = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') {
      asJson = true;
    } else if (arg === '--root' && argv[i + 1]) {
      root = path.resolve(argv[++i]);
    } else if (arg === '--audit-report' && argv[i + 1]) {
      auditReportPath = path.resolve(argv[++i]);
    } else {
      console.error('Unknown or incomplete option: ' + arg);
      process.exitCode = 2;
      return;
    }
  }
  try {
    const report = runParityChecks(root, { auditReportPath });
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `[${report.status.toUpperCase()}] cli=${report.cliFlagParity.ok} errors=${report.errorCodeParity.ok} controls=${report.controlCatalogueParity.ok} hosts=${report.hostControlParity.ok} security=${report.securityClaimsParity.ok} badges=${report.badgeParity.ok}` +
          (report.auditReport ? ` audit=${report.auditReport.ok && report.auditReport.verdict === 'PASS'}` : ''),
      );
    }
    if (report.status !== 'pass') process.exitCode = 1;
  } catch (err) {
    console.error(JSON.stringify({ schema: SCHEMA, status: 'error', error: err.name }));
    process.exitCode = 2;
  }
}

if (require.main === module) main(process.argv.slice(2));

module.exports = {
  SCHEMA,
  AUDIT_REPORT_SCHEMA,
  checkCliFlagParity,
  checkErrorCodeParity,
  checkControlCatalogueParity,
  checkHostControlParity,
  checkSecurityClaimsParity,
  checkBadgeParity,
  validateAuditReport,
  runParityChecks,
};
