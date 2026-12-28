// VibeCheck - mesure de la qualite de detection par regle sur le corpus etiquete.
// Usage : node scripts/mesure.js
//
// Corpus : tests/corpus/<ruleId>/(vuln-*|safe-*)...
//   - un fichier dont un segment de chemin commence par "vuln-" est vulnerable
//     et doit declencher la regle <ruleId> (et elle seule) ;
//   - un fichier dont un segment de chemin commence par "safe-" est sur et ne
//     doit declencher aucune regle ;
//   - l'extension (.js, .py, .json, ...) est passee telle quelle au moteur.
//
// Sortie : par regle, VP, FP, FN, precision, rappel, puis le detail des
// faux positifs et des faux negatifs, pour les rigueurs "standard" et
// "approfondi".

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanCode, OWASP_RULES } from '../public/engine-hybrid.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const corpusRoot = path.join(repoRoot, 'tests', 'corpus');

const KNOWN_RULES = new Map(OWASP_RULES.map(r => [r.id, r]));
const SENSITIVE_RULE = {
  id: 'owasp.a05.sensitivefile',
  title: 'Fichier sensible expose (regle virtuelle, hors OWASP_RULES)'
};

function listFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listFiles(abs));
    else if (entry.isFile()) out.push(abs);
  }
  return out.sort();
}

function loadCases() {
  if (!fs.existsSync(corpusRoot)) {
    console.error('[mesure] Dossier introuvable :', corpusRoot);
    process.exit(1);
  }
  const cases = [];
  const problems = [];
  for (const ruleDir of fs.readdirSync(corpusRoot, { withFileTypes: true }).filter(d => d.isDirectory()).sort((a, b) => a.name.localeCompare(b.name))) {
    const ruleId = ruleDir.name;
    if (!KNOWN_RULES.has(ruleId) && ruleId !== SENSITIVE_RULE.id) {
      problems.push(`Dossier de regle inconnu : ${ruleId}`);
      continue;
    }
    const rulePath = path.join(corpusRoot, ruleId);
    for (const abs of listFiles(rulePath)) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      const parts = path.relative(rulePath, abs).split(path.sep);
      const labelPart = parts.find(p => p.startsWith('vuln-') || p.startsWith('safe-'));
      if (!labelPart) {
        problems.push(`Fichier sans etiquette vuln-/safe- : ${rel}`);
        continue;
      }
      const label = labelPart.startsWith('vuln-') ? 'vuln' : 'safe';
      const code = fs.readFileSync(abs, 'utf8');
      cases.push({ ruleId, label, rel, filename: rel, code });
    }
  }
  if (problems.length) {
    for (const p of problems) console.error('[mesure] ' + p);
    process.exit(1);
  }
  return cases;
}

function emptyStats(ruleId) {
  return { ruleId, tp: 0, fp: 0, fn: 0 };
}

function fmt(v) {
  return Number.isFinite(v) ? v.toFixed(2) : ' n/a';
}

function measure(cases, rigor) {
  const ruleIds = Array.from(new Set(cases.map(c => c.ruleId)));
  const stats = new Map(ruleIds.map(id => [id, emptyStats(id)]));
  const fps = [];
  const fns = [];

  for (const c of cases) {
    const findings = scanCode(c.code, c.filename, null, { rigor });
    const actual = new Map();
    for (const f of findings) {
      if (!actual.has(f.ruleId)) actual.set(f.ruleId, f);
    }
    const expected = c.label === 'vuln' ? new Set([c.ruleId]) : new Set();
    for (const id of expected) {
      if (actual.has(id)) stats.get(c.ruleId).tp++;
      else {
        stats.get(c.ruleId).fn++;
        fns.push({ ruleId: c.ruleId, file: c.rel });
      }
    }
    for (const [id, f] of actual) {
      if (!expected.has(id)) {
        if (!stats.has(id)) stats.set(id, emptyStats(id));
        stats.get(id).fp++;
        fps.push({ ruleId: id, file: c.rel, line: f.line, expected: c.label === 'vuln' ? c.ruleId : 'aucune' });
      }
    }
  }

  // Ordre : regles OWASP dans l'ordre du moteur, puis regles virtuelles.
  const ordered = [...OWASP_RULES.map(r => r.id), SENSITIVE_RULE.id].filter(id => stats.has(id));
  for (const id of stats.keys()) if (!ordered.includes(id)) ordered.push(id);
  return { rigor, ordered, stats, fps, fns };
}

function printTable(result) {
  const rows = [];
  let TP = 0, FP = 0, FN = 0;
  for (const id of result.ordered) {
    const s = result.stats.get(id);
    const precision = s.tp + s.fp > 0 ? s.tp / (s.tp + s.fp) : NaN;
    const recall = s.tp + s.fn > 0 ? s.tp / (s.tp + s.fn) : NaN;
    TP += s.tp; FP += s.fp; FN += s.fn;
    rows.push([id, String(s.tp), String(s.fp), String(s.fn), fmt(precision), fmt(recall)]);
  }
  const widths = [24, 4, 4, 4, 9, 7];
  const headers = ['Regle', 'VP', 'FP', 'FN', 'Precis.', 'Rappel'];
  const line = cells => cells.map((c, i) => String(c).padEnd(widths[i])).join('  ');
  console.log(line(headers));
  console.log(widths.map(w => '-'.repeat(w)).join('  '));
  for (const r of rows) console.log(line(r));
  console.log(widths.map(w => '-'.repeat(w)).join('  '));
  const p = TP + FP > 0 ? TP / (TP + FP) : NaN;
  const r = TP + FN > 0 ? TP / (TP + FN) : NaN;
  console.log(line(['TOTAL', String(TP), String(FP), String(FN), fmt(p), fmt(r)]));
}

function printDetails(result) {
  console.log(`\n--- Faux positifs (${result.rigor}) : ${result.fps.length} ---`);
  if (!result.fps.length) console.log('  aucun');
  for (const fp of result.fps) {
    console.log(`  ${fp.ruleId}  ${fp.file}:${fp.line}  (attendu : ${fp.expected})`);
  }
  console.log(`--- Faux negatifs (${result.rigor}) : ${result.fns.length} ---`);
  if (!result.fns.length) console.log('  aucun');
  for (const fn of result.fns) {
    console.log(`  ${fn.ruleId}  ${fn.file}`);
  }
}

const cases = loadCases();
const vulnCount = cases.filter(c => c.label === 'vuln').length;
const safeCount = cases.length - vulnCount;
console.log(`Corpus : ${cases.length} extraits (${vulnCount} vulnerables, ${safeCount} surs), ${new Set(cases.map(c => c.ruleId)).size} regles.\n`);

for (const rigor of ['standard', 'approfondi']) {
  const result = measure(cases, rigor);
  console.log(`=== Rigueur ${rigor} ===`);
  printTable(result);
  printDetails(result);
  console.log('');
}
