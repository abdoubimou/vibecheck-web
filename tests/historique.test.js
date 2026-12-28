import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import * as QUALITY from '../public/quality.js';
import { corriger } from '../public/correcteur.js';
import { scanCode } from '../public/engine-hybrid.js';

const APP_SOURCE = fs.readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');

// Charge app.js dans un contexte minimal : pas de DOM réel, seules les fonctions
// d'état (applyScanFindings, restoreFromHistory...) sont exercées.
function loadAppForTest() {
  const storage = new Map();
  const noop = () => {};
  const dummyElement = () => ({
    classList: { add: noop, remove: noop, toggle: noop, contains: () => false },
    style: {},
    setAttribute: noop,
    addEventListener: noop,
    appendChild: noop,
    append: noop,
    textContent: '',
    innerHTML: ''
  });
  const context = {
    console,
    document: {
      readyState: 'loading',
      addEventListener: noop,
      getElementById: () => null,
      querySelectorAll: () => [],
      createElement: dummyElement,
      body: { appendChild: noop }
    },
    localStorage: {
      getItem: key => (storage.has(key) ? storage.get(key) : null),
      setItem: (key, value) => { storage.set(key, String(value)); },
      removeItem: key => { storage.delete(key); },
      clear: () => storage.clear()
    },
    performance: { now: () => 0 },
    requestAnimationFrame: () => 0,
    cancelAnimationFrame: noop,
    setTimeout,
    clearTimeout
  };
  context.window = {
    VibeCheckQuality: QUALITY,
    addEventListener: noop,
    matchMedia: () => ({ matches: true, addEventListener: noop, removeEventListener: noop })
  };
  vm.createContext(context);
  vm.runInContext(APP_SOURCE, context, { filename: 'public/app.js' });
  for (const fn of ['renderScanSummary', 'renderReportView', 'showResults', 'updateEditorGutter', 'renderHistory']) {
    context[fn] = noop;
  }
  return { context, storage };
}

test('historique : restaurer une analyse corrigée garde les alertes corrigées et le score', () => {
  const filename = 'vuln.js';
  const code = Array.from({ length: 9 }, (_, i) => `ligne ${i + 1}`).join('\n');
  const raw = Array.from({ length: 9 }, (_, i) => ({
    ruleId: `regle-${i + 1}`,
    title: `Alerte ${i + 1}`,
    severity: i === 0 ? 'CRITIQUE' : i < 3 ? 'ÉLEVÉ' : i < 6 ? 'MOYEN' : 'FAIBLE',
    cwe: `CWE-${100 + i}`,
    line: i + 1,
    snippet: `ligne ${i + 1}`,
    desc: 'Description de test'
  }));

  // 1) Scan initial : 9 alertes ouvertes.
  // 2) Après corrections automatiques : seules 2 réapparaissent, 7 deviennent
  //    des alertes corrigées « fantômes » conservées dans resolvedFindings.
  const first = loadAppForTest();
  first.context.applyScanFindings(raw, code, filename, { reset: true });
  first.context.applyScanFindings(raw.slice(0, 2), code, filename);
  const savedState = vm.runInContext('STATE', first.context);
  assert.equal(savedState.findings.filter(f => f.status === 'open').length, 2);
  assert.equal(savedState.findings.filter(f => f.status === 'fixed').length, 7);

  // Entrée d'historique au format produit par saveToHistory().
  const entry = {
    filename,
    code,
    findings: savedState.findings,
    perfResult: savedState.perfResult,
    score: savedState.lastSecScore,
    vulns: 2,
    threshold: savedState.qualityThreshold,
    statuses: QUALITY.statusesForFile(savedState.findingStatuses, filename),
    resolvedFindings: savedState.resolvedFindings,
    date: '01/01/00 00:00',
    aiSummary: '',
    scanStats: savedState.lastScanStats
  };
  assert.equal(savedState.findings.length, 9, 'findings sauvegardés = 2 ouvertes + 7 corrigées');
  assert.equal(Object.values(entry.statuses).filter(s => s.source === 'auto').length, 7);

  // 3) Rechargement de la page : nouvel état vide, puis clic sur l'historique.
  const second = loadAppForTest();
  second.context.restoreFromHistory(entry);
  const restored = vm.runInContext('STATE', second.context);

  assert.equal(restored.findings.filter(f => f.status === 'open').length, 2, 'les 7 alertes corrigées ne doivent pas rouvrir');
  assert.equal(restored.findings.filter(f => f.status === 'fixed').length, 7, 'les 7 alertes corrigées restent corrigées');
  assert.equal(restored.lastSecScore, entry.score, 'le score restauré doit être identique au score sauvegardé');
});

test('historique : scénario complet correction, ré-analyse, score, sauvegarde et réouverture (eval reste manuel)', () => {
  const filename = 'vuln_complet.js';
  const code = [
    "const crypto = require('crypto');",
    'const API_KEY = "AIzaSySecretApiKey123456789Hardcoded";',
    "const query = `SELECT * FROM users WHERE name = '${name}'`;",
    'db.all(query);',
    "const hash = crypto.createHash('md5').update(contenu).digest('hex');",
    "res.cookie('session', token, { httpOnly: false });",
    'eval(userInput);',
    ''
  ].join('\n');
  const RIGOR = { rigor: 'approfondi' };
  const openIds = list => Array.from(list).filter(f => f.status === 'open').map(f => f.ruleId).sort();
  const fixedIds = list => Array.from(list).filter(f => f.status === 'fixed').map(f => f.ruleId).sort();

  // 1) Analyse initiale : 5 alertes ouvertes (SQLi, secret, MD5, cookie, eval).
  const app = loadAppForTest();
  const state = vm.runInContext('STATE', app.context);
  state.currentFile = { name: filename, code, language: 'javascript' };
  const beforeFindings = scanCode(code, filename, null, RIGOR);
  assert.deepEqual(beforeFindings.map(f => f.ruleId).sort(), [
    'owasp.a02.secrets', 'owasp.a02.weakcrypto', 'owasp.a03.sqli', 'owasp.a06.eval', 'owasp.a07.cookie'
  ]);
  const beforeQuality = app.context.applyScanFindings(beforeFindings, code, filename, { reset: true });
  const scoreBefore = state.lastSecScore;
  assert.equal(scoreBefore, 5, 'score initial : 100 - (25+25+25+10+10) = 5');
  assert.equal(beforeQuality.score, scoreBefore);
  assert.deepEqual(openIds(state.findings), [
    'owasp.a02.secrets', 'owasp.a02.weakcrypto', 'owasp.a03.sqli', 'owasp.a06.eval', 'owasp.a07.cookie'
  ]);
  assert.equal(fixedIds(state.findings).length, 0);
  assert.equal(state.qualityThreshold.thresholdMet, false);
  assert.equal(state.qualityThreshold.criticalOpen, 3);

  // 2) Correction avec correcteur.js : 4 correctifs automatiques, eval reste manuel.
  const plan = corriger(code, filename);
  assert.equal(plan.bilan.alertesAvant, 5);
  assert.equal(plan.bilan.corrigees, 4);
  assert.equal(plan.bilan.manuelles, 1);
  assert.equal(plan.appliquees.length, 4);
  assert.deepEqual(plan.appliquees.map(a => a.ruleId).sort(), [
    'owasp.a02.secrets', 'owasp.a02.weakcrypto', 'owasp.a03.sqli', 'owasp.a07.cookie'
  ]);
  assert.deepEqual(plan.restantes.map(r => r.ruleId), ['owasp.a06.eval']);
  assert.ok(plan.restantes[0].raison.length > 10, 'eval reste manuel avec une explication');
  assert.ok(plan.restantes[0].exemple, 'eval reste manuel avec un exemple de correction');
  assert.match(plan.code, /process\.env\.API_KEY/);
  assert.match(plan.code, /WHERE name = \?/);
  assert.match(plan.code, /sha256/);
  assert.match(plan.code, /httpOnly: true, secure: true, sameSite: 'strict'/);
  assert.match(plan.code, /eval\(userInput\)/, 'eval est conservé dans le code corrigé');

  // 3) Ré-analyse du code corrigé : eval seule ouverte, les 4 autres sont corrigées.
  state.currentFile.code = plan.code;
  const afterFindings = scanCode(plan.code, filename, null, RIGOR);
  assert.deepEqual(afterFindings.map(f => f.ruleId), ['owasp.a06.eval']);
  const afterQuality = app.context.applyScanFindings(afterFindings, plan.code, filename);
  const scoreAfter = state.lastSecScore;
  assert.equal(scoreAfter, afterQuality.score);
  assert.equal(scoreAfter, 58, 'score après : 100 - (25 eval ouverte + 2×25×0,25 + 2×10×0,25) = 58');
  assert.ok(scoreAfter > scoreBefore);
  assert.deepEqual(openIds(state.findings), ['owasp.a06.eval']);
  assert.deepEqual(fixedIds(state.findings), [
    'owasp.a02.secrets', 'owasp.a02.weakcrypto', 'owasp.a03.sqli', 'owasp.a07.cookie'
  ]);
  assert.equal(state.findings.filter(f => f.ruleId === 'owasp.a06.eval' && f.status === 'fixed').length, 0);
  assert.equal(state.qualityThreshold.thresholdMet, false);
  assert.equal(state.qualityThreshold.criticalOpen, 1);
  assert.equal(state.qualityThreshold.criticalFixed, 2);

  // 4) Enregistrement dans l'historique via saveToHistory().
  const openAfter = state.findings.filter(f => f.status === 'open');
  app.context.saveToHistory({
    filename,
    code: state.currentFile.code,
    findings: state.findings,
    perfResult: state.perfResult,
    score: scoreAfter,
    vulns: openAfter.length,
    threshold: state.qualityThreshold,
    statuses: QUALITY.statusesForFile(state.findingStatuses, filename),
    resolvedFindings: state.resolvedFindings,
    date: '01/01/00 00:00',
    aiSummary: '',
    scanStats: state.lastScanStats
  });
  const stored = JSON.parse(app.storage.get('vibecheck_history'));
  assert.equal(stored.length, 1);
  const saved = stored[0];
  assert.equal(saved.filename, filename);
  assert.equal(saved.code, plan.code);
  assert.equal(saved.score, scoreAfter);
  assert.equal(saved.vulns, 1);
  assert.equal(saved.findings.filter(f => f.status === 'open').length, 1);
  assert.equal(saved.findings.filter(f => f.status === 'fixed').length, 4);
  assert.equal(Object.values(saved.statuses).filter(s => s.source === 'auto').length, 4);
  assert.equal(saved.threshold.thresholdMet, false);

  // 5) Réouverture (nouvel état, historique relu depuis localStorage puis restauré).
  const reopened = loadAppForTest();
  reopened.storage.set('vibecheck_history', JSON.stringify([saved]));
  const historyEntries = vm.runInContext('loadHistory()', reopened.context);
  assert.equal(historyEntries.length, 1);
  reopened.context.restoreFromHistory(historyEntries[0]);
  const restored = vm.runInContext('STATE', reopened.context);
  assert.equal(restored.lastSecScore, scoreAfter, 'le score rouvert doit être identique au score sauvegardé');
  assert.equal(restored.lastSecScore, saved.score);
  assert.equal(restored.currentFile.code, plan.code);
  assert.deepEqual(openIds(restored.findings), ['owasp.a06.eval']);
  assert.deepEqual(fixedIds(restored.findings), [
    'owasp.a02.secrets', 'owasp.a02.weakcrypto', 'owasp.a03.sqli', 'owasp.a07.cookie'
  ]);
  assert.equal(restored.findings.filter(f => f.ruleId === 'owasp.a06.eval' && f.status === 'fixed').length, 0);
  assert.equal(restored.qualityThreshold.thresholdMet, false);
  assert.equal(restored.qualityThreshold.criticalOpen, 1);
  assert.equal(restored.qualityThreshold.criticalFixed, 2);
});

test('score : les alertes du fichier précédent ne comptent pas dans le nouveau fichier', () => {
  const alerte = (ruleId, severity) => ({ ruleId, title: ruleId, severity, cwe: 'CWE-1', line: 1, snippet: ruleId, desc: '' });
  const { context } = loadAppForTest();
  context.applyScanFindings([alerte('a', 'CRITIQUE'), alerte('b', 'ÉLEVÉ')], 'a', 'premier.js');
  const second = context.applyScanFindings([alerte('c', 'FAIBLE')], 'c', 'second.js');
  assert.equal(second.score, 95);
  assert.equal(second.resolved.length, 0);
  const corrige = context.applyScanFindings([], 'd', 'second.js');
  assert.equal(corrige.resolved.length, 1);
});
