import test from 'node:test';
import assert from 'node:assert/strict';
import {
  FINDING_STATUS,
  applyStatuses,
  computeSecurityScore,
  computeThreshold,
  findingFingerprint,
  mergeStatusStores,
  statusesForFile,
  updateStatusStore,
  validateFalsePositiveReason
} from '../public/quality.js';

const CODE = [
  'const q = `SELECT * FROM users WHERE id = ${id}`;',
  'db.all(q);'
].join('\n');

function criticalFinding(line = 1, snippet = CODE.split('\n')[0]) {
  return {
    ruleId: 'owasp.a03.sqli',
    category: 'A03:2021 Injection',
    cwe: 'CWE-89',
    severity: 'CRITIQUE',
    confidence: 'HAUTE',
    title: 'SQL Injection',
    desc: 'Requête concaténée.',
    line,
    snippet,
    fix: 'Utiliser des requêtes préparées.'
  };
}

test('statut ouvert : une alerte est ouverte par défaut', () => {
  const finding = criticalFinding();
  const [decorated] = applyStatuses([finding], 'app.js', CODE, {});
  assert.equal(decorated.status, FINDING_STATUS.OPEN);
  assert.equal(decorated.open, true);
  assert.equal(decorated.fixed, false);
  assert.equal(decorated.falsePositive, false);
});

test('statut corrigé : la correction est mémorisée par empreinte', () => {
  const finding = criticalFinding();
  const updated = updateStatusStore({}, finding, 'app.js', CODE, FINDING_STATUS.FIXED);
  assert.equal(updated.ok, true);

  const [decorated] = applyStatuses([finding], 'app.js', CODE, updated.store);
  assert.equal(decorated.status, FINDING_STATUS.FIXED);
  assert.equal(decorated.fixed, true);
  assert.equal(decorated.open, false);
});

test('statut faux positif : raison obligatoire de 10 caractères minimum', () => {
  const finding = criticalFinding();
  const refused = updateStatusStore({}, finding, 'app.js', CODE, FINDING_STATUS.FALSE_POSITIVE, 'court');
  assert.equal(refused.ok, false);
  assert.match(refused.message, /10 caractères/);

  const accepted = updateStatusStore(
    {},
    finding,
    'app.js',
    CODE,
    FINDING_STATUS.FALSE_POSITIVE,
    'Entrée déjà validée par un middleware amont.'
  );
  assert.equal(accepted.ok, true);

  const [decorated] = applyStatuses([finding], 'app.js', CODE, accepted.store);
  assert.equal(decorated.status, FINDING_STATUS.FALSE_POSITIVE);
  assert.equal(decorated.falsePositive, true);
  assert.equal(decorated.statusReason, 'Entrée déjà validée par un middleware amont.');
});

test('empreinte stable : fichier + règle + contenu de ligne normalisé', () => {
  const a = findingFingerprint(criticalFinding(1, '  SELECT * FROM users   WHERE id = ${id}  '), 'app.js', '');
  const b = findingFingerprint(criticalFinding(1, 'SELECT * FROM users WHERE id = ${id}'), 'app.js', '');
  assert.equal(a, b);

  const otherLine = findingFingerprint(criticalFinding(2, 'db.all(q);'), 'app.js', '');
  assert.notEqual(a, otherLine);
  const otherFile = findingFingerprint(criticalFinding(1, 'SELECT * FROM users WHERE id = ${id}'), 'other.js', '');
  assert.notEqual(a, otherFile);
});

test('seuil : une critique ouverte bloque le seuil', () => {
  const [decorated] = applyStatuses([criticalFinding()], 'app.js', CODE, {});
  const threshold = computeThreshold([decorated]);
  assert.equal(threshold.thresholdMet, false);
  assert.equal(threshold.criticalOpen, 1);
  assert.match(threshold.message, /1 critique ouverte/);
  assert.match(threshold.message, /seuil non atteint/);
  assert.equal(threshold.tone, 'fail');
});

test('seuil : critiques corrigées ou justifiées atteignent le seuil', () => {
  const finding = criticalFinding();
  const fixed = updateStatusStore({}, finding, 'app.js', CODE, FINDING_STATUS.FIXED);
  const justified = updateStatusStore(
    fixed.store,
    { ...finding, line: 2, snippet: 'db.all(q);' },
    'app.js',
    CODE,
    FINDING_STATUS.FALSE_POSITIVE,
    'Le paramètre est une constante interne non contrôlable.'
  );

  const decorated = applyStatuses(
    [finding, { ...finding, line: 2, snippet: 'db.all(q);' }],
    'app.js',
    CODE,
    justified.store
  );
  const threshold = computeThreshold(decorated);
  assert.equal(threshold.thresholdMet, true);
  assert.equal(threshold.criticalOpen, 0);
  assert.equal(threshold.criticalFixed, 1);
  assert.equal(threshold.criticalJustified, 1);
  assert.equal(threshold.message, 'Seuil atteint : 0 critique ouverte (1 corrigée, 1 justifiée)');
});

test('score : les critiques corrigées ne font pas tomber le score à 0', () => {
  const findings = [criticalFinding(), { ...criticalFinding(), line: 2, snippet: 'db.all(q);' }];
  const openScore = computeSecurityScore(applyStatuses(findings, 'app.js', CODE, {}));
  assert.equal(openScore, 50);

  const store = findings.reduce((acc, finding) => {
    return updateStatusStore(acc, finding, 'app.js', CODE, FINDING_STATUS.FIXED).store;
  }, {});
  const fixedScore = computeSecurityScore(applyStatuses(findings, 'app.js', CODE, store));
  assert.ok(fixedScore > 0, `score corrigé ${fixedScore}`);
  assert.equal(fixedScore, 88);

  const justifiedStore = findings.reduce((acc, finding) => {
    return updateStatusStore(
      acc,
      finding,
      'app.js',
      CODE,
      FINDING_STATUS.FALSE_POSITIVE,
      'Faux positif documenté et vérifié manuellement.'
    ).store;
  }, {});
  assert.equal(computeSecurityScore(applyStatuses(findings, 'app.js', CODE, justifiedStore)), 100);
});

test('score : plancher de 25 si toutes les alertes sont traitées, même avec beaucoup de critiques corrigées', () => {
  const findings = Array.from({ length: 20 }, (_, i) => criticalFinding(i + 1, `ligne vulnérable ${i + 1} = ${i};`));
  const code = findings.map(f => f.snippet).join('\n');
  const allFixed = findings.reduce((acc, finding) => {
    return updateStatusStore(acc, finding, 'app.js', code, FINDING_STATUS.FIXED).store;
  }, {});
  const decorated = applyStatuses(findings, 'app.js', code, allFixed);
  const threshold = computeThreshold(decorated);
  assert.equal(threshold.thresholdMet, true);
  assert.equal(threshold.criticalOpen, 0);
  assert.equal(threshold.criticalFixed, 20);
  const score = computeSecurityScore(decorated);
  assert.equal(score, 25);
  assert.ok(score > 0);
});

test('seuil : une critique ouverte parmi des critiques corrigées bloque toujours le seuil', () => {
  const a = criticalFinding(1, 'ligne a');
  const b = criticalFinding(2, 'ligne b');
  const code = 'ligne a\nligne b';
  const fixedA = updateStatusStore({}, a, 'app.js', code, FINDING_STATUS.FIXED);
  const decorated = applyStatuses([a, b], 'app.js', code, fixedA.store);
  const threshold = computeThreshold(decorated);
  assert.equal(threshold.thresholdMet, false);
  assert.equal(threshold.criticalOpen, 1);
  assert.equal(threshold.criticalFixed, 1);
  assert.equal(threshold.message, '1 critique ouverte - seuil non atteint');
  assert.ok(computeSecurityScore(decorated) < 100);
});

test('raison de faux positif : espaces ignorés et texte conservé', () => {
  assert.equal(validateFalsePositiveReason('   court   ').ok, false);
  const valid = validateFalsePositiveReason('   Faux positif vérifié manuellement.   ');
  assert.equal(valid.ok, true);
  assert.equal(valid.reason, 'Faux positif vérifié manuellement.');
});

test('historique : statuts filtrés par fichier et fusionnés', () => {
  const finding = criticalFinding();
  const updated = updateStatusStore({}, finding, 'app.js', CODE, FINDING_STATUS.FIXED);
  const other = updateStatusStore(updated.store, { ...finding, ruleId: 'other.rule' }, 'other.js', CODE, FINDING_STATUS.FIXED);

  const onlyApp = statusesForFile(other.store, 'app.js');
  assert.equal(Object.keys(onlyApp).length, 1);
  assert.equal(Object.values(onlyApp)[0].file, 'app.js');

  const merged = mergeStatusStores({}, onlyApp);
  assert.deepEqual(merged, onlyApp);
});
