import test from 'node:test';
import assert from 'node:assert/strict';
import { scanCode, scanCodeAsync, OWASP_RULES } from '../public/engine-hybrid.js';

const ruleIds = (findings) => [...new Set(findings.map(f => f.ruleId))].sort();
const MÉTHODES = new Set(['AST', 'regex', 'AST + regex']);

test('hybride : API et catalogue de regles identiques au moteur de base', () => {
  assert.equal(OWASP_RULES.length, 20);
  assert.equal(new Set(OWASP_RULES.map(r => r.id)).size, 20);
  assert.ok(OWASP_RULES.every(r => /^CWE-\d+$/.test(r.cwe)));
  assert.equal(typeof scanCode, 'function');
  assert.equal(typeof scanCodeAsync, 'function');
});

test('hybride : AST et regex confirment SQLi, XSS et new Function', () => {
  const sqli = scanCode("const q = `SELECT * FROM users WHERE name = '${name}'`;\ndb.all(q);", 'app.js');
  assert.deepEqual(ruleIds(sqli), ['owasp.a03.sqli']);
  assert.equal(sqli[0].confidence, 'HAUTE');
  assert.equal(sqli[0].methode, 'AST + regex');

  const xss = scanCode("app.get('/hello', (req, res) => {\n  const n = req.query.name;\n  res.send(`<h1>Bonjour ${n}</h1>`);\n});", 'app.js');
  assert.deepEqual(ruleIds(xss), ['owasp.a03.xss']);
  assert.equal(xss[0].methode, 'AST + regex');
  assert.equal(xss[0].line, 3);

  const fn = scanCode('function fabriquer() {\n  return new Function("a", "b", "return a + b");\n}', 'app.js');
  assert.deepEqual(ruleIds(fn), ['owasp.a06.eval']);
  assert.equal(fn[0].confidence, 'HAUTE');
  assert.equal(fn[0].methode, 'AST + regex');
});

test('hybride : l\'AST detecte seul une SQLi multi-lignes des la rigueur standard', () => {
  const code = 'function lireUtilisateur(db, identifiant) {\n  const requete = `\n    SELECT * FROM utilisateurs\n    WHERE id = ${identifiant}\n  `;\n  return db.get(requete);\n}';
  const findings = scanCode(code, 'app.js');
  assert.deepEqual(ruleIds(findings), ['owasp.a03.sqli']);
  assert.equal(findings[0].methode, 'AST');
  assert.equal(findings[0].confidence, 'MOYENNE');
});

test('hybride : faux positifs evites (echappement, basename, IDOR protege)', () => {
  const escaped = "app.get('/h', (req, res) => {\n  const nom = req.query.nom;\n  res.send(`<h1>Bonjour ${escapeHtml(nom)}</h1>`);\n});";
  assert.deepEqual(scanCode(escaped, 'app.js'), []);

  const basename = "app.get('/document/:nom', (req, res) => {\n  const nomSur = path.basename(req.params.nom);\n  const contenu = fs.readFileSync(path.join('/srv/documents', nomSur), 'utf8');\n  res.send(contenu);\n});";
  assert.deepEqual(scanCode(basename, 'app.js'), []);

  const idorProtege = "app.get('/api/users/:id', requireAuth, (req, res) => {\n  res.json(db.getUser(req.params.id));\n});";
  assert.deepEqual(scanCode(idorProtege, 'app.js'), []);
});

test('hybride : repli regex pour les langages non JavaScript', () => {
  const py = scanCode('import subprocess\ndef run(cmd):\n    subprocess.run(cmd, shell=True)', 'app.py');
  assert.deepEqual(ruleIds(py), ['owasp.a03.rce']);
  assert.equal(py[0].methode, 'regex');

  const env = scanCode('APP_MODE=production', '.env');
  assert.deepEqual(ruleIds(env), ['owasp.a05.sensitivefile']);
  assert.equal(env[0].methode, 'regex');
});

test('hybride : scanCodeAsync progression, resultat et annulation', async () => {
  const code = "app.get('/x', (req, res) => {\n  const n = req.query.n;\n  res.send('<h1>' + n + '</h1>');\n});";
  const steps = [];
  const res = await scanCodeAsync(code, 'app.js', (p) => steps.push(p), { rigor: 'standard' });
  assert.equal(res.cancelled, false);
  assert.equal(steps.length, 20);
  assert.ok(res.findings.every(f => MÉTHODES.has(f.methode)));
  assert.deepEqual(ruleIds(res.findings), ruleIds(scanCode(code, 'app.js')));
  assert.equal(steps[steps.length - 1].findingsCount, res.findings.length);

  const cancelled = await scanCodeAsync("const q = `SELECT * FROM users WHERE id = '${id}'`;\ndb.all(q);", 'app.js', null, {
    rigor: 'approfondi',
    shouldStop: () => true
  });
  assert.equal(cancelled.cancelled, true);
});

test('hybride : rigueur rapide conserve uniquement les alertes de confiance haute', () => {
  const code = "app.get('/api/users/:id', (req, res) => {\n  res.json(db.getUser(req.params.id));\n});";
  const standard = scanCode(code, 'app.js');
  assert.deepEqual(ruleIds(standard), ['owasp.a01.idor']);
  assert.equal(standard[0].confidence, 'MOYENNE');
  assert.deepEqual(scanCode(code, 'app.js', null, { rigor: 'rapide' }), []);

  const sqli = "const q = `SELECT * FROM users WHERE name = '${name}'`;\ndb.all(q);";
  assert.deepEqual(ruleIds(scanCode(sqli, 'app.js', null, { rigor: 'rapide' })), ['owasp.a03.sqli']);
});
