import test from 'node:test';
import assert from 'node:assert/strict';
import { scanCode, scanCodeAsync, OWASP_RULES } from '../public/engine.js';

const LABELLED_CASES = [
  {
    name: 'SQLi JS par interpolation',
    filename: 'app.js',
    code: 'const q = `SELECT * FROM users WHERE name = \'${name}\'`;\ndb.all(q);',
    expected: ['owasp.a03.sqli']
  },
  {
    name: 'XSS reflechie JS',
    filename: 'app.js',
    code: 'app.get("/hello", (req, res) => {\n  const n = req.query.name;\n  res.send(`<h1>Bonjour ${n}</h1>`);\n});',
    expected: ['owasp.a03.xss']
  },
  {
    name: 'RCE Python subprocess shell',
    filename: 'app.py',
    code: 'import subprocess\ndef run(cmd):\n    subprocess.run(cmd, shell=True)',
    expected: ['owasp.a03.rce']
  },
  {
    name: 'Secret code en dur',
    filename: 'config.js',
    code: 'const API_KEY = "AIzaSySecretApiKey123456789Hardcoded";',
    expected: ['owasp.a02.secrets']
  },
  {
    name: 'Hachage MD5',
    filename: 'auth.js',
    code: "const h = crypto.createHash('md5').update(x).digest('hex');",
    expected: ['owasp.a02.weakcrypto']
  },
  {
    name: 'Debug actif',
    filename: 'app.py',
    code: 'DEBUG = True',
    expected: ['owasp.a05.debug']
  },
  {
    name: 'Cookie sans HttpOnly',
    filename: 'app.js',
    code: "res.cookie('session_id', token);",
    expected: ['owasp.a07.cookie']
  },
  {
    name: 'CORS wildcard',
    filename: 'app.js',
    code: "app.use(cors({ origin: '*' }));",
    expected: ['owasp.a05.cors']
  },
  {
    name: 'Eval dynamique',
    filename: 'app.js',
    code: 'const result = eval(userInput);',
    expected: ['owasp.a06.eval']
  },
  {
    name: 'IDOR non protege',
    filename: 'app.js',
    code: "app.get('/api/users/:id', (req, res) => {\n  res.json(db.get(req.params.id));\n});",
    expected: ['owasp.a01.idor']
  },
  {
    name: 'IDOR protege par middleware (pas de faux positif)',
    filename: 'app.js',
    code: "app.get('/api/users/:id', requireAuth, (req, res) => {\n  res.json(db.get(req.params.id));\n});",
    expected: []
  },
  {
    name: 'Fichier sensible .env',
    filename: '.env',
    code: 'APP_MODE=production',
    expected: ['owasp.a05.sensitivefile']
  },
  {
    name: 'Code propre sans vulnerabilite',
    filename: 'safe.py',
    code: 'def addition(a, b):\n    return a + b\n',
    expected: []
  }
];

function ruleIds(findings) {
  return [...new Set(findings.map(f => f.ruleId))].sort();
}

function score(cases, actualByCase) {
  let tp = 0, fp = 0, fn = 0;
  cases.forEach((c, i) => {
    const expected = new Set(c.expected);
    const actual = new Set(actualByCase[i]);
    expected.forEach(id => actual.has(id) ? tp++ : fn++);
    actual.forEach(id => { if (!expected.has(id)) fp++; });
  });
  return { tp, fp, fn, precision: tp + fp ? tp / (tp + fp) : 1, recall: tp + fn ? tp / (tp + fn) : 1 };
}

test('jeu etiquete standard : precision et rappel', () => {
  const actual = LABELLED_CASES.map(c => ruleIds(scanCode(c.code, c.filename)));
  const m = score(LABELLED_CASES, actual);
  assert.ok(m.precision >= 0.9, `precision ${m.precision}`);
  assert.ok(m.recall >= 0.9, `rappel ${m.recall}`);
});

test('rigueur rapide : uniquement les regles a confiance haute', () => {
  const idor = LABELLED_CASES.find(c => c.name === 'IDOR non protege');
  assert.deepEqual(ruleIds(scanCode(idor.code, idor.filename, null, { rigor: 'rapide' })), []);
});

test('rigueur approfondie : detection multi-lignes', () => {
  const code = 'function find(db, id) {\n  const q = `\n    SELECT * FROM users\n    WHERE id = ${id}\n  `;\n  return db.get(q);\n}';
  const standard = ruleIds(scanCode(code, 'repo.js'));
  assert.ok(!standard.includes('owasp.a03.sqli'));
  const deep = ruleIds(scanCode(code, 'repo.js', null, { rigor: 'approfondi' }));
  assert.ok(deep.includes('owasp.a03.sqli'));
});

test('scanCodeAsync progression, resultat et annulation', async () => {
  const steps = [];
  const res = await scanCodeAsync(LABELLED_CASES[0].code, 'app.js',
    p => steps.push(p.stepName), { rigor: 'standard' });
  assert.equal(res.cancelled, false);
  assert.ok(steps.length >= 8);
  assert.ok(res.findings.some(f => f.ruleId === 'owasp.a03.sqli'));

  const cancelled = await scanCodeAsync(LABELLED_CASES[0].code, 'app.js', null, {
    rigor: 'approfondi',
    shouldStop: () => true
  });
  assert.equal(cancelled.cancelled, true);
});

test('toutes les regles ont un identifiant unique et un CWE', () => {
  const ids = OWASP_RULES.map(r => r.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(OWASP_RULES.every(r => /^CWE-\d+$/.test(r.cwe)));
});
