import test from 'node:test';
import assert from 'node:assert/strict';
import { corriger, detecterLangue, aideManuelle } from '../public/correcteur.js';
import { scanCode } from '../public/engine-hybrid.js';
import { repondre, depuisVibeCheck } from '../public/assistant-moteur.js';

const regles = (code, fichier) => scanCode(code, fichier, null, { rigor: 'approfondi' }).map(f => f.ruleId);

test('correcteur : MD5 remplace par SHA-256 et l\'alerte disparait', () => {
  const code = "const crypto = require('crypto');\nconst h = crypto.createHash('md5').update(x).digest('hex');\n";
  const r = corriger(code, 'auth.js');
  assert.equal(r.langue, 'javascript');
  assert.match(r.code, /sha256/);
  assert.equal(r.appliquees.length, 1);
  assert.equal(r.appliquees[0].ruleId, 'owasp.a02.weakcrypto');
  assert.deepEqual(r.restantes, []);
  assert.deepEqual(regles(r.code, 'auth.js'), []);
});

test('correcteur : SQLi JavaScript paramétrée et vérifiée par ré-analyse', () => {
  const code = "const query = `SELECT * FROM users WHERE name = '${name}'`;\ndb.all(query);\n";
  const r = corriger(code, 'sql.js');
  assert.equal(r.bilan.alertesAvant, 1);
  assert.equal(r.bilan.corrigees, 1);
  assert.match(r.code, /WHERE name = \?/);
  assert.deepEqual(regles(r.code, 'sql.js'), []);
});

test('correcteur : SQLi Python (f-string) paramétrée', () => {
  const code = 'query = f"SELECT * FROM users WHERE id = {user_id}"\ncursor.execute(query)\n';
  const r = corriger(code, 'app.py');
  assert.equal(detecterLangue('app.py', code), 'python');
  assert.equal(r.bilan.corrigees, 1);
  assert.match(r.code, /WHERE id = \?/);
  assert.match(r.code, /cursor\.execute\(query, \(user_id,\)\)/);
  assert.deepEqual(regles(r.code, 'app.py'), []);
});

test('correcteur : une alerte sans correctif sur reste dans restantes avec explication', () => {
  const code = "function f(x) { return new Function('a', x); }\n";
  const r = corriger(code, 'eval.js');
  assert.equal(r.appliquees.length, 0);
  assert.equal(r.code, code);
  assert.deepEqual(r.restantes.map(x => x.ruleId), ['owasp.a06.eval']);
  assert.ok(r.restantes[0].raison.length > 10);
  assert.ok(r.restantes[0].exemple);
});

test('correcteur : NoSQL type les champs utilisateur dans un filtre (autres noms)', () => {
  const code = "const db = require('mongodb');\napp.post('/connexion', async (req, res) => {\n  const compte = await comptes.findOne({ identifiant: req.body.identifiant });\n  res.json(compte);\n});\n";
  const r = corriger(code, 'comptes.js');
  assert.equal(r.bilan.alertesAvant, 1);
  assert.equal(r.appliquees.length, 1);
  assert.equal(r.appliquees[0].ruleId, 'owasp.a03.nosql');
  assert.match(r.code, /identifiant: String\(req\.body\.identifiant\)/);
  assert.deepEqual(regles(r.code, 'comptes.js'), []);
});

test('correcteur : NoSQL déjà typé avec String() reste identique', () => {
  const code = "const db = require('mongodb');\napp.post('/connexion', async (req, res) => {\n  const compte = await comptes.findOne({ identifiant: String(req.body.identifiant) });\n  res.json(compte);\n});\n";
  const r = corriger(code, 'comptes.js');
  assert.equal(r.code, code);
  assert.equal(r.appliquees.length, 0);
  assert.deepEqual(regles(code, 'comptes.js'), []);
});

test('correcteur : jeton Math.random remplacé par crypto.randomBytes (autres noms, import ajouté)', () => {
  const code = "function creerCle() {\n  const cle = Math.random().toString(36).substring(2, 14);\n  return cle;\n}\n";
  const r = corriger(code, 'cles.js');
  assert.equal(r.appliquees.length, 1);
  assert.equal(r.appliquees[0].ruleId, 'owasp.a02.random');
  assert.match(r.code, /const crypto = require\('crypto'\);/);
  assert.match(r.code, /const cle = crypto\.randomBytes\(32\)\.toString\('hex'\);/);
  assert.deepEqual(regles(r.code, 'cles.js'), []);
});

test('correcteur : jeton déjà généré par crypto.randomBytes reste identique', () => {
  const code = "const crypto = require('crypto');\nfunction creerCle() {\n  const cle = crypto.randomBytes(32).toString('hex');\n  return cle;\n}\n";
  const r = corriger(code, 'cles.js');
  assert.equal(r.code, code);
  assert.equal(r.appliquees.length, 0);
  assert.deepEqual(regles(code, 'cles.js'), []);
});

test('correcteur : path.join restreint par path.basename(String()) (autres noms, import ajouté)', () => {
  const code = "const fs = require('fs');\napp.get('/telecharger', (req, res) => {\n  const cible = path.join('/data/docs', req.query.document);\n  fs.readFile(cible, (err, contenu) => res.send(contenu));\n});\n";
  const r = corriger(code, 'fichiers.js');
  assert.equal(r.appliquees.length, 1);
  assert.equal(r.appliquees[0].ruleId, 'owasp.a01.path');
  assert.match(r.code, /const path = require\('path'\);/);
  assert.match(r.code, /path\.join\('\/data\/docs', path\.basename\(String\(req\.query\.document\)\)\)/);
  assert.deepEqual(regles(r.code, 'fichiers.js'), []);
});

test('correcteur : chemin déjà restreint par path.basename reste identique', () => {
  const code = "const fs = require('fs');\nconst path = require('path');\napp.get('/telecharger', (req, res) => {\n  const cible = path.join('/data/docs', path.basename(String(req.query.document)));\n  res.sendFile(cible);\n});\n";
  const r = corriger(code, 'fichiers.js');
  assert.equal(r.code, code);
  assert.equal(r.appliquees.length, 0);
  assert.deepEqual(regles(code, 'fichiers.js'), []);
});

test('correcteur : exec template validé puis execFile (autres noms, import fusionné)', () => {
  const code = "const { exec } = require('child_process');\napp.get('/verifier', (req, res) => {\n  exec(`nslookup ${req.query.domaine}`, (err, sortie) => {\n    res.send(sortie);\n  });\n});\n";
  const r = corriger(code, 'reseau.js');
  assert.equal(r.appliquees.length, 1);
  assert.equal(r.appliquees[0].ruleId, 'owasp.a03.rce');
  assert.match(r.code, /const \{ exec, execFile \} = require\('child_process'\);/);
  assert.match(r.code, /const valeur = String\(req\.query\.domaine\);/);
  assert.match(r.code, /if \(!\/\^\[a-z0-9\]\[a-z0-9\.-\]\*\$\/i\.test\(valeur\)\) return res\.status\(400\)\.end\(\);/);
  assert.match(r.code, /execFile\('nslookup', \[valeur\], \(err, sortie\) => \{/);
  assert.doesNotMatch(r.code, /\bexec\(`/);
  assert.deepEqual(regles(r.code, 'reseau.js'), []);
});

test('correcteur : commande déjà validée avec execFile reste identique', () => {
  const code = "const { execFile } = require('child_process');\napp.get('/verifier', (req, res) => {\n  const domaine = String(req.query.domaine);\n  if (!/^[a-z0-9][a-z0-9.-]*$/i.test(domaine)) return res.status(400).end();\n  execFile('host', [domaine], (err, sortie) => {\n    res.send(sortie);\n  });\n});\n";
  const r = corriger(code, 'reseau.js');
  assert.equal(r.code, code);
  assert.equal(r.appliquees.length, 0);
  assert.deepEqual(regles(code, 'reseau.js'), []);
});

test('correcteur : exec avec métacaractère ou plusieurs variables reste manuel', () => {
  const code = "const { exec } = require('child_process');\napp.get('/verifier', (req, res) => {\n  exec(`nslookup ${req.query.domaine} | sh`, (err, sortie) => {\n    res.send(sortie);\n  });\n});\n";
  const r = corriger(code, 'reseau.js');
  assert.equal(r.code, code);
  assert.equal(r.appliquees.length, 0);
  assert.deepEqual(r.restantes.map(x => x.ruleId), ['owasp.a03.rce']);
});

test('correcteur : corrections guidées « À adapter » sans modification du code', () => {
  const attendus = {
    'owasp.a01.idor': [/WHERE id = \? AND client_id = \?/, /req\.session\.clientId/],
    'owasp.a10.ssrf': [/new URL\(/, /https:/, /HOTES_AUTORISES/, /maxRedirects: 0/],
    'owasp.a01.redirect': [/CHEMINS_AUTORISES/, /res\.redirect\(/],
    'owasp.a06.eval': [/Number\(/],
    'owasp.a08.proto': [/CLES_AUTORISEES/, /req\.body/]
  };
  for (const [ruleId, motifs] of Object.entries(attendus)) {
    const aide = aideManuelle(ruleId);
    assert.ok(aide, `${ruleId} doit avoir une aide guidée`);
    assert.equal(aide.aAdapter, true, `${ruleId} doit être marquée À adapter`);
    for (const motif of motifs) assert.match(aide.exemple, motif);
  }
  const code = "function f(x) { return new Function('a', x); }\n";
  const r = corriger(code, 'eval.js');
  assert.equal(r.code, code);
  assert.equal(r.restantes[0].aAdapter, true);
  assert.match(r.restantes[0].exemple, /Number\(/);
});

test('assistant : le score suit la formule actuelle (100 - pénalités, corrigées à 25 %)', () => {
  const alertes = [
    { regle: 'owasp.a03.sqli', gravite: 'CRITIQUE', statut: 'open', titre: 'SQLi', ligne: 1 },
    { regle: 'owasp.a03.xss', gravite: 'ÉLEVÉ', statut: 'fixed', titre: 'XSS', ligne: 2 }
  ];
  const r = repondre('Pourquoi ce score ?', { alertes, code: '', fichier: 'app.js' });
  assert.match(r.texte, /71 \/ 100/);
  assert.match(r.texte, /100 − pénalités/);
  assert.match(r.texte, /25 %/);
  assert.doesNotMatch(r.texte, /10000/);
});

test('assistant : explique une alerte, sa correction et la rigueur du moteur hybride', () => {
  const code = "const crypto = require('crypto');\nconst h = crypto.createHash('md5').update(x).digest('hex');\n";
  const alertes = scanCode(code, 'auth.js').map((f, i) => ({ ...f, fingerprint: `fp-${i}`, status: 'open' })).map(depuisVibeCheck);
  const ctx = { alertes, code, fichier: 'auth.js', correctifs: ['owasp.a02.weakcrypto:2'] };

  const pourquoi = repondre('Pourquoi la ligne 2 ?', ctx);
  assert.match(pourquoi.texte, /Cryptographie faible/);
  assert.match(pourquoi.texte, /ligne 2/);

  const corriger = repondre('Comment corriger la ligne 2 ?', ctx);
  assert.match(corriger.texte, /Plan de remédiation/);

  const rigueur = repondre('Quelle est la rigueur ?', ctx);
  assert.match(rigueur.texte, /20 règles/);
  assert.match(rigueur.texte, /AST/);
  assert.doesNotMatch(rigueur.texte, /quinze/);
});

test('correcteur : XSS par concaténation échappée, fonction ajoutée une seule fois', () => {
  const code = "app.get('/a', (req, res) => {\n  res.send('<h1>' + req.query.x + '</h1>');\n});\napp.get('/b', (req, res) => {\n  res.send('<p>' + req.query.y + '</p>');\n});\n";
  const r = corriger(code, 'app.js');
  assert.deepEqual(regles(r.code, 'app.js'), []);
  assert.match(r.code, /res\.send\('<h1>' \+ _vibecheckEchapperHtml\(req\.query\.x\) \+ '<\/h1>'\)/);
  assert.equal(r.code.match(/function _vibecheckEchapperHtml/g).length, 1);
  const echapper = new Function(`${r.code.slice(r.code.indexOf('function _vibecheck'))}; return _vibecheckEchapperHtml;`)();
  assert.equal(echapper(`&<>"'`), '&amp;&lt;&gt;&quot;&#39;');

  // Échapper ne suffit pas dans un script ou un lien, et changerait une expression ternaire
  for (const arg of ["'<script>var a = ' + req.query.x + '</script>'", "'<a href=\"' + req.query.x + '\">a</a>'", "'<b>' + req.query.x ? 'a' : 'b'"]) {
    const c = `app.get('/a', (req, res) => {\n  res.send(${arg});\n});\n`;
    assert.equal(corriger(c, 'app.js').code, c, arg);
  }
});

test('correcteur : MD5/SHA1 d\'un mot de passe reste guidé avec scrypt et un sel', () => {
  const hacher = (algo, v) => `crypto.createHash('${algo}').update(${v}).digest('hex')`;
  const js = "const crypto = require('crypto');\n";
  for (const suite of [
    `const h = ${hacher('md5', 'req.body.password')};\n`,
    `const v = req.body.motDePasse;\nconst h = ${hacher('sha1', 'v')};\n`,
    "const h = crypto.createHash('md5');\nh.update(user.pwd);\n"
  ]) {
    const r = corriger(js + suite, 'a.js');
    assert.equal(r.code, js + suite);
    const reste = r.restantes.find(x => x.ruleId === 'owasp.a02.weakcrypto');
    assert.ok(reste.aAdapter);
    assert.match(reste.exemple, /randomBytes[\s\S]*scryptSync/);
    assert.match(reste.raison, /connexion/);
    const aide = aideManuelle(reste.ruleId, { code: js + suite, fichier: 'a.js', line: reste.line });
    assert.equal(aide.exemple, reste.exemple);
  }
  assert.match(corriger(js + `const h = ${hacher('md5', 'fichier')};\n`, 'a.js').code, /sha256/);
  const py = 'import hashlib\nh = hashlib.md5(password.encode()).hexdigest()\n';
  assert.match(corriger(py, 'a.py').restantes[0].exemple, /hashlib\.scrypt/);
});
