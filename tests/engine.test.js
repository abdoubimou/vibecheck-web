import test from 'node:test';
import assert from 'node:assert/strict';
import { scanCode, scanCodeAsync, OWASP_RULES } from '../public/engine-hybrid.js';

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
  assert.ok(standard.includes('owasp.a03.sqli'));
  const deep = ruleIds(scanCode(code, 'repo.js', null, { rigor: 'approfondi' }));
  assert.ok(deep.includes('owasp.a03.sqli'));
});

test('Python : SQLi multi-lignes trouvée seulement en approfondi', () => {
  const code = 'def x(v):\n    q = f"""\n    SELECT a\n    FROM t\n    WHERE c = \'{v}\'\n    """\n    return cur.execute(q)\n';
  const ids = rigor => scanCode(code, 'a.py', null, { rigor }).map(f => f.ruleId);
  assert.ok(!ids('standard').includes('owasp.a03.sqli'));
  assert.ok(ids('approfondi').includes('owasp.a03.sqli'));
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

test('regles ajoutees : identifiants, CWE, gravite, confiance et correction', () => {
  const expected = {
    'owasp.a08.yaml': { cwe: 'CWE-502', severity: 'CRITIQUE', confidence: 'HAUTE' },
    'owasp.a02.tls': { cwe: 'CWE-295', severity: 'ÉLEVÉ', confidence: 'HAUTE' },
    'owasp.a01.redirect': { cwe: 'CWE-601', severity: 'MOYEN', confidence: 'MOYENNE' },
    'owasp.a02.random': { cwe: 'CWE-338', severity: 'MOYEN', confidence: 'MOYENNE' },
    'owasp.a03.ssti': { cwe: 'CWE-1336', severity: 'CRITIQUE', confidence: 'HAUTE' }
  };
  for (const [id, meta] of Object.entries(expected)) {
    const rule = OWASP_RULES.find(r => r.id === id);
    assert.ok(rule, `regle ${id} presente`);
    assert.equal(rule.cwe, meta.cwe);
    assert.equal(rule.severity, meta.severity);
    assert.equal(rule.confidence, meta.confidence);
    assert.ok(rule.title && rule.desc && rule.fix, `champs complets pour ${id}`);
  }
});

test('commentaires neutralises sans casser les chaines ni les lignes', () => {
  const code = "const url = 'http://exemple.tn/a'; // eval(x)\nconst s = `ligne1 // pas un commentaire\nligne2 /* non plus */`;\n/* eval(y)\n encore */\nconst z = 1; # pas un commentaire JS";
  const ids = ruleIds(scanCode(code, 'app.js'));
  assert.ok(!ids.includes('owasp.a06.eval'));
  const py = "x = 1  # eval(entree)\ns = '#' + str(x)\n# eval(autre)\n";
  assert.ok(!ruleIds(scanCode(py, 'app.py')).includes('owasp.a06.eval'));
});

test('SQLi : formats Python et JavaScript et multi-lignes', () => {
  const fmt = 'def f(c, ident):\n    c.execute("SELECT * FROM t WHERE id = {}".format(ident))\n';
  const pct = 'def f(c, d):\n    c.execute("DELETE FROM t WHERE d < %s" % d)\n';
  const concat = 'q = ("SELECT * FROM clients "\n     "WHERE nom = \'" + nom + "\'")\n';
  const multiline = 'def f(c, i):\n    q = f"""\nSELECT * FROM t\nWHERE id = {i}\n"""\n    c.execute(q)\n';
  assert.ok(ruleIds(scanCode(fmt, 'a.py')).includes('owasp.a03.sqli'));
  assert.ok(ruleIds(scanCode(pct, 'a.py')).includes('owasp.a03.sqli'));
  assert.ok(ruleIds(scanCode(concat, 'a.py')).includes('owasp.a03.sqli'));
  assert.ok(!ruleIds(scanCode('c.execute("SELECT * FROM t WHERE id = %s", (ident,))', 'a.py')).includes('owasp.a03.sqli'));
  assert.ok(!ruleIds(scanCode('const msg = "UPDATE" + count;', 'a.js')).includes('owasp.a03.sqli'));
  assert.ok(ruleIds(scanCode(multiline, 'a.py', null, { rigor: 'approfondi' })).includes('owasp.a03.sqli'));
});

test('SQLi : motif multi-lignes JS detecte en standard', () => {
  const code = 'function f(db, id) {\n  const q = `\n    SELECT * FROM users\n    WHERE id = ${id}\n  `;\n  return db.get(q);\n}';
  assert.ok(ruleIds(scanCode(code, 'a.js')).includes('owasp.a03.sqli'));
  assert.ok(ruleIds(scanCode(code, 'a.js', null, { rigor: 'approfondi' })).includes('owasp.a03.sqli'));
});

test('flux : entree utilisateur vers SQL, commande, chemin, SSRF et XSS', () => {
  const rce = "const { execSync } = require('child_process');\napp.get('/a', (req, res) => {\n  const dossier = req.query.dossier;\n  execSync('tar -czf /tmp/a.tgz ' + dossier);\n});";
  assert.ok(ruleIds(scanCode(rce, 'a.js')).includes('owasp.a03.rce'));

  const rcePy = "import subprocess\nfrom flask import request\n@app.route('/clone')\ndef clone():\n    url = request.args.get('url')\n    subprocess.run(['git', 'clone', url], check=True)\n";
  const fPy = scanCode(rcePy, 'a.py').filter(f => f.ruleId === 'owasp.a03.rce');
  assert.equal(fPy.length, 1);
  assert.equal(fPy[0].confidence, 'MOYENNE');

  const ssrf = "app.post('/w', async (req, res) => {\n  const cible = req.body.callbackUrl;\n  await axios.get(cible);\n});";
  assert.ok(ruleIds(scanCode(ssrf, 'a.js')).includes('owasp.a10.ssrf'));

  const pathPy = "import os\n@app.route('/dl')\ndef dl():\n    nom = request.args.get('nom')\n    chemin = os.path.join('/srv', nom)\n    with open(chemin, 'rb') as f:\n        return f.read()\n";
  assert.ok(ruleIds(scanCode(pathPy, 'a.py')).includes('owasp.a01.path'));

  const xssPy = "from flask import request\n@app.route('/s')\ndef s():\n    prenom = request.args.get('prenom', '')\n    return f'<h1>Bonjour {prenom}</h1>'\n";
  assert.ok(ruleIds(scanCode(xssPy, 'a.py')).includes('owasp.a03.xss'));

  const xssConcat = "from flask import request\n@app.route('/p')\ndef p():\n    pseudo = request.args['pseudo']\n    return \"<div class='profil'>\" + pseudo + '</div>'\n";
  assert.ok(ruleIds(scanCode(xssConcat, 'a.py')).includes('owasp.a03.xss'));
});

test('protections reconnues : basename, secure_filename, echappement, liste blanche, int()', () => {
  const basename = "app.get('/d/:nom', (req, res) => {\n  const nom = req.params.nom;\n  const sur = path.basename(nom);\n  res.send(fs.readFileSync(path.join('/srv', sur)));\n});";
  assert.ok(!ruleIds(scanCode(basename, 'a.js')).includes('owasp.a01.path'));
  const basenameInline = "app.get('/l', (req, res) => {\n  res.send(fs.readFileSync(path.join('/srv', path.basename(req.query.fichier)), 'utf8'));\n});";
  assert.ok(!ruleIds(scanCode(basenameInline, 'a.js')).includes('owasp.a01.path'));
  const secure = "import os\nfrom werkzeug.utils import secure_filename\n@app.route('/up', methods=['POST'])\ndef up():\n    nom = secure_filename(request.files['f'].filename)\n    open(os.path.join('/srv', nom), 'wb')\n";
  assert.ok(!ruleIds(scanCode(secure, 'a.py')).includes('owasp.a01.path'));
  const escaped = "app.get('/h', (req, res) => {\n  const nom = req.query.nom;\n  res.send(`<h1>Bonjour ${escapeHtml(nom)}</h1>`);\n});";
  assert.ok(!ruleIds(scanCode(escaped, 'a.js')).includes('owasp.a03.xss'));
  const escapedPy = "from markupsafe import escape\n@app.route('/h')\ndef h():\n    nom = request.args.get('nom', '')\n    return f'<h1>Bonjour {escape(nom)}</h1>'\n";
  assert.ok(!ruleIds(scanCode(escapedPy, 'a.py')).includes('owasp.a03.xss'));
  const allowJs = "app.get('/p', async (req, res) => {\n  const cible = req.query.url;\n  const autorise = ['api.exemple.tn'];\n  if (!autorise.includes(new URL(cible).hostname)) return res.status(400).end();\n  const r = await fetch(cible);\n  res.send(await r.text());\n});";
  assert.ok(!ruleIds(scanCode(allowJs, 'a.js')).includes('owasp.a10.ssrf'));
  const allowPy = "import urllib.parse, requests\nALLOWED_HOSTS = {'api.exemple.tn'}\n@app.route('/p')\ndef p():\n    cible = request.args.get('url', '')\n    if urllib.parse.urlparse(cible).hostname not in ALLOWED_HOSTS:\n        return 'non', 400\n    return requests.get(cible, timeout=5).text\n";
  assert.ok(!ruleIds(scanCode(allowPy, 'a.py')).includes('owasp.a10.ssrf'));
  const entier = "def f(c, i):\n    ident = int(i)\n    c.execute('SELECT * FROM t WHERE id = %d' % ident)\n";
  assert.ok(!ruleIds(scanCode(entier, 'a.py')).includes('owasp.a03.sqli'));
});

test('IDOR : Flask, Router, ressources variees et verifications de proprietaire', () => {
  const flaskVuln = 'from flask import Flask, jsonify\napp = Flask(__name__)\n\n@app.route("/api/user/<int:user_id>")\ndef obtenir_utilisateur(user_id):\n    utilisateur = db.trouver_utilisateur(user_id)\n    return jsonify(utilisateur)\n';
  const fFlask = scanCode(flaskVuln, 'a.py').filter(f => f.ruleId === 'owasp.a01.idor');
  assert.equal(fFlask.length, 1);
  assert.equal(fFlask[0].confidence, 'MOYENNE');

  const flaskLogin = 'from flask_login import login_required\n@app.route("/api/user/<int:user_id>")\n@login_required\ndef obtenir_utilisateur(user_id):\n    return jsonify(db.trouver(user_id))\n';
  assert.ok(!ruleIds(scanCode(flaskLogin, 'a.py')).includes('owasp.a01.idor'));

  const flaskOwner = '@app.route("/api/documents/<int:doc_id>")\ndef lire_document(doc_id):\n    document = db.trouver_document(doc_id)\n    if document.proprietaire_id != session["user_id"]:\n        return jsonify({"erreur": "interdit"}), 403\n    return jsonify(document)\n';
  assert.ok(!ruleIds(scanCode(flaskOwner, 'a.py')).includes('owasp.a01.idor'));

  const router = "const express = require('express');\nconst router = express.Router();\nrouter.get('/api/orders/:id', async (req, res) => {\n  const c = await Commandes.trouver(req.params.id);\n  res.json(c);\n});";
  assert.ok(ruleIds(scanCode(router, 'a.js')).includes('owasp.a01.idor'));
  const routerAuth = "router.get('/api/orders/:id', requireAuth, async (req, res) => {\n  res.json(await Commandes.trouver(req.params.id));\n});";
  assert.ok(!ruleIds(scanCode(routerAuth, 'a.js')).includes('owasp.a01.idor'));
  const owner = "app.get('/api/orders/:id', async (req, res) => {\n  const commande = await Commandes.trouver(req.params.id);\n  if (!commande || commande.userId !== req.user.id) {\n    return res.status(403).json({ error: 'refuse' });\n  }\n  res.json(commande);\n});";
  assert.ok(!ruleIds(scanCode(owner, 'a.js')).includes('owasp.a01.idor'));
});

test('cookies multi-lignes, CORS Flask, journalisation multi-lignes et secrets', () => {
  const cookieVuln = "function poser(res, jeton) {\n  res.cookie('session_id', jeton, {\n    maxAge: 3600,\n    sameSite: 'lax'\n  });\n}";
  assert.ok(ruleIds(scanCode(cookieVuln, 'a.js')).includes('owasp.a07.cookie'));
  const cookieSafe = "function poser(res, jeton) {\n  res.cookie('session_id', jeton, {\n    httpOnly: true,\n    secure: true,\n    sameSite: 'strict'\n  });\n}";
  assert.ok(!ruleIds(scanCode(cookieSafe, 'a.js')).includes('owasp.a07.cookie'));
  const flaskCookie = 'def connexion():\n    resp = make_response("ok")\n    resp.set_cookie("session_id", jeton)\n    return resp\n';
  assert.ok(ruleIds(scanCode(flaskCookie, 'a.py')).includes('owasp.a07.cookie'));
  const flaskCookieSafe = 'def poser(resp, jeton):\n    resp.set_cookie("session_id", jeton, httponly=True, secure=True, samesite="Strict")\n';
  assert.ok(!ruleIds(scanCode(flaskCookieSafe, 'a.py')).includes('owasp.a07.cookie'));

  const corsPy = 'CORS(app, resources={r"/api/*": {\n    "origins": "*"\n}})\n';
  assert.ok(ruleIds(scanCode(corsPy, 'a.py')).includes('owasp.a05.cors'));
  const corsHeaderPy = 'response.headers["Access-Control-Allow-Origin"] = "*"\n';
  assert.ok(ruleIds(scanCode(corsHeaderPy, 'a.py')).includes('owasp.a05.cors'));
  assert.ok(!ruleIds(scanCode('CORS(app, origins=["https://app.exemple.tn"])\n', 'a.py')).includes('owasp.a05.cors'));

  const catchMulti = "async function charger(id) {\n  try {\n    return await db.get(id);\n  } catch (erreur) {\n    return null;\n  }\n}";
  assert.ok(ruleIds(scanCode(catchMulti, 'a.js')).includes('owasp.a09.logging'));
  const catchLog = "async function charger(id) {\n  try {\n    return await db.get(id);\n  } catch (erreur) {\n    logger.error('Erreur', erreur);\n    return null;\n  }\n}";
  assert.ok(!ruleIds(scanCode(catchLog, 'a.js')).includes('owasp.a09.logging'));
  const exceptMulti = 'def lire(chemin):\n    try:\n        return lire_fichier(chemin)\n    except (OSError, ValueError):\n        return {}\n';
  assert.ok(ruleIds(scanCode(exceptMulti, 'a.py')).includes('owasp.a09.logging'));
  const exceptLog = 'import logging\ndef lire(chemin):\n    try:\n        return lire_fichier(chemin)\n    except OSError as err:\n        logging.error("Lecture impossible : %s", err)\n        return None\n';
  assert.ok(!ruleIds(scanCode(exceptLog, 'a.py')).includes('owasp.a09.logging'));

  assert.ok(!ruleIds(scanCode('const PASSWORD = "changeme";\nconst TOKEN = "";\n', 'a.js')).includes('owasp.a02.secrets'));
  assert.ok(!ruleIds(scanCode('API_KEY = "your_key_here"\n', 'a.py')).includes('owasp.a02.secrets'));
  assert.ok(ruleIds(scanCode('DATABASE_PASSWORD = "P@ssw0rd!2025"\n', 'a.py')).includes('owasp.a02.secrets'));
});

test('nouvelles regles : yaml, TLS, redirection, aleatoire et SSTI', () => {
  assert.ok(ruleIds(scanCode('import yaml\nyaml.load(data)\n', 'a.py')).includes('owasp.a08.yaml'));
  assert.ok(!ruleIds(scanCode('import yaml\nyaml.safe_load(data)\n', 'a.py')).includes('owasp.a08.yaml'));
  assert.ok(!ruleIds(scanCode('import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n', 'a.py')).includes('owasp.a08.yaml'));

  assert.ok(ruleIds(scanCode('import requests\nrequests.get(url, verify=False)\n', 'a.py')).includes('owasp.a02.tls'));
  assert.ok(ruleIds(scanCode('const agent = new https.Agent({ rejectUnauthorized: false });\n', 'a.js')).includes('owasp.a02.tls'));
  assert.ok(ruleIds(scanCode('process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n', 'a.js')).includes('owasp.a02.tls'));
  assert.ok(!ruleIds(scanCode('import requests\nrequests.get(url, verify=True)\n', 'a.py')).includes('owasp.a02.tls'));
  assert.ok(!ruleIds(scanCode('const agent = new https.Agent({ rejectUnauthorized: true });\n', 'a.js')).includes('owasp.a02.tls'));

  const redir = "app.get('/sortie', (req, res) => {\n  const cible = req.query.next;\n  res.redirect(cible);\n});";
  assert.ok(ruleIds(scanCode(redir, 'a.js')).includes('owasp.a01.redirect'));
  const redirSafe = "app.get('/sortie', (req, res) => {\n  const cible = req.query.next;\n  if (!cible.startsWith('/') || cible.startsWith('//')) return res.status(400).end();\n  res.redirect(cible);\n});";
  assert.ok(!ruleIds(scanCode(redirSafe, 'a.js')).includes('owasp.a01.redirect'));
  assert.ok(ruleIds(scanCode('def retour():\n    cible = request.args.get("next")\n    return redirect(cible)\n', 'a.py')).includes('owasp.a01.redirect'));
  assert.ok(!ruleIds(scanCode('app.get("/x", (req, res) => res.redirect("/accueil"));\n', 'a.js')).includes('owasp.a01.redirect'));

  assert.ok(ruleIds(scanCode('function genererJeton() {\n  return Math.random().toString(36).slice(2);\n}\n', 'a.js')).includes('owasp.a02.random'));
  assert.ok(ruleIds(scanCode('import random\ndef generer_token():\n    return random.choice("abcdef")\n', 'a.py')).includes('owasp.a02.random'));
  assert.ok(!ruleIds(scanCode('function position() {\n  const decalage = Math.random() * 10;\n  return decalage;\n}\n', 'a.js')).includes('owasp.a02.random'));
  assert.ok(!ruleIds(scanCode('const crypto = require("crypto");\nconst jeton = crypto.randomBytes(32).toString("hex");\n', 'a.js')).includes('owasp.a02.random'));

  const ssti = 'from flask import request, render_template_string\n@app.route("/b")\ndef b():\n    nom = request.args.get("nom", "")\n    return render_template_string(f"<h1>Bonjour {nom}</h1>")\n';
  assert.ok(ruleIds(scanCode(ssti, 'a.py')).includes('owasp.a03.ssti'));
  assert.ok(!ruleIds(scanCode('from flask import render_template_string\ndef p():\n    return render_template_string("<h1>Bonjour</h1>")\n', 'a.py')).includes('owasp.a03.ssti'));
});

test('scanCode et scanCodeAsync donnent les memes alertes', async () => {
  const code = "app.get('/u/:id', (req, res) => {\n  const id = req.params.id;\n  db.query(`SELECT * FROM t WHERE id = ${id}`);\n  res.cookie('sid', req.cookies.sid);\n});";
  for (const rigor of ['rapide', 'standard', 'approfondi']) {
    const a = scanCode(code, 'a.js', null, { rigor }).map(f => `${f.ruleId}@${f.line}:${f.confidence}`).sort();
    const b = (await scanCodeAsync(code, 'a.js', null, { rigor })).findings.map(f => `${f.ruleId}@${f.line}:${f.confidence}`).sort();
    assert.deepEqual(b, a, `rigueur ${rigor}`);
  }
});

test('rigueur rapide : aucune alerte de confiance moyenne', () => {
  const code = "import subprocess\nfrom flask import request\n@app.route('/c')\ndef c():\n    u = request.args.get('u')\n    subprocess.run(['git', 'clone', u])\n";
  const findings = scanCode(code, 'a.py', null, { rigor: 'rapide' });
  assert.ok(findings.every(f => f.confidence === 'HAUTE'));
});

test('performance : fichier de 5000 lignes analyse en moins de 2 secondes', () => {
  const lines = [];
  for (let i = 0; i < 5000; i++) lines.push(i % 5 === 0 ? `const v${i} = req.query.v${i};` : `const x${i} = calculer(${i}, "texte", /motif${i}/g);`);
  const code = lines.join('\n');
  const start = Date.now();
  scanCode(code, 'gros.js', null, { rigor: 'approfondi' });
  const ms = Date.now() - start;
  assert.ok(ms < 2000, `analyse en ${ms} ms`);
});
