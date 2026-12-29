import test from 'node:test';
import assert from 'node:assert/strict';
import { optimiserAvecIA } from '../ia.js';
import { validerOptimisation, differences, peutEtreOptimise } from '../public/optimisation-ia.js';

const entourer = c => `<<<DEBUT_FICHIER>>>\n${c}\n<<<FIN_FICHIER>>>`;
const api = (contenu, fin = 'stop') => {
  const f = async (url, options) => {
    f.envois.push(JSON.parse(options.body).messages[1].content);
    return { ok: true, json: async () => ({ choices: [{ finish_reason: fin, message: { content: contenu } }] }) };
  };
  f.envois = [];
  return f;
};
const appel = (code, fetchImpl) => optimiserAvecIA({ code, fichier: 'app.js' }, { fetchImpl, cle: 'test' });

const AVANT = `const express = require('express');
const app = express();
const apiKey = "Azerty-123456";
const inutile = 1;
app.get('/x', requireAuth, (req, res) => {
  if (!req.user) return res.status(403).end();
  const r = 2;
  res.json({ r: r });
});
module.exports = { app, apiKey };
`;
const apres = c => c.replace('const inutile = 1;\n', '');

test('optimisation IA : secrets masqués puis restaurés, avant/après, fichier optimisé non renvoyé', async () => {
  const f = api(entourer(apres(AVANT).trimEnd().replace('Azerty-123456', '***MASQUE_1***')));
  const propose = await appel(AVANT, f);
  assert.ok(f.envois[0].includes('***MASQUE_1***') && !f.envois[0].includes('Azerty'));
  assert.equal(propose, apres(AVANT));
  assert.deepEqual(validerOptimisation(AVANT, propose, 'app.js'), { ok: true, lignesGagnees: 1 });
  assert.deepEqual(differences(AVANT, propose), [{ ligne: 4, avant: ['const inutile = 1;'], apres: [] }]);

  assert.equal(await appel(propose, f), null);
  assert.equal(f.envois.length, 1);
  const inchange = api('INCHANGE');
  assert.equal(await appel('unique();', inchange), null);
  assert.equal(await appel('unique();', inchange), null);
  assert.equal(inchange.envois.length, 1);
});

test('optimisation IA : réponse tronquée, secret modifié, fichier trop long ou API en échec', async () => {
  await assert.rejects(appel(AVANT, api('<<<DEBUT_FICHIER>>>\nconst a = 1;')), /incomplète/);
  await assert.rejects(appel(AVANT, api(entourer(AVANT), 'length')), /incomplète/);
  await assert.rejects(appel(AVANT, api(entourer('const a = "***MASQUE_9***";'))), /secret/);
  await assert.rejects(appel(AVANT, async () => ({ ok: false, status: 500 })), /indisponible/);
  await assert.rejects(appel(AVANT, async () => ({ ok: false, status: 429 })), /saturés/);
  const long = api('INCHANGE');
  await assert.rejects(appel('a();\n'.repeat(10_000), long), /trop long/);
  assert.equal(long.envois.length, 0);
});

test('optimisation IA : syntaxe, alertes, exports, routes et protections contrôlés', () => {
  const essai = (de, vers) => validerOptimisation(AVANT, AVANT.replace(de, vers), 'app.js').raison || 'ok';
  assert.equal(essai('const r = 2;\n  res.json({ r: r });', 'res.json({ r: 2 });'), 'ok');
  assert.match(essai('{ r: r });', '{ r: r );'), /syntaxe/);
  assert.match(essai('const r = 2;', "const r = require('crypto').createHash('md5').update('a').digest('hex');"), /alerte/);
  assert.match(essai('{ app, apiKey }', '{ app }'), /exporté/);
  assert.match(essai("'/x'", "'/y'"), /route/);
  assert.match(essai('requireAuth, ', ''), /route/);
  assert.match(essai('  if (!req.user) return res.status(403).end();\n', ''), /protection/);
  assert.match(essai('const r = 2;', '// ... reste du code'), /incomplète/);

  const py = 'def f(a):\n    """doc\n  libre"""\n    if a:\n        return (1,\n  2)\n    return 0\n';
  assert.ok(peutEtreOptimise(py, 'a.py'));
  assert.match(validerOptimisation(py, py.replace('        return (1', '    return (1'), 'a.py').raison, /syntaxe/);
});

test('optimisation IA : readFileSync d\'une route remplacé par une lecture asynchrone avec gestion d\'erreur', async () => {
  const route = (async, corps) => `const fs = require('fs');\nconst app = require('express')();\napp.get('/c', ${async}(req, res) => {\n${corps}\n});\n`;
  const avant = route('', "  try {\n    res.send(fs.readFileSync('c.txt', 'utf8'));\n  } catch (err) {\n    res.status(500).end();\n  }");
  const bon = route('async ', "  try {\n    res.send(await fs.promises.readFile('c.txt', 'utf8'));\n  } catch (err) {\n    res.status(500).end();\n  }");
  const sansErreur = route('async ', "  res.send(await fs.promises.readFile('c.txt', 'utf8'));");
  let consigne = '';
  const f = api(entourer(bon.trimEnd()));
  const espion = (url, options) => { consigne = JSON.parse(options.body).messages[0].content; return f(url, options); };
  const propose = await appel(avant, espion);
  assert.match(consigne, /readFileSync[\s\S]*asynchrone[\s\S]*erreur/);
  assert.equal(validerOptimisation(avant, propose, 'app.js').ok, true);
  assert.match(validerOptimisation(avant, sansErreur, 'app.js').raison, /erreurs/);

  // Lecture sans catch au départ : le catch ajouté doit journaliser, la consigne le demande
  const nu = route('', "  res.send(fs.readFileSync('c.txt', 'utf8'));");
  const journalise = bon.replace('    res.status(500)', '    console.error(err);\n    res.status(500)');
  assert.match(consigne, /catch ajouté[^.]*console\.error/);
  assert.match(validerOptimisation(nu, bon, 'app.js').raison, /nouvelle alerte/);
  assert.equal(validerOptimisation(nu, journalise, 'app.js').ok, true);
});
