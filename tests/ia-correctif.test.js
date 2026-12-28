import test from 'node:test';
import assert from 'node:assert/strict';
import { corrigerAvecIA } from '../ia.js';
import { corriger, fonctionConcernee, resteACorriger, validerCorrectif } from '../public/correcteur.js';
import { scanCode } from '../public/engine-hybrid.js';

const repond = contenu => ({ ok: true, json: async () => ({ choices: [{ message: { content: contenu } }] }) });
const code = [
  'function autre() { return "hors zone"; }',
  'function calculer(x) {',
  '  const password = "Azerty-123";',
  "  return new Function('a', x);",
  '}'
].join('\n');
const alerte = scanCode(code, 'eval.js', null, { rigor: 'approfondi' }).find(f => f.ruleId === 'owasp.a06.eval');

test('correctif IA : seule la fonction est envoyée, le secret masqué est restauré', async () => {
  assert.ok(resteACorriger(corriger(code, 'eval.js'), alerte));
  const zone = fonctionConcernee(code, 'eval.js', alerte.line);
  assert.deepEqual(zone, { debut: 2, fin: 5 });
  assert.deepEqual(fonctionConcernee('import os\n@route\ndef f(\n    x,\n):\n    def g():\n        pass\n    if x:\n        eval(x)\n\ny = 1', 'a.py', 9), { debut: 2, fin: 9 });

  const fragment = code.split('\n').slice(zone.debut - 1, zone.fin).join('\n');
  let envoye = '';
  const fetchImpl = async (url, options) => {
    envoye = JSON.parse(options.body).messages[1].content;
    return repond('```js\nfunction calculer(x) {\n  const password = "***MASQUE***";\n  return JSON.parse(x);\n}\n```');
  };
  const demande = { fragment, fichier: 'eval.js', regle: alerte.ruleId, titre: alerte.title, ligne: 3 };
  const propose = await corrigerAvecIA(demande, { fetchImpl, cle: 'test' });
  assert.ok(!envoye.includes('hors zone') && !envoye.includes('Azerty-123'));
  assert.ok(propose.includes('const password = "Azerty-123";'));
  const invente = async () => repond('```js\nconnecter("***MASQUE***");\n```');
  await assert.rejects(corrigerAvecIA(demande, { fetchImpl: invente, cle: 'test' }));

  const valide = validerCorrectif(code, 'eval.js', alerte, zone, propose);
  assert.equal(valide.ok, true);
  assert.equal(valide.avant, fragment);
  assert.ok(valide.code.startsWith('function autre()'));
});

test('correctif IA : syntaxe invalide, alerte restante ou nouvelle alerte refusées', () => {
  const zone = fonctionConcernee(code, 'eval.js', alerte.line);
  const essayer = corps => validerCorrectif(code, 'eval.js', alerte, zone, `function calculer(x) {\n${corps}\n}`).ok;
  assert.equal(essayer('  return JSON.parse(x);'), true);
  assert.equal(essayer('  return JSON.parse(x;'), false);
  assert.equal(essayer("  const y = x;\n  return new Function('a', y);"), false);
  assert.equal(essayer("  return require('crypto').createHash('md5').update(x).digest('hex');"), false);
});

test('correctif IA d\'une suggestion : appliqué à sa fonction, nouvelle alerte ou syntaxe invalide refusée', () => {
  const source = "app.post('/v', (req, res) => {\n  virer(req.body.montant);\n  res.end();\n});\nautre();";
  const zone = fonctionConcernee(source, 'v.js', 2);
  assert.deepEqual(zone, { debut: 1, fin: 4 });
  const essayer = ligne => validerCorrectif(source, 'v.js', null, zone, source.split('\n').slice(0, 4).join('\n').replace('  virer(req.body.montant);', ligne));
  const r = essayer('  if (!(req.body.montant > 0)) return res.status(400).end();\n  virer(req.body.montant);');
  assert.equal(r.ok, true);
  assert.ok(r.code.endsWith('\nautre();'));
  assert.equal(essayer('  virer(req.body.montant;').ok, false);
  assert.match(essayer('  eval(req.body.montant);').raison, /nouvelle alerte/);
});
