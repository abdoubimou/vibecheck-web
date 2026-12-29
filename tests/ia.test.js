import test from 'node:test';
import assert from 'node:assert/strict';
import { completerAvecIA } from '../ia.js';

const reponse = failles => ({
  ok: true,
  json: async () => ({ choices: [{ message: { content: '```json\n' + JSON.stringify({ failles }) + '\n```' } }] })
});
const faille = (ligne, titre = 'Faille') => ({ ligne, titre, cwe: 'CWE-352', gravite: 'ÉLEVÉ', explication: 'x', correctif: 'y' });

test('IA : une requête, secrets masqués, doublons et lignes inexistantes rejetés, résultat gardé', async () => {
  const code = [
    'const password = "Azerty-123";',
    'const cle = "sk-or-v1-abcdef0123456789abcdef";',
    'const url = "postgres://admin:motsecret@hote/base";',
    'const jeton = process.env.API_TOKEN || "jeton-defaut";',
    '-----BEGIN PRIVATE KEY-----',
    'MIIabc',
    '-----END PRIVATE KEY-----',
    '',
    'transferer(req.body.montant);'
  ].join('\n');
  const envois = [];
  const fetchImpl = async (url, options) => {
    envois.push({ url, ...JSON.parse(options.body) });
    return reponse([faille(9), faille(9, 'Répétée'), faille(1), faille(8), faille(99), faille(0), faille('abc')]);
  };
  const entree = { code, fichier: 'app.js', alertes: [{ regle: 'owasp.a07.secret', ligne: 1 }] };

  const suggestions = await completerAvecIA(entree, { fetchImpl, cle: 'test' });
  assert.deepEqual(suggestions.map(s => [s.ligne, s.titre]), [[9, 'Faille']]);

  const envoye = envois[0].messages[1].content;
  for (const secret of ['Azerty-123', 'abcdef0123456789', 'motsecret', 'jeton-defaut', 'MIIabc']) {
    assert.ok(!envoye.includes(secret), `secret envoyé : ${secret}`);
  }
  assert.ok(envoye.includes('"regle":"owasp.a07.secret","ligne":1'));
  assert.ok(envoye.includes('9| transferer(req.body.montant);'));

  assert.deepEqual(await completerAvecIA(entree, { fetchImpl, cle: 'test' }), suggestions);
  assert.equal(envois.length, 1);
  await completerAvecIA({ ...entree, code: code + '\nfin();' }, { fetchImpl, cle: 'test' });
  assert.equal(envois.length, 2);
});

test('IA : bascule sur le modèle de secours', async () => {
  const modeles = [];
  const fetchImpl = async (url, options) => {
    modeles.push(JSON.parse(options.body).model);
    return modeles.length < 4 ? { ok: false, status: modeles.length === 1 ? 404 : 429 } : reponse([faille(1)]);
  };
  const suggestions = await completerAvecIA({ code: 'secours();' }, { fetchImpl, cle: 'test' });
  assert.deepEqual(modeles, ['particle-ai/particle-1:free', 'z-ai/glm-5.3:free', 'google/gemma-4-31b-it:free', 'openrouter/free']);
  assert.equal(suggestions.length, 1);
});

test('IA : un échec de l\'API est signalé, ne modifie pas les alertes et n\'est pas gardé', async () => {
  const alertes = [{ regle: 'owasp.a03.sqli', ligne: 1 }];
  const entree = { code: 'echec();\nsuite();', alertes };
  await assert.rejects(completerAvecIA(entree, { fetchImpl: async () => { throw new Error('réseau'); }, cle: 'test' }));
  await assert.rejects(completerAvecIA(entree, { fetchImpl: async () => reponse('pas une liste'), cle: 'test' }));
  assert.deepEqual(alertes, [{ regle: 'owasp.a03.sqli', ligne: 1 }]);
  const suggestions = await completerAvecIA(entree, { fetchImpl: async () => reponse([faille(2)]), cle: 'test' });
  assert.equal(suggestions.length, 1);
});
