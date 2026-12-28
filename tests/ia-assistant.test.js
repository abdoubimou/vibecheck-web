import test from 'node:test';
import assert from 'node:assert/strict';
import { repondreAvecIA } from '../ia.js';
import { repondre, demandePourIA } from '../public/assistant-moteur.js';

const code = Array.from({ length: 60 }, (_, i) => `ligne_${i + 1}();`).join('\n');
const alerte = { regle: 'owasp.a03.sqli', cwe: 'CWE-89', gravite: 'CRITIQUE', titre: 'SQL Injection', ligne: 30, statut: 'open', fichier: '', extrait: '' };
const contexte = { alertes: [alerte], code, fichier: 'app.js', courante: alerte };
const demande = (question, ctx = contexte) => demandePourIA(question, repondre(question, ctx), ctx);
const INCONNUE = 'Est-ce que PostgreSQL chiffre mes sauvegardes nocturnes ?';

test('assistant : les règles répondent d\'abord, l\'IA seulement si la question n\'est pas reconnue', () => {
  for (const q of ['Pourquoi cette alerte ?', 'Comment corriger ?', 'ligne 30', 'Quel est mon score ?', 'bonjour']) {
    assert.equal(demande(q), null, q);
  }
  assert.ok(demande(INCONNUE));
  assert.equal(demande(INCONNUE, { ...contexte, courante: null }), null);
});

test('assistant : question, alerte choisie et 20 lignes envoyées ; échec signalé', async () => {
  const d = demande(INCONNUE);
  assert.equal(d.extrait.split('\n').length, 20);
  let envoye = '';
  const fetchImpl = async (url, options) => {
    envoye = JSON.parse(options.body).messages[1].content;
    return { ok: true, json: async () => ({ choices: [{ message: { content: 'Non, pas par défaut.' } }] }) };
  };
  assert.equal(await repondreAvecIA(d, { fetchImpl, cle: 'test' }), 'Non, pas par défaut.');
  assert.ok(envoye.includes(INCONNUE) && envoye.includes('owasp.a03.sqli') && envoye.includes('30| ligne_30();'));
  assert.ok(!envoye.includes('ligne_19();') && !envoye.includes('ligne_41();'));
  await assert.rejects(repondreAvecIA(d, { fetchImpl: async () => ({ ok: false, status: 500 }), cle: 'test' }));
});
