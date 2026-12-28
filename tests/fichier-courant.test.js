import test from 'node:test';
import assert from 'node:assert/strict';
import { optimiserAvecIA } from '../ia.js';
import { enregistrerContenu, contenuATelecharger, comparerAnalyses } from '../public/fichier-courant.js';
import { analyserOptimisation } from '../public/optimisation.js';

test('optimisation appliquée : explorateur, téléchargement et score portent sur la réponse de l\'IA', async () => {
  const nom = 'a.js';
  const avant = 'const inutile = 1;\nfaire();\n';
  const fetchImpl = async () => ({
    ok: true,
    json: async () => ({ choices: [{ message: { content: '<<<DEBUT_FICHIER>>>\nfaire();\n<<<FIN_FICHIER>>>' } }] })
  });
  const apres = await optimiserAvecIA({ code: avant, fichier: nom }, { fetchImpl, cle: 'test' });
  const fichiers = [{ name: 'b.js', code: 'autre();' }, { name: nom, code: avant }];
  assert.equal(contenuATelecharger(fichiers, nom, avant).modifie, false);

  assert.ok(enregistrerContenu(fichiers, nom, apres));
  assert.deepEqual(fichiers.map(f => f.code), ['autre();', 'faire();\n']);
  assert.deepEqual(contenuATelecharger(fichiers, nom, fichiers[1].code), { contenu: 'faire();\n', modifie: true });

  const analyse = code => ({ fichier: nom, code, securite: 100, performance: analyserOptimisation(code, nom).perfScore });
  const c = comparerAnalyses(analyse(avant), analyse(fichiers[1].code));
  assert.equal(c.modifie, true);
  assert.match(c.texte, /Performance : 97 → 100/);

  enregistrerContenu(fichiers, nom, avant);
  assert.equal(contenuATelecharger(fichiers, nom, avant).modifie, false);
});
