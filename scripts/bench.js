// VibeCheck — benchmark reproductible du moteur sur les fixtures du dépôt.
// Usage :
//   node scripts/bench.js
//   node scripts/bench.js /chemin/vers/le/depot
//
// Le résultat est écrit dans public/bench-stats.js et consommé par la landing.
// Aucune valeur n'est codée en dur : débit, règles et couverture sont mesurés.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { scanCode, OWASP_RULES } from '../public/engine-hybrid.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const scriptRoot = path.resolve(__dirname, '..');
const repoRoot = process.argv[2] ? path.resolve(process.argv[2]) : scriptRoot;

const CANDIDATE_FILES = [
  'vuln.js',
  'vuln2.py',
  'demo_vulnerable_app.py',
  'tests/engine.test.js'
];

const MIN_ITERATIONS = 30;
const MIN_DURATION_MS = 250;
const WARMUP = 5;

const files = CANDIDATE_FILES
  .map(name => ({ name, absolute: path.join(repoRoot, name) }))
  .filter(file => fs.existsSync(file.absolute))
  .map(file => ({
    name: file.name,
    code: fs.readFileSync(file.absolute, 'utf8')
  }));

if (files.length === 0) {
  console.error('[bench] Aucun fichier de test trouvé dans :', repoRoot);
  process.exit(1);
}

const totalLines = files.reduce((sum, file) => sum + file.code.split('\n').length, 0);

for (let i = 0; i < WARMUP; i++) {
  files.forEach(file => scanCode(file.code, file.name));
}

// On répète par paquets jusqu'à obtenir une mesure stable (au moins 250 ms),
// puis on rapporte le débit moyen sur l'ensemble des itérations effectuées.
const startedAt = performance.now();
let iterations = 0;
do {
  for (let i = 0; i < 10; i++) {
    files.forEach(file => scanCode(file.code, file.name));
  }
  iterations += 10;
} while (iterations < MIN_ITERATIONS || performance.now() - startedAt < MIN_DURATION_MS);
const elapsedMs = performance.now() - startedAt;
const linesPerSecond = elapsedMs > 0 ? (totalLines * iterations * 1000) / elapsedMs : 0;

const categories = Array.from(new Set(OWASP_RULES.map(rule => rule.category)));
const OWASP_TOTAL = 10;
const OWASP_CODES = ['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', 'A09', 'A10'];
const coveredCodes = new Set(
  categories
    .map(category => (String(category).match(/^A\d{2}/) || [''])[0])
    .filter(Boolean)
);
const owaspCovered = Math.min(coveredCodes.size, OWASP_TOTAL);
const owaspMissing = OWASP_CODES.filter(code => !coveredCodes.has(code));
const owaspPercent = Math.round((owaspCovered / OWASP_TOTAL) * 1000) / 10;

const stats = {
  generatedAt: new Date().toISOString(),
  source: 'scripts/bench.js',
  files: files.map(file => file.name),
  fileCount: files.length,
  totalLines,
  iterations,
  warmupIterations: WARMUP,
  durationMs: Math.round(elapsedMs),
  linesPerSecond: Math.round(linesPerSecond),
  rulesCount: OWASP_RULES.length,
  owaspCovered,
  owaspTotal: OWASP_TOTAL,
  owaspPercent,
  owaspCategories: categories,
  owaspMissing,
  method: 'scanCode sur les fixtures du dépôt, après échauffement, débit moyen sur ' + iterations + ' itérations.'
};

const output = path.join(scriptRoot, 'public', 'bench-stats.js');
const content = '// Fichier généré par scripts/bench.js — ne pas modifier à la main.\n'
  + 'window.VIBECHECK_BENCH = Object.freeze(' + JSON.stringify(stats, null, 2) + ');\n';
fs.writeFileSync(output, content, 'utf8');

console.log('[bench] Fichiers :', stats.files.join(', '));
console.log('[bench] Lignes :', stats.totalLines, '· règles :', stats.rulesCount);
console.log('[bench] Débit :', stats.linesPerSecond, 'lignes/s sur', iterations, 'itérations');
console.log('[bench] Couverture OWASP :', stats.owaspCovered + '/' + stats.owaspTotal, '(' + stats.owaspPercent + '%)' + (owaspMissing.length ? ' · non couvert : ' + owaspMissing.join(', ') : ''));
console.log('[bench] Écrit :', output);
