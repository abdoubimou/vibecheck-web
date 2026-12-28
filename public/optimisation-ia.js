/**
 * VibeCheck — Contrôle d'une optimisation proposée par l'IA (module pur).
 *
 * Une proposition n'est montrée que si la syntaxe est valide, si le moteur ne
 * trouve aucune nouvelle alerte et si les noms exportés, les routes et les
 * protections de sécurité repérables sont conservés. Cela ne prouve pas que le
 * comportement est identique : l'aperçu reste à relire.
 */
import { scanCode } from './engine-hybrid.js';
import { detecterLangue, syntaxeValide } from './correcteur.js';
import { parse } from './babel-parser.js';

const PROTECTION = /helmet|csrf|cors|rate_?limit|limiter|escape|echapp|sanit|permission|httponly|samesite|^secure$|timingsafe|verify|bcrypt|argon|scrypt|encrypt|(?:require|check|ensure|is|login)_?\w*(?:auth|login|session|required)|authenticate|authorize/i;
const METHODES = new Set(['get', 'post', 'put', 'patch', 'delete', 'all', 'use', 'route', 'options', 'head']);
const OMISSION = /(?:\.\.\.|…)\s*(?:le\s+)?(?:reste|suite|rest of|existing|remaining|code (?:existant|inchang)|unchanged)/i;

const compacter = t => t.replace(/["`]/g, "'").replace(/\s+/g, '').replace(/,(?=[)\]}])/g, '');
const compter = (t, re) => (t.match(re) || []).length;

function analyserJs(code) {
  let ast;
  try {
    ast = parse(code, { sourceType: 'unambiguous', allowReturnOutsideFunction: true, plugins: ['jsx'] });
  } catch (_) {
    return null;
  }
  const exportes = new Set();
  const routes = new Set();
  const protections = new Set();
  const serveurs = new Set();
  let lecturesSansErreur = 0;
  const source = n => compacter(code.slice(n.start, n.end));
  const nom = n => n?.name ?? n?.value ?? '';
  const estExports = n => n?.type === 'MemberExpression' && n.object.name === 'module' && nom(n.property) === 'exports';

  const visiter = n => {
    if (n.type === 'Identifier' && PROTECTION.test(n.name)) protections.add(n.name);
    if (n.type === 'VariableDeclarator' && n.init?.type === 'CallExpression'
      && /^(?:express|fastify|Router|express\.Router)$/.test(source(n.init.callee))) serveurs.add(nom(n.id));
    if (n.type === 'ExportDefaultDeclaration') exportes.add('default');
    if (n.type === 'ExportAllDeclaration') exportes.add(source(n));
    if (n.type === 'ExportNamedDeclaration') {
      n.specifiers.forEach(s => exportes.add(nom(s.exported)));
      const d = n.declaration;
      if (d?.id) exportes.add(nom(d.id));
      (d?.declarations || []).forEach(x => exportes.add(source(x.id)));
    }
    if (n.type === 'AssignmentExpression' && n.left.type === 'MemberExpression') {
      if (estExports(n.left)) {
        exportes.add('module.exports');
        if (n.right.type === 'ObjectExpression') n.right.properties.forEach(p => exportes.add(p.key ? nom(p.key) : source(p)));
      } else if (n.left.object.name === 'exports' || estExports(n.left.object)) exportes.add(nom(n.left.property));
    }
    if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression') {
      const objet = nom(n.callee.object);
      const methode = nom(n.callee.property);
      if (METHODES.has(methode) && (serveurs.has(objet) || /app|rout|serve|api/i.test(objet))) {
        // Sans catch, une lecture attendue qui échoue laisse la requête sans réponse
        n.arguments.filter(a => /Function/.test(a.type)).forEach(a => {
          const corps = code.slice(a.start, a.end);
          if (/\bawait\b[^;]*\breadFile\s*\(/.test(corps) && !/\bcatch\b/.test(corps)) lecturesSansErreur++;
        });
        routes.add(`${methode} ${n.arguments.map(a => (/Function/.test(a.type) ? 'fn' : source(a))).join(',')}`);
      }
    }
    for (const [cle, valeur] of Object.entries(n)) {
      if (/comments$/i.test(cle)) continue;
      if (Array.isArray(valeur)) valeur.forEach(v => v?.type && visiter(v));
      else if (valeur?.type) visiter(valeur);
    }
  };
  visiter(ast.program);
  return { exportes, routes, protections, lecturesSansErreur };
}

function analyserPython(code) {
  const nu = code.replace(/^\s*#.*$/gm, '');
  return {
    exportes: new Set([...nu.matchAll(/^(?:async\s+)?(?:def|class)\s+(\w+)/gm)].map(m => m[1])),
    routes: new Set([...nu.matchAll(/^\s*(@.+)$/gm)].map(m => compacter(m[1]))),
    protections: new Set((nu.match(/\w+/g) || []).filter(m => PROTECTION.test(m)))
  };
}

/** Retraits cohérents : bloc indenté après « : », retour à un niveau déjà ouvert. */
function retraitsPythonValides(code) {
  const niveaux = [0];
  let bloc = false;
  let ouverts = 0;
  let suite = false;
  // Chaînes neutralisées, sauts de ligne compris, pour ne garder que les lignes logiques
  const nu = code.replace(/("""|''')[\s\S]*?\1|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|#[^\n]*/g, m => (m[0] === '#' ? '' : '0'));
  for (const ligne of nu.split('\n')) {
    if (!ligne.trim()) continue;
    if (!ouverts && !suite) {
      const retrait = ligne.match(/^[ \t]*/)[0].replace(/\t/g, '        ').length;
      if (bloc) {
        if (retrait <= niveaux.at(-1)) return false;
        niveaux.push(retrait);
      } else {
        while (retrait < niveaux.at(-1)) niveaux.pop();
        if (retrait !== niveaux.at(-1)) return false;
      }
    }
    ouverts += compter(ligne, /[([{]/g) - compter(ligne, /[)\]}]/g);
    suite = /\\\s*$/.test(ligne);
    bloc = !ouverts && !suite && /:\s*$/.test(ligne);
  }
  return !bloc;
}

const estPython = (code, fichier) => detecterLangue(fichier, code) === 'python';

/** Vrai si la syntaxe du fichier peut être contrôlée, donc une proposition validée. */
export function peutEtreOptimise(code, fichier) {
  if (!syntaxeValide(code, detecterLangue(fichier, code))) return false;
  return estPython(code, fichier) ? retraitsPythonValides(code) : analyserJs(code) !== null;
}

export function validerOptimisation(avant, apres, fichier) {
  const refus = raison => ({ ok: false, raison });
  if (OMISSION.test(apres) && !OMISSION.test(avant)) return refus('la réponse de l\'IA est incomplète.');
  const python = estPython(avant, fichier);
  const langue = detecterLangue(fichier, avant);
  const analyser = python ? analyserPython : analyserJs;
  const a = analyser(avant);
  const b = syntaxeValide(apres, langue) && (!python || retraitsPythonValides(apres)) ? analyser(apres) : null;
  if (!a || !b) return refus('la syntaxe obtenue n\'est pas valide.');

  const memes = (x, y) => x.size === y.size && [...x].every(v => y.has(v));
  if (!memes(a.exportes, b.exportes)) return refus('un nom exporté a changé.');
  // L'ordre compte : une route ou un middleware déplacé change le comportement
  if ([...a.routes].join('\n') !== [...b.routes].join('\n')) return refus('une route ou un middleware a changé.');
  if (b.lecturesSansErreur > a.lecturesSansErreur) return refus('une lecture de fichier asynchrone ne gère pas les erreurs.');
  const refusHttp = /\b(?:401|403|429)\b/g;
  if ([...a.protections].some(p => !b.protections.has(p)) || compter(apres, refusHttp) < compter(avant, refusHttp)) {
    return refus('une protection de sécurité a disparu.');
  }

  const parRegle = code => {
    const m = new Map();
    scanCode(code, fichier, null, { rigor: 'approfondi' }).forEach(f => m.set(f.ruleId, (m.get(f.ruleId) || 0) + 1));
    return m;
  };
  const alertes = parRegle(avant);
  for (const [regle, n] of parRegle(apres)) {
    if (n > (alertes.get(regle) || 0)) return refus('une nouvelle alerte de sécurité apparaît.');
  }
  return { ok: true, lignesGagnees: avant.split('\n').length - apres.split('\n').length };
}

/** Blocs de lignes modifiés : [{ ligne, avant: [], apres: [] }], ligne dans le fichier d'origine. */
export function differences(avant, apres) {
  const a = avant.split('\n');
  const b = apres.split('\n');
  const L = Array.from({ length: a.length + 1 }, () => new Uint32Array(b.length + 1));
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) L[i][j] = a[i] === b[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  }
  const blocs = [];
  let bloc = null;
  for (let i = 0, j = 0; i < a.length || j < b.length;) {
    if (i < a.length && j < b.length && a[i] === b[j]) { bloc = null; i++; j++; continue; }
    if (!bloc) blocs.push(bloc = { ligne: Math.min(i + 1, a.length), avant: [], apres: [] });
    if (j >= b.length || (i < a.length && L[i + 1][j] >= L[i][j + 1])) bloc.avant.push(a[i++]);
    else bloc.apres.push(b[j++]);
  }
  return blocs;
}
