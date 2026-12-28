
import { OWASP_RULES, scanCode as scanRegex, scanCodeAsync as scanRegexAsync } from './engine.js';
import { parse } from './babel-parser.js';
 
const R = Object.fromEntries(OWASP_RULES.map(r => [r.id.split('.').pop(), r.id]));
const REGLES = new Map(OWASP_RULES.map(r => [r.id, r]));
const DECIDE_PAR_AST = new Set([R.sqli, R.nosql, R.rce, R.xss, R.path, R.ssrf, R.eval, R.redirect, R.cookie, R.idor, R.logging]);
 
// ═══ 1. Lecture du code : langage et arbre syntaxique ═══════════════════════
 
function estJavaScript(filename, code) {
  const nom = String(filename || '').toLowerCase();
  if (/\.(?:js|mjs|cjs|jsx|ts|tsx|mts|cts)$/.test(nom)) return true;
  if (/\.(?:py|pyw)$/.test(nom)) return false;
  // Sans extension connue : même principe que engine.js, on compare les indices.
  const compte = (re) => (code.match(re) || []).length;
  const py = compte(/^\s*(?:async\s+def |def |class \w+.*:\s*$|import \w+\s*$|from \S+ import |elif\b|except\b)/gm) * 2 + compte(/\b(?:None|True|False)\b|\bself\./g) * 0.3;
  const js = compte(/\b(?:const|let|var|function|require\s*\(|module\.exports|console\.|document\.)/g) + compte(/=>|===|!==/g) * 0.3;
  return js > 0 && js >= py;
}
 
function lireArbre(code, filename) {
  const nom = String(filename || '').toLowerCase();
  const ts = ['typescript', 'decorators-legacy'];
  const essais = /\.(?:ts|mts|cts)$/.test(nom) ? [ts, [...ts, 'jsx']]
    : /\.tsx$/.test(nom) ? [[...ts, 'jsx']]
      : [['jsx', 'decorators-legacy'], ts];
  for (const plugins of essais) {
    try {
      return parse(code, {
        sourceType: 'unambiguous', errorRecovery: true, plugins,
        allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true,
        allowImportExportEverywhere: true, allowUndeclaredExports: true,
        allowNewTargetOutsideFunction: true, allowSuperOutsideMethod: true
      }).program;
    } catch { /* essai suivant ; si tous échouent, engine.js prend le relais */ }
  }
  return null;
}
 
const estNoeud = (x) => !!x && typeof x === 'object' && typeof x.type === 'string';
const CLES_IGNOREES = new Set(['loc', 'extra', 'errors', 'leadingComments', 'trailingComments', 'innerComments', 'typeAnnotation', 'returnType', 'typeParameters', 'typeArguments']);
 
function enfants(n) {
  const out = [];
  for (const cle in n) {
    if (CLES_IGNOREES.has(cle)) continue;
    const v = n[cle];
    if (Array.isArray(v)) { for (const x of v) if (estNoeud(x)) out.push(x); } else if (estNoeud(v)) out.push(v);
  }
  return out;
}
 
/** Parcourt n et ses descendants ; visite() peut renvoyer false pour ne pas descendre. */
function parcourir(n, visite) {
  const pile = [n];
  while (pile.length) {
    const x = pile.pop();
    if (visite(x) === false) continue;
    pile.push(...enfants(x));
  }
}
const contient = (n, test) => {
  let oui = false;
  parcourir(n, (x) => { if (oui) return false; if (test(x)) oui = true; return !oui; });
  return oui;
};
 
function sansType(n) {
  while (n && /^(?:TSAsExpression|TSNonNullExpression|TSTypeAssertion|TSSatisfiesExpression|ParenthesizedExpression|ChainExpression|AwaitExpression|TSInstantiationExpression)$/.test(n.type)) n = n.expression || n.argument;
  return n;
}
const estMembre = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
const estAppel = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression';
const estFonction = (n) => /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ObjectMethod|ClassMethod|ClassPrivateMethod)$/.test(n?.type || '');
const nomPropriete = (n) => (!n.computed || n.property.type === 'StringLiteral') ? (n.property.name ?? n.property.value ?? null) : null;
function nomAppele(callee) {
  const c = sansType(callee);
  return c?.type === 'Identifier' ? c.name : estMembre(c) ? nomPropriete(c) || '' : '';
}
/** « req.query.tri » pour l'expression correspondante, null si elle n'est pas un chemin fixe. */
function chemin(n) {
  n = sansType(n);
  if (n?.type === 'Identifier') return n.name;
  if (n?.type === 'ThisExpression') return 'this';
  if (!estMembre(n)) return null;
  const base = chemin(n.object), prop = nomPropriete(n);
  return base && prop !== null ? `${base}.${prop}` : null;
}
 
// ═══ 2. Valeurs abstraites ══════════════════════════════════════════════════
// niveau : 0 = constante ou valeur sûre, 1 = origine inconnue, 2 = entrée utilisateur.
// ok     : contextes pour lesquels la valeur a été contrôlée ou échappée ('*' = tous).
// texte  : partie fixe de la chaîne ; TROU marque l'emplacement d'une valeur variable.
 
const TROU = '\u0000';
const AUCUN = new Set();
const val = (niveau, plus) => ({ niveau, ok: AUCUN, ...plus });
const SUR = val(0);
const INCONNU = val(1);
const cst = (c) => val(0, { cst: c, texte: String(c) });
 
function unir(a, b) {
  if (!a || a === b) return b || INCONNU;
  if (!b) return a;
  const [fort, faible] = b.niveau > a.niveau || (b.niveau === a.niveau && (b.texte || '').length > (a.texte || '').length) ? [b, a] : [a, b];
  let ok = fort.ok;
  if (faible.niveau > 0) ok = new Set([...fort.ok].filter(c => faible.ok.has(c) || faible.ok.has('*')).concat([...faible.ok].filter(c => fort.ok.has('*'))));
  const r = { niveau: fort.niveau, ok, texte: fort.texte, origine: fort.origine || faible.origine };
  if (a.cst !== undefined && a.cst === b.cst) r.cst = a.cst;
  if (a.genre && a.genre === b.genre) Object.assign(r, { genre: a.genre, props: a.props === b.props ? a.props : undefined, element: a.element && b.element ? unir(a.element, b.element) : undefined, fn: a.fn, module: a.module, nom: a.nom });
  if (a.signale || b.signale) r.signale = true;
  if (a.normalise && b.normalise) r.normalise = true;
  return r;
}
const nettoyer = (v, ...contextes) => (v.niveau ? { ...v, cst: undefined, ok: new Set([...v.ok, ...contextes]) } : v);
 
/** La valeur v est-elle dangereuse dans ce contexte ? */
function dangereux(v, contexte, seuil = 2) {
  if (!v || v.niveau < seuil || v.ok.has('*') || v.ok.has(contexte)) return false;
  if (contexte === 'redirect' && v.ok.has('slash') && v.ok.has('pas-double-slash')) return false;
  if ((contexte === 'ssrf' || contexte === 'redirect') && v.texte !== undefined) {
    const debut = v.texte.split(TROU)[0];
    if (/^(?:https?:)?\/\/[^/?#]+[/?#]/i.test(debut)) return false; // hôte fixe
    if (contexte === 'redirect' && /^(?:\/[^/\\]|[?#]|\.{1,2}\/)/.test(debut)) return false; // chemin interne
  }
  return true;
}
 
/** Assemble les morceaux d'un gabarit ou d'une concaténation. */
function assembler(morceaux) {
  let r = null, texte = '', constante = true, signale = false;
  for (const m of morceaux) {
    if (m.cst !== undefined) texte += String(m.cst);
    else { constante = false; texte += m.texte !== undefined ? m.texte : (m.niveau ? TROU : ' '); }
    if (m.signale) signale = true;
    if (m.niveau > 0) r = r ? unir(r, m) : m;
  }
  if (constante) return cst(texte);
  const base = r || SUR;
  return { niveau: base.niveau, ok: base.niveau ? new Set([...base.ok, 'nosql']) : AUCUN, texte, origine: base.origine, signale };
}
 
const SQL_DEBUT = /^\s*\(?\s*(?:SELECT\b[\s\S]*\bFROM\b|INSERT\s+(?:OR\s+\w+\s+|IGNORE\s+)?INTO\b|REPLACE\s+INTO\b|UPDATE\s+\S+\s+SET\b|DELETE\s+FROM\b|DROP\s+(?:TABLE|DATABASE|INDEX)\b|ALTER\s+TABLE\b|CREATE\s+TABLE\b|TRUNCATE\s+TABLE\b|WITH\s+\w+\s+AS\s*\()/i;
function ressembleSql(texte) {
  if (!texte || !SQL_DEBUT.test(texte)) return false;
  const m = texte.match(/^\s*\(?\s*(SELECT)\s+([\s\S]*?)\s+FROM\b/i);
  // « Please select an item from » est une phrase, pas une requête.
  return !(m && m[1] !== 'SELECT' && /^(?!distinct\b)[\p{L}]+(?:\s+(?!as\b)[\p{L}]+)+$/iu.test(m[2]));
}
 
// ═══ 3. Vocabulaire : entrées, puits, contrôles ═════════════════════════════
 
const ENTREES_REQ = new Set(['query', 'params', 'body', 'headers', 'cookies', 'signedCookies', 'url', 'originalUrl', 'path', 'hostname', 'files', 'nextUrl', 'queryStringParameters', 'pathParameters', 'rawBody']);
const TOUJOURS_TEXTE = new Set(['params', 'headers', 'cookies', 'url', 'originalUrl', 'path', 'hostname', 'nextUrl', 'pathParameters', 'queryStringParameters']);
const MODULES_USUELS = { fs: 'fs', fsp: 'fs', fsPromises: 'fs', child_process: 'child_process', childProcess: 'child_process', cp: 'child_process', path: 'path', axios: 'axios', http: 'http', https: 'https', got: 'got', needle: 'needle', superagent: 'superagent', vm: 'vm', crypto: 'crypto', _: 'lodash', lodash: 'lodash', cors: 'cors', session: 'express-session', validator: 'validator', jwt: 'jsonwebtoken', CryptoJS: 'crypto-js', util: 'util', shell: 'shelljs', shelljs: 'shelljs' };
const FN_SHELL = new Set(['exec', 'execSync']);
const FN_PROCESSUS = new Set(['execFile', 'execFileSync', 'spawn', 'spawnSync', 'fork']);
const FN_FICHIER = /^(?:readFile|writeFile|appendFile|createReadStream|createWriteStream|unlink|rm|rmdir|open|opendir|readdir|stat|lstat|access|exists|mkdir|rename|copyFile|cp|copy|move|remove|readJson|writeJson|outputFile|readlink|symlink|truncate|chmod|chown)(?:Sync)?$/;
const FN_HTTP = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'request', 'options', 'stream']);
const MODULES_HTTP = new Set(['axios', 'http', 'https', 'got', 'needle', 'superagent', 'request', 'node-fetch', 'undici', 'request-promise', 'cross-fetch']);
const NOM_BASE = /^(?:.*(?:db|database|conn|connection|cursor|pool|client|knex|sequelize|sqlite|mysql|pg|prisma|trx|transaction|tx))\d*$/i;
const FN_SQL_STRICTE = new Set(['query', 'execute', 'raw', 'whereRaw', 'orWhereRaw', 'havingRaw', 'orderByRaw', 'groupByRaw', 'joinRaw', 'fromRaw', 'selectRaw', '$queryRawUnsafe', '$executeRawUnsafe', 'literal']);
const FN_SQL_USUELLE = new Set(['run', 'get', 'all', 'each', 'exec', 'prepare', 'any', 'one', 'none', 'many', 'oneOrNone', 'manyOrNone']);
const FN_MONGO = /^(?:find|findOne|findOneAnd(?:Update|Delete|Replace|Remove)|update|updateOne|updateMany|replaceOne|remove|deleteOne|deleteMany|count|countDocuments|exists|aggregate|where)$/;
const FN_ROUTE = new Set(['get', 'post', 'put', 'patch', 'delete', 'all', 'use', 'options', 'head']);
const FN_TEXTE = /^(?:trim|trimStart|trimEnd|toLowerCase|toUpperCase|toLocaleLowerCase|toLocaleUpperCase|slice|substring|substr|split|normalize|padStart|padEnd|repeat|charAt|at|toString|valueOf|join|reverse|sort|flat|pop|shift|values|keys|entries|splice|String|decodeURIComponent|decodeURI|unescape|atob|btoa|parse|stringify)$/;
const FN_SANS_RISQUE = /^(?:includes|startsWith|endsWith|indexOf|lastIndexOf|test|has|hasOwn|hasOwnProperty|some|every|isArray|isInteger|isSafeInteger|isFinite|isNaN|charCodeAt|codePointAt|localeCompare|findIndex|parseInt|parseFloat|Number|BigInt|Boolean|floor|ceil|round|abs|trunc|min|max|random|now|getTime|randomUUID|randomBytes|randomInt|hash|hashSync|compare|compareSync|digest|createHash|createHmac|ObjectId|uuidv4|uuid|nanoid|isValid)$/;
const FN_STOCKAGE = /^(?:find\w*|get\w*|query|all|run|execute|fetch|post|put|create\w*|save|load\w*|select\w*|insert\w*|count\w*|aggregate|update\w*|delete\w*|remove\w*|destroy|one|any|read\w*|lire\w*|charger\w*|rechercher\w*|chercher\w*|obtenir\w*|sign|verify)$/;
const GARDE_ACCES = /^(?:requireAuth\w*|requireLogin|requireUser|require_?admin|isAuthenticated|isLoggedIn|ensureAuth\w*|ensureLoggedIn|authenticate\w*|authorize\w*|verifyToken|verifyJwt|authMiddleware|checkAuth\w*|login_?required|jwt_?required|protected_?route|admin_?required|current_?user|getServerSession)$/i;
const MIDDLEWARE_ACCES = /auth|guard|login|logged|admin|role|permission|\bacl\b|jwt|protect|session|connect[eé]|verif/i;
const NOM_CONTROLE = /^(?:is|est|check|has)?_?(?:valid|allowed|safe|autoris|whitelist|allowlist|permis|trusted|numeric|alphanumeric|uuid|int$|integer|mongoid|slug)/i;
const RESSOURCE_PRIVEE = /(?:^|\/)(?:users?|utilisateurs?|profiles?|profils?|accounts?|comptes?|documents?|orders?|commandes?|invoices?|factures?|payments?|paiements?|clients?|customers?|patients?|messages?|dossiers?|contrats?|contracts?|tickets?|addresses|adresses?|carts?|paniers?|wallets?|transactions?|members?|membres?|employees?|employes?)\/(?:.*\/)?:/i;
const FN_JOURNAL = /^(?:log|error|warn|warning|info|debug|fatal|trace|exception|captureException|captureMessage|reportError|logError|logger|emitWarning|emit|report\w*|journalis\w*|consigner)$/i;
 
function estFactice(v) {
  const s = String(v).toLowerCase();
  return /^(?:x+|\.+|\*+|-+|_+|0+|pass|password|passwd|pwd|secret|mdp|user|root|test)$/.test(s)
    || /changeme|change[-_ ]?me|your[-_ ]|votre[-_ ]|placeholder|a_remplacer|remplacer|xxxx|\.\.\.|<.*>|\$\{|process\.env/.test(s)
    || /(?:^|[_\-.@/])(?:example|exemple|dummy|fake|sample|todo)(?:$|[_\-.@0-9/])/.test(s);
}
 
/** Expression régulière qui n'accepte qu'un jeu de caractères limité, du début à la fin. */
function regexStricte(source, drapeaux) {
  if (!/^\^[\s\S]*\$$/.test(source) || /m/.test(drapeaux || '')) return false;
  const sansEchappe = source.replace(/\\[^SDWsnrp]/g, 'a');
  if (/\\[SDWsnr]|\[\^/.test(sansEchappe)) return false;
  if (/\|/.test(sansEchappe.replace(/\([^()]*\)/g, ''))) return false; // ^a|b$ n'est pas ancrée
  return !/\./.test(sansEchappe.replace(/\[[^\]]*\]/g, ''));
}
 
// ═══ 4. Analyse de l'arbre : suivi des valeurs jusqu'aux puits ══════════════
 
/** Variables d'une fonction. Les branches travaillent sur des copies, réunies ensuite. */
class Portee {
  constructor(parent) { this.parent = parent; this.vars = new Map(); this.retour = null; }
  lire(nom) { for (let p = this; p; p = p.parent) if (p.vars.has(nom)) return p.vars.get(nom); return undefined; }
  declarer(nom, v) { this.oublier(nom); this.vars.set(nom, v); }
  ecrire(nom, v) {
    let p = this;
    while (p && !p.vars.has(nom)) p = p.parent;
    (p || this).declarer(nom, v);
  }
  oublier(nom) { for (const cle of this.vars.keys()) if (cle.startsWith(`${nom}.`)) this.vars.delete(cle); }
  static reunir(a, b) {
    const m = new Map(a);
    for (const [cle, v] of b) if (a.has(cle)) m.set(cle, unir(a.get(cle), v)); else if (!cle.includes('.')) m.set(cle, v);
    for (const cle of a.keys()) if (cle.includes('.') && !b.has(cle)) m.delete(cle);
    return m;
  }
}
 
const SORT = 1; // return, throw
const SAUTE = 2; // break, continue
const PROFONDEUR_MAX = 5, APPELS_MAX = 3000, ETAPES_MAX = 3e6;
 
class Analyse {
  constructor(program, code) {
    this.code = code;
    this.alertes = new Map();
    this.chaines = [];
    this.muet = 0; this.journal = 0; this.etapes = 0; this.appels = 0;
    this.pile = []; this.memo = new Map(); this.attente = []; this.appelees = new Set();
    this.refs = new Map();
    this.gardes = []; // contrôles d'accès posés par app.use(...)
    this.preparer(program);
    const env = new Portee(null);
    this.bloc(program.body, env);
    for (let i = 0; i < this.attente.length; i++) {
      const { fn, env: e, nom } = this.attente[i];
      if (this.appelees.has(fn) && nom && !this.refs.get(nom)) continue; // déjà suivie avec ses vrais arguments
      this.executer(fn, e, null);
    }
  }
 
  // ── Signalement ──
  signaler(regle, noeud, o = {}) {
    if (this.muet) return;
    const ligne = o.ligne || this.ligneDe(noeud);
    const cle = `${regle}:${ligne}`;
    const prouve = !!(o.v && o.v.niveau === 2);
    const ancien = this.alertes.get(cle);
    if (ancien && (ancien.prouve || !prouve)) return;
    let detail = o.detail || '';
    if (prouve && o.v.origine) detail += `${detail ? ' ' : ''}Flux suivi par l'AST : ${o.v.origine.texte} (ligne ${o.v.origine.ligne}) atteint la ligne ${ligne}.`;
    this.alertes.set(cle, { regle, ligne, prouve, detail, flux: !!o.v, plafond: o.plafond });
  }
  ligneDe(n) {
    if (estAppel(n)) {
      const c = sansType(n.callee);
      if (estMembre(c) && sansType(c.object)?.type !== 'Identifier') return c.property.loc.start.line;
    }
    return n.loc.start.line;
  }
 
  // ── Premier passage : chaînes, références et règles purement structurelles ──
  preparer(program) {
    const compter = (nom, k) => this.refs.set(nom, (this.refs.get(nom) || 0) + k);
    parcourir(program, (n) => {
      switch (n.type) {
        case 'StringLiteral': case 'DirectiveLiteral': case 'JSXText': case 'TemplateElement':
          this.chaines.push([n.start, n.end]);
          if (n.type === 'StringLiteral') this.urlAvecMotDePasse(n);
          break;
        case 'Identifier': case 'JSXIdentifier': compter(n.name, 1); break;
        case 'FunctionDeclaration': if (n.id) compter(n.id.name, -1); break;
        case 'VariableDeclarator':
          if (n.id.type === 'Identifier') { compter(n.id.name, -1); this.secretNomme(n.id.name, n.init); }
          break;
        case 'CallExpression': case 'OptionalCallExpression':
          if (n.callee.type === 'Identifier') compter(n.callee.name, -1);
          this.promesseSilencieuse(n);
          break;
        case 'ExportNamedDeclaration':
          if (n.declaration?.id) compter(n.declaration.id.name, 1);
          for (const d of n.declaration?.declarations || []) if (d.id.name) compter(d.id.name, 1);
          break;
        case 'ExportDefaultDeclaration': if (n.declaration?.id) compter(n.declaration.id.name, 1); break;
        case 'ObjectProperty': case 'ClassProperty':
          if (!n.computed) this.secretNomme(n.key.name ?? n.key.value, n.value);
          break;
        case 'AssignmentExpression':
          if (n.operator === '=' && estMembre(n.left)) this.secretNomme(nomPropriete(n.left), n.right);
          break;
        case 'CatchClause': this.catchSilencieux(n); break;
        default:
      }
      return true;
    });
  }
  secretNomme(nom, init) {
    const v = sansType(init);
    if (v?.type !== 'StringLiteral' || !/(?:secret|passw(?:or)?d|mot_?de_?passe|mdp|api_?key|access_?key|private_?key|secret_?key|cle_?api|token|jeton)$/i.test(String(nom))) return;
    const s = v.value;
    if (s.length < 8 || /\s/.test(s) || !/\d/.test(s) || !/[a-z]/i.test(s) || /^(?:https?:|\/|\.)/.test(s) || estFactice(s)) return;
    this.signaler(R.secrets, v);
  }
  urlAvecMotDePasse(n) {
    const m = n.value.match(/^[a-z][a-z0-9+.-]*:\/\/[^:@/\s]+:([^@/\s]{3,})@[^\s]/i);
    if (m && !estFactice(m[1])) this.signaler(R.secrets, n);
  }
  catchSilencieux(n) {
    const corps = n.body;
    if (!corps.body.length && corps.innerComments?.length) return; // silence volontaire et commenté
    const erreur = n.param?.type === 'Identifier' ? n.param.name : null;
    const traitee = contient(corps, (x) => {
      if (x.type === 'ThrowStatement') return true;
      if (!estAppel(x)) return false;
      const nom = nomAppele(x.callee);
      if (FN_JOURNAL.test(nom)) return true;
      // Erreur transmise à une autre fonction (next(e), reject(e), signaler(e)…), mais pas à la réponse HTTP.
      return !!erreur && !/^(?:send|json|end|write|render|String|status)$/.test(nom)
        && x.arguments.some(a => a.type === 'Identifier' && a.name === erreur);
    });
    if (!traitee) this.signaler(R.logging, n);
  }
  promesseSilencieuse(n) {
    const f = n.arguments[0];
    if (!estMembre(n.callee) || nomPropriete(n.callee) !== 'catch' || n.arguments.length !== 1 || !estFonction(f)) return;
    const vide = f.body.type === 'BlockStatement' ? !f.body.body.length && !f.body.innerComments?.length
      : /^(?:NullLiteral|BooleanLiteral|StringLiteral|NumericLiteral)$/.test(f.body.type) || f.body.name === 'undefined';
    if (vide) this.signaler(R.logging, n);
  }
 
  // ── Instructions ──
  bloc(liste, env) {
    for (const s of liste) {
      const d = /^Export(?:Named|Default)Declaration$/.test(s.type) ? s.declaration : s;
      if (d?.type === 'FunctionDeclaration' && d.id) this.fonctionNommee(d, d.id.name, env, true);
    }
    for (const s of liste) { const fin = this.instr(s, env); if (fin) return fin; }
    return 0;
  }
  fonctionNommee(fn, nom, env, declarer) {
    const v = val(0, { genre: 'fn', fn, env });
    if (declarer) env.declarer(nom, v);
    this.differer(fn, env, nom);
    return v;
  }
  differer(fn, env, nom) { if (!this.attente.some(a => a.fn === fn)) this.attente.push({ fn, env, nom }); }
 
  /** Exécute plusieurs chemins possibles, chacun sur une copie, puis réunit leurs variables. */
  branches(env, chemins) {
    const depart = env.vars; const sorties = []; let fins = [];
    for (const c of chemins) {
      env.vars = new Map(depart);
      const fin = c() || 0;
      fins.push(fin);
      if (!fin) sorties.push(env.vars);
    }
    if (sorties.length) { env.vars = sorties.reduce((a, b) => Portee.reunir(a, b)); return 0; }
    return Math.max(...fins) === SAUTE ? SAUTE : SORT;
  }
 
  instr(n, env) {
    if (!n) return 0;
    if (++this.etapes > ETAPES_MAX) throw new Error('analyse trop longue');
    switch (n.type) {
      case 'ExpressionStatement': {
        this.expr(n.expression, env);
        const e = sansType(n.expression);
        return estAppel(e) && chemin(e.callee) === 'process.exit' ? SORT : 0;
      }
      case 'VariableDeclaration':
        for (const d of n.declarations) {
          let v = INCONNU;
          if (d.init) v = this.expr(d.init, env, d.id.name);
          else if (d.id.type === 'Identifier') v = n.kind === 'var' && env.vars.has(d.id.name) ? env.lire(d.id.name) : SUR;
          this.lier(d.id, v, env, true);
        }
        return 0;
      case 'FunctionDeclaration': return 0;
      case 'ClassDeclaration': this.classe(n, env); return 0;
      case 'ReturnStatement': case 'ThrowStatement': {
        const v = n.argument ? this.expr(n.argument, env) : SUR;
        if (n.type === 'ReturnStatement') env.retour = env.retour ? unir(env.retour, v) : v;
        return SORT;
      }
      case 'BreakStatement': case 'ContinueStatement': return SAUTE;
      case 'BlockStatement': case 'StaticBlock': return this.bloc(n.body, env);
      case 'IfStatement':
        this.expr(n.test, env);
        return this.branches(env, [
          () => { this.affiner(n.test, env, true); return this.instr(n.consequent, env); },
          () => { this.affiner(n.test, env, false); return this.instr(n.alternate, env); }
        ]);
      case 'ForStatement':
        if (n.init) { if (n.init.type === 'VariableDeclaration') this.instr(n.init, env); else this.expr(n.init, env); }
        return this.boucle(env, () => {
          if (n.test) { this.expr(n.test, env); this.affiner(n.test, env, true); }
          this.instr(n.body, env);
          if (n.update) this.expr(n.update, env);
        });
      case 'WhileStatement': case 'DoWhileStatement':
        return this.boucle(env, () => {
          this.expr(n.test, env);
          if (n.type === 'WhileStatement') this.affiner(n.test, env, true);
          this.instr(n.body, env);
        });
      case 'ForInStatement': case 'ForOfStatement': {
        const d = this.expr(n.right, env);
        const v = n.type === 'ForOfStatement' ? this.element(d) : (d.niveau === 2 ? { ...d, genre: undefined, props: undefined } : SUR);
        return this.boucle(env, () => {
          if (n.left.type === 'VariableDeclaration') this.lier(n.left.declarations[0].id, v, env, true); else this.lier(n.left, v, env, false);
          this.instr(n.body, env);
        });
      }
      case 'SwitchStatement': {
        this.expr(n.discriminant, env);
        const cas = n.cases.map(c => () => {
          if (c.test) this.nettoyerNoeud(n.discriminant, env, ['*']);
          return this.bloc(c.consequent, env) === SORT ? SORT : 0;
        });
        if (!n.cases.some(c => !c.test)) cas.push(() => 0);
        return this.branches(env, cas);
      }
      case 'TryStatement': {
        const avant = new Map(env.vars);
        const chemins = [() => this.bloc(n.block.body, env)];
        if (n.handler) chemins.push(() => {
          env.vars = Portee.reunir(avant, env.vars);
          if (n.handler.param) this.lier(n.handler.param, INCONNU, env, true);
          return this.bloc(n.handler.body.body, env);
        });
        const fin = this.branches(env, chemins);
        return (n.finalizer && this.bloc(n.finalizer.body, env)) || fin;
      }
      case 'LabeledStatement': case 'WithStatement': return this.instr(n.body, env);
      case 'ImportDeclaration': {
        const module = n.source.value.replace(/^node:/, '').replace(/^fs\/promises$|^fs-extra$/, 'fs').replace(/^lodash.*/, 'lodash');
        for (const s of n.specifiers) {
          const nom = s.type === 'ImportSpecifier' ? s.imported.name ?? s.imported.value : null;
          env.declarer(s.local.name, this.importe(module, nom, s.local.name));
        }
        return 0;
      }
      case 'ExportNamedDeclaration': return this.instr(n.declaration, env);
      case 'ExportDefaultDeclaration': {
        const d = n.declaration;
        if (d.type === 'ClassDeclaration') this.classe(d, env); else if (d.type === 'FunctionDeclaration') this.differer(d, env, null); else this.expr(d, env);
        return 0;
      }
      default:
        if (/^TS|^Declare|^Interface|^TypeAlias|^Empty|^Debugger/.test(n.type)) return 0;
        for (const e of enfants(n)) if (/Statement$|Declaration$/.test(e.type)) this.instr(e, env); else this.expr(e, env);
        return 0;
    }
  }
  boucle(env, corps) {
    const avant = env.vars;
    for (let i = 0; i < 2; i++) { const debut = env.vars; env.vars = new Map(debut); corps(); env.vars = Portee.reunir(debut, env.vars); }
    env.vars = Portee.reunir(avant, env.vars);
    return 0;
  }
  classe(n, env) {
    if (n.superClass) this.expr(n.superClass, env);
    for (const m of n.body.body) {
      if (estFonction(m)) this.differer(m, env, null);
      else if (m.value) this.expr(m.value, env);
      else if (m.type === 'StaticBlock') this.bloc(m.body, env);
    }
  }
  importe(module, nom, local) {
    if (nom && nom !== 'default') {
      if (module === 'fs' && nom === 'promises') return val(0, { genre: 'module', module: 'fs' });
      // Une constante importée (ALL_CAPS) est une configuration, pas une entrée.
      return val(/^[A-Z][A-Z0-9_]*$/.test(local) ? 0 : 1, { genre: 'module', module, nom });
    }
    return val(0, { genre: 'module', module });
  }
 
  // ── Liaison des noms (paramètres, déstructuration, affectation) ──
  lier(cible, v, env, declarer) {
    const n = sansType(cible);
    if (!n) return;
    switch (n.type) {
      case 'Identifier': if (declarer) env.declarer(n.name, v); else env.ecrire(n.name, v); break;
      case 'AssignmentPattern': this.lier(n.left, v.niveau || v.genre ? v : unir(v, this.expr(n.right, env)), env, declarer); break;
      case 'RestElement': this.lier(n.argument, v, env, declarer); break;
      case 'ArrayPattern': for (const e of n.elements) if (e) this.lier(e, this.element(v), env, declarer); break;
      case 'ObjectPattern':
        for (const p of n.properties) {
          if (p.type === 'RestElement') { this.lier(p.argument, v, env, declarer); continue; }
          const nom = p.computed ? null : p.key.name ?? p.key.value;
          this.lier(p.value, this.propriete(v, nom, p.key), env, declarer);
        }
        break;
      case 'TSParameterProperty': this.lier(n.parameter, v, env, declarer); break;
      default: {
        if (!estMembre(n)) return;
        const c = chemin(n), objet = sansType(n.object);
        if (c) env.ecrire(c, v);
        if (objet.type === 'Identifier' && v.niveau) {
          const o = env.lire(objet.name);
          const nom = nomPropriete(n);
          if (o?.genre === 'objet') {
            const props = new Map(o.props); if (nom) props.set(nom, v);
            const garde = [...env.vars].filter(([k]) => k.startsWith(`${objet.name}.`));
            env.ecrire(objet.name, { ...o, niveau: Math.max(o.niveau, v.niveau), ok: unir(val(o.niveau, { ok: o.ok }), v).ok, origine: v.origine || o.origine, props, ouvert: o.ouvert || !nom });
            for (const [k, x] of garde) env.vars.set(k, x);
          }
        }
      }
    }
  }
  element(v) {
    if (v.genre === 'tableau' && v.element) return v.element;
    if (v.genre === 'objet' || v.genre === 'tableau') return { niveau: v.niveau, ok: v.ok, origine: v.origine };
    return v.cst !== undefined ? SUR : { ...v, texte: undefined };
  }
  entree(noeud, extra) {
    const texte = this.code.slice(noeud.start, noeud.end).replace(/\s+/g, ' ').slice(0, 60);
    return val(2, { origine: { texte, ligne: noeud.loc.start.line }, ...extra });
  }
  propriete(v, nom, noeud) {
    switch (v.genre) {
      case 'req':
        if (nom === 'request' || nom === 'req') return v;
        if (ENTREES_REQ.has(nom)) return this.entree(noeud, { ok: TOUJOURS_TEXTE.has(nom) ? new Set(['nosql']) : AUCUN, sac: true });
        return INCONNU;
      case 'location':
        if (/^(?:search|hash|href|pathname)$/.test(nom)) return this.entree(noeud);
        return nom === 'location' ? v : SUR;
      case 'document':
        if (/^(?:URL|documentURI|referrer|cookie)$/.test(nom)) return this.entree(noeud);
        return nom === 'location' ? val(0, { genre: 'location' }) : INCONNU;
      case 'window':
        if (nom === 'location') return val(0, { genre: 'location' });
        if (nom === 'document') return val(0, { genre: 'document' });
        return nom === 'name' ? this.entree(noeud) : this.libre(nom);
      case 'objet':
        if (v.props?.has(nom)) return v.props.get(nom);
        return nom === null || v.ouvert ? { niveau: v.niveau, ok: v.ok, origine: v.origine } : SUR;
      case 'module':
        if (v.module === 'fs' && nom === 'promises') return v;
        return val(v.nom ? 1 : 0, { genre: 'module', module: v.module, nom: v.nom && nom !== 'default' ? `${v.nom}.${nom}` : nom });
      default:
    }
    if (nom === 'length' || nom === 'size') return SUR;
    if (v.cst !== undefined || !v.niveau) return SUR;
    const { sac, ...reste } = v;
    return { niveau: v.niveau, ok: v.ok, origine: v.niveau === 2 && sac ? this.entree(noeud).origine : reste.origine };
  }
 
  // ── Expressions ──
  libre(nom) {
    if (/^(?:req|request)$/.test(nom)) return val(1, { genre: 'req' });
    if (/^(?:res|response|reply)$/.test(nom)) return val(0, { genre: 'res' });
    if (nom === 'ctx') return val(1, { genre: 'req' });
    if (/^(?:window|globalThis|self)$/.test(nom)) return val(0, { genre: 'window' });
    if (nom === 'document' || nom === 'location') return val(0, { genre: nom });
    if (nom === 'undefined' || nom === 'NaN' || nom === 'Infinity' || nom === '__dirname' || nom === '__filename') return SUR;
    if (nom === 'fetch') return val(0, { genre: 'module', module: 'node-fetch' });
    if (FN_SHELL.has(nom) || FN_PROCESSUS.has(nom)) return val(0, { genre: 'module', module: 'child_process', nom });
    if (Object.hasOwn(MODULES_USUELS, nom)) return val(0, { genre: 'module', module: MODULES_USUELS[nom] });
    return /^[A-Z][A-Z0-9_]*$/.test(nom) ? SUR : INCONNU;
  }
  discret(n, env) { this.muet++; try { return this.expr(n, env); } finally { this.muet--; } }
 
  expr(n, env, nomme) {
    if (!n) return SUR;
    if (++this.etapes > ETAPES_MAX) throw new Error('analyse trop longue');
    switch (n.type) {
      case 'StringLiteral': case 'NumericLiteral': case 'BooleanLiteral': return cst(n.value);
      case 'NullLiteral': case 'BigIntLiteral': return SUR;
      case 'RegExpLiteral': return val(0, { genre: 'regex', source: n.pattern, drapeaux: n.flags });
      case 'Identifier': return env.lire(n.name) || this.libre(n.name);
      case 'ThisExpression': return INCONNU;
      case 'TemplateLiteral': {
        const m = [];
        n.quasis.forEach((q, i) => { m.push(cst(q.value.cooked ?? q.value.raw)); if (n.expressions[i]) m.push(this.expr(n.expressions[i], env)); });
        return this.construire(n, m);
      }
      case 'TaggedTemplateExpression':
        // sql`…`, html`…` : la bibliothèque reçoit les valeurs à part.
        this.expr(n.tag, env); n.quasi.expressions.forEach(e => this.expr(e, env));
        return SUR;
      case 'BinaryExpression': {
        if (n.operator === '+') {
          const feuilles = []; let g = n;
          while (g.type === 'BinaryExpression' && g.operator === '+') { feuilles.unshift(g.right); g = sansType(g.left); }
          feuilles.unshift(g);
          return this.construire(n, feuilles.map(f => this.expr(f, env)));
        }
        this.expr(n.left, env); this.expr(n.right, env);
        return SUR;
      }
      case 'LogicalExpression': {
        const g = this.expr(n.left, env); let d;
        this.branches(env, [() => { this.affiner(n.left, env, n.operator === '&&'); d = this.expr(n.right, env); }, () => 0]);
        return n.operator === '&&' ? (g.niveau && d.niveau < 2 && !d.genre ? unir(d, val(0)) : d) : unir(g, d);
      }
      case 'ConditionalExpression': {
        this.expr(n.test, env); let a, b;
        this.branches(env, [
          () => { this.affiner(n.test, env, true); a = this.expr(n.consequent, env); },
          () => { this.affiner(n.test, env, false); b = this.expr(n.alternate, env); }
        ]);
        return unir(a, b);
      }
      case 'UnaryExpression': this.expr(n.argument, env); return n.operator === '-' && n.argument.type === 'NumericLiteral' ? cst(-n.argument.value) : SUR;
      case 'UpdateExpression': this.expr(n.argument, env); return SUR;
      case 'AssignmentExpression': return this.affecter(n, env);
      case 'SequenceExpression': return n.expressions.map(e => this.expr(e, env)).pop();
      case 'AwaitExpression': case 'YieldExpression': case 'SpreadElement': return n.argument ? this.expr(n.argument, env) : SUR;
      case 'MemberExpression': case 'OptionalMemberExpression': {
        const c = chemin(n), connu = c && env.lire(c);
        if (connu) return connu;
        if (c && /^process\.env\./.test(c)) return SUR;
        const o = this.expr(n.object, env);
        if (n.computed) {
          this.expr(n.property, env);
          if (nomPropriete(n) === null) return this.element(o); // TABLE[cle] : valeurs de la table, pas la clé
        }
        return this.propriete(o, nomPropriete(n), n);
      }
      case 'ArrayExpression': {
        let e = null;
        for (const x of n.elements) if (x) { let v = this.expr(x, env); if (x.type === 'SpreadElement') v = this.element(v); e = e ? unir(e, v) : v; }
        return val(e?.niveau || 0, { genre: 'tableau', element: e || SUR, ok: e?.ok || AUCUN, origine: e?.origine, taille: n.elements.length });
      }
      case 'ObjectExpression': return this.objet(n, env);
      case 'FunctionExpression': case 'ArrowFunctionExpression': return this.fonctionNommee(n, nomme, env, false);
      case 'ClassExpression': this.classe(n, env); return SUR;
      case 'CallExpression': case 'OptionalCallExpression': return this.appel(n, env);
      case 'NewExpression': return this.nouveau(n, env);
      case 'Import': return SUR;
      case 'JSXElement': case 'JSXFragment':
        for (const a of n.openingElement?.attributes || []) {
          const v = a.type === 'JSXSpreadAttribute' ? this.expr(a.argument, env) : a.value?.type === 'JSXExpressionContainer' ? this.expr(a.value.expression, env) : SUR;
          if (a.name?.name === 'dangerouslySetInnerHTML') { const h = this.propriete(v, '__html', a); if (dangereux(h, 'html', 1)) this.signaler(R.xss, a, { v: h }); }
        }
        for (const e of n.children) if (e.type === 'JSXExpressionContainer') this.expr(e.expression, env); else if (/^JSX(?:Element|Fragment)$/.test(e.type)) this.expr(e, env);
        return SUR; // React échappe le texte affiché
      default:
        if (sansType(n) !== n) return this.expr(sansType(n), env);
        return enfants(n).reduce((v, e) => unir(v, this.expr(e, env)), INCONNU);
    }
  }
  construire(n, morceaux) {
    const v = assembler(morceaux);
    // Requête SQL construite avec une valeur variable, même si elle est exécutée ailleurs.
    if (!this.journal && !v.signale && dangereux(v, 'sql', 1) && ressembleSql(v.texte)
      && (n.type === 'TemplateLiteral' || morceaux.some(m => typeof m.cst === 'string' && /\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|REPLACE|WITH|CREATE|TRUNCATE)\b/i.test(m.cst)))) {
      this.signaler(R.sqli, n, { v });
      return { ...v, signale: true };
    }
    return v;
  }
  objet(n, env) {
    const props = new Map(); let r = SUR, ouvert = false;
    for (const p of n.properties) {
      if (p.type === 'ObjectMethod') { this.differer(p, env, null); continue; }
      const v = p.type === 'SpreadElement' ? this.expr(p.argument, env) : this.expr(p.value, env);
      if (p.type === 'SpreadElement') { if (v.genre === 'objet') { v.props?.forEach((x, k) => props.set(k, x)); ouvert ||= v.ouvert; } else ouvert = true; } else {
        if (p.computed) { this.expr(p.key, env); ouvert = true; } else props.set(String(p.key.name ?? p.key.value), v);
      }
      if (v.niveau) r = unir(r, v);
    }
    return val(r.niveau, { genre: 'objet', props, ouvert, ok: r.ok, origine: r.origine });
  }
  affecter(n, env) {
    const cible = sansType(n.left);
    let v = this.expr(n.right, env, cible.name);
    if (n.operator !== '=') {
      const avant = this.expr(cible, env);
      v = n.operator === '+=' ? assembler([avant, v]) : /^(?:\|\||&&|\?\?)=$/.test(n.operator) ? unir(avant, v) : SUR;
    }
    if (estMembre(cible)) {
      const nom = nomPropriete(cible), o = this.discret(cible.object, env), objet = sansType(cible.object);
      if ((nom === 'innerHTML' || nom === 'outerHTML') && dangereux(v, 'html', 1)) this.signaler(R.xss, n, { v });
      if (nom === 'href' && o.genre === 'location' || nom === 'location' && /^(?:window|document)$/.test(o.genre)) this.redirection(n, v);
      if (nom === 'body' && chemin(cible) === 'ctx.body') this.html(n, v, env);
      if (nom === null && estMembre(objet) && nomPropriete(objet) === null) {
        // cible[a][b] = valeur : a peut valoir « __proto__ »
        const cle = this.discret(objet.property, env);
        if (dangereux(cle, 'proto')) this.signaler(R.proto, n, { v: cle });
      }
    } else if (cible.name === 'location' && !env.lire('location')) this.redirection(n, v);
    this.lier(n.left, v, env, false);
    return v;
  }
 
  // ── Appels ──
  nouveau(n, env) {
    const nom = nomAppele(n.callee), args = n.arguments.map(a => this.argument(a, env));
    const c = this.expr(n.callee, env);
    if (nom === 'Function' && c.genre !== 'fn' && args.length) {
      // new Function(...) construit du code exécutable, même avec des arguments constants.
      const suspect = args.find(a => dangereux(a, 'code', 1)) || args[args.length - 1];
      this.signaler(R.eval, n, { v: suspect });
      return INCONNU;
    }
    if (nom === 'Script' && c.module === 'vm' && dangereux(args[0], 'code', 1)) this.signaler(R.eval, n, { v: args[0] });
    if (/^(?:Set|Map)$/.test(nom)) return args[0] ? { ...args[0], genre: 'tableau', element: this.element(args[0]) } : val(0, { genre: 'tableau', element: SUR });
    if (nom === 'URL') return args[0] ? { ...args[0], genre: undefined, liens: [n.arguments[0]] } : SUR;
    if (/^(?:Date|ObjectId|Types\.ObjectId|Number|RegExp|Uint8Array|AbortController|Error|\w+Error)$/.test(nom)) return SUR;
    if (nom === 'Promise') return INCONNU;
    return args.length ? args.reduce((a, b) => unir(a, b), INCONNU) : INCONNU;
  }
  /** Un argument : les fonctions sont renvoyées telles quelles, l'appelant décide de leurs paramètres. */
  argument(a, env) {
    if (a.type === 'FunctionExpression' || a.type === 'ArrowFunctionExpression') return val(0, { genre: 'fn', fn: a, env, enLigne: true });
    return this.expr(a, env);
  }
  /** Exécute une fonction locale avec les valeurs données ; null = appel depuis l'extérieur. */
  executer(fn, env, args) {
    if (this.pile.includes(fn) || this.pile.length >= PROFONDEUR_MAX || ++this.appels > APPELS_MAX) return args ? args.reduce((a, b) => unir(a, b), INCONNU) : INCONNU;
    const cle = args && !this.muet && args.map(a => `${a.niveau}${[...a.ok].sort()}${a.genre || ''}${a.texte ?? ''}${a.fn ? a.fn.start : ''}`).join('|');
    const connus = this.memo.get(fn);
    if (cle && connus?.has(cle)) return connus.get(cle);
    const e = new Portee(env);
    this.pile.push(fn);
    fn.params.forEach((p, i) => this.lier(p, this.parametre(p, args?.[i], !!args), e, true));
    let r;
    if (fn.body.type === 'BlockStatement') { this.bloc(fn.body.body, e); r = e.retour || SUR; } else r = this.expr(fn.body, e);
    this.pile.pop();
    if (args) this.appelees.add(fn);
    if (cle) { if (!connus) this.memo.set(fn, new Map()); this.memo.get(fn).set(cle, r); }
    return r;
  }
  parametre(p, v, appelConnu) {
    if (v && (v.niveau || v.genre || v.cst !== undefined || v.texte !== undefined)) return v;
    if (p.decorators?.some(d => /^(?:Query|Param|Body|Headers|Req|Request)$/.test(nomAppele(d.expression.callee || d.expression)))) return this.entree(p);
    const nom = p.type === 'AssignmentPattern' ? p.left.name : p.name;
    const l = nom ? this.libre(nom) : INCONNU;
    if (l.genre === 'req' || l.genre === 'res') return l;
    if (!appelConnu && nom === 'event') return val(1, { genre: 'req' });
    return v || (appelConnu ? SUR : INCONNU);
  }
  rappel(v, args) { return v?.genre === 'fn' ? this.executer(v.fn, v.env, args) : null; }
 
  redirection(n, v) { if (dangereux(v, 'redirect')) this.signaler(R.redirect, n, { v }); }
  html(n, v, env) {
    if (!v || v.genre === 'objet' || v.genre === 'tableau' || v.sac || env.lire('§brut') || !dangereux(v, 'html')) return;
    this.signaler(R.xss, n, { v, plafond: v.texte && /<[a-z]/i.test(v.texte) ? undefined : 'MOYENNE' });
  }
 
  appel(n, env) {
    const callee = sansType(n.callee), nom = nomAppele(callee);
    const membre = estMembre(callee);
    const recu = membre ? this.expr(callee.object, env) : null;
    const f = membre ? (env.lire(chemin(callee) || '') || this.propriete(recu, nom || null, callee)) : this.expr(callee, env);
    if (membre && callee.computed) this.expr(callee.property, env);
 
    if (this.route(n, env, nom, callee, recu)) return recu || INCONNU;
    // Un message de journal (« delete from cache … ») n'est pas une requête SQL.
    const journal = membre && FN_JOURNAL.test(nom) && /^(?:console|.*log(?:ger)?|winston|pino)$/i.test(chemin(callee.object) || '');
    if (journal) this.journal++;
    const args = n.arguments.map(a => this.argument(a, env));
    if (journal) this.journal--;
    this.puits(n, env, nom, callee, membre, recu, f, args);
    return this.resultat(n, env, nom, callee, membre, recu, f, args);
  }
 
  /** app.get('/chemin', …) : les fonctions reçoivent la requête et la réponse ; vérifie aussi l'IDOR. */
  route(n, env, nom, callee, recu) {
    if (!estMembre(callee) || !FN_ROUTE.has(nom) || recu.genre === 'module' && recu.module !== 'express') return false;
    let premier = n.arguments[0], reste = n.arguments, url = null;
    const texteDe = (a) => { const v = a && this.discret(a, env); return typeof v?.cst === 'string' && /^[/*]/.test(v.cst) ? v.cst : null; };
    // router.route('/chemin').get(…).delete(…)
    for (let o = sansType(callee.object); estAppel(o) && estMembre(o.callee); o = sansType(o.callee.object)) if (nomPropriete(o.callee) === 'route') url = texteDe(o.arguments[0]);
    if (url === null) {
      if (!premier) return false;
      url = estFonction(premier) ? null : texteDe(premier);
      if (url !== null) reste = n.arguments.slice(1); else if (nom !== 'use' && !(/^(?:RegExpLiteral|ArrayExpression)$/.test(premier.type) && n.arguments.length > 1)) return false;
    }
    if (!reste.length) return false;
    const vals = reste.map(a => this.argument(a, env));
    if (nom !== 'use' && !vals.some(v => v.genre === 'fn') && !(url !== null && /^(?:app|router|server|api)$|router$/i.test(chemin(callee.object) || ''))) return false;
 
    const app = chemin(callee.object);
    const estGarde = (a) => MIDDLEWARE_ACCES.test(nomAppele(estAppel(a) ? a.callee : a) || '') || a.type === 'ArrayExpression' && a.elements.some(e => e && estGarde(e));
    if (nom === 'use') {
      const garde = reste.some(a => !estFonction(a) && estGarde(a) && !/session|passport\.initialize/i.test(this.code.slice(a.start, a.end)));
      if (garde) {
        this.gardes.push({ app, prefixe: url || '/' });
        const dernier = reste[reste.length - 1]; if (dernier.type === 'Identifier') this.gardes.push({ app: dernier.name, prefixe: '/' });
      }
    } else if (url && !this.muet) this.idor(n, url, app, reste, vals, estGarde);
 
    const req = val(1, { genre: 'req' }), res = val(0, { genre: 'res' });
    for (const v of vals) {
      if (v.genre !== 'fn') continue;
      this.rappel(v, v.fn.params.length === 4 ? [INCONNU, req, res, INCONNU] : [req, res, INCONNU]);
    }
    return true;
  }
  idor(n, url, app, reste, vals, estGarde) {
    if (!/:[A-Za-z_$]/.test(url) || !(/^\/api\//i.test(url) || RESSOURCE_PRIVEE.test(url))) return;
    // Hors /api/, un paramètre de nom de fichier relève du contrôle de chemin (règle path), pas de l'IDOR.
    const parametre = (url.match(/:([A-Za-z_$][\w$]*)/) || [])[1] || '';
    if (!/^\/api\//i.test(url) && /^(?:nom|name|fichier|file|filename|chemin|path)$/i.test(parametre)) return;
    if (this.gardes.some(g => g.app === app && url.startsWith(g.prefixe)) || reste.slice(0, -1).some(estGarde)) return;
    const h = vals[vals.length - 1];
    if (h.genre !== 'fn') return;
    const texteUtilise = contient(h.fn, x => x.type === 'Identifier' && x.name === 'params');
    const controle = contient(h.fn, x => (estMembre(x) || x.type === 'ObjectProperty') && /^(?:user|session|auth|userId|currentUser)$/.test((estMembre(x) ? nomPropriete(x) : x.key.name) || '') && (x.type === 'ObjectProperty' ? false : /^(?:req|request|ctx|res|locals|state|g)\b|\breq\b/.test(chemin(x) || ''))
      || x.type === 'Identifier' && GARDE_ACCES.test(x.name));
    if (texteUtilise && !controle) this.signaler(R.idor, n, { ligne: n.loc.start.line, detail: `La route ${url} utilise l'identifiant reçu sans contrôle d'accès visible dans ce fichier.` });
  }
 
  puits(n, env, nom, callee, membre, recu, f, args) {
    const mod = f.genre === 'module' ? f.module : null;
    const fn = mod ? String(f.nom || nom).split('.').pop() : nom;
    const a0 = args[0];
    const si = (v, contexte, seuil, regle, o) => { if (dangereux(v, contexte, seuil)) { this.signaler(regle, n, { v, ...o }); return true; } return false; };
    const prop = (v, ...noms) => { for (const p of noms) if (v?.genre === 'objet' && v.props?.has(p)) return v.props.get(p); return null; };
 
    // SQL
    const nomRecu = membre ? (chemin(callee.object) || nomAppele(sansType(callee.object)?.callee) || '').split('.').pop() : '';
    if (a0 && membre && recu.genre !== 'req' && recu.genre !== 'res' && recu.genre !== 'regex' && mod !== 'child_process') {
      const q = a0.genre === 'objet' ? prop(a0, 'sql', 'text') : a0;
      const base = NOM_BASE.test(nomRecu);
      if (q && !q.signale && (FN_SQL_STRICTE.has(nom) || base && FN_SQL_USUELLE.has(nom))) {
        const sql = q.texte !== undefined && q.texte.includes(TROU);
        if (FN_SQL_STRICTE.has(nom) ? dangereux(q, 'sql') || sql && dangereux(q, 'sql', 1) && (base || ressembleSql(q.texte)) : ressembleSql(q.texte) && dangereux(q, 'sql', 1)) this.signaler(R.sqli, n, { v: q });
      }
    }
    // NoSQL : l'objet reçu peut contenir des opérateurs ($ne, $gt…)
    if (membre && FN_MONGO.test(nom) && a0 && recu.genre !== 'tableau' && a0.genre !== 'fn' && mod !== 'crypto' && mod !== 'lodash' && !/^(?:hash|hmac|cache|params|axios)$/i.test(nomRecu)) {
      const objet = a0.genre === 'objet';
      const ambigu = /^(?:update|remove|count|exists|where|find)$/.test(nom);
      if ((objet || a0.sac || !ambigu) && !(objet && a0.props?.has('where')) && !(estAppel(sansType(callee.object)) && /^create(?:Hash|Hmac)$|^update$/.test(nomRecu))) si(a0, 'nosql', 2, R.nosql);
    }
    // Commandes système
    if (mod === 'child_process' || mod === 'shelljs' || mod === 'execa') {
      const dyn = (v) => dangereux(v, 'shell') || dangereux(v, 'shell', 1) && v.texte?.includes(TROU);
      const options = args.slice(1).find(a => a.genre === 'objet');
      const shell = prop(options, 'shell');
      const interprete = typeof a0?.cst === 'string' && /(?:^|[/\\])(?:sh|bash|zsh|cmd|cmd\.exe|powershell(?:\.exe)?)$/.test(a0.cst);
      if (FN_SHELL.has(fn) || fn === 'command') { if (a0 && dyn(a0)) this.signaler(R.rce, n, { v: a0 }); } else if (FN_PROCESSUS.has(fn) || mod === 'execa') {
        const liste = args[1]?.genre === 'tableau' ? args[1].element : args[1]?.genre === 'objet' || args[1]?.genre === 'fn' ? null : args[1];
        if (shell && shell.cst !== false || interprete) { const v = [a0, liste].find(x => x && dangereux(x, 'shell', 1)); if (v) this.signaler(R.rce, n, { v }); } else if (dangereux(a0, 'shell')) this.signaler(R.rce, n, { v: a0 });
        else if (liste) si(liste, 'shell', 2, R.rce, { plafond: 'MOYENNE', detail: 'Entrée utilisateur non validée passée en argument de la commande (CWE-88).' });
      }
    }
    // Code dynamique
    if ((nom === 'eval' || nom === 'Function') && (!membre || recu.genre === 'window') && f.genre !== 'fn' && args.length) si(args[args.length - 1], 'code', 1, R.eval);
    if (mod === 'vm' && /^(?:runIn\w+|compileFunction)$/.test(fn)) si(a0, 'code', 1, R.eval);
    if (mod === 'node-serialize' && fn === 'unserialize') si(a0, 'code', 1, R.eval);
    if (/^set(?:Timeout|Interval)$/.test(nom) && a0 && a0.genre !== 'fn' && (a0.niveau === 2 || a0.texte?.includes(TROU))) si(a0, 'code', 1, R.eval);
    // Fichiers
    if (mod === 'fs' && FN_FICHIER.test(fn)) { if (!si(a0, 'path', 2, R.path) && /^(?:rename|copy|cp|move|symlink)/.test(fn)) si(args[1], 'path', 2, R.path); }
    if (recu?.genre === 'res' && (nom === 'sendFile' || nom === 'download') && !prop(args[1], 'root') && !prop(args[2], 'root')) si(a0, 'path', 2, R.path);
    // Requêtes sortantes : seule l'adresse compte, pas les données envoyées
    if (MODULES_HTTP.has(mod) && (!f.nom || FN_HTTP.has(fn) || fn === 'fetch') && a0) {
      const cible = a0.genre === 'objet' ? prop(a0, 'baseURL', 'url', 'uri', 'hostname', 'host') : a0;
      if (cible) si(cible, 'ssrf', 2, R.ssrf);
    }
    // Réponse HTTP et DOM
    if (recu?.genre === 'res') {
      const entete = typeof a0?.cst === 'string' ? a0.cst.toLowerCase() : '';
      const type = /^(?:type|contentType)$/.test(nom) ? entete : /^(?:set|setHeader|header)$/.test(nom) && entete === 'content-type' ? String(args[1]?.cst || '') : '';
      if (/plain|json|csv|^txt/.test(type)) env.declarer('§brut', cst(true));
      if (/^(?:send|write|end)$/.test(nom)) this.html(n, a0, env);
      if (nom === 'redirect') this.redirection(n, args[args.length - 1]);
      if (/^(?:set|setHeader|header)$/.test(nom) && entete === 'location') this.redirection(n, args[1]);
      if (nom === 'writeHead') { const l = prop(args[args.length - 1], 'Location', 'location'); if (l) this.redirection(n, l); }
      if (nom === 'cookie') {
        const o = args[2], h = o?.genre === 'objet' ? o.props?.get('httpOnly') : null;
        if (!o || o.genre === 'objet' && (h ? h.cst === false : !o.ouvert)) this.signaler(R.cookie, n);
      }
    }
    if (nom === 'redirect' && (recu?.genre === 'req' || /^(?:NextResponse|Response)$/.test(nomRecu))) this.redirection(n, a0);
    if (recu?.genre === 'location' && /^(?:assign|replace)$/.test(nom)) this.redirection(n, a0);
    if (nom === 'insertAdjacentHTML') si(args[1], 'html', 1, R.xss);
    if (recu?.genre === 'document' && /^writeln?$/.test(nom)) si(a0, 'html', 1, R.xss);
    if (nom === 'html' && membre && args.length === 1 && a0.genre !== 'fn' && recu.genre !== 'res') si(a0, 'html', 2, R.xss);
    // Configuration
    if (mod === 'express-session' || mod === 'cookie-session') {
      const s = args.map(a => prop(a, 'secret')).find(Boolean), i = n.arguments[0]?.properties?.find(p => p.key?.name === 'secret');
      if (typeof s?.cst === 'string' && s.cst && !estFactice(s.cst)) this.signaler(R.secrets, i || n);
      const c = prop(a0, 'cookie');
      if (prop(c, 'httpOnly')?.cst === false) this.signaler(R.cookie, n);
    }
    if (mod === 'jsonwebtoken' && /^(?:sign|verify)$/.test(fn) && n.arguments[1]?.type === 'StringLiteral' && !estFactice(args[1].cst)) this.signaler(R.secrets, n.arguments[1]);
    if (mod === 'cors' && !f.nom && !args.length) this.signaler(R.cors, n);
    if (/^create(?:Hash|Hmac)$/.test(nom) && /^(?:md4|md5|sha1|sha-1)$/i.test(a0?.cst || '') || /^createCipher(?:iv)?$/.test(nom) && /^(?:des|rc4|rc2|bf)|ecb/i.test(a0?.cst || '') || mod === 'crypto-js' && /^(?:MD5|SHA1|HmacMD5|HmacSHA1|DES|TripleDES|RC4)(?:\.encrypt)?$/.test(f.nom || '') || mod === 'md5' && !f.nom) this.signaler(R.weakcrypto, n);
    // Fusion profonde d'un objet reçu
    if (mod === 'lodash' && /^(?:merge|mergeWith|defaultsDeep|set|setWith)$/.test(fn) || /^(?:deepmerge|merge-deep|deep-extend|merge)$/.test(mod || '') || nom === 'extend' && a0?.cst === true) {
      const v = (/^set/.test(fn) ? [args[1]] : args).find(a => dangereux(a, 'proto'));
      if (v) this.signaler(R.proto, n, { v });
    }
  }
 
  /** Valeur renvoyée par un appel. */
  resultat(n, env, nom, callee, membre, recu, f, args) {
    const a0 = args[0];
    const suivre = (v, params) => (v?.genre === 'fn' ? this.rappel(v, params) : null);
    const mod = f.genre === 'module' ? f.module : null;
    const melange = () => args.filter(a => a.genre !== 'fn').reduce((a, b) => unir(a, b), membre && recu.genre !== 'module' && recu.genre !== 'window' ? { niveau: recu.niveau, ok: recu.ok, origine: recu.origine } : SUR);
 
    if (nom === 'require' && !membre && typeof a0?.cst === 'string') return this.importe(a0.cst.replace(/^node:/, '').replace(/^fs\/promises$|^fs-extra$/, 'fs').replace(/^lodash.*/, 'lodash'), null, '');
    if (nom === 'promisify' && a0) return a0;
    if (f.genre === 'fn') return this.executer(f.fn, f.env, args);
    if (nom === 'call' || nom === 'apply') { if (recu?.genre === 'fn') return this.executer(recu.fn, recu.env, nom === 'call' ? args.slice(1) : []); }
 
    if (membre && args.some(a => a.genre === 'fn')) {
      const e = this.element(recu);
      if (/^(?:map|flatMap)$/.test(nom)) { const v = suivre(a0, [e, SUR]) || INCONNU; return { ...v, genre: 'tableau', element: v, cst: undefined, texte: undefined }; }
      if (/^(?:filter|find|findLast|forEach|some|every|sort|findIndex)$/.test(nom)) {
        suivre(a0, nom === 'sort' ? [e, e] : [e, SUR]);
        if (/^f(?:ilter|ind)/.test(nom) && nom !== 'findIndex' && a0.fn.body.type !== 'BlockStatement' && a0.fn.params[0]?.type === 'Identifier') {
          const p = new Portee(a0.env); p.declarer(a0.fn.params[0].name, e); this.affiner(a0.fn.body, p, true);
          const garde = p.lire(a0.fn.params[0].name);
          return nom === 'filter' ? { ...garde, genre: 'tableau', element: garde } : garde;
        }
        return FN_SANS_RISQUE.test(nom) ? SUR : recu;
      }
      if (nom === 'reduce') return suivre(a0, [args[1] || e, e, SUR]) || INCONNU;
      if (nom === 'then') return suivre(a0, [recu]) || INCONNU;
      if (nom === 'replace' && args[1]?.genre === 'fn') return suivre(args[1], [recu]) || recu;
    }
    for (const a of args) if (a.genre === 'fn') suivre(a, []);
 
    if (recu?.genre === 'res') return recu;
    if (recu?.genre === 'req') {
      if (/^(?:get|header|param|json|text|formData|queries|query)$/.test(nom)) return this.entree(n, { ok: /^(?:json|formData|query)$/.test(nom) ? AUCUN : new Set(['nosql']) });
      return INCONNU;
    }
    if (mod === 'path') {
      if (nom === 'basename') return nettoyer(a0 || SUR, 'path');
      if (/^(?:join|resolve|normalize|relative)$/.test(nom)) return { ...assembler(args), texte: undefined, normalise: true };
    }
    if (membre && /^(?:push|unshift|add|set|append)$/.test(nom)) {
      const cible = sansType(callee.object), v = args[args.length - 1];
      if (cible.type === 'Identifier' && v?.niveau && recu.genre) env.ecrire(cible.name, { ...unir({ ...recu, genre: undefined }, { ...v, genre: undefined }), genre: recu.genre, props: recu.props, element: unir(recu.element, v), ouvert: true });
      return recu;
    }
    if (nom === 'replace' || nom === 'replaceAll') return this.remplacement(recu, a0, args[1]);
    if (nom === 'concat' && recu) return recu.genre === 'tableau' ? unir(recu, a0) : assembler([recu, ...args]);
    if (nom === 'get' && recu && !recu.niveau) return recu.element || (/^(?:tableau|objet)$/.test(recu.genre) ? SUR : INCONNU);
    if (nom === 'join' && recu?.genre === 'tableau') return { ...this.element(recu), texte: undefined, cst: undefined };
 
    // Contrôles et échappements reconnus à leur nom
    if (/^encodeURI(?:Component)?$/.test(nom)) return nettoyer({ ...a0 }, 'html', 'ssrf', 'redirect', 'path', 'nosql');
    if (/shell.?(?:quote|escape)|^quoteShell/i.test(nom) || mod === 'shell-quote' || mod === 'shell-escape') return nettoyer(melange(), 'shell');
    if (/^(?:escape|escapeId|escapeLiteral|escapeIdentifier|format)$/.test(nom) && membre && (NOM_BASE.test(chemin(callee.object) || '') || /^(?:mysql2?|pg|sqlstring|pg-format|SqlString)$/i.test(mod || chemin(callee.object) || ''))) return nettoyer(melange(), 'sql');
    if (/purify|sanitize_?html|escape_?html|html_?escape|echapper|htmlspecialchars|htmlentities|^xss$/i.test(nom + (membre ? chemin(callee.object) || '' : '')) || nom === 'escape' || nom === 'encode' && membre) return nettoyer(melange(), 'html');
    if (/secure_?filename|sanitize_?file_?name|sanitize-filename/i.test(nom + (mod || ''))) return nettoyer(melange(), 'path');
    if (/^(?:mongo)?_?sanitize$/i.test(nom) || mod === 'express-mongo-sanitize' || mod === 'mongo-sanitize') return nettoyer(melange(), 'nosql', 'html');
    if (/^(?:validate|valider|verifier|clean|nettoyer|whitelist|assertValid|safeParse)\w*$/i.test(nom)) return nettoyer(melange(), '*');
 
    if (FN_SANS_RISQUE.test(nom)) return SUR;
    if (nom === 'String') return a0 ? nettoyer({ ...assembler([a0]) }, 'nosql') : SUR;
    if (nom === 'toString' && args.length) return SUR; // nombre.toString(36)
    if (membre && recu.genre === 'module' && !/^(?:lodash|querystring|qs|url|util)$/.test(recu.module)) return INCONNU;
    if (FN_TEXTE.test(nom)) {
      const v = membre && !/^(?:JSON|querystring|qs|url|Object)$/.test(chemin(callee.object) || '') ? recu : a0 || SUR;
      if (nom === 'stringify') return { ...nettoyer(v, 'nosql'), genre: undefined, props: undefined };
      const garde = /^(?:slice|sort|reverse|values|keys|entries|flat|splice|parse)$/.test(nom);
      return { niveau: v.niveau, ok: garde ? v.ok : v.niveau ? new Set([...v.ok, 'nosql']) : AUCUN, origine: v.origine, genre: garde ? v.genre : undefined, element: garde ? v.element : undefined };
    }
    if (mod || FN_STOCKAGE.test(nom) && !(membre && recu.niveau === 2)) return INCONNU; // donnée lue ailleurs
    const v = melange();
    return v.niveau ? { niveau: v.niveau, ok: v.ok, origine: v.origine } : INCONNU;
  }
  remplacement(recu, motif, par) {
    const v = { ...recu, cst: undefined, texte: undefined };
    if (!recu.niveau || motif?.genre !== 'regex') return v;
    const s = motif.source, global = /g/.test(motif.drapeaux);
    // /[^a-z0-9]/g : seuls les caractères listés sont conservés
    if (global && /^\[\^(?:[a-zA-Z0-9_-]|\\[wd-]|à-ü|À-Ü)+\][+*]?$/.test(s)) return nettoyer(v, '*');
    if (global && /<|&/.test(s) && (par?.genre === 'fn' || par?.genre === 'objet' || /&(?:lt|amp|#)/.test(par?.cst || ''))) return nettoyer(v, 'html');
    if (recu.normalise && /\\\.\\\./.test(s) && /^\^/.test(s)) return nettoyer(v, 'path');
    return v;
  }
 
  // ── Conditions : ce qu'un test apprend sur une valeur ──
  nettoyerNoeud(noeud, env, contextes) {
    const n = sansType(noeud), c = chemin(n);
    // u.hostname vérifié : c'est l'adresse u, et le texte dont elle vient, qui sont validés
    if (estMembre(n) && /^(?:hostname|host|origin)$/.test(nomPropriete(n) || '')) {
      const u = this.discret(n.object, env);
      if (u.genre !== 'req' && u.genre !== 'location') {
        this.nettoyerNoeud(n.object, env, ['ssrf', 'redirect']);
        for (const l of u.liens || (sansType(n.object).type === 'NewExpression' ? [sansType(n.object).arguments[0]] : [])) if (l) this.nettoyerNoeud(l, env, ['ssrf', 'redirect']);
        return;
      }
    }
    if (estAppel(n)) { // LISTE.includes(x.toLowerCase()), String(x)
      if (estMembre(n.callee) && /^(?:toLowerCase|toUpperCase|trim|toString)$/.test(nomPropriete(n.callee) || '')) this.nettoyerNoeud(n.callee.object, env, contextes);
      else if (nomAppele(n.callee) === 'String' && n.arguments[0]) this.nettoyerNoeud(n.arguments[0], env, contextes);
      else if (/^extname$/.test(nomAppele(n.callee))) return;
      return;
    }
    if (!c) return;
    const v = this.discret(n, env);
    if (v.niveau) env.vars.set(c, { ...nettoyer(v, ...contextes) });
  }
  affiner(test, env, vrai) {
    const t = sansType(test);
    if (!t) return;
    if (t.type === 'UnaryExpression' && t.operator === '!') { this.affiner(t.argument, env, !vrai); return; }
    if (t.type === 'LogicalExpression' && t.operator !== '??') {
      if ((t.operator === '&&') === vrai) { this.affiner(t.left, env, vrai); this.affiner(t.right, env, vrai); } else this.branches(env, [() => { this.affiner(t.left, env, vrai); }, () => { this.affiner(t.left, env, !vrai); this.affiner(t.right, env, vrai); }]);
      return;
    }
    if (t.type === 'BinaryExpression') { this.affinerComparaison(t, env, vrai); return; }
    if (estMembre(t) && t.computed && vrai) { // if (TABLE[cle])
      const o = this.discret(t.object, env);
      if (!o.niveau && o.genre === 'objet') this.nettoyerNoeud(t.property, env, ['*']);
      return;
    }
    if (estAppel(t)) this.affinerAppel(t, env, vrai);
  }
  affinerComparaison(t, env, vrai) {
    const egal = /^={2,3}$/.test(t.operator), different = /^!={1,2}$/.test(t.operator);
    if (t.operator === 'in' && vrai) { if (this.discret(t.right, env).niveau < 2) this.nettoyerNoeud(t.left, env, ['*']); return; }
    let g = sansType(t.left), d = sansType(t.right);
    if (g.type === 'StringLiteral' || g.type === 'NumericLiteral') [g, d] = [d, g];
    const cd = this.discret(d, env);
    if (g.type === 'UnaryExpression' && g.operator === 'typeof') {
      if (egal === vrai && (egal || different)) {
        if (cd.cst === 'string') this.nettoyerNoeud(g.argument, env, ['nosql', 'proto']);
        if (cd.cst === 'number' || cd.cst === 'boolean') this.nettoyerNoeud(g.argument, env, ['*']);
      }
      return;
    }
    if (estAppel(g) && nomAppele(g.callee) === 'indexOf') {
      const k = d.type === 'UnaryExpression' ? -d.argument.value : cd.cst;
      const trouve = k === -1 ? (egal ? !vrai : different || t.operator === '>' ? vrai : null) : k === 0 && t.operator === '>=' ? vrai : k === 0 && t.operator === '<' ? !vrai : null;
      if (trouve) this.dansListe(g, env);
      if (k === 0 && egal === vrai && (egal || different)) this.prefixe(g, env, true);
      return;
    }
    if (!(egal || different) || egal !== vrai) return;
    if (cd.cst !== undefined && cd.cst !== '' && typeof cd.cst !== 'boolean') this.nettoyerNoeud(g, env, ['*']);
    else if (!cd.niveau && estMembre(g) && /^(?:hostname|host|origin)$/.test(nomPropriete(g) || '')) this.nettoyerNoeud(g, env, ['*']);
  }
  dansListe(appel, env) {
    const liste = this.discret(appel.callee.object, env);
    if (liste.niveau < 2 && typeof liste.cst !== 'string' && appel.arguments[0]) this.nettoyerNoeud(appel.arguments[0], env, ['*']);
  }
  prefixe(appel, env, vrai) {
    const x = appel.callee.object, p = this.discret(appel.arguments[0], env), v = this.discret(x, env);
    if (p.cst === '/') { if (vrai) this.nettoyerNoeud(x, env, ['slash']); return; }
    if (p.cst === '//') { if (!vrai) this.nettoyerNoeud(x, env, ['pas-double-slash']); return; }
    if (!vrai || p.niveau === 2) return;
    if (/^https?:\/\/[^/]+\//i.test(p.texte || '')) this.nettoyerNoeud(x, env, ['ssrf', 'redirect']);
    else if (v.normalise) this.nettoyerNoeud(x, env, ['path']); // chemin résolu, puis comparé au dossier autorisé
  }
  affinerAppel(t, env, vrai) {
    const nom = nomAppele(t.callee), a = t.arguments, membre = estMembre(t.callee);
    if (nom === 'startsWith' && membre && a[0]) { this.prefixe(t, env, vrai); return; }
    if (nom === 'isNaN' && !vrai && a[0]) { this.nettoyerNoeud(a[0], env, ['*']); return; }
    if (!vrai) return;
    if ((nom === 'includes' || nom === 'has') && membre) { this.dansListe(t, env); return; }
    if (nom === 'hasOwnProperty' && membre) { if (this.discret(t.callee.object, env).niveau < 2 && a[0]) this.nettoyerNoeud(a[0], env, ['*']); return; }
    if (nom === 'hasOwn' && a[1]) { if (this.discret(a[0], env).niveau < 2) this.nettoyerNoeud(a[1], env, ['*']); return; }
    if ((nom === 'test' || nom === 'match') && membre && a[0]) {
      const [re, x] = nom === 'test' ? [t.callee.object, a[0]] : [a[0], t.callee.object];
      const r = this.discret(re, env);
      if (r.genre !== 'regex') return;
      if (regexStricte(r.source, r.drapeaux)) this.nettoyerNoeud(x, env, ['*']);
      else if (/^\^\\\/(?:\(\?!\\\/|\[)/.test(r.source)) this.nettoyerNoeud(x, env, ['redirect']);
      return;
    }
    if (nom === 'some' && membre && a[0]?.type === 'ArrowFunctionExpression') { // LISTE.some(v => v === x)
      const b = sansType(a[0].body), p = a[0].params[0]?.name;
      if (b.type === 'BinaryExpression' && /^={2,3}$/.test(b.operator) && this.discret(t.callee.object, env).niveau < 2) for (const [m, x] of [[b.left, b.right], [b.right, b.left]]) if (chemin(m) === p) this.nettoyerNoeud(x, env, ['*']);
      return;
    }
    if ((NOM_CONTROLE.test(nom) || nom === 'isIP' || nom === 'isIPv4') && a[0]) this.nettoyerNoeud(a[0], env, ['*']);
  }
}
 
// ═══ 5. Fusion des deux méthodes ════════════════════════════════════════════
 
/** Lit et analyse l'arbre ; null si le code relève de engine.js seul. */
function analyserArbre(code, filename) {
  if (!code.trim() || !estJavaScript(filename, code)) return null;
  const program = lireArbre(code, filename);
  if (!program) return null;
  try { return new Analyse(program, code); } catch (e) {
    console.warn(`[engine1] analyse par AST abandonnée, engine.js prend le relais : ${e.message}`);
    return null;
  }
}
 
function preparerFusion(code, filename, rigueur) {
  const source = String(code ?? '');
  const ast = analyserArbre(source, filename);
  const marquer = (f, methode) => ({ ...f, methode });
  if (!ast) return (_regles, regex) => regex.map(f => marquer(f, 'regex'));
 
  const lignes = source.split('\n');
  const debuts = [0];
  for (const l of lignes) debuts.push(debuts[debuts.length - 1] + l.length + 1);
  const chaines = ast.chaines.sort((a, b) => a[0] - b[0]);
  const parRegle = new Map();
  for (const a of ast.alertes.values()) { if (!parRegle.has(a.regle)) parRegle.set(a.regle, []); parRegle.get(a.regle).push(a); }
 
  /** Le motif trouvé est-il du texte à l'intérieur d'une chaîne, donc du code non exécuté ? */
  const dansChaine = (f) => {
    const texte = lignes[f.line - 1] || '', debut = debuts[f.line - 1];
    const re = new RegExp(REGLES.get(f.ruleId).regex.source, 'gi');
    let vus = 0, m;
    while ((m = re.exec(texte)) !== null) {
      vus++;
      const a = debut + m.index, b = a + m[0].length;
      if (!chaines.some(c => c[0] <= a && b <= c[1])) return false;
      if (!m[0].length) re.lastIndex++;
    }
    return vus > 0;
  };
  const creer = (a, confirmee) => {
    const r = REGLES.get(a.regle);
    // Flux prouvé, ou les deux méthodes d'accord : confiance haute. Origine inconnue : moyenne.
    let confidence = a.flux ? (a.prouve || confirmee ? 'HAUTE' : 'MOYENNE') : r.confidence || 'HAUTE';
    if (a.plafond) confidence = a.plafond;
    return {
      ruleId: r.id, category: r.category, cwe: r.cwe, severity: r.severity, confidence, title: r.title,
      desc: a.detail ? `${r.desc} ${a.detail}` : r.desc, line: a.ligne,
      snippet: String(lignes[a.ligne - 1] ?? '').trim().slice(0, 240), fix: r.fix,
      methode: confirmee ? 'AST + regex' : 'AST'
    };
  };
 
  return (regles, regex) => {
    const out = regex.filter(f => !REGLES.has(f.ruleId)).map(f => marquer(f, 'regex'));
    for (const id of regles) {
      const rx = regex.filter(f => f.ruleId === id), aa = parRegle.get(id) || [];
      const lignesAst = new Set(aa.map(a => a.ligne));
      for (const a of aa) out.push(creer(a, rx.some(f => f.line === a.ligne && f.confidence === 'HAUTE')));
      if (DECIDE_PAR_AST.has(id)) continue;
      for (const f of rx) if (!lignesAst.has(f.line) && (id === R.secrets || !dansChaine(f))) out.push(marquer(f, 'regex'));
    }
    const garde = rigueur === 'rapide' ? out.filter(f => f.confidence === 'HAUTE') : out;
    return garde.sort((a, b) => regles.indexOf(a.ruleId) - regles.indexOf(b.ruleId) || a.line - b.line);
  };
}
 
/** Intercepte la progression de engine.js pour ne transmettre que les alertes fusionnées. */
function relayer(code, filename, onProgress, options) {
  const rigueur = options.rigor || 'standard';
  const fusion = preparerFusion(code, filename, rigueur);
  const regles = OWASP_RULES.filter(r => rigueur !== 'rapide' || (r.confidence || 'HAUTE') === 'HAUTE');
  const alertes = [], vues = new Set();
  const ajouter = (liste) => liste.filter((f) => {
    const cle = `${f.ruleId}:${f.line}`;
    if (vues.has(cle)) return false;
    vues.add(cle); alertes.push(f); return true;
  });
  const etape = (p) => {
    // Une étape couvre une règle (scanCodeAsync), une catégorie (scanCode) ou la seconde passe.
    const ids = p.ruleId ? [p.ruleId] : regles.filter(r => r.category === p.stepName).map(r => r.id);
    const seconde = !ids.length;
    const regex = p.newFindings || [];
    const nouvelles = ajouter(seconde ? fusion([...new Set(regex.map(f => f.ruleId))], regex) : fusion(ids, regex));
    if (typeof onProgress === 'function') onProgress({ ...p, newFindings: nouvelles, findingsCount: alertes.length });
  };
  // Alerte sur le nom du fichier (.env, clé privée…) : engine.js ne la transmet pas toujours par étape.
  const terminer = (brutes) => {
    const fichier = brutes.filter(f => !REGLES.has(f.ruleId) && !vues.has(`${f.ruleId}:${f.line}`)).map(f => ({ ...f, methode: 'regex' }));
    return [...fichier, ...alertes];
  };
  return { etape, terminer };
}
 
function scanCode(code, filename, onProgress, options = {}) {
  const { etape, terminer } = relayer(code, filename, onProgress, options);
  return terminer(scanRegex(code, filename, etape, options));
}
 
async function scanCodeAsync(code, filename, onProgress, options = {}) {
  const { etape, terminer } = relayer(code, filename, onProgress, options);
  const r = await scanRegexAsync(code, filename, etape, options);
  return { ...r, findings: terminer(r.findings) };
}
 
if (typeof window !== 'undefined') {
  window.OWASP_RULES = OWASP_RULES;
  window.scanCode = scanCode;
  window.scanCodeAsync = scanCodeAsync;
}
 
export { OWASP_RULES, scanCode, scanCodeAsync };
 