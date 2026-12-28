/**
 * VibeCheck — Moteur de détection heuristique OWASP (extraction testable)
 *
 * Ce module exporte la fonction pure scanCode(code, filename) → findings[]
 * Le comportement est strictement identique à celui de runFullAudit() dans app.js.
 * AUCUNE règle de détection n'a été modifiée, ajoutée ou supprimée.
 */

// ── Règles OWASP Top 10 (20 règles : 15 historiques + 5 ajoutées) ───────────
const OWASP_RULES = [
  // A03:2021 Injection SQL
  {
    id: 'owasp.a03.sqli', category: 'A03:2021 Injection', cwe: 'CWE-89',
    severity: 'CRITIQUE', confidence: 'HAUTE', title: 'SQL Injection — Interpolation ou Concaténation directe',
    desc: 'Requête SQL construite par concaténation (+), template literal ou f-string avec des entrées non filtrées.',
    regex: /`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b[^`]*\$\{[^\n`]+\}[^`]*`|f(["'])[\s\S]*?\b(?:SELECT|INSERT|UPDATE|DELETE)\b[\s\S]*?\{[^\n"'}]+|"(?:[^"\\]|\\.)*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b(?:[^"\\]|\\.)*"\s*\+\s*(?:str\s*\()?[a-zA-Z0-9_$]+|'(?:[^'\\]|\\.)*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b(?:[^'\\]|\\.)*'\s*\+\s*(?:str\s*\()?[a-zA-Z0-9_$]+|[a-zA-Z0-9_$]+\s*\+\s*["']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b/i,
    fix: 'Utiliser des requêtes préparées paramétrées avec placeholders (?) au lieu de concaténer.'
  },
  // A03:2021 Injection NoSQL
  {
    id: 'owasp.a03.nosql', category: 'A03:2021 Injection', cwe: 'CWE-943',
    severity: 'CRITIQUE', confidence: 'MOYENNE', title: 'Injection NoSQL potentielle',
    desc: 'Passage direct d\'un objet utilisateur (req.body) dans une fonction find/findOne sans typage.',
    regex: /\.(find|findOne|update|remove)\s*\(\s*(?:req\.body|req\.query)\s*\)/i,
    fix: 'Sanitiser et valider strictement les clés (ex: mongo-sanitize pour éliminer les opérateurs $).'
  },
  // A03:2021 OS Command Injection
  {
    id: 'owasp.a03.rce', category: 'A03:2021 Injection', cwe: 'CWE-78',
    severity: 'CRITIQUE', confidence: 'HAUTE', title: 'OS Command Injection (RCE)',
    desc: 'Exécution d\'une commande système shell avec une variable non filtrée ou shell=True.',
    regex: /(?:os\.system|exec|spawn|popen)\s*\(\s*["'][^"']*["']\s*\+\s*[a-zA-Z_$]|subprocess\.(?:run|call|Popen)\s*\([^)]*shell\s*=\s*True|subprocess\.(?:run|call|Popen)\s*\(\s*["'][^"']*["']\s*\+/i,
    fix: 'Utiliser une exécution sans shell avec tableau d\'arguments (subprocess.run([...]) ou execFile).'
  },
  // A02:2021 Secrets en dur
  {
    id: 'owasp.a02.secrets', category: 'A02:2021 Cryptographic Failures', cwe: 'CWE-798',
    severity: 'CRITIQUE', confidence: 'HAUTE', title: 'Secret ou clé API codé en dur',
    desc: 'Présence d\'une clé secrète, jeton d\'API ou mot de passe en clair dans le code source.',
    regex: /(?:API_KEY|SECRET|TOKEN|PASSWORD|JWT_SECRET|PRIVATE_KEY|AWS_ACCESS_KEY_ID|ACCESS_KEY|SECRET_KEY|DATABASE_PASSWORD)\s*=\s*["'][a-zA-Z0-9_\-.!@#$%^&*]{8,}["']|["'](ghp_[a-zA-Z0-9]{36}|AKIA[0-9A-Z]{16}|eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})["']|-----BEGIN [A-Z ]*PRIVATE KEY-----/i,
    fix: 'Stocker le secret dans les variables d\'environnement (.env) et appeler process.env / os.environ.'
  },
  // A02:2021 Chiffrement obsolète
  {
    id: 'owasp.a02.weakcrypto', category: 'A02:2021 Cryptographic Failures', cwe: 'CWE-327',
    severity: 'MOYEN', confidence: 'HAUTE', title: 'Fonction de hachage vulnérable (MD5/SHA1)',
    desc: 'MD5 et SHA-1 sont vulnérables aux collisions et inadaptés pour la sécurité.',
    regex: /createHash\s*\(\s*['"](md5|sha1)['"]\s*\)|hashlib\.(md5|sha1)\s*\(/i,
    fix: 'Migrer vers SHA-256 (SHA-2) ou bcrypt/argon2 pour les mots de passe.'
  },
  // A03:2021 XSS Réfléchi
  {
    id: 'owasp.a03.xss', category: 'A03:2021 Injection', cwe: 'CWE-79',
    severity: 'ÉLEVÉ', confidence: 'HAUTE', title: 'Cross-Site Scripting (XSS) réfléchi / DOM',
    desc: 'Données utilisateur injectées directement dans le flux HTML de sortie HTTP ou DOM innerHTML.',
    regex: /res\.(send|write)\s*\(\s*`[^\n`]*<[a-zA-Z]+[^\n`]*\$\{[^\n`]+\}[^\n`]*`|\.innerHTML\s*=\s*[^;\n]*(?:req\.|params|query|[a-zA-Z0-9_$]+)/i,
    fix: 'Échapper les entités HTML (<, >, &, ") ou utiliser textContent au lieu de innerHTML.'
  },
  // A01:2021 IDOR
  {
    id: 'owasp.a01.idor', category: 'A01:2021 Broken Access Control', cwe: 'CWE-639',
    severity: 'ÉLEVÉ', confidence: 'MOYENNE', title: 'Contrôle d\'Accès Défaillant (IDOR)',
    desc: 'Accès direct à une ressource par paramètre URL sans contrôle des droits de session.',
    regex: /app\.(get|post|put|delete)\s*\(\s*['"]\/(?:api\/)?(user|profile|account|document|order)s?\/:id['"]/i,
    fix: 'Valider que l\'identifiant de session correspond aux autorisations requises sur la ressource.'
  },
  // A01:2021 Path Traversal
  {
    id: 'owasp.a01.path', category: 'A01:2021 Broken Access Control', cwe: 'CWE-22',
    severity: 'ÉLEVÉ', confidence: 'HAUTE', title: 'Traversée de répertoire (Path Traversal)',
    desc: 'Ouverture de fichier avec un chemin d\'accès influencé par une entrée utilisateur.',
    regex: /(?:fs\.readFile|fs\.readFileSync|open)\s*\([^)]*(?:req\.query|req\.params|request\.args)/i,
    fix: 'Valider le chemin canonique avec path.basename() et restreindre au dossier autorisé.'
  },
  // A10:2021 SSRF
  {
    id: 'owasp.a10.ssrf', category: 'A10:2021 Server-Side Request Forgery', cwe: 'CWE-918',
    severity: 'ÉLEVÉ', confidence: 'HAUTE', title: 'Server-Side Request Forgery (SSRF)',
    desc: 'Requête HTTP externe exécutée vers une URL passée en paramètre sans validation.',
    regex: /(?:fetch|axios\.get|requests\.get)\s*\(\s*(?:req\.query|request\.args|req\.body)[^)]*\)/i,
    fix: 'Utiliser une liste blanche stricte de domaines autorisés et bloquer les IP privées/locales.'
  },
  // A03:2021 Eval dangereux (identifiant a06 conservé pour les statuts déjà enregistrés)
  {
    id: 'owasp.a06.eval', category: 'A03:2021 Injection', cwe: 'CWE-95',
    severity: 'CRITIQUE', confidence: 'HAUTE', title: 'Exécution dynamique de code arbitraire (Eval/Pickle)',
    desc: 'L\'utilisation de eval(), Function() ou pickle.loads() permet l\'exécution directe d\'instructions non fiables.',
    regex: /\beval\s*\(|\bnew\s+Function\s*\(|pickle\.loads\s*\(/i,
    fix: 'Supprimer eval() au profit de parseurs sûrs (JSON.parse) ou de sérialisation JSON sécurisée.'
  },
  // A05:2021 Mode Debug
  {
    id: 'owasp.a05.debug', category: 'A05:2021 Security Misconfiguration', cwe: 'CWE-16',
    severity: 'MOYEN', confidence: 'HAUTE', title: 'Mode Debug activé en production',
    desc: 'Le mode debug expose les traces d\'exécution et variables internes aux attaquants.',
    regex: /\bDEBUG\s*=\s*True\b|\bdebug\s*:\s*true\b|\b(?:const|let|var)\s+debug\s*=\s*true\b/i,
    fix: 'Désactiver le debug en production via les variables d\'environnement (NODE_ENV / FLASK_ENV).'
  },
  // A07:2021 Cookies insécurisés
  {
    id: 'owasp.a07.cookie', category: 'A07:2021 Identification Failures', cwe: 'CWE-1004',
    severity: 'MOYEN', confidence: 'HAUTE', title: 'Cookie sans flag HttpOnly / Secure',
    desc: 'Cookie de session lisible via JavaScript (vulnérable au vol par XSS).',
    regex: /res\.cookie\s*\([^,]+,[^,]+(?:\)|,\s*\{(?!.*httpOnly)[^}]*\})/i,
    fix: 'Définir { httpOnly: true, secure: true, sameSite: "strict" } pour tous les cookies sensibles.'
  },
  // A05:2021 CORS Wildcard
  {
    id: 'owasp.a05.cors', category: 'A05:2021 Security Misconfiguration', cwe: 'CWE-942',
    severity: 'FAIBLE', confidence: 'HAUTE', title: 'Politique CORS permissive (*)',
    desc: 'L\'autorisation universelle (*) expose les endpoints API à tous les domaines tiers.',
    regex: /['"]Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]|cors\(\s*\{\s*origin\s*:\s*['"]\*['"]/i,
    fix: 'Restreindre les origines autorisées à une liste blanche de domaines de confiance.'
  },
  // A08:2021 Prototype Pollution
  {
    id: 'owasp.a08.proto', category: 'A08:2021 Software and Data Integrity Failures', cwe: 'CWE-1321',
    severity: 'MOYEN', confidence: 'MOYENNE', title: 'Risque de Prototype Pollution',
    desc: 'Fusion non protégée d\'objets utilisateur vers Object.prototype.',
    regex: /Object\.assign\s*\([^,]+,\s*(?:req\.body|data)\[/i,
    fix: 'Créer des dictionnaires sans prototype via Object.create(null) ou geler les prototypes.'
  },
  // A09:2021 Logging manquant
  {
    id: 'owasp.a09.logging', category: 'A09:2021 Security Logging Failures', cwe: 'CWE-778',
    severity: 'FAIBLE', confidence: 'MOYENNE', title: 'Absence de journalisation des erreurs (Catch silencieux)',
    desc: 'Le bloc catch/except ne trace pas l\'erreur, masquant les tentatives d\'exploitation.',
    regex: /catch\s*\([^)]*\)\s*\{\s*(return|res\.|next\()\s*|except\s*(?:Exception)?(?:\s+as\s+\w+)?:\s*(?:return|pass)/i,
    fix: 'Ajouter console.error() ou logging.error() pour conserver une trace d\'audit.'
  },
  // ── Règles ajoutées (étape 4) ─────────────────────────────────────────────
  // A08:2021 Désérialisation YAML non sûre
  {
    id: 'owasp.a08.yaml', category: 'A08:2021 Software and Data Integrity Failures', cwe: 'CWE-502',
    severity: 'CRITIQUE', confidence: 'HAUTE', title: 'Désérialisation YAML non sûre (yaml.load)',
    desc: 'yaml.load() sans Loader sûr peut instancier des objets arbitraires à partir du YAML reçu.',
    regex: /\byaml\.(?:load|load_all)\s*\(/i,
    fix: 'Utiliser yaml.safe_load() ou préciser Loader=yaml.SafeLoader (jamais yaml.load sans Loader sûr).'
  },
  // A02:2021 Vérification TLS désactivée
  {
    id: 'owasp.a02.tls', category: 'A02:2021 Cryptographic Failures', cwe: 'CWE-295',
    severity: 'ÉLEVÉ', confidence: 'HAUTE', title: 'Vérification des certificats TLS désactivée',
    desc: 'La désactivation de la vérification TLS (verify=False, rejectUnauthorized: false, CERT_NONE) permet une attaque de l\'intermédiaire.',
    regex: /(?<![A-Za-z0-9_])verify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['"]?0['"]?|\bssl\.CERT_NONE\b/i,
    fix: 'Réactiver la vérification des certificats (verify=True par défaut, rejectUnauthorized: true) et faire confiance à l\'autorité de certification.'
  },
  // A01:2021 Redirection ouverte
  {
    id: 'owasp.a01.redirect', category: 'A01:2021 Broken Access Control', cwe: 'CWE-601',
    severity: 'MOYEN', confidence: 'MOYENNE', title: 'Redirection ouverte (Open Redirect)',
    desc: 'La destination d\'une redirection provient d\'une entrée utilisateur sans validation, permettant d\'envoyer la victime vers un site tiers.',
    regex: /(?:res|response|reply)\.redirect\s*\([^)]*(?:req\.(?:query|params|body)|request\.(?:args|form|values))|(?:return\s+)?redirect\s*\([^)]*(?:request\.(?:args|form|values)|req\.(?:query|params|body))/i,
    fix: 'Valider la destination contre une liste blanche de chemins internes (commençant par / et sans //) avant de rediriger.'
  },
  // A02:2021 Aléatoire prévisible pour jeton
  {
    id: 'owasp.a02.random', category: 'A02:2021 Cryptographic Failures', cwe: 'CWE-338',
    severity: 'MOYEN', confidence: 'MOYENNE', title: 'Générateur aléatoire non cryptographique pour un jeton',
    desc: 'Math.random() ou le module random de Python produisent des valeurs prévisibles, inadaptées à la génération de jetons, codes OTP ou secrets.',
    regex: /Math\.random\s*\(|\brandom\.(?:random|randint|choice|choices|randrange|sample|getrandbits|uniform)\s*\(/i,
    fix: 'Utiliser un générateur cryptographique : crypto.randomBytes / crypto.randomUUID (Node.js) ou secrets.token_urlsafe / secrets.token_hex (Python).'
  },
  // A03:2021 Injection de gabarit côté serveur
  {
    id: 'owasp.a03.ssti', category: 'A03:2021 Injection', cwe: 'CWE-1336',
    severity: 'CRITIQUE', confidence: 'HAUTE', title: 'Injection de gabarit (render_template_string dynamique)',
    desc: 'render_template_string() reçoit un gabarit construit dynamiquement (souvent avec une entrée utilisateur), permettant l\'exécution de code Jinja.',
    regex: /render_template_string\s*\(/i,
    fix: 'Ne jamais construire un gabarit Jinja depuis une entrée utilisateur : utiliser render_template() avec un fichier fixe et passer les valeurs en variables.'
  }
];

/**
 * Analyse statique pure : applique les 20 règles OWASP au code source.
 *
 * @param {string} code          — Code source à analyser
 * @param {string} filename      — Nom du fichier
 * @param {Function} [onProgress] — Rappel de progression optionnel appelé à chaque étape
 * @returns {Array<Object>}      — Findings détectés [{ruleId, category, cwe, severity, confidence, title, desc, line, snippet, fix}]
 */
function getRuleById(id) {
  return OWASP_RULES.find(r => r.id === id);
}

const AUTH_GUARD_RE = /\b(?:requireAuth|requireLogin|require_admin|isAuthenticated|ensureAuth|ensureLoggedIn|authenticate|verifyToken|authMiddleware|checkAuth|loginRequired|login_required|jwt_required|token_required|auth_required|requires_auth|protected_route|admin_required|current_user)\b/i;

function makeFinding(rule, line, snippet, overrides = {}) {
  return {
    ruleId: rule.id,
    category: rule.category,
    cwe: rule.cwe,
    severity: rule.severity,
    confidence: rule.confidence || 'HAUTE',
    title: rule.title,
    desc: rule.desc,
    line,
    snippet,
    fix: rule.fix,
    ...overrides
  };
}

function isCommentLine(trimmed) {
  return trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('/*') || trimmed.startsWith('*');
}

function rulesForRigor(rigor) {
  return rigor === 'rapide'
    ? OWASP_RULES.filter(r => (r.confidence || 'HAUTE') === 'HAUTE')
    : OWASP_RULES;
}

// ── Étape 1 : langage, neutralisation des commentaires, instructions ─────────

function detectLanguage(filename, code) {
  const name = String(filename || '').toLowerCase();
  if (/\.(?:py|pyw)$/.test(name)) return 'python';
  if (/\.(?:js|mjs|cjs|jsx|ts|tsx)$/.test(name)) return 'js';
  const src = String(code || '');
  const pyScore = (src.match(/^\s*(?:async\s+def |def |class |import |from \S+ import |elif\b|except\b)\S*/gm) || []).length * 2
    + (src.match(/\b(?:None|True|False)\b/g) || []).length * 0.3
    + (src.match(/\bself\./g) || []).length * 0.3;
  const jsScore = (src.match(/\b(?:const|let|var|function|require\s*\(|module\.exports|console\.|document\.)\b/g) || []).length
    + (src.match(/=>|===|!==/g) || []).length * 0.3;
  if (pyScore > jsScore) return 'python';
  if (jsScore > 0) return 'js';
  return 'unknown';
}

function neutralizeComments(code, lang) {
  const src = String(code ?? '');
  const isPy = lang === 'python';
  const hashToo = isPy || lang === 'unknown';
  const out = src.split('');
  const n = src.length;
  const blank = (a, b) => { for (let k = a; k < b; k++) if (out[k] !== '\n' && out[k] !== '\r') out[k] = ' '; };
  const skipLine = (pos) => { let j = pos; while (j < n && src[j] !== '\n') j++; blank(pos, j); return j; };
  const skipBlock = (pos) => { const e = src.indexOf('*/', pos + 2); const j = e === -1 ? n : e + 2; blank(pos, j); return j; };
  const skipString = (pos, quote) => {
    let j = pos + 1;
    while (j < n) {
      if (src[j] === '\\') { j += 2; continue; }
      if (src[j] === quote) return j + 1;
      if (src[j] === '\n') return j;
      j++;
    }
    return j;
  };
  const regexBefore = (pos) => {
    let k = pos - 1;
    while (k >= 0 && /\s/.test(src[k])) k--;
    if (k < 0) return true;
    if ('(,=:[!&|?{};'.includes(src[k])) return true;
    const m = src.slice(Math.max(0, k - 20), k + 1).match(/([A-Za-z_$]+)\s*$/);
    return !!(m && /^(?:return|case|throw|typeof|delete|void|in|of|new|yield|await|else|do)$/.test(m[1]));
  };
  const skipRegex = (pos) => {
    let j = pos + 1, inClass = false;
    while (j < n) {
      const ch = src[j];
      if (ch === '\\') { j += 2; continue; }
      if (ch === '\n') return j;
      if (inClass) { if (ch === ']') inClass = false; j++; continue; }
      if (ch === '[') { inClass = true; j++; continue; }
      if (ch === '/') { j++; while (j < n && /[a-z]/i.test(src[j])) j++; return j; }
      j++;
    }
    return n;
  };
  const skipTemplateExpr = (pos) => {
    let j = pos, depth = 1;
    while (j < n && depth > 0) {
      const ch = src[j];
      if (ch === '/' && src[j + 1] === '/') { j = skipLine(j); continue; }
      if (ch === '/' && src[j + 1] === '*') { j = skipBlock(j); continue; }
      if (ch === '"' || ch === "'") { j = skipString(j, ch); continue; }
      if (ch === '`') { j = skipTemplate(j); continue; }
      if (ch === '/' && regexBefore(j)) { j = skipRegex(j); continue; }
      if (ch === '{') depth++;
      else if (ch === '}' && --depth === 0) return j + 1;
      j++;
    }
    return j;
  };
  const skipTemplate = (pos) => {
    let j = pos + 1;
    while (j < n) {
      const ch = src[j];
      if (ch === '\\') { j += 2; continue; }
      if (ch === '`') return j + 1;
      if (ch === '$' && src[j + 1] === '{') { j = skipTemplateExpr(j + 2); continue; }
      j++;
    }
    return n;
  };
  let i = 0;
  while (i < n) {
    const c = src[i];
    const next = src[i + 1];
    if (isPy && (c === '"' || c === "'")) {
      if (next === c && src[i + 2] === c) {
        const q = c + c + c;
        let j = i + 3;
        while (j < n) {
          if (src[j] === '\\') { j += 2; continue; }
          if (src.startsWith(q, j)) { j += 3; break; }
          j++;
        }
        i = j; continue;
      }
      i = skipString(i, c); continue;
    }
    if (c === '"' || c === "'") { i = skipString(i, c); continue; }
    if (c === '`') { i = skipTemplate(i); continue; }
    if (c === '/' && next === '/') { i = skipLine(i); continue; }
    if (c === '/' && next === '*') { i = skipBlock(i); continue; }
    if (c === '/' && regexBefore(i)) { i = skipRegex(i); continue; }
    if (isPy && c === '#') { i = skipLine(i); continue; }
    if (hashToo && c === '#' && (i === 0 || /[\s;]/.test(src[i - 1]) || /[\s]/.test(next || '') || i + 1 >= n)) { i = skipLine(i); continue; }
    i++;
  }
  return out.join('');
}

function findMatchingParen(text, openIdx) {
  const open = text[openIdx];
  const close = open === '(' ? ')' : open === '[' ? ']' : '}';
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    const c = text[i];
    if (c === '"' || c === "'" || c === '`') {
      const q = c;
      i++;
      while (i < text.length) {
        if (text[i] === '\\') { i += 2; continue; }
        if (text[i] === q) break;
        i++;
      }
      continue;
    }
    if (c === open) depth++;
    else if (c === close) { depth--; if (depth === 0) return i; }
  }
  return -1;
}

// Remplace les appels de fonctions d'assainissement (basename(x), escapeHtml(x), int(x)...)
// par un marqueur neutre, en conservant la longueur du texte.
function blankCalls(text, callRe) {
  let out = String(text ?? '');
  const flags = callRe.flags.includes('g') ? callRe.flags : callRe.flags + 'g';
  const g = new RegExp(callRe.source, flags);
  let guard = 0;
  while (guard++ < 80) {
    g.lastIndex = 0;
    const m = g.exec(out);
    if (!m) break;
    const open = m.index + m[0].length - 1;
    if (out[open] !== '(') break;
    const close = findMatchingParen(out, open);
    if (close === -1) break;
    out = out.slice(0, m.index) + ' ' + ' '.repeat(close - m.index - 1) + out.slice(close + 1);
  }
  return out;
}

function extractLiterals(text, lang) {
  const src = String(text ?? '');
  const isPy = lang === 'python';
  const out = [];
  const n = src.length;
  const readTo = (from, quote) => {
    let j = from;
    while (j < n) {
      if (src[j] === '\\') { j += 2; continue; }
      if (src[j] === quote) return j;
      j++;
    }
    return n;
  };
  let i = 0;
  while (i < n) {
    const c = src[i];
    if (!isPy && (c === '"' || c === "'")) {
      const e = readTo(i + 1, c);
      out.push({ start: i, end: Math.min(n, e + 1), quote: c, prefix: '', content: src.slice(i + 1, e), isTemplate: false });
      i = e + 1; continue;
    }
    if (!isPy && c === '`') {
      let j = i + 1;
      while (j < n) {
        if (src[j] === '\\') { j += 2; continue; }
        if (src[j] === '`') break;
        if (src[j] === '$' && src[j + 1] === '{') {
          const close = findMatchingParen(src, j + 1);
          j = close === -1 ? n : close + 1;
          continue;
        }
        j++;
      }
      out.push({ start: i, end: Math.min(n, j + 1), quote: '`', prefix: '', content: src.slice(i + 1, j), isTemplate: true });
      i = j + 1; continue;
    }
    if (isPy) {
      const prevOk = i === 0 || !/[A-Za-z0-9_]/.test(src[i - 1]);
      if (prevOk && /[rRbBuUfF]/.test(c)) {
        let p = i, prefix = '';
        while (p < n && p - i < 2 && /[rRbBuUfF]/.test(src[p])) { prefix += src[p]; p++; }
        if (p < n && (src[p] === '"' || src[p] === "'")) {
          const q = src[p];
          const triple = src[p + 1] === q && src[p + 2] === q;
          let j;
          if (triple) {
            j = p + 3;
            while (j < n) {
              if (src[j] === '\\') { j += 2; continue; }
              if (src.startsWith(q + q + q, j)) { j += 3; break; }
              j++;
            }
            const contentStart = p + 3, contentEnd = Math.max(contentStart, j - 3);
            out.push({ start: i, end: j, quote: q + q + q, prefix, content: src.slice(contentStart, contentEnd), isTemplate: false });
          } else {
            const e = readTo(p + 1, q);
            out.push({ start: i, end: Math.min(n, e + 1), quote: q, prefix, content: src.slice(p + 1, e), isTemplate: false });
            j = e + 1;
          }
          i = j; continue;
        }
      }
      if (c === '"' || c === "'") {
        const q = c;
        if (src[i + 1] === q && src[i + 2] === q) {
          let j = i + 3;
          while (j < n) {
            if (src[j] === '\\') { j += 2; continue; }
            if (src.startsWith(q + q + q, j)) { j += 3; break; }
            j++;
          }
          out.push({ start: i, end: j, quote: q + q + q, prefix: '', content: src.slice(i + 3, Math.max(i + 3, j - 3)), isTemplate: false });
          i = j; continue;
        }
        const e = readTo(i + 1, q);
        out.push({ start: i, end: Math.min(n, e + 1), quote: q, prefix: '', content: src.slice(i + 1, e), isTemplate: false });
        i = e + 1; continue;
      }
    }
    i++;
  }
  return out;
}

function replaceLiteralsWithMarker(text, lang) {
  const chars = String(text ?? '').split('');
  for (const lit of extractLiterals(text, lang)) {
    for (let k = lit.start; k < lit.end && k < chars.length; k++) chars[k] = k === lit.start ? '§' : ' ';
  }
  return chars.join('');
}

// ── Regroupement des instructions sur plusieurs lignes ─────────────────────

function buildJsStatements(clean) {
  const stmts = [];
  const n = clean.length;
  const lines = clean.split('\n');
  const lineStarts = [];
  let acc = 0;
  for (const l of lines) { lineStarts.push(acc); acc += l.length + 1; }
  const lineOf = (pos) => {
    let lo = 0, hi = lineStarts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (lineStarts[mid] <= pos) lo = mid; else hi = mid - 1; }
    return lo;
  };
  const stack = [];
  let startPos = -1, startLine = -1;
  let lastSig = '', lastWord = '';
  let word = '';
  let classPending = false;
  const emit = (endPos, endLine) => {
    if (startPos < 0) return;
    let e = Math.max(startPos, endPos);
    const text = clean.slice(startPos, e).replace(/\s+$/, '');
    if (text.trim()) stmts.push({ start: startLine, end: Math.max(startLine, endLine), text });
    startPos = -1; startLine = -1;
  };
  const begin = (pos, ln) => { if (startPos < 0) { startPos = pos; startLine = ln; } };
  const exposed = () => {
    let k = stack.length - 1;
    while (k >= 0 && stack[k] !== 'block') k--;
    return stack.length - 1 - k;
  };
  const isRegexStart = (pos) => {
    if (lastSig === '') return !lastWord;
    if ('([{,;=:!&|?~+-*%<>'.includes(lastSig)) return true;
    return /^(?:return|case|throw|typeof|delete|void|in|of|new|yield|await|else|do)$/.test(lastWord);
  };
  const skipQuoted = (pos, q) => {
    let j = pos + 1;
    while (j < n) {
      if (clean[j] === '\\') { j += 2; continue; }
      if (clean[j] === q) return j + 1;
      if (clean[j] === '\n') return j;
      j++;
    }
    return n;
  };
  const skipRegexLit = (pos) => {
    let j = pos + 1, inClass = false;
    while (j < n) {
      const ch = clean[j];
      if (ch === '\\') { j += 2; continue; }
      if (ch === '\n') return j;
      if (inClass) { if (ch === ']') inClass = false; j++; continue; }
      if (ch === '[') { inClass = true; j++; continue; }
      if (ch === '/') { j++; while (j < n && /[a-z]/i.test(clean[j])) j++; return j; }
      j++;
    }
    return n;
  };
  const skipTemplateLit = (pos) => {
    let j = pos + 1;
    let depth = 0;
    while (j < n) {
      const ch = clean[j];
      if (ch === '\\') { j += 2; continue; }
      if (depth === 0 && ch === '`') return j + 1;
      if (ch === '$' && clean[j + 1] === '{') { depth++; j += 2; continue; }
      if (depth > 0 && ch === '{') { depth++; j++; continue; }
      if (depth > 0 && ch === '}') { depth--; j++; continue; }
      j++;
    }
    return n;
  };
  const nextNonSpace = (pos) => {
    let j = pos;
    while (j < n && (clean[j] === ' ' || clean[j] === '\t' || clean[j] === '\r')) j++;
    return j;
  };
  const isContinuationNext = (pos) => {
    let j = pos;
    while (j < n) {
      while (j < n && /\s/.test(clean[j])) j++;
      if (j >= n) return false;
      if (clean[j] === '/' && clean[j + 1] === '/') { while (j < n && clean[j] !== '\n') j++; continue; }
      const ch = clean[j];
      if ('.?:+-*/%&|,)]}'.includes(ch)) return true;
      if (ch === '=' && clean[j + 1] === '=') return false;
      return false;
    }
    return false;
  };
  let i = 0;
  while (i < n) {
    const c = clean[i];
    if (c === '\n') {
      if (startPos >= 0) {
        const cont = /[+\-*/%&|?:,.=<>!]$/.test(clean.slice(startPos, i).trimEnd()) && !/=>$/.test(clean.slice(startPos, i).trimEnd());
        const prevLineText = clean.slice(startPos, i);
        const endsWithOp = /(?:\+|-|\*|\/|%|&&|\|\||\?|:|,|=|\.|=>|\\)\s*$/.test(prevLineText) && !/;\s*$/.test(prevLineText);
        if (exposed() === 0 && !endsWithOp && !isContinuationNext(i + 1)) {
          emit(i, lineOf(Math.max(startPos, i - 1)));
        } else if (exposed() === 0 && cont && !endsWithOp && !isContinuationNext(i + 1)) {
          emit(i, lineOf(Math.max(startPos, i - 1)));
        }
      }
      i++; word = ''; continue;
    }
    if (/\s/.test(c)) { i++; continue; }
    if (c === '"' || c === "'") {
      begin(i, lineOf(i));
      i = skipQuoted(i, c);
      lastSig = 'x'; lastWord = ''; continue;
    }
    if (c === '`') {
      begin(i, lineOf(i));
      i = skipTemplateLit(i);
      lastSig = 'x'; lastWord = ''; continue;
    }
    if (c === '/' && clean[i + 1] !== '/' && clean[i + 1] !== '*' && isRegexStart(i)) {
      begin(i, lineOf(i));
      i = skipRegexLit(i);
      lastSig = 'x'; lastWord = ''; continue;
    }
    if (/[A-Za-z_$]/.test(c)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_$]/.test(clean[j])) j++;
      const w = clean.slice(i, j);
      begin(i, lineOf(i));
      lastWord = w; lastSig = 'w';
      if (w === 'class') classPending = true;
      i = j; continue;
    }
    if (c === '{') {
      begin(i, lineOf(i));
      const block = classPending || lastSig === ')' || lastSig === '=>' || lastWord === 'else' || lastWord === 'try' || lastWord === 'finally' || lastWord === 'do' || lastWord === 'static';
      classPending = false;
      if (block) {
        emit(i + 1, lineOf(i));
        stack.push('block');
        lastSig = '{'; lastWord = '';
        i++; continue;
      }
      stack.push('obj'); lastSig = '{'; lastWord = '';
      i++; continue;
    }
    if (c === '}') {
      if (startPos < 0) begin(i, lineOf(i));
      const popped = stack.pop();
      if (popped === 'block') { lastSig = '}'; lastWord = ''; i++; continue; }
      lastSig = '}'; lastWord = '';
      if (exposed() === 0) { emit(i + 1, lineOf(i)); begin(i + 1, lineOf(Math.min(n - 1, i + 1))); }
      i++; continue;
    }
    if (c === '(' || c === '[') {
      begin(i, lineOf(i));
      stack.push(c === '(' ? 'paren' : 'square');
      lastSig = c; lastWord = ''; i++; continue;
    }
    if (c === ')' || c === ']') {
      begin(i, lineOf(i));
      stack.pop();
      lastSig = c; lastWord = '';
      i++; continue;
    }
    if (c === ';') {
      begin(i, lineOf(i));
      if (exposed() === 0) { emit(i + 1, lineOf(i)); lastSig = ''; lastWord = ''; i++; continue; }
      lastSig = ';'; lastWord = ''; i++; continue;
    }
    begin(i, lineOf(i));
    lastSig = c;
    if (c === '>' && clean[i - 1] === '=') lastSig = '=>';
    lastWord = '';
    i++;
  }
  if (startPos >= 0) emit(n, lineOf(Math.max(0, n - 1)));
  return stmts;
}

// Découpe une instruction Python sur les « ; » de premier niveau (hors chaînes et parenthèses).
// Retourne [{ text, lineOffset }] : lineOffset = lignes sautées avant le début du morceau.
function splitPySubStatements(text) {
  const src = String(text ?? '');
  const out = [];
  let start = 0, i = 0, depth = 0, triple = null;
  const flush = (end) => {
    const raw = src.slice(start, end);
    const trimmed = raw.trim();
    if (trimmed) {
      const lead = raw.length - raw.trimStart().length;
      out.push({ text: trimmed, lineOffset: (src.slice(0, start + lead).match(/\n/g) || []).length });
    }
  };
  while (i < src.length) {
    const c = src[i];
    if (triple) {
      if (c === '\\') { i += 2; continue; }
      if (src.startsWith(triple, i)) { triple = null; i += 3; continue; }
      i++; continue;
    }
    if (c === '#') { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (c === '"' || c === "'") {
      if (src[i + 1] === c && src[i + 2] === c) { triple = c + c + c; i += 3; continue; }
      i++;
      while (i < src.length) {
        if (src[i] === '\\') { i += 2; continue; }
        if (src[i] === c) { i++; break; }
        i++;
      }
      continue;
    }
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth = Math.max(0, depth - 1);
    if (c === ';' && depth === 0) { flush(i); start = i + 1; }
    i++;
  }
  flush(src.length);
  return out;
}

function buildPyStatements(clean) {
  const lines = clean.split('\n');
  const stmts = [];
  let start = -1, depth = 0, triple = null, cont = false;
  const scanLine = (line) => {
    let i = 0;
    const n = line.length;
    while (i < n) {
      if (triple) {
        if (line[i] === '\\') { i += 2; continue; }
        if (line.startsWith(triple, i)) { triple = null; i += 3; continue; }
        i++; continue;
      }
      const c = line[i];
      if (c === '#') break;
      if (c === '"' || c === "'") {
        if (line[i + 1] === c && line[i + 2] === c) { triple = c + c + c; i += 3; continue; }
        i++;
        while (i < n) {
          if (line[i] === '\\') { i += 2; continue; }
          if (line[i] === c) { i++; break; }
          i++;
        }
        continue;
      }
      if ('([{'.includes(c)) depth++;
      else if (')]}'.includes(c)) depth = Math.max(0, depth - 1);
      i++;
    }
  };
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    if (start < 0) {
      if (!line.trim()) continue;
      start = idx; depth = 0; triple = null; cont = false;
    }
    scanLine(line);
    const trimmedRight = line.replace(/\s+$/, '');
    cont = trimmedRight.endsWith('\\') && !triple;
    if (depth === 0 && !triple && !cont) {
      const text = lines.slice(start, idx + 1).join('\n').replace(/\s+$/, '');
      for (const part of splitPySubStatements(text)) {
        stmts.push({ start: Math.min(idx, start + part.lineOffset), end: idx, text: part.text });
      }
      start = -1;
    }
  }
  if (start >= 0) {
    const text = lines.slice(start).join('\n').replace(/\s+$/, '');
    if (text.trim()) {
      const last = lines.length - 1;
      for (const part of splitPySubStatements(text)) {
        stmts.push({ start: Math.min(last, start + part.lineOffset), end: last, text: part.text });
      }
    }
  }
  return stmts;
}

function buildStatements(clean, lang) {
  const stmts = lang === 'python' ? buildPyStatements(clean) : buildJsStatements(clean);
  return stmts.filter(s => s.text.trim().length > 0);
}

// ── Étape 2 : portées, flux source → puits, protections ───────────────────

const JS_SOURCE_RE = /\b(?:req|request|event)\.(?:query|params|body|headers|cookies|files)\b|\bparams\.[A-Za-z_$]/;
const PY_SOURCE_RE = /\brequest\.(?:args|form|values|json|cookies|headers|files|data)\b/;
const SANITIZER_CALL_RE = /\b(?:escapeHtml|escape_html|escapeHTML|htmlspecialchars|htmlentities|he\.encode|_.escape|validator\.escape|DOMPurify\.sanitize|sanitizeHtml|xss|markupsafe\.escape|escape|parseInt|parseFloat|Number|BigInt|int|float|bool|basename|secure_filename)\s*\(/g;

function escapeRe(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function computeJsBraceInfo(clean) {
  const lines = clean.split('\n');
  const depthStart = new Array(lines.length).fill(0);
  const depthEnd = new Array(lines.length).fill(0);
  let depth = 0;
  let inTemplate = false;
  let lastSig = '';
  for (let li = 0; li < lines.length; li++) {
    const line = lines[li];
    depthStart[li] = depth;
    let i = 0;
    while (i < line.length) {
      const c = line[i];
      if (inTemplate) {
        if (c === '\\') { i += 2; continue; }
        if (c === '`') { inTemplate = false; i++; lastSig = 'x'; continue; }
        if (c === '$' && line[i + 1] === '{') {
          let d = 1; i += 2;
          while (i < line.length && d > 0) {
            if (line[i] === '{') d++;
            else if (line[i] === '}') d--;
            i++;
          }
          continue;
        }
        i++; continue;
      }
      if (c === '"' || c === "'") {
        i++;
        while (i < line.length) { if (line[i] === '\\') { i += 2; continue; } if (line[i] === c) { i++; break; } i++; }
        lastSig = 'x'; continue;
      }
      if (c === '`') { inTemplate = true; i++; continue; }
      if (c === '/' && (lastSig === '' || '([{,;=:!&|?~+-*%<>'.includes(lastSig))) {
        let j = i + 1, cls = false, closed = false;
        while (j < line.length) {
          if (line[j] === '\\') { j += 2; continue; }
          if (line[j] === '[') cls = true;
          else if (line[j] === ']') cls = false;
          else if (line[j] === '/' && !cls) { j++; closed = true; break; }
          j++;
        }
        if (closed) { i = j; lastSig = 'x'; continue; }
      }
      if (c === '{') { depth++; lastSig = '{'; i++; continue; }
      if (c === '}') { depth = Math.max(0, depth - 1); lastSig = '}'; i++; continue; }
      if (!/\s/.test(c)) lastSig = c;
      i++;
    }
    depthEnd[li] = depth;
  }
  return { depthStart, depthEnd };
}

function findFlaskRouteParams(lines, defLine) {
  let text = '';
  for (let j = defLine - 1; j >= 0 && j >= defLine - 10; j--) {
    const raw = lines[j];
    const t = raw.trim();
    if (!t) break;
    if (t.startsWith('@') || /^[)\]},]/.test(t)) { text = raw + '\n' + text; continue; }
    break;
  }
  const m = text.match(/\.route\s*\(\s*(['"])([\s\S]*?)\1/);
  if (!m) return [];
  const params = [];
  const re = /<(?:[A-Za-z_]\w*(?:\([^)]*\))?:)?([A-Za-z_]\w*)>/g;
  let x;
  while ((x = re.exec(m[2])) !== null) params.push(x[1]);
  return params;
}

function computeScopes(ctx) {
  const { lang, lines, statements, clean } = ctx;
  const scopes = new Map();
  const scopeAtLine = new Array(lines.length).fill('top');
  scopes.set('top', { parent: null, initTaint: [] });
  if (lang === 'python') {
    const stack = [];
    let cur = 'top';
    const indentOf = (l) => (l.match(/^[ \t]*/) || [''])[0].length;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line.trim()) { scopeAtLine[i] = cur; continue; }
      const ind = indentOf(line);
      while (stack.length && ind <= stack[stack.length - 1].indent) stack.pop();
      cur = stack.length ? stack[stack.length - 1].id : 'top';
      scopeAtLine[i] = cur;
      if (/^\s*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(/.test(line)) {
        const id = `pydef:${i}`;
        let endLine = lines.length - 1;
        for (let k = i + 1; k < lines.length; k++) {
          if (!lines[k].trim()) continue;
          const indK = (lines[k].match(/^[ \t]*/) || [''])[0].length;
          if (indK <= ind) { endLine = k - 1; break; }
        }
        scopes.set(id, { parent: cur, initTaint: findFlaskRouteParams(lines, i), startLine: i, endLine });
        stack.push({ indent: ind, id });
        cur = id;
      }
    }
  } else {
    const info = computeJsBraceInfo(clean);
    const spans = [];
    for (const st of statements) {
      const text = st.text;
      if (!/\{\s*$/.test(text)) continue;
      const isRoute = /\b(?:app|router|server|apiRouter|[A-Za-z_$][\w$]*[Rr]outer)\s*\.\s*(?:get|post|put|patch|delete|all|use)\s*\(/.test(text);
      const isFn = /\bfunction\b[^{]*\)\s*\{\s*$/.test(text) || /=>\s*\{\s*$/.test(text);
      if (!isRoute && !isFn) continue;
      const base = info.depthStart[st.start];
      let endLine = st.end;
      if (info.depthEnd[st.end] > base) {
        for (let k = st.end + 1; k < lines.length; k++) {
          if (info.depthEnd[k] <= base) { endLine = k; break; }
        }
        if (info.depthEnd[st.end] > base && endLine === st.end) endLine = lines.length - 1;
      }
      spans.push({ id: `jsfn:${st.start}`, startLine: st.start, endLine, base });
    }
    for (let i = 0; i < lines.length; i++) {
      let best = null;
      for (const sp of spans) {
        if (i > sp.startLine && i <= sp.endLine && (!best || sp.startLine > best.startLine)) best = sp;
      }
      scopeAtLine[i] = best ? best.id : 'top';
    }
    for (const sp of spans) {
      let parent = 'top', bestStart = -1;
      for (const other of spans) {
        if (other.id !== sp.id && sp.startLine > other.startLine && sp.startLine <= other.endLine && other.startLine > bestStart) {
          parent = other.id; bestStart = other.startLine;
        }
      }
      scopes.set(sp.id, { parent, initTaint: [], startLine: sp.startLine, endLine: sp.endLine });
    }
  }
  return { scopes, scopeAtLine };
}

function buildContext(source, filename, rigor) {
  const lang = detectLanguage(filename, source);
  const clean = neutralizeComments(source, lang);
  const lines = clean.split('\n');
  const rawLines = String(source ?? '').split('\n');
  const statements = buildStatements(clean, lang);
  const ctx = { source: String(source ?? ''), filename: filename || '', lang, clean, lines, rawLines, statements, rigor: rigor || 'standard', ruleCache: new Map() };
  ctx.scopes = computeScopes(ctx);
  return ctx;
}

// Extrait une liste d'arguments de premier niveau (séparés par des virgules).
function splitTopLevel(text) {
  const out = [];
  let depth = 0, cur = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"' || c === "'" || c === '`') {
      const q = c; cur += c; i++;
      while (i < text.length) {
        cur += text[i];
        if (text[i] === '\\') { i++; if (i < text.length) cur += text[i]; i++; continue; }
        if (text[i] === q) break;
        i++;
      }
      continue;
    }
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth = Math.max(0, depth - 1);
    if (c === ',' && depth === 0) { out.push(cur.trim()); cur = ''; continue; }
    cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

// Renvoie les appels { callee, args, index, raw } dont le nom correspond à callRe (terminé par "(").
function findCalls(text, callRe) {
  const out = [];
  const flags = callRe.flags.includes('g') ? callRe.flags : callRe.flags + 'g';
  const g = new RegExp(callRe.source, flags);
  let m, guard = 0;
  while ((m = g.exec(text)) !== null && guard++ < 60) {
    const open = m.index + m[0].length - 1;
    if (text[open] !== '(') continue;
    const close = findMatchingParen(text, open);
    const end = close === -1 ? text.length : close;
    out.push({ callee: m[1] || m[0].replace(/\s*\($/, '').trim(), args: text.slice(open + 1, end), index: m.index, raw: text.slice(m.index, end + 1) });
  }
  return out;
}

function sourceIn(text, lang) {
  if (lang === 'python') return PY_SOURCE_RE.test(text);
  if (lang === 'js') return JS_SOURCE_RE.test(text);
  return JS_SOURCE_RE.test(text) || PY_SOURCE_RE.test(text);
}

function looksLikeSql(text) {
  return /\b(?:SELECT\b[\s\S]{0,400}?\bFROM\b|INSERT\s+INTO\b|UPDATE\s+(?:OR\s+\w+\s+)?[`"']?[A-Za-z_][\w.$]*[`"']?\s+SET\b|DELETE\s+FROM\b|DROP\s+TABLE\b|ALTER\s+TABLE\b|WHERE\s+[`"']?[A-Za-z_][\w.$]*[`"']?\s*(?:=|LIKE\b|IN\b|IS\b))/i.test(text);
}

function isPlaceholderSecret(v) {
  const low = String(v).toLowerCase();
  if (/^(?:x+|\.+|\*+|-+|_+|0+)$/.test(low)) return true;
  if (/^(?:changeme|change[-_]?me|your[_-]?(?:key|secret|token|password|api)(?:[_-]?here)?|votre[_-].*|placeholder|dummy|todo|a_remplacer|remplacer_ici)$/.test(low)) return true;
  if (/(?:changeme|your[_-]?(?:key|secret|token|password|api)|votre[_-]|placeholder|a_remplacer|remplacer_ici|xxxx)/.test(low)) return true;
  if (/(?:^|[_\-.@/])(?:example|exemple|placeholder|dummy|fake|sample)(?:$|[_\-.@0-9/])/.test(low)) return true;
  return false;
}

function blankSanitizers(text) {
  return blankCalls(String(text ?? ''), SANITIZER_CALL_RE);
}

function stripUnbalancedTrailing(text) {
  let s = String(text ?? '').trim();
  while (s && /[)\]}]$/.test(s)) {
    let bal = 0, inStr = '';
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (inStr) { if (c === '\\') { i++; continue; } if (c === inStr) inStr = ''; continue; }
      if (c === '"' || c === "'" || c === '`') { inStr = c; continue; }
      if (c === '(' || c === '[' || c === '{') bal++;
      else if (c === ')' || c === ']' || c === '}') bal--;
    }
    if (bal >= 0) break;
    s = s.slice(0, -1).trim();
  }
  return s;
}

function splitTopLevelOp(text, op) {
  const out = [];
  let depth = 0, cur = '';
  const src = String(text ?? '');
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === '`') {
      const q = c; cur += c; i++;
      while (i < src.length) {
        cur += src[i];
        if (src[i] === '\\') { i++; if (i < src.length) cur += src[i]; i++; continue; }
        if (src[i] === q) break;
        i++;
      }
      continue;
    }
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth = Math.max(0, depth - 1);
    if (c === op && depth === 0) { out.push(cur.trim()); cur = ''; continue; }
    cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function isSqlSafeExpr(expr, scopeId, info) {
  let e = String(expr ?? '').trim().replace(/;\s*$/, '');
  e = stripUnbalancedTrailing(e);
  if (!e) return true;
  if (/^(?:\d+(?:\.\d+)?|true|false|null|None|True|False)$/i.test(e)) return true;
  let prev;
  do { prev = e; e = e.replace(/^\(([\s\S]*)\)$/, '$1').trim(); } while (e !== prev);
  e = stripUnbalancedTrailing(e);
  if (!e) return true;
  const parts = splitTopLevelOp(e, ',');
  if (parts.length > 1) return parts.every(p => isSqlSafeExpr(p, scopeId, info));
  const plus = splitTopLevelOp(e, '+');
  if (plus.length > 1) return plus.every(p => isSqlSafeExpr(p, scopeId, info));
  const m = e.match(/^(?:int|float|Number|parseInt|parseFloat|BigInt|Decimal|Math\.(?:floor|abs|trunc|round)|shlex\.quote)\s*\(/);
  if (m && findMatchingParen(e, m[0].length - 1) === e.length - 1) return true;
  const wrap = e.match(/^(?:str|String)\s*\(/);
  if (wrap && findMatchingParen(e, wrap[0].length - 1) === e.length - 1) {
    return isSqlSafeExpr(e.slice(wrap[0].length, -1), scopeId, info);
  }
  if (/^[A-Za-z_$][\w$]*$/.test(e)) return !!(info && info.isSanitized(e, scopeId));
  if (/^["'][\s\S]*["']$/.test(e)) return true;
  return false;
}

function concatIsSafe(text, lang, info, scopeId) {
  const parts = splitTopLevelOp(stripUnbalancedTrailing(text), '+');
  if (parts.length < 2) return true;
  for (const part of parts) {
    const skel = replaceLiteralsWithMarker(part, lang).replace(/^[\s()]+|[\s()]+$/g, '').trim();
    if (!skel) continue;
    if (!/[A-Za-z_$]/.test(skel)) continue;
    if (!isSqlSafeExpr(part, scopeId, info)) return false;
  }
  return true;
}

// Retourne { index } si l'instruction construit une requête SQL dynamique, sinon null.
function sqlDynamicStatement(text, lang, rigor, info, scopeId) {
  const src = String(text ?? '');
  const lits = extractLiterals(src, lang);
  const sqlLits = lits.filter(l => looksLikeSql(l.content) && (rigor === 'approfondi' || !l.content.includes('\n')));
  if (!sqlLits.length) return null;
  for (const lit of sqlLits) {
    const isF = lang === 'python' && /f/i.test(lit.prefix || '');
    const isTpl = lang !== 'python' && lit.isTemplate;
    if (!isF && !isTpl) continue;
    const re = isF ? /\{([^{}]+)\}/g : /\$\{([^}]+)\}/g;
    let m;
    while ((m = re.exec(lit.content)) !== null) {
      const expr = m[1].replace(/![rsa]\s*$/, '').trim();
      if (!expr) continue;
      if (!isSqlSafeExpr(expr, scopeId, info)) return { index: lit.start };
    }
  }
  const first = sqlLits[0];
  const rest = src.slice(first.end);
  const skel = replaceLiteralsWithMarker(src, lang);
  const restSkel = skel.slice(first.end);
  let m = restSkel.match(/^\s*%\s*/);
  if (m) {
    const rhs = stripUnbalancedTrailing(rest.slice(m[0].length));
    const args = splitTopLevel(rhs);
    if (args.some(a => !isSqlSafeExpr(a, scopeId, info))) return { index: first.start };
    return null;
  }
  m = restSkel.match(/^\s*\.\s*format\s*\(/);
  if (m) {
    const open = rest.indexOf('(', m.index);
    const close = open === -1 ? -1 : findMatchingParen(rest, open);
    const args = splitTopLevel(rest.slice(open + 1, close === -1 ? rest.length : close));
    if (args.some(a => !isSqlSafeExpr(a, scopeId, info))) return { index: first.start };
    return null;
  }
  if (/\+/.test(restSkel)) {
    if (!concatIsSafe(src.slice(first.start), lang, info, scopeId)) return { index: first.start };
  }
  return null;
}

// Extrait l'expression complète qui commence à `start` sur une ligne
// (s'arrête à la fermeture de l'appel englobant ou au séparateur de premier niveau).
function sliceExpressionAt(text, start) {
  const src = String(text ?? '');
  let depth = 0, inStr = '', i = start;
  for (; i < src.length; i++) {
    const c = src[i];
    if (inStr) {
      if (c === '\\') { i++; continue; }
      if (c === inStr) inStr = '';
      continue;
    }
    if (c === '"' || c === "'" || c === '`') { inStr = c; continue; }
    if (c === '(' || c === '[' || c === '{') { depth++; continue; }
    if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) break;
      depth--; continue;
    }
    if (depth === 0 && (c === ';' || c === ',')) break;
  }
  return stripUnbalancedTrailing(src.slice(start, i));
}

// Vérifie si un motif SQLi trouvé sur une ligne correspond à une construction réellement dangereuse
// (les valeurs converties en nombre ou échappées ne déclenchent pas l'alerte).
function sqlRegexMatchUnsafe(matchText, lang, info, scopeId, lineTail) {
  const m = String(matchText ?? '');
  if (/\$\{/.test(m)) {
    const exprs = [...m.matchAll(/\$\{([^}]+)\}/g)].map(x => x[1].trim()).filter(Boolean);
    if (!exprs.length) return false;
    return exprs.some(e => !isSqlSafeExpr(e, scopeId, info));
  }
  if (lang === 'python' && /\bf["']/i.test(m)) {
    const exprs = [...m.matchAll(/\{([^"'}\n]+)\}?/g)].map(x => x[1].replace(/![rsa]\s*$/, '').trim()).filter(Boolean);
    if (!exprs.length) return true;
    return exprs.some(e => !isSqlSafeExpr(e, scopeId, info));
  }
  if (/\s\+\s/.test(m)) {
    const full = lineTail !== undefined && lineTail !== null ? String(lineTail) : m;
    const parts = splitTopLevelOp(full, '+');
    if (parts.length < 2) return true;
    for (const part of parts) {
      let p = part.trim();
      if (!p) continue;
      if (/^["'][\s\S]*["']$/.test(p)) continue;
      // Le motif de la règle peut s'arrêter avant la parenthèse fermante de str(...).
      if (/^(?:str|String)\s*\(\s*[A-Za-z_$][\w$]*$/.test(p)) p += ')';
      const skel = replaceLiteralsWithMarker(p, lang).trim();
      if (!/[A-Za-z_$]/.test(skel)) continue;
      if (!isSqlSafeExpr(p, scopeId, info)) return true;
    }
    return false;
  }
  return true;
}

function rceDynamicString(args, lang) {
  const masked = blankCalls(String(args ?? ''), /\bshlex\.quote\s*\(/g);
  const lits = extractLiterals(masked, lang);
  if (lang === 'python') {
    for (const lit of lits) {
      if (/f/i.test(lit.prefix || '')) {
        const exprs = [...lit.content.matchAll(/\{([^{}]+)\}/g)].map(m => m[1].replace(/![rsa]\s*$/, '').trim());
        if (exprs.some(Boolean)) return true;
      }
    }
  } else {
    for (const lit of lits) if (lit.isTemplate && /\$\{[^}]+\}/.test(lit.content)) return true;
  }
  const skel = replaceLiteralsWithMarker(masked, lang);
  if (/(?:§\s*\+\s*[A-Za-z_$(\[]|[A-Za-z0-9_$)\]]\s*\+\s*§)/.test(skel)) return true;
  if (lang === 'python') {
    if (/\.\s*format\s*\(/.test(skel)) return true;
    if (/§\s*%\s*[A-Za-z_(\[]/.test(skel)) return true;
  }
  return false;
}

function getTaintInfo(ctx) {
  if (ctx.taintInfo) return ctx.taintInfo;
  const { lang, statements, scopes, rawLines } = ctx;
  const ruleMap = new Map(OWASP_RULES.map(r => [r.id, r]));
  const kinds = new Map();
  const sanitized = new Map();
  const byRule = new Map();

  const ensureScope = (id) => {
    if (!id) return new Map();
    if (kinds.has(id)) return kinds.get(id);
    const sc = scopes.scopes.get(id) || { parent: 'top', initTaint: [] };
    const parentMap = ensureScope(sc.parent);
    const m = new Map(parentMap);
    (sc.initTaint || []).forEach(n => m.set(n, 'input'));
    kinds.set(id, m);
    return m;
  };
  const ensureSanitized = (id) => {
    if (!id) return new Set();
    if (sanitized.has(id)) return sanitized.get(id);
    const sc = scopes.scopes.get(id) || { parent: 'top' };
    const s = new Set(ensureSanitized(sc.parent));
    sanitized.set(id, s);
    return s;
  };
  const parentOf = (id) => (scopes.scopes.get(id) || {}).parent || null;
  const lookupKind = (name, scopeId) => {
    let sid = scopeId;
    while (sid) {
      const m = ensureScope(sid);
      if (m.has(name)) return m.get(name);
      sid = parentOf(sid);
    }
    return null;
  };
  const isSanitized = (name, scopeId) => {
    let sid = scopeId;
    while (sid) {
      ensureSanitized(sid);
      if (sanitized.get(sid).has(name)) return true;
      sid = parentOf(sid);
    }
    return false;
  };
  const setKind = (scopeId, name, kind) => {
    const m = ensureScope(scopeId);
    m.set(name, kind || null);
    if (kind) ensureSanitized(scopeId).delete(name);
  };
  const setSanitized = (scopeId, name, flag) => {
    const s = ensureSanitized(scopeId);
    if (flag) s.add(name); else s.delete(name);
    if (flag) ensureScope(scopeId).set(name, null);
  };
  const IDENT_RE = /[A-Za-z_$][\w$]*/g;
  const idsIn = (text) => {
    const ids = new Set();
    IDENT_RE.lastIndex = 0;
    let mm;
    while ((mm = IDENT_RE.exec(text)) !== null) {
      ids.add(mm[0]);
      if (mm[0].length === 0) IDENT_RE.lastIndex++;
    }
    return ids;
  };
  const kindInText = (text, scopeId) => {
    let hasSql = false;
    for (const id of idsIn(text)) {
      const k = lookupKind(id, scopeId);
      if (k === 'input') return 'input';
      if (k === 'sql') hasSql = true;
    }
    return hasSql ? 'sql' : null;
  };
  const untaintNamesIn = (text, scopeId) => {
    for (const id of idsIn(text)) {
      if (lookupKind(id, scopeId)) setKind(scopeId, id, null);
    }
  };

  const info = { byRule, lookupKind, isSanitized };
  info.exprTainted = (expr, scopeId, language) => {
    const text = blankSanitizers(expr);
    const lg = language || lang;
    if (sourceIn(text, lg)) return true;
    for (const id of idsIn(text)) {
      if (lookupKind(id, scopeId)) return true;
    }
    return false;
  };
  info.exprSqlSafe = (expr, scopeId) => isSqlSafeExpr(expr, scopeId, info);

  const addInfo = (ruleId, line, overrides = {}) => {
    const rule = ruleMap.get(ruleId);
    if (!rule || !line) return;
    let list = byRule.get(ruleId);
    if (!list) { list = []; byRule.set(ruleId, list); }
    if (list.some(f => f.line === line)) return;
    const snippet = String(rawLines[line - 1] ?? '').trim().slice(0, 240);
    list.push(makeFinding(rule, line, snippet, overrides));
  };

  const kindOfExpr = (expr, scopeId) => {
    const raw = String(expr ?? '');
    const text = blankSanitizers(raw);
    if (sqlDynamicStatement(raw, lang, ctx.rigor, info, scopeId)) return 'sql';
    if (sourceIn(text, lang)) return 'input';
    return kindInText(text, scopeId);
  };
  const propSanitized = (scopeId, name, rhs) => {
    let e = String(rhs ?? '').trim();
    let prev;
    do { prev = e; e = e.replace(/^\(([\s\S]*)\)$/, '$1').trim(); } while (e !== prev);
    if (/^(?:int|float|Number|parseInt|parseFloat|BigInt|Decimal|bool)\s*\(/.test(e)) { setSanitized(scopeId, name, true); return true; }
    if (/^\d+(?:\.\d+)?$/.test(e)) { setSanitized(scopeId, name, true); return true; }
    if (/^[A-Za-z_$][\w$]*$/.test(e) && isSanitized(e, scopeId)) { setSanitized(scopeId, name, true); return true; }
    return false;
  };

  const sqlCallRe = /((?:\b(?:db|database|conn|connection|cursor|cur|pool|client|sql|knex|sequelize)[A-Za-z0-9_]*\s*\.\s*)?(?:execute|executemany|query|raw))\s*\(/gi;
  const genericDbRe = /\b(?:db|database|conn|connection|cursor|cur|pool|client)[A-Za-z0-9_]*\s*\.\s*(?:run|get|all|exec)\s*\(/gi;
  const ssrfRe = lang === 'python'
    ? /((?:requests|httpx|session|sess)\s*\.\s*(?:get|post|put|patch|delete|head|request|options)|urlopen)\s*\(/gi
    : /((?:axios\s*\.\s*(?:get|post|put|delete|patch|head|request|options))|(?<![\w.])fetch)\s*\(/gi;
  const pathRe = lang === 'python'
    ? /((?<![\w.])(?:open|send_file|send_from_directory)|os\s*\.\s*(?:remove|unlink|rename|replace|makedirs)|shutil\s*\.\s*(?:copy|copyfile|move|rmtree))\s*\(/gi
    : /\b(fs\s*\.\s*(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|open|openSync|readdir|readdirSync|stat|statSync|access|accessSync)|(?:res|response|reply)\s*\.\s*(?:sendFile|download))\s*\(/gi;
  const redirectRe = lang === 'python'
    ? /((?<![\w.])(?:redirect|HttpResponseRedirect))\s*\(/gi
    : /\b(?:res|response|reply)\s*\.\s*redirect\s*\(/gi;

  for (const st of statements) {
    const text = st.text;
    const firstLineIdx = Math.max(0, Math.min(st.start, scopes.scopeAtLine.length - 1));
    const scopeId = scopes.scopeAtLine[firstLineIdx] || 'top';
    const lineOfCall = (offset) => st.start + 1 + (text.slice(0, offset).match(/\n/g) || []).length;

    // ── Liste blanche / garde de chemin : retire la teinte des variables vérifiées ──
    if (/\b(?:if|elif|assert|unless)\b/.test(text)) {
      const allow = /ALLOWED|ALLOW_?LIST|ALLOWED_?HOSTS?|HOTES?_?AUTORISES?|allowlist|allowedHosts|allowedOrigins|whitelist|autorise[es]?|DESTINATIONS|TRUSTED_|VALID_|SAFE_/i.test(text)
        || /\.(?:includes|has|indexOf)\s*\(|\bnot\s+in\b/.test(text)
        || /startsWith\s*\(\s*['"]\/['"]\s*\)|startswith\s*\(\s*['"]\/['"]\s*\)/.test(text);
      if (allow) untaintNamesIn(text, scopeId);
    }

    // ── Puits SQL ──
    const sqlCalls = findCalls(text, sqlCallRe).map(c => ({ ...c, strict: true }));
    const genericCalls = findCalls(text, genericDbRe).map(c => ({ ...c, strict: false }));
    for (const call of [...sqlCalls, ...genericCalls]) {
      const first = splitTopLevel(call.args)[0] || '';
      if (!first) continue;
      if (!call.strict && !extractLiterals(call.args, lang).some(l => looksLikeSql(l.content))) continue;
      const trimmedFirst = stripUnbalancedTrailing(first.trim());
      const idm = trimmedFirst.match(/^([A-Za-z_$][\w$]*)$/);
      if (idm && lookupKind(idm[1], scopeId) === 'sql') continue;
      if (info.exprTainted(first, scopeId, lang)) {
        addInfo('owasp.a03.sqli', lineOfCall(call.index), {
          confidence: 'MOYENNE',
          desc: `${ruleMap.get('owasp.a03.sqli').desc} Flux détecté depuis une entrée utilisateur.`
        });
      }
    }

    // ── Puits XSS ──
    if (lang === 'python') {
      if (!/render_template\s*\(|render_template_string\s*\(/.test(text) && /<[A-Za-z][^>]*>/.test(text)) {
        let unsafe = false;
        for (const lit of extractLiterals(text, 'python')) {
          if (/f/i.test(lit.prefix || '')) {
            let mm;
            const re = /\{([^{}]+)\}/g;
            while ((mm = re.exec(lit.content)) !== null) {
              const expr = mm[1].replace(/![rsa]\s*$/, '').trim();
              if (!expr) continue;
              if (isSqlSafeExpr(expr, scopeId, info)) continue;
              if (info.exprTainted(expr, scopeId, 'python')) { unsafe = true; break; }
            }
          }
          if (unsafe) break;
        }
        if (!unsafe) {
          const skel = replaceLiteralsWithMarker(text, 'python');
          if (/(?:§\s*\+\s*[A-Za-z_]|[A-Za-z0-9_)]\s*\+\s*§|§\s*\.\s*format\s*\(|§\s*%\s*[A-Za-z_(])/.test(skel) && info.exprTainted(text, scopeId, 'python')) unsafe = true;
        }
        if (unsafe) addInfo('owasp.a03.xss', st.start + 1, {
          confidence: 'HAUTE',
          desc: `${ruleMap.get('owasp.a03.xss').desc} Gabarit HTML Flask construit avec une entrée utilisateur non échappée.`
        });
      }
    } else {
      for (const call of findCalls(text, /\b(?:res|response|reply)\s*\.\s*(?:send|write|end)\s*\(/gi)) {
        const hasTag = extractLiterals(call.args, 'js').some(l => /<[A-Za-z][^>]*>/.test(l.content));
        if (!hasTag) continue;
        if (info.exprTainted(call.args, scopeId, 'js')) addInfo('owasp.a03.xss', lineOfCall(call.index), {
          confidence: 'HAUTE',
          desc: `${ruleMap.get('owasp.a03.xss').desc} Flux détecté depuis une entrée utilisateur.`
        });
      }
    }

    // ── Puits SSRF ──
    for (const call of findCalls(text, ssrfRe)) {
      if (info.exprTainted(call.args, scopeId, lang)) addInfo('owasp.a10.ssrf', lineOfCall(call.index), {
        confidence: 'MOYENNE',
        desc: `${ruleMap.get('owasp.a10.ssrf').desc} Flux détecté depuis une entrée utilisateur.`
      });
    }

    // ── Puits traversée de chemin ──
    for (const call of findCalls(text, pathRe)) {
      if (info.exprTainted(call.args, scopeId, lang)) addInfo('owasp.a01.path', lineOfCall(call.index), {
        confidence: 'MOYENNE',
        desc: `${ruleMap.get('owasp.a01.path').desc} Flux détecté depuis une entrée utilisateur.`
      });
    }

    // ── Puits redirection ouverte ──
    for (const call of findCalls(text, redirectRe)) {
      const first = splitTopLevel(call.args)[0] || '';
      const blanked = blankSanitizers(first);
      const direct = sourceIn(blanked, lang);
      if (direct || info.exprTainted(first, scopeId, lang)) addInfo('owasp.a01.redirect', lineOfCall(call.index), {
        confidence: direct ? 'HAUTE' : 'MOYENNE'
      });
    }

    // ── Propagation de la teinte par affectation ──
    const trimText = text.replace(/^\s*(?:await\s+)?/, '');
    if (lang === 'python') {
      if (/^(?:if|elif|else|while|for|with|def|class|return|import|from|try|except|finally|raise|assert|print|global|nonlocal|pass|break|continue|yield|del|match|case)\b/.test(trimText)) continue;
      const aug = trimText.match(/^([A-Za-z_]\w*)\s*\+=\s*([\s\S]+)$/);
      if (aug) {
        if (propSanitized(scopeId, aug[1], aug[2])) continue;
        setKind(scopeId, aug[1], kindOfExpr(aug[2], scopeId) || lookupKind(aug[1], scopeId));
        continue;
      }
      const tuple = trimText.match(/^\(?\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)+)\s*\)?\s*=(?!=)\s*([\s\S]+)$/);
      if (tuple) {
        const kind = kindOfExpr(tuple[2], scopeId);
        tuple[1].split(',').map(s => s.trim()).filter(Boolean).forEach(n => setKind(scopeId, n, kind));
        continue;
      }
      const simple = trimText.match(/^([A-Za-z_]\w*)\s*(?::\s*[^=\n]+)?\s*=(?!=)\s*([\s\S]+)$/);
      if (simple) {
        if (propSanitized(scopeId, simple[1], simple[2])) continue;
        setKind(scopeId, simple[1], kindOfExpr(simple[2], scopeId));
      }
    } else {
      const destr = trimText.match(/^(?:const|let|var)\s*\{([\s\S]*?)\}\s*=\s*([\s\S]+)$/);
      if (destr) {
        const kind = kindOfExpr(destr[2], scopeId);
        destr[1].split(',').forEach(part => {
          const p = part.trim().replace(/^\.\.\./, '');
          if (!p) return;
          const alias = p.includes(':') ? p.split(':')[1].trim() : p;
          const name = (alias.match(/^[A-Za-z_$][\w$]*/) || [])[0];
          if (name) setKind(scopeId, name, kind);
        });
        continue;
      }
      const arrDestr = trimText.match(/^(?:const|let|var)\s*\[([\s\S]*?)\]\s*=\s*([\s\S]+)$/);
      if (arrDestr) {
        const kind = kindOfExpr(arrDestr[2], scopeId);
        arrDestr[1].split(',').forEach(part => {
          const name = (part.trim().replace(/^\.\.\./, '').match(/^[A-Za-z_$][\w$]*/) || [])[0];
          if (name) setKind(scopeId, name, kind);
        });
        continue;
      }
      const decl = trimText.match(/^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=(?![=>])\s*([\s\S]+)$/);
      if (decl) {
        if (propSanitized(scopeId, decl[1], decl[2])) continue;
        setKind(scopeId, decl[1], kindOfExpr(decl[2], scopeId));
        continue;
      }
      const aug = trimText.match(/^([A-Za-z_$][\w$]*)\s*\+=\s*([\s\S]+)$/);
      if (aug) {
        if (propSanitized(scopeId, aug[1], aug[2])) continue;
        setKind(scopeId, aug[1], kindOfExpr(aug[2], scopeId) || lookupKind(aug[1], scopeId));
        continue;
      }
      const assign = trimText.match(/^([A-Za-z_$][\w$]*)\s*=(?![=>])\s*([\s\S]+)$/);
      if (assign) {
        if (propSanitized(scopeId, assign[1], assign[2])) continue;
        setKind(scopeId, assign[1], kindOfExpr(assign[2], scopeId));
      }
    }
  }

  ctx.taintInfo = info;
  return info;
}

const SENSITIVE_FILE_RE = /(?:^|\/)(?:\.env(?:\..*)?|id_rsa|id_ed25519|credentials(?:\.json)?|[^/]+\.(?:pem|key|p12|pfx))$/i;

function scanSensitiveFile(filename) {
  if (!filename || !SENSITIVE_FILE_RE.test(String(filename))) return [];
  const rule = {
    id: 'owasp.a05.sensitivefile', category: 'A05:2021 Security Misconfiguration', cwe: 'CWE-538',
    severity: 'CRITIQUE', confidence: 'HAUTE', title: 'Fichier sensible exposé',
    desc: 'Le nom du fichier correspond à un fichier de secrets ou de clés privées.',
    fix: 'Supprimer ce fichier du dépôt, le stocker dans un gestionnaire de secrets et l\'ajouter au .gitignore.'
  };
  return [makeFinding(rule, 1, `Fichier sensible : ${filename}`)];
}

const DEEP_PATTERNS = [
  { id: 'owasp.a03.sqli', re: /`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[\s\S]*?\$\{[^}]+\}[\s\S]*?`/i },
  { id: 'owasp.a03.sqli', re: /f"""[^"]*?\b(?:SELECT|INSERT|UPDATE|DELETE)\b[\s\S]*?\{[^}]+\}[\s\S]*?"""/i },
  { id: 'owasp.a03.xss', re: /res\.(?:send|write)\s*\(\s*`[\s\S]*?<[a-zA-Z][\s\S]*?\$\{[^}]+\}[\s\S]*?`/i },
  { id: 'owasp.a03.rce', re: /subprocess\.(?:run|call|Popen)\s*\([\s\S]{0,300}?shell\s*=\s*True/i }
];

function lineNumberAt(code, index) {
  return code.slice(0, index).split('\n').length;
}

function deepScan(ctx, existing) {
  const code = ctx.clean;
  const extra = [];
  const info = getTaintInfo(ctx);
  const add = (rule, line, snippet, endLine, overrides = {}) => {
    const overlap = existing.some(f => f.ruleId === rule.id && f.line >= line && f.line <= endLine);
    const dup = extra.some(f => f.ruleId === rule.id && f.line === line);
    if (overlap || dup) return;
    extra.push(makeFinding(rule, line, snippet.slice(0, 200), overrides));
  };

  DEEP_PATTERNS.forEach(({ id, re }) => {
    const rule = getRuleById(id);
    if (!rule) return;
    const flags = re.flags.includes('g') ? re.flags : re.flags + 'g';
    const globalRe = new RegExp(re.source, flags);
    let m, guard = 0;
    while ((m = globalRe.exec(code)) !== null && guard++ < 200) {
      const startLine = lineNumberAt(code, m.index);
      const endLine = startLine + m[0].split('\n').length - 1;
      const lineIdx = Math.max(0, Math.min(ctx.lines.length - 1, startLine - 1));
      const scopeId = (ctx.scopes.scopeAtLine && ctx.scopes.scopeAtLine[lineIdx]) || 'top';
      const skip = () => { if (m[0].length === 0) globalRe.lastIndex++; };
      if (id === 'owasp.a03.sqli') {
        if (m[0].includes('${')) {
          const exprs = [...m[0].matchAll(/\$\{([^}]+)\}/g)].map(x => x[1].trim()).filter(Boolean);
          if (exprs.length && exprs.every(e => isSqlSafeExpr(e, scopeId, info))) { skip(); continue; }
        } else {
          const exprs = [...m[0].matchAll(/\{([^}]+)\}/g)].map(x => x[1].replace(/![rsa]\s*$/, '').trim()).filter(Boolean);
          if (exprs.length && exprs.every(e => isSqlSafeExpr(e, scopeId, info))) { skip(); continue; }
        }
      }
      if (id === 'owasp.a03.xss') {
        const exprs = [...m[0].matchAll(/\$\{([^}]+)\}/g)].map(x => x[1]);
        // Seules les interpolations réellement issues d'une entrée non échappée sont signalées.
        if (!exprs.some(e => info.exprTainted(e, scopeId, 'js'))) { skip(); continue; }
      }
      const rawSnippet = String(ctx.rawLines[startLine - 1] ?? '').trim() || (m[0].split('\n').find(l => l.trim()) || m[0]);
      add(rule, startLine, rawSnippet, endLine, { confidence: 'MOYENNE' });
      if (m[0].length === 0) globalRe.lastIndex++;
    }
  });

  return extra;
}

function lineOfOffset(st, offset) {
  let n = 0;
  const lim = Math.min(offset, st.text.length);
  for (let k = 0; k < lim; k++) if (st.text[k] === '\n') n++;
  return st.start + 1 + n;
}

function scopeOfStatement(ctx, st) {
  const arr = ctx.scopes.scopeAtLine;
  const idx = Math.max(0, Math.min(st.start, arr.length - 1));
  return arr[idx] || 'top';
}

function snippetAtLine(ctx, line) {
  return String(ctx.rawLines[line - 1] ?? '').trim().slice(0, 240);
}

function enclosingFunctionName(ctx, lineIdx) {
  const arr = ctx.scopes.scopeAtLine;
  const idx = Math.max(0, Math.min(lineIdx, arr.length - 1));
  const sid = String(arr[idx] || 'top');
  const sc = ctx.scopes.scopes.get(sid);
  if (!sc) return '';
  const startLine = sc.startLine;
  if (typeof startLine !== 'number') return '';
  const l = ctx.lines[startLine] || '';
  if (sid.startsWith('pydef:')) {
    const m = l.match(/\bdef\s+([A-Za-z_]\w*)/);
    return m ? m[1] : '';
  }
  if (sid.startsWith('jsfn:')) {
    const m = l.match(/\bfunction\s+([A-Za-z_$][\w$]*)/)
      || l.match(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/)
      || l.match(/^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{/)
      || l.match(/[.\s]([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?\([^)]*\)\s*=>/);
    return m ? m[1] : '';
  }
  return '';
}

function pathLooksApi(path) {
  return /^\/api\//i.test(String(path || ''));
}

function hasOwnerOrAuthGuard(text) {
  return AUTH_GUARD_RE.test(text)
    || (/(?:req\.(?:user|session|auth)|request\.user|current_user|\bsession\s*[\[.])/i.test(text)
      && /(?:===|!==|==|!=|\bnot\s+in\b|\b403\b|\b401\b|forbidden|unauthorized|interdit|refus)/i.test(text))
    || /req\.user\.(?:id|_id|userId)\b|current_user\.id\b|session\s*\[\s*['"]user_?id['"]\s*\]|g\.user\b|req\.session\.(?:user|userId|uid)\b/.test(text);
}

function detectIdor(ctx) {
  const out = [];
  const { lines, statements, scopes, lang } = ctx;
  if (lang !== 'python') {
    for (const st of statements) {
      const m = st.text.match(/^\s*([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*(['"`])([^'"`]+)\3\s*,/);
      if (!m) continue;
      const path = m[4];
      if (!pathLooksApi(path)) continue;
      if (!/:[A-Za-z_$][\w$]*/.test(path)) continue;
      if (!/(?:=>|\bfunction\b|\(\s*req\b)/.test(st.text)) continue;
      const sc = scopes.scopes.get('jsfn:' + st.start);
      let body = '';
      if (sc && typeof sc.endLine === 'number') body = lines.slice(st.start + 1, sc.endLine + 1).join('\n');
      else body = lines.slice(st.start + 1, Math.min(lines.length, st.start + 25)).join('\n');
      if (hasOwnerOrAuthGuard(st.text + '\n' + body)) continue;
      out.push({ line: st.start + 1 });
    }
  }
  if (lang === 'python' || lang === 'unknown') {
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(/^([ \t]*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/);
      if (!m) continue;
      let decText = '';
      let top = i;
      for (let j = i - 1; j >= 0 && j >= i - 12; j--) {
        const t = lines[j].trim();
        if (!t) continue;
        if (t.startsWith('@') || /^[)\]},]/.test(t) || /^(?:async\s+)?def\b/.test(t)) {
          decText = lines[j] + '\n' + decText;
          top = j;
          continue;
        }
        break;
      }
      const rm = decText.match(/\.route\s*\(\s*(['"])([^'"]+)\1/);
      if (!rm) continue;
      const path = rm[2];
      if (!pathLooksApi(path)) continue;
      const params = [...path.matchAll(/<(?:[A-Za-z_]\w*(?:\([^)]*\))?:)?([A-Za-z_]\w*)>/g)].map(x => x[1]);
      if (!params.length) continue;
      const baseIndent = m[1].length;
      let end = i;
      for (let k = i + 1; k < lines.length; k++) {
        if (!lines[k].trim()) { end = k; continue; }
        const ind = (lines[k].match(/^[ \t]*/) || [''])[0].length;
        if (ind <= baseIndent) break;
        end = k;
      }
      const body = lines.slice(i, end + 1).join('\n');
      const decorated = /@(?:login_required|jwt_required|token_required|auth_required|requires_auth|roles_required|admin_required)\b/i.test(decText);
      if (decorated || hasOwnerOrAuthGuard(decText + '\n' + body)) continue;
      out.push({ line: top + 1 });
    }
  }
  return out;
}

function evaluateRuleFindings(ctx, rule) {
  if (!ctx.ruleCache) ctx.ruleCache = new Map();
  if (ctx.ruleCache.has(rule.id)) return ctx.ruleCache.get(rule.id);
  const findings = [];
  const seen = new Set();
  const info = getTaintInfo(ctx);
  const push = (line, overrides, snippet) => {
    const ln = Math.max(1, Math.min(ctx.lines.length, Number(line) || 1));
    if (seen.has(ln)) return;
    seen.add(ln);
    findings.push(makeFinding(rule, ln, snippet !== undefined ? snippet : snippetAtLine(ctx, ln), overrides));
  };
  const addRaw = (list) => {
    if (!list) return;
    for (const f of list) {
      if (seen.has(f.line)) continue;
      seen.add(f.line);
      findings.push(f);
    }
  };
  const regexLines = (filter) => {
    const flags = rule.regex.flags.includes('g') ? rule.regex.flags : rule.regex.flags + 'g';
    const g = new RegExp(rule.regex.source, flags);
    ctx.lines.forEach((lineText, idx) => {
      if (!lineText.trim()) return;
      g.lastIndex = 0;
      let m, ok = false, guard = 0;
      while ((m = g.exec(lineText)) !== null && guard++ < 40) {
        if (!filter || filter(lineText, m, idx)) { ok = true; break; }
        if (m[0].length === 0) g.lastIndex++;
      }
      if (ok) push(idx + 1);
    });
  };
  const stmtByLine = ctx.stmtByLine || (ctx.stmtByLine = (() => {
    const arr = new Array(ctx.lines.length);
    for (const st of ctx.statements) {
      for (let l = st.start; l <= st.end && l < arr.length; l++) if (!arr[l]) arr[l] = st;
    }
    return arr;
  })());
  const scopeAtLineIdx = (idx) => {
    const st = stmtByLine[idx];
    if (st) return scopeOfStatement(ctx, st);
    const arr = ctx.scopes.scopeAtLine || [];
    return arr[Math.max(0, Math.min(idx, arr.length - 1))] || 'top';
  };

  switch (rule.id) {
    case 'owasp.a03.sqli': {
      regexLines((lineText, m, idx) => {
        if (!extractLiterals(lineText, ctx.lang).some(l => looksLikeSql(l.content))) return false;
        const tail = sliceExpressionAt(lineText, m.index);
        return sqlRegexMatchUnsafe(m[0], ctx.lang, info, scopeAtLineIdx(idx), tail);
      });
      for (const st of ctx.statements) {
        const scopeId = scopeOfStatement(ctx, st);
        const dyn = sqlDynamicStatement(st.text, ctx.lang, ctx.rigor, info, scopeId);
        if (dyn) push(lineOfOffset(st, dyn.index));
      }
      addRaw(info.byRule.get(rule.id));
      break;
    }
    case 'owasp.a03.rce': {
      for (const st of ctx.statements) {
        const scopeId = scopeOfStatement(ctx, st);
        let calls;
        if (ctx.lang === 'python') {
          calls = findCalls(st.text, /((?:os\s*\.\s*(?:system|popen))|(?:subprocess\s*\.\s*(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)))\s*\(/gi);
        } else {
          calls = findCalls(st.text, /(?:^|[^.\w$])((?:execSync|execFileSync|execFile|exec|spawnSync|spawn|fork))\s*\(|(?:child_process|cp|require\s*\([^)]*\))\s*\.\s*(execSync|execFileSync|execFile|exec|spawnSync|spawn)\s*\(/gi);
        }
        for (const call of calls) {
          if (ctx.lang !== 'python' && /\.\s*(?:regex|re|pattern)\w*\s*\.\s*exec\s*\(/i.test(st.text)) continue;
          const args = call.args;
          const shellTrue = /\bshell\s*=\s*(?:True|true|1)\b/.test(args);
          const dynamic = rceDynamicString(args, ctx.lang);
          const callLine = lineOfOffset(st, call.index);
          if (shellTrue || dynamic) { push(callLine); continue; }
          if (info.exprTainted(args, scopeId, ctx.lang)) {
            push(callLine, {
              confidence: 'MOYENNE',
              desc: `${rule.desc} Entrée utilisateur non validée passée en argument (confiance moyenne).`
            });
          }
        }
      }
      break;
    }
    case 'owasp.a02.secrets': {
      const flags = rule.regex.flags.includes('g') ? rule.regex.flags : rule.regex.flags + 'g';
      const g = new RegExp(rule.regex.source, flags);
      ctx.lines.forEach((lineText, idx) => {
        if (!lineText.trim()) return;
        g.lastIndex = 0;
        let m, guard = 0;
        while ((m = g.exec(lineText)) !== null && guard++ < 30) {
          const vals = [...m[0].matchAll(/["'`]([^"'`]*)["'`]/g)].map(x => x[1]);
          let ok = true;
          if (vals.length) {
            const candidate = vals[vals.length - 1];
            if (candidate.length < 8 || isPlaceholderSecret(candidate)) ok = false;
          }
          if (ok) { push(idx + 1); break; }
          if (m[0].length === 0) g.lastIndex++;
        }
      });
      break;
    }
    case 'owasp.a03.xss': {
      regexLines((lineText, m, idx) => {
        if (/\.innerHTML\s*=/.test(m[0]) || /innerHTML\s*=/.test(lineText)) {
          const rhs = lineText.slice(lineText.search(/\.innerHTML\s*=/)).replace(/^\.innerHTML\s*=/, '').replace(/;\s*$/, '');
          return !!blankSanitizers(rhs).trim();
        }
        const exprs = [...lineText.matchAll(/\$\{([^}]+)\}/g)].map(x => x[1].trim());
        if (exprs.length) {
          // Seules les expressions réellement issues d'une entrée non échappée sont dangereuses.
          const scopeId = scopeAtLineIdx(idx);
          return exprs.some(e => info.exprTainted(e, scopeId, 'js'));
        }
        return true;
      });
      addRaw(info.byRule.get(rule.id));
      break;
    }
    case 'owasp.a01.idor': {
      for (const r of detectIdor(ctx)) {
        push(r.line, { desc: `${rule.desc} Route exposée sans vérification d'authentification ou de propriétaire détectée (confiance moyenne).` });
      }
      break;
    }
    case 'owasp.a01.path': {
      const srcRe = /(?:req\.(?:query|params|body)|request\.(?:args|form|values|json))/;
      regexLines((lineText) => {
        if (!srcRe.test(lineText)) return true;
        return srcRe.test(blankSanitizers(lineText));
      });
      addRaw(info.byRule.get(rule.id));
      break;
    }
    case 'owasp.a10.ssrf': {
      regexLines();
      addRaw(info.byRule.get(rule.id));
      break;
    }
    case 'owasp.a05.cors': {
      regexLines();
      ctx.lines.forEach((lineText, idx) => {
        if (/Access-Control-Allow-Origin['"\]]*\s*(?:,|=|:)\s*['"]\*['"]/i.test(lineText)) push(idx + 1);
      });
      for (const st of ctx.statements) {
        if (!/cors|allow_origins|Access-Control/i.test(st.text)) continue;
        const m = st.text.match(/["']?origins?["']?\s*[:=]\s*\[\s*["']\*["']\s*\]|["']?origins?["']?\s*[:=]\s*["']\*["']/i);
        if (m) push(lineOfOffset(st, m.index));
      }
      break;
    }
    case 'owasp.a07.cookie': {
      regexLines();
      for (const st of ctx.statements) {
        if (ctx.lang === 'python') {
          for (const call of findCalls(st.text, /\bset_cookie\s*\(/gi)) {
            const safe = /\bhttponly\s*=\s*true\b/i.test(call.args);
            if (!safe) push(lineOfOffset(st, call.index));
          }
        } else {
          for (const call of findCalls(st.text, /\b(?:res|response|reply)\s*\.\s*cookie\s*\(/gi)) {
            const args = splitTopLevel(call.args);
            const opts = args.length >= 3 ? args.slice(2).join(',') : '';
            const safe = /(?:^|[{,\s])["']?httpOnly["']?\s*:\s*true\b/i.test(opts);
            if (!safe) push(lineOfOffset(st, call.index));
          }
        }
      }
      break;
    }
    case 'owasp.a09.logging': {
      regexLines();
      for (const m of ctx.clean.matchAll(/\bcatch\s*(?:\([^)]*\))?\s*\{/g)) {
        const open = m.index + m[0].length - 1;
        const close = findMatchingParen(ctx.clean, open);
        const body = ctx.clean.slice(open + 1, close === -1 ? ctx.clean.length : close);
        const logged = /\b(?:console|logger|log|winston|pino|bunyan)\s*\.\s*\w+\s*\(|\bnext\s*\(\s*(?:err|error|e|exception)\b|\bthrow\b|\breject\s*\(|process\.emitWarning\s*\(/.test(body);
        if (!logged && body.trim()) push(lineNumberAt(ctx.clean, m.index));
      }
      for (let i = 0; i < ctx.lines.length; i++) {
        const m = ctx.lines[i].match(/^([ \t]*)except\b([^\n]*):(.*)$/);
        if (!m) continue;
        const indent = m[1].length;
        let body = m[3] || '';
        if (!body.trim()) {
          for (let k = i + 1; k < ctx.lines.length; k++) {
            if (!ctx.lines[k].trim()) continue;
            const ind = (ctx.lines[k].match(/^[ \t]*/) || [''])[0].length;
            if (ind <= indent) break;
            body += ctx.lines[k] + '\n';
          }
        }
        const logged = /\b(?:logging|logger|log)\s*\.\s*\w+\s*\(|\bprint\s*\(|\btraceback\b|\bwarnings\.warn\b|\b(?:sys\.stderr|stderr)\b|\braise\b/.test(body);
        if (!logged && body.trim()) push(i + 1);
      }
      break;
    }
    case 'owasp.a08.yaml': {
      for (const st of ctx.statements) {
        for (const call of findCalls(st.text, /\byaml\.(?:load|load_all)\s*\(/gi)) {
          if (/Loader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader|BaseLoader)\b|\b(?:SafeLoader|CSafeLoader)\b/.test(call.args)) continue;
          push(lineOfOffset(st, call.index));
        }
      }
      break;
    }
    case 'owasp.a01.redirect': {
      regexLines();
      addRaw(info.byRule.get(rule.id));
      break;
    }
    case 'owasp.a02.random': {
      const contextRe = /(?:token|jeton|otp|totp|mot_?de_?passe|password|passwd|secret|session|cookie|api[_-]?key|apikey|auth|csrf|nonce|salt|reset|activation|verification|invite|uuid|guid|identifiant)/i;
      const structRe = /\.toString\s*\(\s*36\s*\)|Math\.floor\s*\([^)]*Math\.random\(\)\s*\*\s*\d{5,}|random\.(?:randint|randrange)\s*\(\s*\d{4,}\s*,\s*\d{5,}|random\.choice\s*\(\s*["'][0-9a-f]{10,}["']|random\.(?:choices|sample|choice)\s*\([^)]*\)[^\n]*join\s*\(/i;
      const callRe = /\b(?:Math\.random|random\.(?:random|randint|randrange|getrandbits|choice|choices|sample|uniform|shuffle))\s*\(/;
      for (const st of ctx.statements) {
        const m = st.text.match(callRe);
        if (!m) continue;
        const lineIdx = st.start + (st.text.slice(0, m.index).match(/\n/g) || []).length;
        const fnName = enclosingFunctionName(ctx, lineIdx) || enclosingFunctionName(ctx, st.start);
        if (!contextRe.test(fnName + ' ' + st.text) && !structRe.test(st.text)) continue;
        push(lineOfOffset(st, m.index));
      }
      break;
    }
    case 'owasp.a03.ssti': {
      for (const st of ctx.statements) {
        for (const call of findCalls(st.text, /\brender_template_string\s*\(/gi)) {
          const first = splitTopLevel(call.args)[0] || '';
          if (!first.trim()) continue;
          const lits = extractLiterals(first, 'python');
          const fLit = lits.find(l => /f/i.test(l.prefix || ''));
          let dynamic = false;
          if (fLit) {
            dynamic = /\{[^{}]+\}/.test(fLit.content);
          } else {
            const skel = replaceLiteralsWithMarker(first, 'python').replace(/^[\s()]+|[\s()]+$/g, '');
            dynamic = /[A-Za-z_]/.test(skel) || /§\s*[+%]/.test(skel);
          }
          if (dynamic) push(lineOfOffset(st, call.index));
        }
      }
      break;
    }
    default: {
      regexLines();
      break;
    }
  }

  let result = findings;
  if (ctx.rigor === 'rapide') result = findings.filter(f => f.confidence === 'HAUTE');
  ctx.ruleCache.set(rule.id, result);
  return result;
}

function scanCategory(ctx, rules, category) {
  const categoryRules = rules.filter(r => r.category === category);
  const out = [];
  for (const rule of categoryRules) out.push(...evaluateRuleFindings(ctx, rule));
  return out;
}

function scanCode(code, filename, onProgress, options = {}) {
  const source = String(code ?? '');
  const lines = source.split('\n');
  const rigor = options.rigor || 'standard';
  const ctx = buildContext(source, filename, rigor);
  const rules = rulesForRigor(rigor);
  const categories = Array.from(new Set(rules.map(r => r.category)));
  const totalSteps = categories.length + (rigor === 'approfondi' ? 1 : 0);
  const findings = scanSensitiveFile(filename);
  const seen = new Set(findings.map(f => `${f.ruleId}:${f.line}`));
  const add = list => {
    const added = [];
    list.forEach(f => {
      const key = `${f.ruleId}:${f.line}`;
      if (seen.has(key)) return;
      seen.add(key); findings.push(f); added.push(f);
    });
    return added;
  };

  categories.forEach((category, stepIdx) => {
    const stepFindings = add(scanCategory(ctx, rules, category));
    if (typeof onProgress === 'function') {
      onProgress({ stepIndex: stepIdx + 1, totalSteps, stepName: category, newFindings: stepFindings, findingsCount: findings.length, filename: filename || '' });
    }
  });

  if (rigor === 'approfondi') {
    const deepFindings = add(deepScan(ctx, findings));
    if (typeof onProgress === 'function') {
      onProgress({ stepIndex: totalSteps, totalSteps, stepName: 'Seconde passe : flux et motifs multi-lignes', newFindings: deepFindings, findingsCount: findings.length, filename: filename || '' });
    }
  }
  return findings;
}

function scanRule(ctx, rule) {
  return evaluateRuleFindings(ctx, rule);
}

async function scanCodeAsync(code, filename, onProgress, options = {}) {
  const source = String(code ?? '');
  const lines = source.split('\n');
  const rigor = options.rigor || 'standard';
  const shouldStop = typeof options.shouldStop === 'function' ? options.shouldStop : () => false;
  const stepDelayMs = Math.max(0, Number(options.stepDelayMs) || 0);
  const ctx = buildContext(source, filename, rigor);
  const rules = rulesForRigor(rigor);
  const totalSteps = rules.length + (rigor === 'approfondi' ? 1 : 0);
  const findings = scanSensitiveFile(filename);
  const seen = new Set(findings.map(f => `${f.ruleId}:${f.line}`));
  const add = list => {
    const added = [];
    list.forEach(f => {
      const key = `${f.ruleId}:${f.line}`;
      if (seen.has(key)) return;
      seen.add(key); findings.push(f); added.push(f);
    });
    return added;
  };
  const initialFindings = findings.slice();
  const pause = (delay = 0) => new Promise(r => setTimeout(r, delay));

  for (let stepIdx = 0; stepIdx < rules.length; stepIdx++) {
    if (shouldStop()) return { findings, cancelled: true };
    await pause(stepDelayMs);
    if (shouldStop()) return { findings, cancelled: true };
    const rule = rules[stepIdx];
    const stepFindings = add(scanRule(ctx, rule));
    if (typeof onProgress === 'function') {
      onProgress({
        stepIndex: stepIdx + 1,
        totalSteps,
        stepName: `${rule.cwe} · ${rule.title}`,
        ruleId: rule.id,
        category: rule.category,
        newFindings: stepIdx === 0 ? [...initialFindings, ...stepFindings] : stepFindings,
        findingsCount: findings.length,
        filename: filename || ''
      });
    }
  }

  if (rigor === 'approfondi') {
    if (shouldStop()) return { findings, cancelled: true };
    await pause(stepDelayMs);
    if (shouldStop()) return { findings, cancelled: true };
    const deepFindings = add(deepScan(ctx, findings));
    if (typeof onProgress === 'function') {
      onProgress({
        stepIndex: totalSteps,
        totalSteps,
        stepName: 'Seconde passe : flux et motifs multi-lignes',
        newFindings: deepFindings,
        findingsCount: findings.length,
        filename: filename || ''
      });
    }
  }
  return { findings, cancelled: false };
}

// ── Export ESM pour Node.js / navigateur & attachement au navigateur ─────────
if (typeof window !== 'undefined') {
  window.OWASP_RULES = OWASP_RULES;
  window.scanCode = scanCode;
  window.scanCodeAsync = scanCodeAsync;
}

export { OWASP_RULES, scanCode, scanCodeAsync };
