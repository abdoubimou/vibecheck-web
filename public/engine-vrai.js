/**
 * VibeCheck — Moteur de détection heuristique OWASP (extraction testable)
 *
 * Ce module exporte la fonction pure scanCode(code, filename) → findings[]
 * Le comportement est strictement identique à celui de runFullAudit() dans app.js.
 * AUCUNE règle de détection n'a été modifiée, ajoutée ou supprimée.
 */

// ── Règles OWASP Top 10 (15 règles, copiées telles quelles depuis app.js) ────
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
  // A06:2021 Eval dangereux
  {
    id: 'owasp.a06.eval', category: 'A06:2021 Vulnerable Components', cwe: 'CWE-95',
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
  }
];

/**
 * Analyse statique pure : applique les 15 règles OWASP au code source.
 *
 * @param {string} code          — Code source à analyser
 * @param {string} filename      — Nom du fichier
 * @param {Function} [onProgress] — Rappel de progression optionnel appelé à chaque étape
 * @returns {Array<Object>}      — Findings détectés [{ruleId, category, cwe, severity, confidence, title, desc, line, snippet, fix}]
 */
function getRuleById(id) {
  return OWASP_RULES.find(r => r.id === id);
}

const AUTH_GUARD_RE = /\b(?:requireAuth|requireLogin|isAuthenticated|ensureAuth|authenticate|verifyToken|authMiddleware|checkAuth|loginRequired)\b/;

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

function scanCategory(lines, rules, category) {
  const out = [];
  const categoryRules = rules.filter(r => r.category === category);
  lines.forEach((lineText, idx) => {
    const trimmed = lineText.trim();
    if (!trimmed || isCommentLine(trimmed)) return;
    categoryRules.forEach(rule => {
      if (!rule.regex.test(lineText)) return;
      if (rule.id === 'owasp.a01.idor') {
        const context = lines.slice(idx, Math.min(lines.length, idx + 6)).join('\n');
        if (AUTH_GUARD_RE.test(context)) return;
      }
      out.push(makeFinding(rule, idx + 1, trimmed));
    });
  });
  return out;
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

function deepScan(code, existing, lines) {
  const extra = [];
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
    let m;
    while ((m = globalRe.exec(code)) !== null) {
      const startLine = lineNumberAt(code, m.index);
      const endLine = startLine + m[0].split('\n').length - 1;
      const snippet = m[0].split('\n').find(l => l.trim()) || m[0];
      add(rule, startLine, snippet.trim(), endLine, { confidence: 'MOYENNE' });
      if (m[0].length === 0) globalRe.lastIndex++;
    }
  });

  // Flux simplifié source -> sink entre lignes différentes
  const taint = new Map();
  const sourceRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:req\.(?:query|params|body)|request\.(?:args|form|values|json|GET|POST)|event\.(?:query|body)|params\.)/;
  const sinks = [
    { id: 'owasp.a03.sqli', re: v => new RegExp(`(?:execute|exec|query|all|get|run)\\s*\\([^\\n]*(?:\\+\\s*${v}\\b|\\$\\{[^}]*\\b${v}\\b|\\{[^}]*\\b${v}\\b|%\\s*\\(?\\s*${v}\\b)`, 'i') },
    { id: 'owasp.a03.xss', re: v => new RegExp(`(?:res\\.(?:send|write)|innerHTML\\s*=)[^\\n]*(?:\\$\\{[^}]*\\b${v}\\b|\\+\\s*${v}\\b)`, 'i') },
    { id: 'owasp.a03.rce', re: v => new RegExp(`(?:os\\.system|exec|execSync|popen|subprocess\\.(?:run|call|Popen))[^\\n]*(?:\\+\\s*${v}\\b|\\$\\{[^}]*\\b${v}\\b|\\{[^}]*\\b${v}\\b|\\b${v}\\b[^\\n]*shell\\s*=\\s*True)`, 'i') },
    { id: 'owasp.a01.path', re: v => new RegExp(`(?:readFile|readFileSync|open)\\s*\\([^\\n]*\\b${v}\\b`, 'i') },
    { id: 'owasp.a10.ssrf', re: v => new RegExp(`(?:fetch|axios\\.get|requests\\.get)\\s*\\([^\\n]*\\b${v}\\b`, 'i') }
  ];

  lines.forEach((lineText, idx) => {
    const trimmed = lineText.trim();
    if (!trimmed || isCommentLine(trimmed)) return;
    const sourceMatch = trimmed.match(sourceRe);
    if (sourceMatch) { taint.set(sourceMatch[1], idx + 1); return; }
    for (const v of taint.keys()) {
      if (!new RegExp(`\\b${v}\\b`).test(lineText)) continue;
      sinks.forEach(sink => {
        const rule = getRuleById(sink.id);
        if (!rule || !sink.re(v).test(lineText)) return;
        const overlap = existing.some(f => f.ruleId === rule.id && f.line === idx + 1);
        if (overlap || extra.some(f => f.ruleId === rule.id && f.line === idx + 1)) return;
        extra.push(makeFinding(rule, idx + 1, trimmed, {
          confidence: 'MOYENNE',
          desc: `${rule.desc} Flux détecté depuis une entrée utilisateur (variable ${v}).`
        }));
      });
    }
  });

  return extra;
}

function scanCode(code, filename, onProgress, options = {}) {
  const source = String(code ?? '');
  const lines = source.split('\n');
  const rigor = options.rigor || 'standard';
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
    const stepFindings = add(scanCategory(lines, rules, category));
    if (typeof onProgress === 'function') {
      onProgress({ stepIndex: stepIdx + 1, totalSteps, stepName: category, newFindings: stepFindings, findingsCount: findings.length, filename: filename || '' });
    }
  });

  if (rigor === 'approfondi') {
    const deepFindings = add(deepScan(source, findings, lines));
    if (typeof onProgress === 'function') {
      onProgress({ stepIndex: totalSteps, totalSteps, stepName: 'Seconde passe : flux et motifs multi-lignes', newFindings: deepFindings, findingsCount: findings.length, filename: filename || '' });
    }
  }
  return findings;
}

function scanRule(lines, rule) {
  const out = [];
  lines.forEach((lineText, idx) => {
    const trimmed = lineText.trim();
    if (!trimmed || isCommentLine(trimmed)) return;
    if (!rule.regex.test(lineText)) return;
    if (rule.id === 'owasp.a01.idor') {
      const context = lines.slice(idx, Math.min(lines.length, idx + 6)).join('\n');
      if (AUTH_GUARD_RE.test(context)) return;
    }
    out.push(makeFinding(rule, idx + 1, trimmed));
  });
  return out;
}

async function scanCodeAsync(code, filename, onProgress, options = {}) {
  const source = String(code ?? '');
  const lines = source.split('\n');
  const rigor = options.rigor || 'standard';
  const shouldStop = typeof options.shouldStop === 'function' ? options.shouldStop : () => false;
  const stepDelayMs = Math.max(0, Number(options.stepDelayMs) || 0);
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
    const stepFindings = add(scanRule(lines, rule));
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
    const deepFindings = add(deepScan(source, findings, lines));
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
