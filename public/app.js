/**
 * VibeCheck — SAST Engine Frontend (v2.1 Enterprise)
 * 
 * Sécurisation complète :
 * 1. Authentification OAuth GitHub standard (redirection vers /auth/github)
 * 2. Session serveur stricte avec cookies HttpOnly & headers Cache-Control: no-store
 * 3. Déconnexion stricte avec purge de session serveur et vidage mémoire client
 * 4. Vérification d'authentification à chaque chargement / navigation (anti-bfcache)
 * 5. Validation explicite de correction via grand bouton de confirmation en bas de page
 * 6. Moteur de détection heuristique renforcé (20 règles OWASP Top 10)
 */

const BACKEND = ''; // Même origine servi par server.js
const DEBUG_AUTH = typeof window !== 'undefined' && window.DEBUG_AUTH === true;
const QUALITY = (typeof window !== 'undefined' && window.VibeCheckQuality) || {};
const QUALITY_STATUS_KEY = 'vibecheck_finding_statuses';

const STATE = {
  user: null,
  currentFile: { name: '', code: '', language: '' },
  projectFiles: [],
  findings: [],
  findingStatuses: {},
  previousCurrentFindings: [],
  resolvedFindings: [],
  qualityThreshold: null,
  perfResult: { perfScore: 100, issues: [] },
  activeTab: 'report',
  lastSecScore: null,
  hasPreviousScan: false,
  selectedMission: 'analyser',
  selectedRigor: 'standard',
  isScanning: false,
  lastScanStats: null,
  undoFix: null,
  keepFixPanel: false,
  fixesApplied: 0,
  fixesRemaining: 0
};

function resetScoreDisplay() {
  STATE.lastSecScore = null;
  const scoreOwasp = document.getElementById('scoreOwasp');
  if (scoreOwasp) {
    scoreOwasp.textContent = '—';
    scoreOwasp.className = 'text-xs font-semibold text-slate-300';
  }
  const scorePerf = document.getElementById('scorePerf');
  if (scorePerf) {
    scorePerf.textContent = '—';
    scorePerf.className = 'text-xs font-semibold text-slate-300';
  }
  const secVal = document.getElementById('securityScoreValue');
  if (secVal) secVal.textContent = '—';
  const scoreRing = document.getElementById('securityScoreRing');
  if (scoreRing) {
    scoreRing.setAttribute('stroke-dashoffset', '213.6');
    scoreRing.className.baseVal = 'score-ring-fill';
  }
  const risk = document.getElementById('badgeGlobalRisk');
  if (risk) {
    risk.textContent = 'Non analysé';
    risk.className = 'text-[11px] font-mono font-medium px-1.5 py-0.5 rounded-tool border border-app-border text-slate-400';
  }
  const deltaBox = document.getElementById('scoreDelta');
  if (deltaBox) {
    deltaBox.classList.add('hidden');
    deltaBox.textContent = '';
  }
  updatePrimaryActionHighlight(0);
}

function updatePrimaryActionHighlight(fixCount) {
  const btnImport = document.getElementById('btnImportFileLabel');
  const btnScan = document.getElementById('btnStartMission');
  const btnFix = document.getElementById('btnConfirmFix');
  const hasCode = Boolean((STATE.currentFile?.code || document.getElementById('codeEditorArea')?.value || '').trim());
  const hasFixes = Number(fixCount) > 0;
  [btnImport, btnScan, btnFix].forEach(el => {
    if (!el) return;
    el.classList.remove('is-primary-highlight', 'is-fix-cta', 'is-secondary-dim');
  });
  if (!hasCode) {
    btnImport?.classList.add('is-primary-highlight');
    btnScan?.classList.add('is-secondary-dim');
    btnFix?.classList.add('is-secondary-dim');
  } else if (hasFixes) {
    btnImport?.classList.add('is-secondary-dim');
    btnScan?.classList.add('is-secondary-dim');
    btnFix?.classList.add('is-primary-highlight', 'is-fix-cta');
  } else {
    btnImport?.classList.add('is-secondary-dim');
    btnScan?.classList.add('is-primary-highlight');
    btnFix?.classList.add('is-secondary-dim');
  }
}

let CURRENT_ACTIVE_SCAN_ID = null;
let CURRENT_SSE_SOURCE = null;
let _toastTimer = null;
let _progressHideTimer = null;
let LOCAL_SCAN_TOKEN = null;
let ASSISTANT_UI = null;
const CORRECTION_PLAN_CACHE = new Map();

const SEVERITY_KEYS = ['CRITIQUE', 'ÉLEVÉ', 'MOYEN', 'FAIBLE'];
const LIVE_SEVERITY_IDS = {
  'CRITIQUE': 'liveCritique',
  'ÉLEVÉ': 'liveEleve',
  'MOYEN': 'liveMoyen',
  'FAIBLE': 'liveFaible'
};
let LIVE_SEVERITY_COUNTS = { 'CRITIQUE': 0, 'ÉLEVÉ': 0, 'MOYEN': 0, 'FAIBLE': 0 };
const FILTER_STATE = { severity: null, search: '', sort: 'severity', hideFalsePositives: false, category: null, file: null, statusTab: 'open' };
const SEVERITY_COLORS = { 'CRITIQUE': '#f85149', 'ÉLEVÉ': '#f0883e', 'MOYEN': '#d29922', 'FAIBLE': '#58a6ff' };
const SVG_NS = 'http://www.w3.org/2000/svg';
const SEVERITY_ORDER = ['CRITIQUE', 'ÉLEVÉ', 'MOYEN', 'FAIBLE'];
const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 30; // r=30 dans le SVG des jauges

// ── Exemples vulnérables de référence ─────────────────────────────────────────
const SAMPLE_EXPRESS_JS = `const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const crypto = require('crypto');
const app = express();

// Configuration globale
const debug = true; // [MOYEN] Mode debug activé
app.use(cors({ origin: '*' })); // [FAIBLE] CORS permissif
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

const db = new sqlite3.Database(':memory:');
db.serialize(() => {
    db.run("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT, secret_data TEXT)");
    db.run("INSERT INTO users VALUES (1, 'alice', 'user', 'Données confidentielles Alice')");
    db.run("INSERT INTO users VALUES (2, 'admin', 'admin', 'Clé d API Secrète Admin')");
});

// [CRITIQUE] SQL Injection — Concaténation directe dans requête
app.get('/search-user', (req, res) => {
    const username = req.query.username;
    const query = \`SELECT id, username, role FROM users WHERE username = '\${username}'\`;
    db.all(query, [], (err, rows) => {
        if (err) return res.status(500).send("Erreur : " + err.message);
        res.json(rows);
    });
});

// [ÉLEVÉ] Reflected XSS — Données utilisateur renvoyées non échappées
app.get('/welcome', (req, res) => {
    const name = req.query.name || 'Visiteur';
    res.send(\`<h1>Bienvenue, \${name} !</h1><p>Merci de visiter notre plateforme.</p>\`);
});

// [ÉLEVÉ] IDOR / Broken Access Control — Accès objet direct sans vérification de session
app.get('/api/user-data/:id', (req, res) => {
    const userId = req.params.id;
    db.get("SELECT secret_data FROM users WHERE id = ?", [userId], (err, row) => {
        if (err || !row) return res.status(404).json({ error: "Non trouvé" });
        res.json({ secret_data: row.secret_data });
    });
});

// [MOYEN] Cookie de session sans protection HttpOnly
app.post('/api/login', (req, res) => {
    const token = crypto.createHash('md5').update("user_session").digest('hex'); // MD5 obsolète
    res.cookie('auth_token', token);
    res.json({ success: true });
});

// [FAIBLE] Absence de journalisation des erreurs (catch silencieux)
app.get('/api/process', (req, res) => {
    try {
        const result = JSON.parse(req.query.data || '{}');
        res.json(result);
    } catch (err) {
        return res.status(400).send("Format JSON invalide");
    }
});

app.listen(3000, () => console.log('Serveur démarré sur http://localhost:3000'));
`;

const SAMPLE_FLASK_PY = `from flask import Flask, request, jsonify
import sqlite3, os, subprocess, hashlib

app = Flask(__name__)

# [MOYEN] Mode Debug activé en production
DEBUG = True

# [CRITIQUE] Secret codé en dur dans le code source
API_KEY = "AIzaSySecretApiKey123456789Hardcoded"

# [CRITIQUE] SQL Injection — f-string sans paramétrage
@app.route('/search')
def search():
    user_id = request.args.get('id')
    conn = sqlite3.connect('test.db')
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    return jsonify(cursor.fetchall())

# [CRITIQUE] OS Command Injection (RCE) — Concaténation dans os.system
@app.route('/ping')
def ping():
    host = request.args.get('host')
    os.system("ping -c 1 " + host)
    return "Ping OK"

# [ÉLEVÉ] IDOR / Broken Access Control — Accès direct via identifiant dans l'URL
@app.route('/api/user/<id>')
def get_user_profile(id):
    conn = sqlite3.connect('test.db')
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM profiles WHERE id = ?", (id,))
    return jsonify(cursor.fetchone())

# [FAIBLE] Absence de journalisation des erreurs
@app.route('/api/compute')
def compute():
    try:
        val = int(request.args.get('val', 0))
        return jsonify({"result": 100 / val})
    except Exception as e:
        return jsonify({"error": "Erreur de calcul"}), 400

if __name__ == '__main__':
    app.run(debug=True)
`;

/**
 * Initialise les fichiers démo vulnérables dans l'explorateur et sélectionne vuln.js par défaut
 */
function loadDefaultDemoFiles() {
  if (STATE.projectFiles.length === 0) {
    STATE.projectFiles = [
      { name: 'vuln.js', path: 'vuln.js', language: 'javascript', code: SAMPLE_EXPRESS_JS },
      { name: 'demo_vulnerable_app.py', path: 'demo_vulnerable_app.py', language: 'python', code: SAMPLE_FLASK_PY }
    ];
  }
  renderFileTree();

  if (!STATE.currentFile.code) {
    const defaultFile = STATE.projectFiles[0];
    STATE.currentFile = { name: defaultFile.name, code: defaultFile.code, language: defaultFile.language };
    const area = document.getElementById('codeEditorArea');
    if (area) area.value = defaultFile.code;
    updateEditorGutter();
    const fileBadge = document.getElementById('missionCurrentFileBadge');
    if (fileBadge) fileBadge.textContent = defaultFile.name;
  }
}

// ── Statuts des alertes, seuil « 0 critique ouverte » et score qualité ──────
let _qualityReanalyzeTimer = null;

function loadFindingStatuses() {
  try {
    const raw = JSON.parse(localStorage.getItem(QUALITY_STATUS_KEY)) || {};
    return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  } catch (_) {
    return {};
  }
}

function saveFindingStatuses(store) {
  try {
    localStorage.setItem(QUALITY_STATUS_KEY, JSON.stringify(store || {}));
  } catch (_) {}
}

function getOpenFindings() {
  return (STATE.findings || []).filter(f => (f.status || QUALITY.FINDING_STATUS?.OPEN || 'open') === (QUALITY.FINDING_STATUS?.OPEN || 'open'));
}

function getFindingsByStatus(status) {
  return (STATE.findings || []).filter(f => (f.status || 'open') === status);
}

function recomputeQualityState() {
  if (!QUALITY.computeSecurityScore || !QUALITY.computeThreshold) {
    return { score: STATE.lastSecScore, threshold: STATE.qualityThreshold };
  }
  STATE.lastSecScore = QUALITY.computeSecurityScore(STATE.findings);
  STATE.qualityThreshold = QUALITY.computeThreshold(STATE.findings);
  return { score: STATE.lastSecScore, threshold: STATE.qualityThreshold };
}

/**
 * Applique les statuts mémorisés aux résultats d'un scan, marque comme
 * corrigées les alertes ouvertes disparues, puis recalcule seuil et score.
 */
/** Compare l'analyse qui vient de finir à la précédente, puis la garde comme référence. */
function comparerAvec(precedente, securite) {
  STATE.derniereAnalyse = {
    fichier: STATE.currentFile.name || 'source.code',
    code: STATE.currentFile.code || '',
    securite,
    performance: STATE.perfResult.perfScore
  };
  const comparaison = window.VibeCheckFichier?.comparerAnalyses(precedente, STATE.derniereAnalyse);
  return comparaison && { ...comparaison, securiteAvant: comparaison.comparable ? precedente.securite : undefined };
}

function applyScanFindings(rawFindings, code, filename, options = {}) {
  const q = QUALITY;
  const source = String(code ?? STATE.currentFile.code ?? '');
  const file = filename || STATE.currentFile.name || 'source.code';
  const raw = (Array.isArray(rawFindings) ? rawFindings : []).map(f => ({ ...f, file: f.file || file }));

  // Les alertes d'un autre fichier ne sont pas des alertes « corrigées » de celui-ci
  const autreFichier = STATE.fichierAnalyse !== undefined && STATE.fichierAnalyse !== file;
  STATE.fichierAnalyse = file;
  if (options.reset || autreFichier) {
    STATE.previousCurrentFindings = [];
    STATE.resolvedFindings = [];
  }

  let store = { ...(STATE.findingStatuses || {}) };
  const currentFps = new Set(raw.map(f => q.findingFingerprint(f, file, source)));

  // Une alerte automatiquement corrigée qui réapparaît (ex. annulation) redevient ouverte.
  currentFps.forEach(fp => {
    if (store[fp]?.status === q.FINDING_STATUS.FIXED && store[fp]?.source === 'auto') delete store[fp];
  });

  // Toute alerte ouverte qui disparaît après ré-analyse passe au statut « corrigée ».
  const previous = Array.isArray(STATE.previousCurrentFindings) ? STATE.previousCurrentFindings : [];
  const disappeared = previous.filter(p => p.status === q.FINDING_STATUS.OPEN && !currentFps.has(p.fingerprint));
  disappeared.forEach(p => {
    store[p.fingerprint] = {
      status: q.FINDING_STATUS.FIXED,
      reason: '',
      source: 'auto',
      updatedAt: new Date().toISOString(),
      file,
      ruleId: p.ruleId || p.cwe || ''
    };
  });

  // Les alertes corrigées disparues restent comptées (seuil, score, onglet Corrigées).
  const ghostMap = new Map();
  if (!options.reset) {
    (STATE.resolvedFindings || []).forEach(g => {
      if (!currentFps.has(g.fingerprint)) ghostMap.set(g.fingerprint, g);
    });
  } else if (Array.isArray(options.resolvedFindings)) {
    options.resolvedFindings.forEach(g => {
      if (!currentFps.has(g.fingerprint)) ghostMap.set(g.fingerprint, g);
    });
  }
  // Les alertes déjà traitées (corrigées ou faux positifs justifiés) qui ne
  // figurent plus dans le scan courant sont conservées par empreinte.
  const persistedMissing = previous.filter(p => p.status !== q.FINDING_STATUS.OPEN && !currentFps.has(p.fingerprint));
  persistedMissing.forEach(p => {
    ghostMap.set(p.fingerprint, {
      ...p,
      status: p.status,
      statusReason: p.statusReason || '',
      statusSource: p.statusSource || (p.status === q.FINDING_STATUS.FIXED ? 'auto' : 'manual')
    });
  });
  disappeared.forEach(p => {
    ghostMap.set(p.fingerprint, {
      ...p,
      status: q.FINDING_STATUS.FIXED,
      statusReason: '',
      statusSource: 'auto',
      open: false,
      fixed: true,
      falsePositive: false,
      isFalsePositive: false
    });
  });

  const decoratedCurrent = raw.map(f => q.decorateFinding(f, file, source, store));
  const resolved = Array.from(ghostMap.values()).map(g => {
    const status = g.status === q.FINDING_STATUS.FALSE_POSITIVE
      ? q.FINDING_STATUS.FALSE_POSITIVE
      : g.status === q.FINDING_STATUS.OPEN
        ? q.FINDING_STATUS.OPEN
        : q.FINDING_STATUS.FIXED;
    return {
      ...g,
      status,
      statusReason: status === q.FINDING_STATUS.FALSE_POSITIVE ? (g.statusReason || '') : '',
      statusSource: g.statusSource || (status === q.FINDING_STATUS.FIXED ? 'auto' : 'manual'),
      open: status === q.FINDING_STATUS.OPEN,
      fixed: status === q.FINDING_STATUS.FIXED,
      falsePositive: status === q.FINDING_STATUS.FALSE_POSITIVE,
      isFalsePositive: status === q.FINDING_STATUS.FALSE_POSITIVE
    };
  });

  STATE.findingStatuses = store;
  STATE.previousCurrentFindings = decoratedCurrent;
  STATE.resolvedFindings = resolved;
  STATE.findings = [...decoratedCurrent, ...resolved];
  saveFindingStatuses(store);

  const quality = recomputeQualityState();
  return { ...quality, current: decoratedCurrent, resolved };
}

function scheduleQualityReanalysis() {
  if (typeof runFullAudit !== 'function') return;
  if (_qualityReanalyzeTimer) clearTimeout(_qualityReanalyzeTimer);
  _qualityReanalyzeTimer = setTimeout(() => {
    _qualityReanalyzeTimer = null;
    if (!operationEnCours()) runFullAudit('analyse', { silencieux: true });
  }, 350);
}

function setFindingStatus(finding, status, reason = '') {
  if (!finding || !finding.fingerprint || !QUALITY.updateStatusStore) {
    return { ok: false, message: 'Alerte introuvable.' };
  }
  const file = STATE.currentFile.name || finding.file || 'source.code';
  const code = STATE.currentFile.code || '';

  const result = QUALITY.updateStatusStore(
    STATE.findingStatuses,
    { ...finding, fingerprint: finding.fingerprint },
    file,
    code,
    status,
    reason,
    'manual'
  );
  if (!result.ok) return result;

  STATE.findingStatuses = result.store;
  saveFindingStatuses(result.store);

  const redecorate = list => (list || []).map(f =>
    f.fingerprint === finding.fingerprint
      ? QUALITY.decorateFinding({ ...f }, file, code, result.store)
      : f
  );
  STATE.findings = redecorate(STATE.findings);
  STATE.previousCurrentFindings = redecorate(STATE.previousCurrentFindings);
  STATE.resolvedFindings = redecorate(STATE.resolvedFindings);

  recomputeQualityState();
  renderReportView(STATE.lastSecScore, STATE.perfResult?.perfScore ?? 100);
  scheduleQualityReanalysis();
  return { ok: true };
}

function renderQualityBanner() {
  const el = document.getElementById('qualityBanner');
  if (!el) return;
  const threshold = STATE.qualityThreshold;
  if (!threshold || !STATE.hasPreviousScan) {
    el.classList.add('hidden');
    el.textContent = '';
    return;
  }
  el.classList.remove('hidden');
  el.className = `quality-banner ${threshold.thresholdMet ? 'is-ok' : 'is-fail'}`;
  el.textContent = '';

  const dot = document.createElement('span');
  dot.className = 'quality-banner-dot';
  dot.setAttribute('aria-hidden', 'true');

  const text = document.createElement('strong');
  text.className = 'quality-banner-text';
  text.textContent = threshold.message;

  el.appendChild(dot);
  el.appendChild(text);
}

function renderStatusTabs() {
  const counts = { open: 0, fixed: 0, false_positive: 0 };
  (STATE.findings || []).forEach(f => {
    const status = f.status || 'open';
    if (counts[status] !== undefined) counts[status]++;
  });

  const targets = [
    ['countStatusOpen', counts.open],
    ['countStatusFixed', counts.fixed],
    ['countStatusIgnored', counts.false_positive]
  ];
  targets.forEach(([id, value]) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(value);
  });

  document.querySelectorAll('.finding-status-tab').forEach(btn => {
    const active = btn.dataset.statusTab === FILTER_STATE.statusTab;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
    btn.tabIndex = active ? 0 : -1;
  });
}

// ── Historique persisté en localStorage ─────────────────────────────────────
const HISTORY_KEY = 'vibecheck_history';

function loadHistory() {
  try { return JSON.parse(localStorage.getItem(HISTORY_KEY)) || []; }
  catch { return []; }
}

function saveToHistory(entry) {
  const history = loadHistory();
  const filtered = history.filter(h => h.filename !== entry.filename);
  const enriched = {
    ...entry,
    statuses: entry.statuses || (QUALITY.statusesForFile
      ? QUALITY.statusesForFile(STATE.findingStatuses, entry.filename)
      : {}),
    resolvedFindings: entry.resolvedFindings || STATE.resolvedFindings || [],
    threshold: entry.threshold || STATE.qualityThreshold || null
  };
  filtered.unshift(enriched);
  localStorage.setItem(HISTORY_KEY, JSON.stringify(filtered.slice(0, 20)));
  renderHistory();
}

function renderHistory() {
  const list = document.getElementById('historyList');
  if (!list) return;
  const history = loadHistory();
  list.textContent = ''; // Sécurité : aucun innerHTML

  if (history.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'px-3 py-2 text-slate-400';
    empty.textContent = 'Aucune analyse sauvegardée.';
    list.appendChild(empty);
    return;
  }

  history.forEach((h, i) => {
    const item = document.createElement('div');
    item.className = 'px-3 py-2 flex items-center justify-between hover:bg-app-active cursor-pointer group';

    const info = document.createElement('div');
    info.className = 'flex-1 min-w-0';

    const nameDiv = document.createElement('div');
    nameDiv.className = 'text-slate-200 truncate font-mono';
    nameDiv.textContent = h.filename; // textContent uniquement

    const metaDiv = document.createElement('div');
    metaDiv.className = 'history-meta text-slate-400 text-[10px]';
    const openCount = h.vulns ?? (h.findings || []).length;
    const thresholdLabel = h.threshold
      ? (h.threshold.thresholdMet ? ' · seuil atteint' : ' · seuil non atteint')
      : '';
    metaDiv.textContent = `${h.date} — ${openCount} alerte${openCount > 1 ? 's' : ''} ouverte${openCount > 1 ? 's' : ''}, score ${h.score}/100${thresholdLabel}`;

    info.appendChild(nameDiv);
    info.appendChild(metaDiv);

    const btnDel = document.createElement('button');
    btnDel.className = 'text-[10px] text-slate-400 hover:text-red-400 ml-2 opacity-0 group-hover:opacity-100 transition font-mono';
    btnDel.textContent = 'Supprimer';
    btnDel.addEventListener('click', (e) => {
      e.stopPropagation();
      const hist = loadHistory();
      hist.splice(i, 1);
      localStorage.setItem(HISTORY_KEY, JSON.stringify(hist));
      renderHistory();
    });

    item.appendChild(info);
    item.appendChild(btnDel);

    item.addEventListener('click', () => {
      restoreFromHistory(h);
    });

    list.appendChild(item);
  });
}

// Une entrée d'historique contient les alertes courantes ET les alertes corrigées
// « fantômes » (resolvedFindings). Seules les alertes courantes doivent être
// repassées comme détections brutes, sinon applyScanFindings rouvre les corrigées.
function splitHistoryFindings(findings, resolvedFindings) {
  const list = Array.isArray(findings) ? findings : [];
  const resolved = Array.isArray(resolvedFindings) ? resolvedFindings : [];
  const resolvedFps = new Set(resolved.map(f => f?.fingerprint).filter(Boolean));
  return {
    current: list.filter(f => f && !(f.fingerprint && resolvedFps.has(f.fingerprint))),
    resolved
  };
}

function restoreFromHistory(h) {
  preparePendingScan(h.filename); // arrête l'opération en cours et efface messages et aperçus
  const q = QUALITY;
  if (q.mergeStatusStores && h.statuses) {
    STATE.findingStatuses = q.mergeStatusStores(STATE.findingStatuses, h.statuses);
    saveFindingStatuses(STATE.findingStatuses);
  }
  STATE.currentFile = { name: h.filename, code: h.code, language: detectLanguage(h.filename) };
  STATE.perfResult = h.perfResult || { perfScore: 100, issues: [] };
  STATE.lastScanStats = h.scanStats || null;
  STATE.qualityThreshold = h.threshold || null;
  STATE.fixesApplied = 0;
  STATE.fixesRemaining = 0;
  const saved = splitHistoryFindings(h.findings, h.resolvedFindings);
  applyScanFindings(saved.current, h.code || '', h.filename || 'code_source', {
    reset: true,
    resolvedFindings: saved.resolved
  });
  STATE.hasPreviousScan = true;
  renderScanSummary();

  const area = document.getElementById('codeEditorArea');
  if (area) area.value = h.code;
  updateEditorGutter();

  showResults();
  renderReportView(STATE.lastSecScore, h.perfResult?.perfScore ?? 100);
}

// ── Authentification & Gestion de Session Serveur (Exigences 1 & 2) ───────────

/**
 * Vérifie systématiquement la validité de la session auprès du serveur.
 * Si non authentifié ou session expirée, bascule immédiatement sur l'écran de login
 * et purge les données en mémoire pour éviter toute fuite via l'historique du navigateur.
 */
async function verifySession() {
  try {
    const res = await fetch(`${BACKEND}/auth/status`, {
      method: 'GET',
      cache: 'no-store',
      credentials: 'include'
    });

    const status = res.status;
    let data = null;
    try {
      data = await res.json();
    } catch (_) {}

    if (DEBUG_AUTH) {
      console.log('[DEBUG_AUTH client] /auth/status status:', status, 'body:', data);
    }

    if (!res.ok) throw new Error(`HTTP ${status}`);

    if (data && data.authenticated && data.user) {
      if (DEBUG_AUTH) {
        console.log('[DEBUG_AUTH client] Décision: showAppScreen (utilisateur connecté:', data.user.username, ')');
      }
      STATE.user = data.user;
      showAppScreen(false, false);
      renderSidebarAuth();
    } else {
      if (DEBUG_AUTH) {
        console.log('[DEBUG_AUTH client] Décision: showAuthScreen (non authentifié)');
      }
      // Session invalide ou déconnectée : redirection immédiate vers l'écran de login
      purgeClientSessionData();
      showAuthScreen(false);
    }
  } catch (err) {
    if (DEBUG_AUTH) {
      console.log('[DEBUG_AUTH client] Décision: showAuthScreen (erreur:', err.message, ')');
    }
    console.warn('[VibeCheck Session Check]', err.message);
    purgeClientSessionData();
    showAuthScreen(false);
  }
}

/**
 * Déconnexion stricte : détruit la session côté serveur et purge la mémoire locale.
 */
async function performStrictLogout() {
  try {
    await fetch(`${BACKEND}/auth/logout`, {
      method: 'POST',
      cache: 'no-store',
      credentials: 'include'
    });
  } catch (err) {
    console.warn('[VibeCheck Logout]', err.message);
  }

  purgeClientSessionData();
  showAuthScreen(true);
  showToast('Session détruite côté serveur. Déconnecté.', 'info');
}

/**
 * Réinitialise complètement l'état applicatif en mémoire et nettoie le DOM
 */
function purgeClientSessionData() {
  if (CURRENT_SSE_SOURCE) {
    CURRENT_SSE_SOURCE.close();
    CURRENT_SSE_SOURCE = null;
  }
  CURRENT_ACTIVE_SCAN_ID = null;

  if (_qualityReanalyzeTimer) {
    clearTimeout(_qualityReanalyzeTimer);
    _qualityReanalyzeTimer = null;
  }
  STATE.user = null;
  STATE.currentFile = { name: '', code: '', language: '' };
  STATE.findings = [];
  STATE.findingStatuses = {};
  STATE.previousCurrentFindings = [];
  STATE.resolvedFindings = [];
  STATE.qualityThreshold = null;
  STATE.projectFiles = [];
  STATE.perfResult = { perfScore: 100, issues: [] };
  STATE.fixesApplied = 0;
  STATE.fixesRemaining = 0;
  resetScoreDisplay();
  STATE.hasPreviousScan = false;
  STATE.derniereAnalyse = null;
  STATE.isScanning = false;
  STATE.lastScanStats = null;
  document.getElementById('qualityBanner')?.classList.add('hidden');
  document.getElementById('scanSummaryPanel')?.classList.add('hidden');
  STATE.selectedMission = 'analyser';
  STATE.selectedRigor = 'standard';
  STATE.undoFix = null;
  STATE.keepFixPanel = false;
  document.getElementById('btnUndoFix')?.classList.add('hidden');
  document.getElementById('fixDiffPreview') && (document.getElementById('fixDiffPreview').textContent = '');
  effacerMessages();
  STATE.correctifsDisponibles = null;
  document.getElementById('fixManualMessage')?.classList.add('hidden');

  // Purge de l'historique local (code source, findings, synthèses IA, statuts)
  try { localStorage.removeItem(HISTORY_KEY); } catch (_) {}
  try { localStorage.removeItem(QUALITY_STATUS_KEY); } catch (_) {}
  renderHistory();

  // Purge complète des caches de dépôts GitHub
  USER_REPOS_CACHE = [];
  CURRENT_ACTIVE_REPO = null;

  // Réinitialiser la section utilisateur dans la barre latérale
  renderSidebarAuth();

  // Réinitialiser et masquer le sélecteur de dépôts
  const reposContainer = document.getElementById('userReposContainer');
  if (reposContainer) reposContainer.classList.add('hidden');

  const select = document.getElementById('selectUserRepo');
  if (select) {
    select.textContent = '';
    const defaultOpt = document.createElement('option');
    defaultOpt.value = '';
    defaultOpt.textContent = '-- Vos dépôts GitHub --';
    select.appendChild(defaultOpt);
    select.disabled = true;
  }

  // Réinitialiser les champs de saisie
  const inputRepo = document.getElementById('inputRepoUrl');
  if (inputRepo) {
    inputRepo.value = '';
    inputRepo.placeholder = 'owner/repository';
  }

  const inputLocal = document.getElementById('inputLocalFile');
  if (inputLocal) inputLocal.value = '';

  const area = document.getElementById('codeEditorArea');
  if (area) area.value = '';
  updateEditorGutter();

  const fileTree = document.getElementById('fileTreeContainer');
  if (fileTree) {
    fileTree.textContent = '';
    const emptyDiv = document.createElement('div');
    emptyDiv.className = 'px-3 py-3 text-slate-400 text-[11px]';
    emptyDiv.textContent = 'Aucun fichier chargé.';
    fileTree.appendChild(emptyDiv);
  }
  const fileCount = document.getElementById('repoFileCount');
  if (fileCount) fileCount.textContent = '0 fichier';

  const emptyState = document.getElementById('emptyState');
  const emptyText = document.getElementById('emptyStateText');
  if (emptyText) {
    emptyText.textContent = "Importez un fichier ou choisissez-en un dans l'explorateur pour démarrer l'analyse.";
  }
  if (emptyState) emptyState.classList.remove('hidden');
  document.getElementById('severityChart')?.classList.add('hidden');
  document.getElementById('diagramsSection')?.classList.add('hidden');
  document.getElementById('perfCard')?.classList.add('hidden');
  document.getElementById('vulnSection')?.classList.add('hidden');
  masquerSuggestionsIA();
  fermerApercuOptimisation();
  document.getElementById('fixConfirmationSection')?.classList.add('hidden');
  document.getElementById('scanProgressPanel')?.classList.add('hidden');
  document.getElementById('scoreTransitionBox')?.classList.add('hidden');

  // Réinitialiser filtres, tri et panneau qualité
  FILTER_STATE.severity = null;
  FILTER_STATE.category = null;
  FILTER_STATE.file = null;
  FILTER_STATE.search = '';
  FILTER_STATE.sort = 'severity';
  FILTER_STATE.hideFalsePositives = false;
  const perfToggleReset = document.getElementById('btnTogglePerf');
  if (perfToggleReset) {
    perfToggleReset.setAttribute('aria-expanded', 'false');
    const chevron = perfToggleReset.querySelector('.perf-chevron');
    if (chevron) chevron.textContent = '▸';
  }
  document.getElementById('perfDetailsList')?.classList.add('hidden');

  document.querySelectorAll('#modeSegmentedControl .segmented-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.mode === 'analyser'));
  document.querySelectorAll('#rigorSegmentedControl .segmented-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.rigor === 'standard'));
  updateRigorHint('standard');
  const btnStartText = document.getElementById('btnStartMissionText');
  if (btnStartText) btnStartText.textContent = "Lancer l'analyse";
  const fileBadge = document.getElementById('missionCurrentFileBadge');
  if (fileBadge) fileBadge.textContent = 'Aucun fichier chargé';
}

function showAuthScreen(pushHistory = false) {
  ASSISTANT_UI?.reinitialiser();
  document.getElementById('authScreen')?.classList.remove('hidden');
  document.getElementById('appScreen')?.classList.add('hidden');
  // Nettoyer l'URL de tout paramètre résiduel (ex: ?auth=success)
  history.replaceState({ screen: 'auth' }, '', window.location.pathname);
}

function showAppScreen(isGuestFirstTime = false, pushHistory = true) {
  setAuthError('');
  document.getElementById('authScreen')?.classList.add('hidden');
  document.getElementById('appScreen')?.classList.remove('hidden');
  renderSidebarAuth();

  if (pushHistory) {
    history.pushState({ screen: 'app' }, '', window.location.pathname);
  }

  // Pré-charger les fichiers démo vulnérables si aucun fichier n'est chargé
  if (STATE.projectFiles.length === 0) {
    loadDefaultDemoFiles();
  }

  if (isGuestFirstTime) {
    showToast('Session invitée active. Fichier vuln.js sélectionné pour analyse.', 'info');
  }
}

function renderSidebarAuth() {
  const header = document.getElementById('sidebarGitHubHeader');
  if (!header) return;
  const user = STATE.user;
  header.textContent = ''; // Sécurité : aucun innerHTML

  if (user && user.provider === 'github') {
    const userDiv = document.createElement('div');
    userDiv.className = 'flex items-center gap-2 min-w-0';

    const avatarImg = document.createElement('img');
    avatarImg.src = user.avatar || 'https://github.githubassets.com/images/modules/logos_page/GitHub-Mark.png';
    avatarImg.alt = user.username;
    avatarImg.className = 'w-5 h-5 rounded-full border border-slate-600 flex-shrink-0';
    avatarImg.onerror = () => { avatarImg.src = 'https://github.githubassets.com/images/modules/logos_page/GitHub-Mark.png'; };

    const nameDiv = document.createElement('div');
    nameDiv.className = 'truncate';

    const userSpan = document.createElement('span');
    userSpan.className = 'text-[11px] font-bold text-slate-200 truncate block font-mono';
    userSpan.textContent = `@${user.username}`; // textContent exclusivement

    const badgeSpan = document.createElement('span');
    badgeSpan.className = 'text-[9px] text-emerald-400 font-mono block leading-none';
    badgeSpan.textContent = 'OAuth Connecté';

    nameDiv.appendChild(userSpan);
    nameDiv.appendChild(badgeSpan);
    userDiv.appendChild(avatarImg);
    userDiv.appendChild(nameDiv);

    const btnLogout = document.createElement('button');
    btnLogout.id = 'btnSidebarLogout';
    btnLogout.className = 'text-[10px] text-slate-400 hover:text-red-400 font-mono transition';
    btnLogout.textContent = 'Quitter';
    btnLogout.title = 'Déconnexion stricte';
    btnLogout.addEventListener('click', performStrictLogout);

    header.appendChild(userDiv);
    header.appendChild(btnLogout);

    const inputRepo = document.getElementById('inputRepoUrl');
    if (inputRepo && !inputRepo.value) {
      inputRepo.placeholder = `${user.username}/mon-depot`;
    }

    // Charger les dépôts du compte utilisateur dans l'Explorateur
    loadUserRepositories();
  } else {
    // Mode invité / sans compte
    document.getElementById('userReposContainer')?.classList.add('hidden');

    const left = document.createElement('span');
    left.className = 'text-[10px] font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5';
    left.textContent = 'GitHub';

    const right = document.createElement('div');
    right.className = 'flex items-center gap-1.5';

    const guestSpan = document.createElement('span');
    guestSpan.className = 'text-[10px] text-slate-400 font-mono';
    guestSpan.textContent = 'Invité';

    const btnOAuth = document.createElement('button');
    btnOAuth.id = 'btnSidebarOAuth';
    btnOAuth.className = 'text-[10px] text-blue-400 hover:text-blue-300 font-mono ml-1 transition';
    btnOAuth.textContent = 'OAuth';
    btnOAuth.addEventListener('click', () => {
      window.location.href = `${BACKEND}/auth/github`;
    });

    right.appendChild(guestSpan);
    right.appendChild(btnOAuth);

    header.appendChild(left);
    header.appendChild(right);

    const inputRepo = document.getElementById('inputRepoUrl');
    if (inputRepo) {
      inputRepo.placeholder = 'owner/repository';
    }
  }
}

// État des dépôts utilisateur
let USER_REPOS_CACHE = [];
let CURRENT_ACTIVE_REPO = null;

/**
 * Charge les dépôts de l'utilisateur connecté et peuple l'Explorateur
 */
async function loadUserRepositories() {
  const container = document.getElementById('fileTreeContainer');
  const countBadge = document.getElementById('repoFileCount');

  if (container) {
    container.textContent = '';
    const loadingDiv = document.createElement('div');
    loadingDiv.className = 'px-3 py-3 text-slate-400 text-[11px] animate-pulse';
    loadingDiv.textContent = 'Chargement de vos dépôts GitHub...';
    container.appendChild(loadingDiv);
  }

  try {
    const res = await fetch(`${BACKEND}/api/repos?page=1&per_page=100`, {
      credentials: 'include',
      cache: 'no-store'
    });

    const data = await res.json().catch(() => ({}));

    if (!res.ok) {
      if (res.status === 401) {
        showToast('Session expirée. Veuillez vous reconnecter.', 'error');
        performStrictLogout();
        return;
      }
      throw new Error(data.error || `Erreur serveur (${res.status})`);
    }

    USER_REPOS_CACHE = data.repos || [];
    renderReposInExplorer(USER_REPOS_CACHE);

    // Rendre visible le sélecteur de dépôts dans la barre latérale
    const reposContainer = document.getElementById('userReposContainer');
    if (reposContainer) reposContainer.classList.remove('hidden');
    const repoCountBadge = document.getElementById('repoCountBadge');
    if (repoCountBadge) repoCountBadge.textContent = `${USER_REPOS_CACHE.length}`;

    // Mettre à jour aussi le select si présent
    const select = document.getElementById('selectUserRepo');
    if (select) {
      select.textContent = '';
      const defaultOpt = document.createElement('option');
      defaultOpt.value = '';
      defaultOpt.textContent = `-- Choisir un dépôt (${USER_REPOS_CACHE.length}) --`;
      select.appendChild(defaultOpt);

      USER_REPOS_CACHE.forEach(r => {
        const opt = document.createElement('option');
        opt.value = r.full_name;
        opt.textContent = `${r.name}${r.private ? ' (privé)' : ''}${r.language ? ` [${r.language}]` : ''}`;
        select.appendChild(opt);
      });
      select.disabled = false;
    }
  } catch (err) {
    showToast(err.message, 'error');
    if (container) {
      container.textContent = '';
      const errDiv = document.createElement('div');
      errDiv.className = 'px-3 py-3 text-red-400 text-[11px]';
      errDiv.textContent = `Erreur : ${err.message}`;
      container.appendChild(errDiv);
    }
  }
}

function renderReposInExplorer(repos) {
  const container = document.getElementById('fileTreeContainer');
  if (!container) return;

  const countBadge = document.getElementById('repoFileCount');
  if (countBadge) countBadge.textContent = `${repos.length} dépôt${repos.length > 1 ? 's' : ''}`;

  container.textContent = ''; // Sécurité : aucun innerHTML

  if (!repos || repos.length === 0) {
    const emptyDiv = document.createElement('div');
    emptyDiv.className = 'px-3 py-3 text-slate-400 text-[11px]';
    emptyDiv.textContent = 'Aucun dépôt accessible trouvé sur ce compte.';
    container.appendChild(emptyDiv);
    return;
  }

  const titleBar = document.createElement('div');
  titleBar.className = 'px-3 py-1.5 bg-app-card border-b border-app-border text-[10px] font-bold text-slate-400 uppercase tracking-wider';
  titleBar.textContent = 'Vos Dépôts (Cliquez pour explorer)';
  container.appendChild(titleBar);

  repos.forEach(r => {
    const row = document.createElement('div');
    row.className = 'px-3 py-2 flex items-center justify-between cursor-pointer transition text-xs hover:bg-slate-800 text-slate-200 border-b border-app-border/30 group';

    const left = document.createElement('div');
    left.className = 'flex items-center gap-2 truncate flex-1 min-w-0';

    const nameSpan = document.createElement('span');
    nameSpan.className = 'truncate font-mono group-hover:text-blue-300';
    nameSpan.textContent = r.name; // textContent uniquement

    left.appendChild(nameSpan);

    if (r.private) {
      const privBadge = document.createElement('span');
      privBadge.className = 'text-[9px] font-mono text-slate-500 flex-shrink-0';
      privBadge.textContent = 'privé';
      left.appendChild(privBadge);
    }

    const right = document.createElement('div');
    right.className = 'flex items-center gap-1.5 flex-shrink-0';

    if (r.language) {
      const langSpan = document.createElement('span');
      langSpan.className = 'text-[9px] font-mono text-slate-400 bg-slate-800 px-1.5 py-0.5 rounded';
      langSpan.textContent = r.language;
      right.appendChild(langSpan);
    }

    row.appendChild(left);
    row.appendChild(right);

    row.addEventListener('click', () => {
      loadRepositoryFiles(r.full_name);
    });

    container.appendChild(row);
  });
}

// ── Initialisation de l'application ───────────────────────────────────────────
function setAuthError(message) {
  const banner = document.getElementById('authErrorBanner');
  if (!banner) return;
  if (message) {
    banner.textContent = message;
    banner.classList.remove('hidden');
  } else {
    banner.textContent = '';
    banner.classList.add('hidden');
  }
}

function initApp() {
  STATE.findingStatuses = loadFindingStatuses();
  handleAuthUrlParams();
  verifySession();
  initEventListeners();
  initAssistant();
  renderHistory();
}

// Bulle + panneau de l'assistant explicatif (assistant.js, chargé par index.html).
function initAssistant() {
  if (ASSISTANT_UI) return;
  const parent = document.getElementById('appScreen');
  const api = window.VibeCheckAssistant;
  if (!parent || typeof api?.creerAssistant !== 'function') return;
  ASSISTANT_UI = api.creerAssistant({
    parent,
    lireContexte: () => {
      const code = STATE.currentFile.code || document.getElementById('codeEditorArea')?.value || '';
      const fichier = STATE.currentFile.name || 'source.code';
      const plan = computeCorrectionPlan(code, fichier);
      return {
        findings: STATE.findings || [],
        code,
        fichier,
        correctifs: (plan?.appliquees || []).map(a => `${a.ruleId}:${a.ligne}`),
        analyser: (extrait) => {
          if (typeof window.scanCode !== 'function') return [];
          return window.scanCode(String(extrait ?? ''), fichier, null, { rigor: STATE.selectedRigor || 'standard' });
        },
        demanderIA: document.getElementById('optionIA')?.checked
          ? async (demande) => (await appelerIA('question', demande)).reponse
          : null
      };
    },
    allerALaLigne: (ligne) => {
      switchTab('editor');
      highlightEditorLine(Number(ligne) || 1);
    }
  });
  // Dans la barre d'onglets, la bulle ne recouvre aucun contenu
  document.getElementById('assistantDock')?.append(...parent.querySelectorAll('.assistant-nudge, .assistant-bulle'));
}

// Protection stricte anti-cache (bfcache) : re-vérifie la session lors du retour arrière
window.addEventListener('pageshow', (event) => {
  if (event.persisted) {
    verifySession();
  }
});

window.addEventListener('popstate', () => {
  verifySession();
});

function handleAuthUrlParams() {
  const params = new URLSearchParams(window.location.search);
  const auth = params.get('auth');
  const error = params.get('error');

  if (!auth && !error) return; // Rien à traiter

  // Messages d'erreur pour chaque code renvoyé par server.js / GitHub
  const ERROR_MESSAGES = {
    access_denied:         'Autorisation GitHub refusée. Vous pouvez réessayer ou continuer en mode invité.',
    oauth_not_configured:  'GitHub OAuth non configuré dans .env. Renseignez GITHUB_CLIENT_ID et GITHUB_CLIENT_SECRET.',
    session_error:         'Erreur de session lors de la connexion GitHub. Réessayez.',
    session_save_failed:   'Erreur lors de l\'enregistrement de la session. Réessayez.',
    invalid_state:         'Erreur de sécurité CSRF : paramètre state invalide. Reconnectez-vous.',
    missing_code:          'Code d\'autorisation GitHub manquant. Reconnectez-vous.',
    token_exchange_failed: 'Échec de l\'échange du code GitHub contre un token. Vérifiez GITHUB_CLIENT_SECRET.',
    user_info_failed:      'Impossible de récupérer votre profil GitHub. Réessayez.',
    session_regen_error:   'Erreur interne lors de la création de la session. Réessayez.',
    oauth_exception:       'Erreur inattendue durant le flux OAuth. Réessayez.',
    oauth_failed:          'Échec de l\'authentification GitHub OAuth.'
  };

  if (auth === 'success') {
    setAuthError('');
    showToast('Authentification GitHub réussie.', 'success');
  } else if (error) {
    const msg = ERROR_MESSAGES[error] || `Erreur d'authentification : ${error}`;
    setAuthError(msg);
    showToast(msg, 'error');
  }

  // Nettoyer l'URL dans tous les cas
  history.replaceState({}, document.title, window.location.pathname);
}

// ── Navigation entre onglets Rapport / Éditeur ────────────────────────────────
function switchTab(tab) {
  const viewReport = document.getElementById('viewReport');
  const viewEditor = document.getElementById('viewEditor');
  const tabReport = document.getElementById('tabReport');
  const tabEditor = document.getElementById('tabEditor');

  if (tab === 'editor') {
    if (viewReport) viewReport.classList.add('hidden');
    if (viewEditor) viewEditor.classList.remove('hidden');
    if (tabReport) {
      tabReport.classList.remove('tab-active', 'border-blue-500', 'text-slate-100');
      tabReport.classList.add('border-transparent', 'text-slate-400');
    }
    if (tabEditor) {
      tabEditor.classList.add('tab-active', 'border-blue-500', 'text-slate-100');
      tabEditor.classList.remove('border-transparent', 'text-slate-400');
    }
    updateEditorGutter();
  } else {
    if (viewEditor) viewEditor.classList.add('hidden');
    if (viewReport) viewReport.classList.remove('hidden');
    if (tabEditor) {
      tabEditor.classList.remove('tab-active', 'border-blue-500', 'text-slate-100');
      tabEditor.classList.add('border-transparent', 'text-slate-400');
    }
    if (tabReport) {
      tabReport.classList.add('tab-active', 'border-blue-500', 'text-slate-100');
      tabReport.classList.remove('border-transparent', 'text-slate-400');
    }
  }
  STATE.activeTab = tab;
}

// ── Affichage des résultats après scan ────────────────────────────────────────
// ── Messages, navigation et boutons des trois opérations ─────────────────────
const OPERATIONS = {
  analyse: { nom: 'Analyse', zone: 'analyseStatusMessage', section: 'analyseSection', trace: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14ZM16 16l4.5 4.5' },
  remediation: { nom: 'Remédiation', zone: 'fixStatusMessage', section: 'fixConfirmationSection', trace: 'M12 3l8 4v6c0 5-3.5 7.5-8 8-4.5-.5-8-3-8-8V7zM9 12l2 2 4-4' },
  optimisation: { nom: 'Optimisation', zone: 'perfStatusMessage', section: 'perfCard', trace: 'M13 2 4 14h7l-1 8 9-12h-7z' }
};
let _scan = { operation: 'analyse', bouton: 'btnStartMission' }; // opération qui a lancé l'analyse en cours
let _optimisationEnCours = false;
let _correctifIAEnCours = false;
let _cibleTimer = null;

const pluriel = (n, mot) => `${n} ${mot}${n > 1 ? 's' : ''}`;
const operationEnCours = () => STATE.isScanning || _optimisationEnCours || _correctifIAEnCours;

/** Seul point d'affichage des messages d'opération. etat : encours, reussi, echec ou rien. */
function afficherMessage(operation, etat, texte) {
  const op = OPERATIONS[operation];
  const zone = document.getElementById(op.zone);
  if (!zone) return;
  zone.textContent = '';
  if (!texte) {
    zone.className = 'op-message hidden';
    return;
  }
  zone.className = `op-message op-${operation} is-${etat}`;
  const icone = svgEl('svg', { viewBox: '0 0 24 24', class: 'op-icone', 'aria-hidden': 'true' });
  icone.appendChild(svgEl('path', { d: op.trace }));
  const titre = document.createElement('strong');
  titre.textContent = `${op.nom} · ${STATE.currentFile.name || 'Code direct'}`;
  const corps = document.createElement('span');
  corps.textContent = texte;
  zone.append(icone, titre, corps);
  document.getElementById(op.section)?.classList.remove('hidden');
}

function effacerMessages() {
  Object.keys(OPERATIONS).forEach(op => afficherMessage(op, '', ''));
}

function mettreEnEvidence(cible) {
  if (!cible) return;
  const reduit = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  cible.scrollIntoView({ behavior: reduit ? 'auto' : 'smooth', block: 'start' });
  clearTimeout(_cibleTimer);
  document.querySelectorAll('.op-cible').forEach(el => el.classList.remove('op-cible'));
  cible.classList.add('op-cible');
  _cibleTimer = setTimeout(() => cible.classList.remove('op-cible'), 1000);
}

/** Ouvre l'onglet Rapport à la section de l'opération. */
function allerA(operation) {
  switchTab('report');
  mettreEnEvidence(document.getElementById(OPERATIONS[operation].section));
}

function raisonAucunCorrectif() {
  if (STATE.correctifsDisponibles == null) return 'Lancez d’abord une analyse.';
  const ouvertes = getOpenFindings().length;
  if (ouvertes === 0) return 'Aucune alerte à corriger.';
  return `Aucun correctif automatique : ${pluriel(ouvertes, 'alerte')} à traiter à la main ou avec « Proposer un correctif IA ».`;
}

/** Désactive les boutons pendant une opération et montre le chargement sur celui qui l'a lancée. */
function actualiserBoutons() {
  const occupe = operationEnCours();
  const actif = _optimisationEnCours ? 'btnCleanCode' : STATE.isScanning ? _scan.bouton : null;
  const sansCorrectif = !STATE.correctifsDisponibles;
  ['btnStartMission', 'btnRescan', 'btnConfirmFix', 'btnUndoFix', 'btnCleanCode'].forEach(id => {
    const btn = document.getElementById(id);
    if (!btn) return;
    btn.disabled = occupe || (id === 'btnConfirmFix' && sansCorrectif);
    btn.classList.toggle('is-loading', id === actif);
    btn.setAttribute('aria-busy', id === actif ? 'true' : 'false');
  });
  const raison = document.getElementById('fixDisabledReason');
  if (raison) raison.textContent = !occupe && sansCorrectif ? raisonAucunCorrectif() : '';
}

function bilanCorrections() {
  const faites = Number(STATE.fixesApplied) || 0;
  const restantes = Number(STATE.fixesRemaining) || 0;
  return `${pluriel(faites, 'corrigée')}, ${pluriel(restantes, 'restante')}`;
}

/** Fin commune aux analyses serveur et locale : message dans la zone de l'opération, puis navigation. */
function terminerOperation(ouvertes, quality) {
  const { operation, silencieux, fin } = _scan;
  const disponibles = refreshRemediationPanel(STATE.currentFile.code, operation === 'remediation' || STATE.fixesApplied > 0);
  actualiserBoutons();
  if (silencieux) return;
  if (fin) afficherMessage(operation, ...fin());
  else if (operation === 'optimisation') {
    optimiserFichierAvecIA();
    return;
  } else if (operation === 'remediation') {
    if (disponibles > 0) afficherMessage(operation, 'reussi', `${pluriel(disponibles, 'correctif')} à relire dans l’aperçu, puis « Tout corriger ».`);
    else afficherMessage(operation, 'rien', raisonAucunCorrectif());
  } else if (ouvertes === 0) afficherMessage(operation, 'rien', 'Aucune alerte ouverte.');
  else afficherMessage(operation, 'reussi', `${pluriel(ouvertes, 'alerte')} ${ouvertes > 1 ? 'ouvertes' : 'ouverte'}. ${quality.threshold?.message || ''}`);
  allerA(operation);
}

function signalerArret() {
  if (_scan.silencieux) return;
  afficherMessage(_scan.operation, 'echec', _scan.fin
    ? 'Code modifié, mais nouvelle analyse annulée. Relancez l’analyse pour le vérifier.'
    : 'Opération annulée.');
}

function showResults() {
  // Basculer vers l'onglet Rapport
  switchTab('report');

  // Mettre en surbrillance les lignes des alertes ouvertes dans le gutter
  clearGutterHighlights();
  getOpenFindings().forEach(f => {
    if (f.line) highlightGutterLine(f.line);
  });
}

function initEventListeners() {
  // Navigation onglets
  document.getElementById('tabReport')?.addEventListener('click', () => switchTab('report'));
  document.getElementById('tabEditor')?.addEventListener('click', () => switchTab('editor'));

  // Option 1 : Redirection OAuth GitHub standard (Exigence 1)
  document.getElementById('btnAuthGitHub')?.addEventListener('click', () => {
    window.location.href = `${BACKEND}/auth/github`;
  });

  // Option 2 : Mode sans compte (choix explicite « Continuer sans compte » validé par le serveur)
  const btnAuthGuest = document.getElementById('btnAuthGuest');
  btnAuthGuest?.addEventListener('click', async () => {
    btnAuthGuest.disabled = true;
    try {
      const res = await fetch(`${BACKEND}/auth/guest`, {
        method: 'POST',
        cache: 'no-store',
        credentials: 'include'
      });
      const data = await res.json();
      if (res.ok && data.success && data.user) {
        purgeClientSessionData();
        STATE.user = data.user;
        showAppScreen(true, true);
      } else {
        const msg = 'Erreur serveur : impossible d\'initialiser la session invitée.';
        setAuthError(msg);
        showToast(msg, 'error');
      }
    } catch (err) {
      const msg = 'Impossible d\'accéder à la plateforme : le serveur ne répond pas.';
      setAuthError(msg);
      showToast(msg, 'error');
      // Aucun accès client sans validation serveur
    } finally {
      btnAuthGuest.disabled = false;
    }
  });

  // Bouton Déconnexion dans le header
  document.getElementById('btnHeaderBack')?.addEventListener('click', performStrictLogout);

  // Import de fichier local
  document.getElementById('inputLocalFile')?.addEventListener('change', (e) => {
    if (e.target.files.length > 0) {
      handleDroppedFile(e.target.files[0]);
      e.target.value = '';
    }
  });

  // Raccourci Coller (Ctrl+V) au niveau de l'application
  window.addEventListener('paste', (e) => {
    const tag = document.activeElement?.tagName?.toLowerCase();
    if (tag === 'textarea' || tag === 'input') return;

    const clipboardFiles = e.clipboardData?.files;
    if (clipboardFiles && clipboardFiles.length > 0) {
      handleDroppedFile(clipboardFiles[0]);
      return;
    }

    const text = e.clipboardData?.getData('text');
    if (text && text.trim().length > 0) {
      const detectedName = text.includes('import ') && (text.includes('def ') || text.includes('class ')) ? 'snippet.py' : 'snippet.js';
      addFileToProject(detectedName, text);
      showToast(`Code collé sous le nom ${detectedName}. Prêt pour l'analyse.`, 'success');
    }
  });

  // Sélecteur de dépôts du compte
  document.getElementById('selectUserRepo')?.addEventListener('change', (e) => {
    const val = e.target.value;
    if (val) loadRepositoryFiles(val);
  });

  // Chargement dépôt GitHub manuel
  document.getElementById('btnFetchRepo')?.addEventListener('click', handleFetchGitHubRepo);
  document.getElementById('inputRepoUrl')?.addEventListener('keydown', e => { if (e.key === 'Enter') handleFetchGitHubRepo(); });

  // Éditeur
  const codeArea = document.getElementById('codeEditorArea');
  codeArea?.addEventListener('input', () => {
    updateEditorGutter();
    window.VibeCheckFichier?.enregistrerContenu(STATE.projectFiles, STATE.currentFile.name, codeArea.value);
  });
  codeArea?.addEventListener('scroll', () => {
    const gutter = document.getElementById('editorGutter');
    if (gutter && codeArea) gutter.scrollTop = codeArea.scrollTop;
  });

  // Re-scanner
  document.getElementById('btnRescan')?.addEventListener('click', () => {
    if (operationEnCours()) return;
    if (codeArea) STATE.currentFile.code = codeArea.value;
    runFullAudit('analyse', { bouton: 'btnRescan' });
  });

  // Remédiation : aperçu des diffs, Tout corriger, Annuler
  document.getElementById('btnConfirmFix')?.addEventListener('click', applyAutomaticFixes);
  document.getElementById('btnUndoFix')?.addEventListener('click', undoAutomaticFixes);

  document.getElementById('btnDismissFix')?.addEventListener('click', () => {
    document.getElementById('fixConfirmationSection')?.classList.add('hidden');
    document.getElementById('btnUndoFix')?.classList.add('hidden');
    STATE.undoFix = null;
    afficherMessage('remediation', '', '');
  });

  // Optimisation performance & exports
  document.getElementById('btnCleanCode')?.addEventListener('click', optimiserFichierAvecIA);
  document.getElementById('btnDownload')?.addEventListener('click', downloadCurrentFile);
  document.getElementById('btnEmptyStateStart')?.addEventListener('click', () => {
    document.getElementById('inputLocalFile')?.click();
  });
  updatePrimaryActionHighlight(0);
  document.getElementById('btnDownloadReport')?.addEventListener('click', downloadReport);
  document.getElementById('btnClearHistory')?.addEventListener('click', () => {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
  });

  document.getElementById('btnExpandAll')?.addEventListener('click', () => {
    document.querySelectorAll('.vuln-detail-row').forEach(el => el.classList.remove('hidden'));
    document.querySelectorAll('.vuln-toggle-btn').forEach(el => {
      el.textContent = '▾';
      el.setAttribute('aria-expanded', 'true');
    });
  });

  document.getElementById('btnCollapseAll')?.addEventListener('click', () => {
    document.querySelectorAll('.vuln-detail-row').forEach(el => el.classList.add('hidden'));
    document.querySelectorAll('.vuln-toggle-btn').forEach(el => {
      el.textContent = '▸';
      el.setAttribute('aria-expanded', 'false');
    });
  });

  // Jauges cliquables = filtres de gravité
  document.querySelectorAll('.gauge-button').forEach(btn => {
    btn.addEventListener('click', () => {
      document.getElementById('tabFindingsOpen')?.click(); // le compteur porte sur les alertes ouvertes
      toggleSeverityFilter(btn.dataset.severity);
      if (FILTER_STATE.severity) mettreEnEvidence(document.getElementById('vulnSection'));
    });
  });

  // Recherche, tri et masquage des faux positifs
  document.getElementById('findingsSearch')?.addEventListener('input', (e) => {
    FILTER_STATE.search = e.target.value || '';
    renderFindings();
  });
  document.getElementById('findingsSort')?.addEventListener('change', (e) => {
    FILTER_STATE.sort = e.target.value;
    renderFindings();
  });
  document.getElementById('hideFalsePositives')?.addEventListener('change', (e) => {
    FILTER_STATE.hideFalsePositives = e.target.checked;
    renderFindings();
    renderDiagrams();
  });
  document.getElementById('btnResetFilters')?.addEventListener('click', resetAllFilters);

  // Onglets de statut des alertes : ouvertes / corrigées / ignorées
  document.querySelectorAll('.finding-status-tab').forEach(btn => {
    btn.addEventListener('click', () => {
      FILTER_STATE.statusTab = btn.dataset.statusTab || 'open';
      if (FILTER_STATE.statusTab === 'false_positive') FILTER_STATE.hideFalsePositives = false;
      renderFindings();
      renderStatusTabs();
    });
  });

  // Diagnostic qualité repliable
  const perfToggle = document.getElementById('btnTogglePerf');
  perfToggle?.addEventListener('click', () => {
    const list = document.getElementById('perfDetailsList');
    const expanded = perfToggle.getAttribute('aria-expanded') === 'true';
    perfToggle.setAttribute('aria-expanded', String(!expanded));
    list?.classList.toggle('hidden', expanded);
    const chevron = perfToggle.querySelector('.perf-chevron');
    if (chevron) chevron.textContent = expanded ? '▸' : '▾';
  });

  // Panneau latéral repliable
  const sidebarToggle = document.getElementById('btnToggleSidebar');
  sidebarToggle?.addEventListener('click', () => {
    const sidebar = document.getElementById('appSidebar');
    if (!sidebar) return;
    const collapsed = sidebar.classList.toggle('is-collapsed');
    sidebarToggle.setAttribute('aria-expanded', String(!collapsed));
    sidebarToggle.setAttribute('aria-label', collapsed ? 'Déplier le panneau latéral' : 'Replier le panneau latéral');
  });

  // Contrôles de Mission et de Rigueur
  initMissionAndRigorControls();
}

// ── Chargement de code ────────────────────────────────────────────────────────
function loadCodeIntoApp(code, fileName) {
  STATE.currentFile = { name: fileName, code, language: detectLanguage(fileName) };
  const area = document.getElementById('codeEditorArea');
  if (area) area.value = code;
  updateEditorGutter();
  const fileBadge = document.getElementById('missionCurrentFileBadge');
  if (fileBadge) fileBadge.textContent = fileName || 'Code direct';
  // Charger un fichier ne lance pas l'analyse : elle démarre au clic sur le bouton de lancement.
  preparePendingScan(fileName);
}

function handleDroppedFile(file) {
  if (!file) return;
  const MAX_SIZE = 1 * 1024 * 1024; // 1 Mo
  if (file.size > MAX_SIZE) {
    showToast('Fichier trop volumineux (maximum 1 Mo autorisé).', 'error');
    return;
  }
  const reader = new FileReader();
  reader.onload = (ev) => {
    if (/<title>Rapport VibeCheck/i.test(String(ev.target.result).slice(0, 2000))) {
      showToast(`${file.name} est un rapport exporté par VibeCheck, pas du code source. Importez le fichier d’origine.`, 'warning');
      return;
    }
    addFileToProject(file.name, ev.target.result);
    showToast(`Fichier ${file.name} importé et prêt pour l'analyse.`, 'success');
  };
  reader.onerror = () => {
    showToast(`Erreur lors de la lecture du fichier ${file.name}.`, 'error');
  };
  reader.readAsText(file);
}

/** Seul point d'écriture du code modifié : éditeur, fichier courant et explorateur. */
function definirCodeCourant(code) {
  const area = document.getElementById('codeEditorArea');
  if (area) area.value = code;
  STATE.currentFile.code = code;
  window.VibeCheckFichier?.enregistrerContenu(STATE.projectFiles, STATE.currentFile.name, code);
  updateEditorGutter();
}

function addFileToProject(fileName, code) {
  const existing = STATE.projectFiles.find(f => f.name === fileName);
  if (!existing) STATE.projectFiles.push({ name: fileName, path: fileName, language: detectLanguage(fileName), code });
  else {
    existing.code = code;
    delete existing.original;
  }
  loadCodeIntoApp(code, fileName);
  renderFileTree();
}

function renderFileTree() {
  const container = document.getElementById('fileTreeContainer');
  if (!container) return;

  const countBadge = document.getElementById('repoFileCount');
  if (countBadge) countBadge.textContent = `${STATE.projectFiles.length} fichier${STATE.projectFiles.length > 1 ? 's' : ''}`;

  container.textContent = ''; // Sécurité : aucun innerHTML

  // Barre supérieure : retour à la liste des dépôts
  if (STATE.user && STATE.user.provider === 'github' && USER_REPOS_CACHE.length > 0) {
    const topBar = document.createElement('div');
    topBar.className = 'px-3 py-1.5 bg-slate-800 text-[10px] text-blue-400 hover:text-blue-300 font-bold flex items-center justify-between cursor-pointer border-b border-app-border transition select-none';

    const backSpan = document.createElement('span');
    backSpan.textContent = 'Changer de dépôt';

    const repoNameSpan = document.createElement('span');
    repoNameSpan.className = 'font-mono text-slate-300 truncate max-w-[130px]';
    repoNameSpan.textContent = CURRENT_ACTIVE_REPO || '';

    topBar.appendChild(backSpan);
    topBar.appendChild(repoNameSpan);

    topBar.addEventListener('click', () => {
      renderReposInExplorer(USER_REPOS_CACHE);
    });

    container.appendChild(topBar);
  }

  if (STATE.projectFiles.length === 0) {
    const emptyDiv = document.createElement('div');
    emptyDiv.className = 'px-3 py-3 text-slate-400 text-[11px]';
    emptyDiv.textContent = 'Aucun fichier chargé.';
    container.appendChild(emptyDiv);
    return;
  }

  STATE.projectFiles.forEach(file => {
    const isActive = file.name === STATE.currentFile.name;
    const el = document.createElement('div');
    el.className = `px-3 py-2 flex items-center justify-between cursor-pointer transition text-xs ${isActive ? 'bg-app-active text-white border-l-2 border-blue-500' : 'text-slate-300 hover:bg-slate-800'}`;

    const left = document.createElement('div');
    left.className = 'flex items-center gap-2 truncate flex-1 min-w-0';

    const langBadge = document.createElement('span');
    langBadge.className = 'text-[10px] font-mono text-slate-400 flex-shrink-0';
    langBadge.textContent = file.language?.slice(0, 2).toUpperCase() || 'JS';

    const nameSpan = document.createElement('span');
    nameSpan.className = 'truncate font-mono';
    nameSpan.textContent = file.name; // textContent exclusivement !

    left.appendChild(langBadge);
    left.appendChild(nameSpan);
    el.appendChild(left);

    // Au clic sur un fichier : charge son code, sans lancer l'analyse (déclenchée par le bouton dédié)
    el.addEventListener('click', async () => {
      if (file.code) {
        loadCodeIntoApp(file.code, file.name);
      } else {
        await fetchGitHubFileContent(file);
      }
      renderFileTree();
    });

    container.appendChild(el);
  });
}

function detectLanguage(fileName) {
  if (!fileName) return 'text';
  if (fileName.endsWith('.py')) return 'python';
  if (fileName.endsWith('.js') || fileName.endsWith('.jsx')) return 'javascript';
  if (fileName.endsWith('.ts') || fileName.endsWith('.tsx')) return 'typescript';
  if (fileName.endsWith('.php')) return 'php';
  if (fileName.endsWith('.java')) return 'java';
  if (fileName.endsWith('.go')) return 'go';
  return 'text';
}

// ── Gouttière & Surlignage dynamique (Exigence 3) ─────────────────────────────
function updateEditorGutter() {
  const area = document.getElementById('codeEditorArea');
  const gutter = document.getElementById('editorGutter');
  if (!area || !gutter) return;
  const count = area.value.split('\n').length;
  gutter.textContent = ''; // Sécurité : aucun innerHTML
  const frag = document.createDocumentFragment();
  for (let i = 1; i <= count; i++) {
    const d = document.createElement('div');
    d.textContent = i;
    d.dataset.line = i;
    frag.appendChild(d);
  }
  gutter.appendChild(frag);
}

function highlightGutterLine(lineNum) {
  const gutter = document.getElementById('editorGutter');
  if (!gutter) return;
  const el = gutter.querySelector(`[data-line="${lineNum}"]`);
  if (el) {
    el.classList.add('line-vuln-gutter', 'line-vuln-highlight');
  }
}

function clearGutterHighlights() {
  const gutter = document.getElementById('editorGutter');
  if (!gutter) return;
  gutter.querySelectorAll('.line-vuln-gutter, .line-vuln-highlight').forEach(el => {
    el.classList.remove('line-vuln-gutter', 'line-vuln-highlight');
  });
}

function stopScanVisuals() {
  document.getElementById('editorScannerBeam')?.classList.add('hidden');
  STATE.isScanning = false;
  actualiserBoutons();
}

// ── Contrôles de Mode et Sélecteur de Rigueur (Contrôles segmentés) ───────────
function initMissionAndRigorControls() {
  const modeControl = document.getElementById('modeSegmentedControl');
  if (modeControl) {
    const buttons = modeControl.querySelectorAll('.segmented-btn');
    buttons.forEach(btn => {
      btn.addEventListener('click', () => {
        buttons.forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        const mode = btn.dataset.mode;
        STATE.selectedMission = mode;
        const btnText = document.getElementById('btnStartMissionText');
        if (btnText) {
          if (mode === 'analyser') btnText.textContent = "Lancer l'analyse";
          else if (mode === 'optimiser') btnText.textContent = "Lancer l'optimisation";
          else if (mode === 'durcir') btnText.textContent = "Lancer la remédiation";
        }
      });
    });
  }

  const rigorControl = document.getElementById('rigorSegmentedControl');
  if (rigorControl) {
    const buttons = rigorControl.querySelectorAll('.segmented-btn');
    buttons.forEach(btn => {
      btn.addEventListener('click', () => {
        buttons.forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        STATE.selectedRigor = btn.dataset.rigor;
        updateRigorHint(STATE.selectedRigor);
      });
    });
    updateRigorHint(STATE.selectedRigor);
  }

  document.getElementById('btnStartMission')?.addEventListener('click', () => {
    if (operationEnCours()) return;
    const area = document.getElementById('codeEditorArea');
    if (area && area.value) STATE.currentFile.code = area.value;
    startServerScan({ durcir: 'remediation', optimiser: 'optimisation' }[STATE.selectedMission] || 'analyse');
  });

  document.getElementById('btnCancelScan')?.addEventListener('click', cancelActiveScan);
}

// ── Gestionnaire de Scan Temps Réel SSE & Annulation (Exigence 1 & 3) ─────────

function renderLiveSeverityCounts() {
  SEVERITY_KEYS.forEach(sev => {
    const el = document.getElementById(LIVE_SEVERITY_IDS[sev]);
    if (el) el.textContent = LIVE_SEVERITY_COUNTS[sev] || 0;
  });
}

function setScanProgress(percent, stepName, instant = false) {
  const safePercent = Math.max(0, Math.min(100, Number(percent) || 0));
  const bar = document.getElementById('scanProgressBarFill');
  const percentText = document.getElementById('scanPercentText');
  const track = document.getElementById('scanProgressTrack');
  const step = document.getElementById('scanStepName');
  if (bar && instant) {
    bar.style.transition = 'none';
    bar.style.width = `${safePercent}%`;
    void bar.offsetWidth;
    bar.style.transition = '';
  } else if (bar) {
    bar.style.width = `${safePercent}%`;
  }
  if (percentText) percentText.textContent = `${safePercent}%`;
  if (track) track.setAttribute('aria-valuenow', String(safePercent));
  if (step && stepName) step.textContent = stepName;
}

function addLiveFindings(findings) {
  (Array.isArray(findings) ? findings : []).forEach(f => {
    if (LIVE_SEVERITY_COUNTS[f.severity] !== undefined) LIVE_SEVERITY_COUNTS[f.severity]++;
  });
  renderLiveSeverityCounts();
}

function setLiveSeverityCounts(findings) {
  LIVE_SEVERITY_COUNTS = { 'CRITIQUE': 0, 'ÉLEVÉ': 0, 'MOYEN': 0, 'FAIBLE': 0 };
  (Array.isArray(findings) ? findings : []).forEach(f => {
    if (LIVE_SEVERITY_COUNTS[f.severity] !== undefined) LIVE_SEVERITY_COUNTS[f.severity]++;
  });
  renderLiveSeverityCounts();
}

const RIGOR_INFO = {
  rapide: 'Rapide : règles haute confiance uniquement — plus rapide, moins de faux positifs.',
  standard: 'Standard : toutes les règles OWASP Top 10 sont appliquées.',
  approfondi: 'Approfondi : seconde passe sur les flux et motifs multi-lignes — plus lent, plus de faux positifs.'
};

function updateRigorHint(rigor) {
  const hint = document.getElementById('rigorHint');
  if (hint) hint.textContent = RIGOR_INFO[rigor] || RIGOR_INFO.standard;
}

function countRulesForRigor(rigor) {
  const rules = (typeof window !== 'undefined' && Array.isArray(window.OWASP_RULES)) ? window.OWASP_RULES : [];
  if (rigor === 'rapide') return rules.filter(r => (r.confidence || 'HAUTE') === 'HAUTE').length;
  return rules.length;
}

function formatScanDuration(ms) {
  const safe = Math.max(0, Number(ms) || 0);
  if (safe < 1000) return `${Math.max(1, Math.round(safe))} ms`;
  return `${(safe / 1000).toFixed(2).replace('.', ',')} s`;
}

function renderScanSummary() {
  const panel = document.getElementById('scanSummaryPanel');
  if (!panel) return;
  const stats = STATE.lastScanStats;
  if (!stats) {
    panel.classList.add('hidden');
    panel.textContent = '';
    return;
  }
  const rules = Number(stats.rulesApplied) || 0;
  const lines = Number(stats.linesAnalyzed) || 0;
  const files = Number(stats.filesScanned) || 1;
  const parts = [
    `Durée ${formatScanDuration(stats.durationMs)}`,
    `${rules} règle${rules > 1 ? 's' : ''} appliquée${rules > 1 ? 's' : ''}`,
    `${lines} ligne${lines > 1 ? 's' : ''} analysée${lines > 1 ? 's' : ''}`
  ];
  if (files > 1) parts.push(`${files} fichiers`);
  panel.textContent = parts.join(' · ');
  panel.classList.remove('hidden');
}

function resetScanProgressPanel() {
  masquerSuggestionsIA();
  if (_progressHideTimer) clearTimeout(_progressHideTimer);
  _progressHideTimer = null;
  document.getElementById('scanSummaryPanel')?.classList.add('hidden');

  const panel = document.getElementById('scanProgressPanel');
  if (panel) panel.classList.remove('hidden', 'is-finishing');
  const status = document.getElementById('scanStatusLabel');
  if (status) {
    status.textContent = 'En cours';
    status.className = 'status-running font-semibold';
  }
  const file = document.getElementById('scanCurrentFile');
  if (file) {
    file.textContent = STATE.currentFile.name || 'Code direct';
    file.classList.remove('hidden');
  }
  const findingsBadge = document.getElementById('scanLiveFindingsCount');
  if (findingsBadge) findingsBadge.textContent = '0 alerte détectée';
  LIVE_SEVERITY_COUNTS = { 'CRITIQUE': 0, 'ÉLEVÉ': 0, 'MOYEN': 0, 'FAIBLE': 0 };
  renderLiveSeverityCounts();
  setScanProgress(0, 'Initialisation du scan...', true);
}

// Prépare l'arrivée d'un nouveau fichier : interrompt un scan éventuel et
// remet le rapport en attente. L'analyse ne démarre qu'au clic sur le bouton de lancement.
function preparePendingScan(fileName) {
  masquerSuggestionsIA();
  fermerApercuOptimisation();
  effacerMessages();
  STATE.correctifsDisponibles = null;
  actualiserBoutons();
  ASSISTANT_UI?.reinitialiser();
  if (CURRENT_SSE_SOURCE) {
    CURRENT_SSE_SOURCE.close();
    CURRENT_SSE_SOURCE = null;
  }
  CURRENT_ACTIVE_SCAN_ID = null;
  if (LOCAL_SCAN_TOKEN) LOCAL_SCAN_TOKEN.cancelled = true;
  LOCAL_SCAN_TOKEN = null;
  stopScanVisuals();

  if (_progressHideTimer) {
    clearTimeout(_progressHideTimer);
    _progressHideTimer = null;
  }
  const progressPanel = document.getElementById('scanProgressPanel');
  if (progressPanel) {
    progressPanel.classList.add('hidden');
    progressPanel.classList.remove('is-finishing');
  }
  document.getElementById('scanSummaryPanel')?.classList.add('hidden');
  document.getElementById('qualityBanner')?.classList.add('hidden');
  document.getElementById('severityChart')?.classList.add('hidden');
  document.getElementById('diagramsSection')?.classList.add('hidden');
  document.getElementById('perfCard')?.classList.add('hidden');
  document.getElementById('vulnSection')?.classList.add('hidden');
  document.getElementById('fixConfirmationSection')?.classList.add('hidden');
  document.getElementById('scoreTransitionBox')?.classList.add('hidden');
  document.getElementById('btnUndoFix')?.classList.add('hidden');
  document.getElementById('fixManualMessage')?.classList.add('hidden');
  STATE.keepFixPanel = false;
  STATE.undoFix = null;
  STATE.fixesApplied = 0;
  STATE.fixesRemaining = 0;
  resetScoreDisplay();
  clearGutterHighlights();

  const empty = document.getElementById('emptyState');
  const emptyText = document.getElementById('emptyStateText');
  if (emptyText) {
    const actionLabel = document.getElementById('btnStartMissionText')?.textContent || "Lancer l'analyse";
    emptyText.textContent = `Fichier « ${fileName || 'Code direct'} » chargé et prêt. Cliquez sur « ${actionLabel} ».`;
  }
  if (empty) empty.classList.remove('hidden');
  updatePrimaryActionHighlight(0);
}

function finishScanProgressPanel(status = 'success', delay = 1000) {
  if (_progressHideTimer) clearTimeout(_progressHideTimer);
  const panel = document.getElementById('scanProgressPanel');
  if (!panel) return;
  if (status !== 'success') {
    document.getElementById('scanSummaryPanel')?.classList.add('hidden');
  }
  const label = document.getElementById('scanStatusLabel');
  if (label) {
    if (status === 'cancelled') {
      label.textContent = 'Annulé';
      label.className = 'status-canceled font-semibold';
    } else if (status === 'error') {
      label.textContent = 'Erreur';
      label.className = 'status-error font-semibold';
    } else {
      label.textContent = 'Terminé';
      label.className = 'status-success font-semibold';
    }
  }
  panel.classList.add('is-finishing');
  const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const holdDelay = status === 'success' && !reduced ? Math.max(delay, 1000) : delay;
  _progressHideTimer = setTimeout(() => {
    panel.classList.add('hidden');
    panel.classList.remove('is-finishing');
    _progressHideTimer = null;
    if (status === 'success') renderScanSummary();
  }, reduced ? (status === 'success' ? 1000 : 0) : holdDelay);
}

async function cancelActiveScan({ silencieux = false } = {}) {
  if (!CURRENT_ACTIVE_SCAN_ID) {
    if (LOCAL_SCAN_TOKEN) {
      LOCAL_SCAN_TOKEN.cancelled = true;
    }
    return;
  }
  const scanId = CURRENT_ACTIVE_SCAN_ID;
  try {
    await fetch(`${BACKEND}/api/scan/${encodeURIComponent(scanId)}/cancel`, {
      method: 'POST',
      credentials: 'include'
    });
  } catch (err) {
    console.warn('[VibeCheck Cancel Scan]', err.message);
  } finally {
    if (CURRENT_SSE_SOURCE) {
      CURRENT_SSE_SOURCE.close();
      CURRENT_SSE_SOURCE = null;
    }
    CURRENT_ACTIVE_SCAN_ID = null;
    stopScanVisuals();
    finishScanProgressPanel('cancelled', 500);
    if (!silencieux) signalerArret();
  }
}

async function appelerIA(action, corps) {
  const res = await fetch(`${BACKEND}/api/ia/${action}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify(corps)
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 404) throw new Error('le serveur exécute une ancienne version, redémarrez-le avec npm start.');
  if (!res.ok) throw new Error(data.error || `Erreur ${res.status}.`);
  return data;
}

// ── Complément IA facultatif : suggestions à vérifier, jamais comptées dans le score ──
let _iaRequete = 0;

function masquerSuggestionsIA() {
  _iaRequete++; // une réponse encore en route sera ignorée
  document.getElementById('iaSection')?.classList.add('hidden');
}

async function completerRapportAvecIA(findings, code, filename) {
  masquerSuggestionsIA();
  if (!document.getElementById('optionIA')?.checked) return;
  const requete = _iaRequete;
  const section = document.getElementById('iaSection');
  const statut = document.getElementById('iaStatut');
  const liste = document.getElementById('iaListe');
  if (!section || !statut || !liste) return;
  liste.textContent = '';
  statut.textContent = 'Recherche en cours…';
  section.classList.remove('hidden');

  try {
    const { suggestions } = await appelerIA('completer', {
      code,
      filename,
      findings: findings.map(f => ({ ruleId: f.ruleId, line: f.line }))
    });
    if (requete !== _iaRequete) return;

    statut.textContent = suggestions.length ? 'Hors score' : 'Aucune faille supplémentaire proposée';
    suggestions.forEach(s => {
      const item = document.createElement('li');
      item.className = 'ia-suggestion';
      const ajouter = (classe, contenu, balise = 'div') => {
        if (!contenu) return;
        const el = document.createElement(balise);
        el.className = classe;
        el.textContent = contenu;
        item.appendChild(el);
      };
      ajouter('ia-badge', 'Suggestion IA, à vérifier', 'span');
      ajouter('ia-titre', s.titre);
      ajouter('ia-meta', [`Ligne ${s.ligne}`, s.gravite, s.cwe].filter(Boolean).join(' · '));
      ajouter('ia-texte', s.explication);
      ajouter('ia-texte', s.correctif && `Correctif proposé : ${s.correctif}`);
      const actions = document.createElement('div');
      actions.className = 'flex justify-end gap-2 pt-1';
      item.appendChild(actions);
      ajouterCorrectifIA({ ruleId: s.cwe || 'suggestion-ia', title: s.titre, line: s.ligne }, actions, item, { suggestion: true });
      liste.appendChild(item);
    });
  } catch (err) {
    if (requete !== _iaRequete) return;
    console.warn('[Complément IA]', err.message);
    statut.textContent = 'Complément IA indisponible : le rapport reste inchangé.';
  }
}

/** options : { bouton, texte, fin: () => [etat, texte], silencieux } */
async function startServerScan(operation = 'analyse', options = {}) {
  if (!options.silencieux) effacerMessages();
  if (_propositionEnAttente) fermerApercuOptimisation();
  const codeArea = document.getElementById('codeEditorArea');
  if (codeArea && codeArea.value) {
    STATE.currentFile.code = codeArea.value;
  }
  const code = STATE.currentFile.code || '';
  if (!code.trim()) {
    afficherMessage(operation, 'echec', 'Importez d’abord un fichier ou saisissez du code dans l’éditeur.');
    return;
  }
  if (new TextEncoder().encode(code).length > 1 * 1024 * 1024) {
    afficherMessage(operation, 'echec', 'Le code dépasse le plafond d’analyse (1 Mo).');
    return;
  }

  if (CURRENT_ACTIVE_SCAN_ID) {
    await cancelActiveScan({ silencieux: true });
  }

  _scan = { operation, bouton: 'btnStartMission', ...options };
  STATE.isScanning = true;
  actualiserBoutons();

  const fileBadge = document.getElementById('missionCurrentFileBadge');
  if (fileBadge) {
    fileBadge.textContent = STATE.currentFile.name || 'Code direct';
  }

  resetScanProgressPanel();

  const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const beam = document.getElementById('editorScannerBeam');
  if (beam && !prefersReduced) {
    beam.classList.remove('hidden');
  }

  clearGutterHighlights();
  const keepFixPanel = !!STATE.keepFixPanel;
  STATE.keepFixPanel = false;
  if (!keepFixPanel) {
    document.getElementById('fixConfirmationSection')?.classList.add('hidden');
  }
  if (!options.silencieux) {
    afficherMessage(operation, 'encours', options.texte || 'Analyse du code en cours…');
    allerA(operation);
  }

  try {
    const startRes = await fetch(`${BACKEND}/api/scan/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({
        code,
        filename: STATE.currentFile.name || 'source.code',
        language: STATE.currentFile.language || 'text',
        mission: STATE.selectedMission || 'analyser',
        rigor: STATE.selectedRigor || 'standard'
      })
    });

    const startData = await startRes.json();
    if (startRes.status === 413) {
      stopScanVisuals();
      finishScanProgressPanel('error', 1200);
      afficherMessage(operation, 'echec', startData.error || 'Le code dépasse le plafond d’analyse (1 Mo).');
      return;
    }
    if (!startRes.ok || !startData.scanId) {
      throw new Error(startData.error || `Erreur de démarrage (${startRes.status})`);
    }

    const scanId = startData.scanId;
    CURRENT_ACTIVE_SCAN_ID = scanId;

    const evtSource = new EventSource(`${BACKEND}/api/scan/${encodeURIComponent(scanId)}/events`, {
      withCredentials: true
    });
    CURRENT_SSE_SOURCE = evtSource;

    evtSource.addEventListener('progress', (e) => {
      try {
        const data = JSON.parse(e.data);
        setScanProgress(data.percent, data.stepName || '');
        const currentFileEl = document.getElementById('scanCurrentFile');
        if (currentFileEl) {
          const name = data.filename || STATE.currentFile.name || 'Code direct';
          currentFileEl.textContent = data.totalFiles > 1 ? `${name} (${data.fileIndex}/${data.totalFiles})` : name;
        }
        addLiveFindings(data.newFindings);
        const findingsBadge = document.getElementById('scanLiveFindingsCount');
        if (findingsBadge) {
          findingsBadge.textContent = `${data.findingsCount} alerte${data.findingsCount > 1 ? 's' : ''} détectée${data.findingsCount > 1 ? 's' : ''}`;
        }

        if (Array.isArray(data.newFindings)) {
          data.newFindings.forEach(f => {
            if (f.line) highlightGutterLine(f.line);
          });
        }
      } catch (_) {}
    });

    evtSource.addEventListener('complete', (e) => {
      try {
        const data = JSON.parse(e.data);
        evtSource.close();
        CURRENT_SSE_SOURCE = null;
        CURRENT_ACTIVE_SCAN_ID = null;

        setScanProgress(100, 'Terminé');
        stopScanVisuals();

        STATE.perfResult = data.perfResult || { perfScore: 100, issues: [] };
        STATE.lastScanStats = {
          durationMs: data.durationMs ?? 0,
          rulesApplied: data.rulesApplied ?? countRulesForRigor(STATE.selectedRigor),
          linesAnalyzed: data.linesAnalyzed ?? String(STATE.currentFile.code || '').split('\n').length,
          filesScanned: data.filesScanned ?? 1
        };

        const precedente = STATE.derniereAnalyse;
        const quality = applyScanFindings(
          data.findings || [],
          STATE.currentFile.code || '',
          STATE.currentFile.name || 'source.code'
        );
        const openFindings = getOpenFindings();
        const openCount = openFindings.length;
        const newScore = quality.score;
        STATE.hasPreviousScan = true;
        setLiveSeverityCounts(openFindings);

        showResults();
        renderReportView(newScore, STATE.perfResult.perfScore, comparerAvec(precedente, newScore));
        terminerOperation(openCount, quality);
        completerRapportAvecIA(data.findings || [], code, STATE.currentFile.name || 'source.code');
        finishScanProgressPanel('success', 1000);
        saveToHistory({
          filename: STATE.currentFile.name || 'code_source',
          code: STATE.currentFile.code,
          findings: STATE.findings,
          perfResult: STATE.perfResult,
          score: newScore,
          vulns: openCount,
          threshold: quality.threshold,
          statuses: QUALITY.statusesForFile
            ? QUALITY.statusesForFile(STATE.findingStatuses, STATE.currentFile.name || 'code_source')
            : {},
          resolvedFindings: STATE.resolvedFindings,
          date: new Date().toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }),
          aiSummary: '',
          scanStats: STATE.lastScanStats
        });
      } catch (parseErr) {
        console.error('[SSE Complete Parse Error]', parseErr);
      }
    });

    evtSource.addEventListener('cancelled', () => {
      evtSource.close();
      CURRENT_SSE_SOURCE = null;
      CURRENT_ACTIVE_SCAN_ID = null;
      STATE.keepFixPanel = false;
      stopScanVisuals();
      finishScanProgressPanel('cancelled', 500);
      signalerArret();
    });

    evtSource.addEventListener('error', (err) => {
      evtSource.close();
      CURRENT_SSE_SOURCE = null;
      CURRENT_ACTIVE_SCAN_ID = null;
      STATE.keepFixPanel = false;
      stopScanVisuals();
      console.warn('[SSE Connection Closed or Error]', err);

      // Afficher un état d'échec visible dans le panneau de progression
      const stepNameText = document.getElementById('scanStepName');
      const percentText = document.getElementById('scanPercentText');
      const progressPanel = document.getElementById('scanProgressPanel');
      if (stepNameText) stepNameText.textContent = 'Echec de connexion au serveur';
      if (percentText) percentText.textContent = '';
      if (progressPanel) progressPanel.classList.remove('hidden');
      finishScanProgressPanel('error', 1200);

      if (!_scan.silencieux) afficherMessage(_scan.operation, 'encours', 'Serveur injoignable, analyse locale en cours…');

      // Fallback automatique vers le scan local
      runFullAuditLocal();
    });

  } catch (err) {
    stopScanVisuals();
    console.warn('[Fallback Local Scan]', err.message);
    if (!_scan.silencieux) afficherMessage(_scan.operation, 'encours', 'Serveur indisponible, analyse locale en cours…');
    runFullAuditLocal();
  }
}

async function runFullAuditLocal() {
  const code = STATE.currentFile.code || '';
  const filename = STATE.currentFile.name || 'source.code';
  const scanStartedAt = Date.now();
  const token = { cancelled: false };
  LOCAL_SCAN_TOKEN = token;
  STATE.isScanning = true;
  actualiserBoutons();
  resetScanProgressPanel();
  let findings = [];

  try {
    const asyncScan = typeof window !== 'undefined' ? window.scanCodeAsync : null;
    if (typeof asyncScan === 'function') {
      const localRigor = STATE.selectedRigor || 'standard';
      const localSteps = Math.max(1, countRulesForRigor(localRigor) + (localRigor === 'approfondi' ? 1 : 0));
      const localDelayMs = Math.max(0, Math.min(200, Math.floor(3600 / localSteps)));
      const result = await asyncScan(code, filename, (progress) => {
        if (token.cancelled) return;
        const total = Math.max(1, progress.totalSteps || 1);
        const percent = Math.min(99, Math.round(((progress.stepIndex || 1) / total) * 100));
        setScanProgress(percent, progress.stepName || 'Analyse locale...');
        const localFileEl = document.getElementById('scanCurrentFile');
        if (localFileEl) localFileEl.textContent = progress.filename || filename;
        addLiveFindings(progress.newFindings);
        (progress.newFindings || []).forEach(f => { if (f.line) highlightGutterLine(f.line); });
      }, { rigor: localRigor, shouldStop: () => token.cancelled, stepDelayMs: localDelayMs });

      if (result.cancelled || token.cancelled) {
        // Fichier changé entre-temps : rien à annoncer pour le nouveau
        if (LOCAL_SCAN_TOKEN !== token) return;
        finishScanProgressPanel('cancelled', 500);
        signalerArret();
        return;
      }
      findings = result.findings || [];
    } else {
      const scanFn = (typeof scanCode === 'function') ? scanCode : (typeof window !== 'undefined' ? window.scanCode : null);
      findings = scanFn ? scanFn(code, filename) : [];
    }
  } catch (err) {
    console.warn('[Local Scan Error]', err.message);
    if (!_scan.silencieux) afficherMessage(_scan.operation, 'echec', `Analyse impossible : ${err.message}`);
    finishScanProgressPanel('error', 1200);
    return;
  } finally {
    if (LOCAL_SCAN_TOKEN === token) {
      LOCAL_SCAN_TOKEN = null;
      STATE.isScanning = false;
      actualiserBoutons();
    }
  }

  setScanProgress(100, 'Terminé');

  const lines = code.split('\n');
  // Même calcul que le serveur : le score ne dépend pas de l'endroit où l'analyse tourne
  STATE.perfResult = window.VibeCheckOptimisation?.analyserOptimisation(code, filename) || { perfScore: 100, issues: [] };

  const precedente = STATE.derniereAnalyse;
  const quality = applyScanFindings(findings, code, filename);
  const openFindings = getOpenFindings();
  const openCount = openFindings.length;
  const secScore = quality.score;
  STATE.hasPreviousScan = true;
  setLiveSeverityCounts(openFindings);
  STATE.lastScanStats = {
    durationMs: Date.now() - scanStartedAt,
    rulesApplied: countRulesForRigor(STATE.selectedRigor || 'standard'),
    linesAnalyzed: lines.length,
    filesScanned: 1
  };

  showResults();
  renderReportView(secScore, STATE.perfResult.perfScore, comparerAvec(precedente, secScore));
  terminerOperation(openCount, quality);
  completerRapportAvecIA(findings, code, filename);
  finishScanProgressPanel('success', 1000);
}

function runFullAudit(operation, options) {
  startServerScan(operation, options);
}

// ── Rendu du rapport d'audit ──────────────────────────────────────────────────
function renderReportView(secScore, perfScore, comparaison) {
  const oldScore = comparaison?.securiteAvant;
  const sc = el => document.getElementById(el);
  const quality = recomputeQualityState();
  secScore = quality.score;

  document.getElementById('emptyState')?.classList.add('hidden');
  document.getElementById('severityChart')?.classList.remove('hidden');
  document.getElementById('diagramsSection')?.classList.remove('hidden');
  document.getElementById('perfCard')?.classList.remove('hidden');
  document.getElementById('vulnSection')?.classList.remove('hidden');

  // Scores sidebar (statique, sans animation)
  const scoreOwasp = sc('scoreOwasp');
  if (scoreOwasp) {
    scoreOwasp.textContent = `${secScore} / 100`;
    scoreOwasp.className = `text-xs font-semibold font-mono ${secScore >= 80 ? 'text-emerald-400' : secScore >= 50 ? 'text-amber-400' : 'text-red-400'}`;
  }

  const scorePerf = sc('scorePerf');
  if (scorePerf) {
    scorePerf.textContent = `${perfScore} / 100`;
    scorePerf.className = `text-xs font-semibold font-mono ${perfScore >= 80 ? 'text-emerald-400' : 'text-amber-400'}`;
  }

  // Affichage du score avant et après en texte (sans animation)
  const transitionBox = sc('scoreTransitionBox');
  const transitionText = sc('scoreTransitionText');
  if (transitionBox && transitionText) {
    transitionBox.classList.remove('hidden');
    transitionText.textContent = comparaison?.texte || `Sécurité : ${secScore}/100 · Performance : ${perfScore}/100`;
  }

  const risk = sc('badgeGlobalRisk');
  if (risk) {
    if (secScore >= 85) {
      risk.textContent = 'Conforme';
      risk.className = 'text-[11px] font-mono px-1.5 py-0.5 rounded-tool border border-emerald-800 text-emerald-400';
    } else if (secScore >= 60) {
      risk.textContent = 'Risque modéré';
      risk.className = 'text-[11px] font-mono px-1.5 py-0.5 rounded-tool border border-amber-800 text-amber-400';
    } else {
      risk.textContent = 'Risque élevé';
      risk.className = 'text-[11px] font-mono px-1.5 py-0.5 rounded-tool border border-red-800 text-red-400';
    }
  }

  // Jauges SVG : uniquement les alertes encore ouvertes
  const openFindings = getOpenFindings();
  const counts = { CRITIQUE: 0, 'ÉLEVÉ': 0, MOYEN: 0, FAIBLE: 0 };
  openFindings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });
  const total = openFindings.length;
  const maxCount = Math.max(...Object.values(counts), 1);

  const totalLabel = sc('chartTotalLabel');
  if (totalLabel) totalLabel.textContent = `${total} alerte${total > 1 ? 's' : ''} ouverte${total > 1 ? 's' : ''}`;

  const GAUGE_IDS = { 'CRITIQUE': 'gaugeCritique', 'ÉLEVÉ': 'gaugeEleve', 'MOYEN': 'gaugeMoyen', 'FAIBLE': 'gaugeFaible' };
  const COUNT_IDS = { 'CRITIQUE': 'countCritique', 'ÉLEVÉ': 'countEleve', 'MOYEN': 'countMoyen', 'FAIBLE': 'countFaible' };
  SEVERITY_ORDER.forEach(sev => {
    const cnt = counts[sev] || 0;
    const gauge = sc(GAUGE_IDS[sev]);
    if (gauge) {
      gauge.setAttribute('stroke-dasharray', String(GAUGE_CIRCUMFERENCE));
      gauge.setAttribute('stroke-dashoffset', String(GAUGE_CIRCUMFERENCE * (1 - cnt / maxCount)));
    }
    animateCount(sc(COUNT_IDS[sev]), cnt);
  });

  // Score de sécurité (0 -> valeur en 0,8 s) + anneau coloré + delta
  animateCount(sc('securityScoreValue'), secScore, 800, true);
  const scoreRing = sc('securityScoreRing');
  if (scoreRing) {
    const ringCirc = 213.6;
    const clamped = Math.max(0, Math.min(100, Number(secScore) || 0));
    const offset = ringCirc * (1 - clamped / 100);
    const tier = clamped < 50 ? 'is-low' : clamped < 80 ? 'is-mid' : 'is-high';
    scoreRing.setAttribute('stroke-dasharray', String(ringCirc));
    scoreRing.className.baseVal = `score-ring-fill ${tier}`;
    requestAnimationFrame(() => scoreRing.setAttribute('stroke-dashoffset', String(offset)));
  }
  const deltaBox = sc('scoreDelta');
  if (deltaBox) {
    if (oldScore !== undefined && oldScore !== null) {
      const diff = secScore - oldScore;
      deltaBox.classList.remove('hidden', 'is-gain-flash');
      deltaBox.className = `score-delta ${diff > 0 ? 'score-up' : diff < 0 ? 'score-down' : 'score-flat'}`;
      deltaBox.textContent = diff === 0
        ? (comparaison.modifie ? '= stable vs analyse précédente' : 'Aucune modification')
        : `${oldScore} → ${secScore} (${diff > 0 ? '+' : ''}${diff} pt${Math.abs(diff) > 1 ? 's' : ''})`;
      if (diff > 0) {
        void deltaBox.offsetWidth;
        deltaBox.classList.add('is-gain-flash');
      }
    } else {
      deltaBox.classList.add('hidden');
      deltaBox.textContent = '';
    }
  }

  updateGaugeActiveState();

  const urgent = counts['CRITIQUE'] + counts['ÉLEVÉ'];
  let summary = '';
  if (total === 0) summary = `Aucune alerte ouverte. Score de sécurité : ${secScore}/100.`;
  else if (urgent > 0) summary = `${urgent} alerte${urgent > 1 ? 's' : ''} prioritaire${urgent > 1 ? 's' : ''} (Critique / Élevé). Score de sécurité : ${secScore}/100.`;
  else summary = `${total} alerte${total > 1 ? 's' : ''} ouverte${total > 1 ? 's' : ''} de sévérité moyenne ou faible. Score de sécurité : ${secScore}/100.`;
  const summaryEl = sc('chartSummaryText');
  if (summaryEl) summaryEl.textContent = summary;

  renderQualityBanner();
  renderFindings();
  renderDiagrams();
  ASSISTANT_UI?.mettreAJourAlertes(STATE.findings);

  // Diagnostics Performance
  const perfC = sc('perfDetailsList');
  perfC.textContent = ''; // Sécurité : aucun innerHTML
  if (STATE.perfResult.issues.length === 0) {
    const s = document.createElement('div');
    s.className = 'text-emerald-400 text-xs font-mono p-2 bg-app-bg border border-app-border rounded-tool';
    s.textContent = 'Aucun problème de performance ou de qualité détecté.';
    perfC.appendChild(s);
  } else {
    STATE.perfResult.issues.forEach(i => {
      const row = document.createElement('div');
      row.className = 'flex items-center justify-between text-xs p-2 bg-app-bg rounded-tool border border-app-border font-mono';
      const t = document.createElement('span');
      t.className = 'text-amber-300';
      t.textContent = i.title;
      const d = document.createElement('span');
      d.className = 'text-slate-400';
      d.textContent = i.desc;
      row.appendChild(t);
      row.appendChild(d);
      perfC.appendChild(row);
    });
  }

  // La liste interactive est rendue par renderFindings() (filtres, tri, détails).
}

// ── Helpers d'affichage : compteurs animés, filtres et liste interactive ──────

function animateCount(el, target, duration = 420, fromZero = false) {
  if (!el) return;
  const safeTarget = Math.max(0, Number(target) || 0);
  const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const current = fromZero ? 0 : Number(el.textContent);
  if (reduced || !Number.isFinite(current) || (!fromZero && current === safeTarget)) {
    el.textContent = String(safeTarget);
    return;
  }
  if (el._countRaf) cancelAnimationFrame(el._countRaf);
  const start = current;
  const t0 = performance.now();
  const step = (now) => {
    const p = Math.min(1, (now - t0) / duration);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = String(Math.round(start + (safeTarget - start) * eased));
    if (p < 1) {
      el._countRaf = requestAnimationFrame(step);
    } else {
      el._countRaf = null;
      el.textContent = String(safeTarget);
    }
  };
  el._countRaf = requestAnimationFrame(step);
}

function isLikelyFalsePositive(f) {
  if (!f) return false;
  return f.falsePositive === true || f.isFalsePositive === true || f.status === 'false_positive';
}

function findingFileKey(f) {
  return f.file || f.filename || STATE.currentFile?.name || 'source.code';
}

function findingCategoryKey(f) {
  return f.category || f.cwe || 'Non classé';
}

function getVisibleFindings() {
  const query = FILTER_STATE.search.trim().toLowerCase();
  const tabStatus = FILTER_STATE.statusTab || 'open';
  const list = STATE.findings.filter(f => {
    if ((f.status || 'open') !== tabStatus) return false;
    if (FILTER_STATE.severity && f.severity !== FILTER_STATE.severity) return false;
    if (FILTER_STATE.category && findingCategoryKey(f) !== FILTER_STATE.category) return false;
    if (FILTER_STATE.file && findingFileKey(f) !== FILTER_STATE.file) return false;
    if (FILTER_STATE.hideFalsePositives && isLikelyFalsePositive(f)) return false;
    if (!query) return true;
    return [f.title, f.desc, f.cwe, f.ruleId, f.category, f.snippet, String(f.line), findingFileKey(f)]
      .filter(Boolean).join(' ').toLowerCase().includes(query);
  });
  if (FILTER_STATE.sort === 'line') {
    list.sort((a, b) => (a.line || 0) - (b.line || 0));
  } else if (FILTER_STATE.sort === 'rule') {
    list.sort((a, b) => String(a.cwe || a.ruleId || '').localeCompare(String(b.cwe || b.ruleId || '')));
  } else {
    list.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  }
  return list;
}

function updateGaugeActiveState() {
  const counts = { CRITIQUE: 0, 'ÉLEVÉ': 0, MOYEN: 0, FAIBLE: 0 };
  getOpenFindings().forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });
  document.querySelectorAll('.gauge-button').forEach(btn => {
    const sev = btn.dataset.severity;
    const active = FILTER_STATE.severity === sev;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    btn.setAttribute('aria-label', `Filtrer les alertes ouvertes ${sev} : ${counts[sev] || 0}${active ? ' (filtre actif)' : ''}`);
  });
}

function updateFilterUI() {
  const bar = document.getElementById('activeFilterBar');
  const text = document.getElementById('activeFilterText');
  const hasFilter = !!FILTER_STATE.severity || !!FILTER_STATE.search.trim() || FILTER_STATE.hideFalsePositives || !!FILTER_STATE.category || !!FILTER_STATE.file;
  if (bar) bar.classList.toggle('hidden', !hasFilter);
  if (text) {
    const parts = [];
    if (FILTER_STATE.severity) parts.push(`gravité ${FILTER_STATE.severity}`);
    if (FILTER_STATE.category) parts.push(`catégorie ${FILTER_STATE.category}`);
    if (FILTER_STATE.file) parts.push(`fichier ${FILTER_STATE.file}`);
    if (FILTER_STATE.search.trim()) parts.push(`recherche « ${FILTER_STATE.search.trim()} »`);
    if (FILTER_STATE.hideFalsePositives) parts.push('faux positifs masqués');
    text.textContent = hasFilter ? `Filtres actifs : ${parts.join(' · ')}` : '';
  }
  const fpCount = document.getElementById('falsePositiveCount');
  if (fpCount) {
    const n = getFindingsByStatus('false_positive').length;
    fpCount.textContent = `(${n})`;
  }
  const search = document.getElementById('findingsSearch');
  if (search && search.value !== FILTER_STATE.search) search.value = FILTER_STATE.search;
  const sort = document.getElementById('findingsSort');
  if (sort) sort.value = FILTER_STATE.sort;
  const fp = document.getElementById('hideFalsePositives');
  if (fp) fp.checked = FILTER_STATE.hideFalsePositives;
}

// ── Diagrammes interactifs (donut, catégories, fichiers, courbe de score) ─────

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, String(v)));
  return el;
}

function resetAllFilters() {
  FILTER_STATE.severity = null;
  FILTER_STATE.category = null;
  FILTER_STATE.file = null;
  FILTER_STATE.search = '';
  FILTER_STATE.sort = 'severity';
  FILTER_STATE.hideFalsePositives = false;
  FILTER_STATE.statusTab = 'open';
  updateGaugeActiveState();
  renderFindings();
  renderDiagrams();
}

function applyDiagramFilters() {
  updateGaugeActiveState();
  renderDiagrams();
  renderFindings();
}

function toggleSeverityFilter(sev) {
  FILTER_STATE.severity = FILTER_STATE.severity === sev ? null : sev;
  applyDiagramFilters();
}

function toggleCategoryFilter(cat) {
  FILTER_STATE.category = FILTER_STATE.category === cat ? null : cat;
  applyDiagramFilters();
}

function toggleFileFilter(file) {
  FILTER_STATE.file = FILTER_STATE.file === file ? null : file;
  applyDiagramFilters();
}

function renderSeverityDonut() {
  const svg = document.getElementById('donutSeverity');
  const legend = document.getElementById('donutLegend');
  if (!svg || !legend) return;
  svg.textContent = '';
  legend.textContent = '';

  const counts = { CRITIQUE: 0, 'ÉLEVÉ': 0, MOYEN: 0, FAIBLE: 0 };
  const openFindings = getOpenFindings();
  openFindings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });
  const total = openFindings.length;
  const r = 44;
  const c = 2 * Math.PI * r;

  svg.appendChild(svgEl('circle', { cx: 60, cy: 60, r, fill: 'none', stroke: '#21262d', 'stroke-width': 14 }));

  if (total > 0) {
    let offset = 0;
    SEVERITY_ORDER.forEach(sev => {
      const cnt = counts[sev] || 0;
      if (!cnt) return;
      const seg = c * (cnt / total);
      const active = FILTER_STATE.severity === sev;
      const circle = svgEl('circle', {
        cx: 60, cy: 60, r, fill: 'none', stroke: SEVERITY_COLORS[sev], 'stroke-width': 14,
        'stroke-dasharray': `${seg} ${c - seg}`, 'stroke-dashoffset': String(-offset),
        transform: 'rotate(-90 60 60)', tabindex: '0', role: 'button',
        class: `donut-seg${active ? ' is-active' : ''}`,
        'aria-label': `Filtrer ${sev} : ${cnt} alerte${cnt > 1 ? 's' : ''} ouverte${cnt > 1 ? 's' : ''}${active ? ' (filtre actif)' : ''}`,
        'data-severity': sev
      });
      const title = svgEl('title');
      title.textContent = `${sev} : ${cnt} (${Math.round((cnt / total) * 100)} %)`;
      circle.appendChild(title);
      circle.addEventListener('click', () => toggleSeverityFilter(sev));
      circle.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleSeverityFilter(sev); }
      });
      svg.appendChild(circle);
      offset += seg;
    });
  }

  const totalTxt = svgEl('text', { x: 60, y: 58, 'text-anchor': 'middle', class: 'donut-total' });
  totalTxt.textContent = String(total);
  const subTxt = svgEl('text', { x: 60, y: 72, 'text-anchor': 'middle', class: 'donut-sub' });
  subTxt.textContent = total > 1 ? 'alertes' : 'alerte';
  svg.appendChild(totalTxt);
  svg.appendChild(subTxt);

  SEVERITY_ORDER.forEach(sev => {
    const cnt = counts[sev] || 0;
    const active = FILTER_STATE.severity === sev;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `donut-legend-btn${active ? ' is-active' : ''}`;
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    btn.setAttribute('aria-label', `Filtrer ${sev} : ${cnt} alerte${cnt > 1 ? 's' : ''} ouverte${cnt > 1 ? 's' : ''}${active ? ' (filtre actif)' : ''}`);
    const swatch = document.createElement('span');
    swatch.className = 'donut-swatch';
    swatch.style.background = SEVERITY_COLORS[sev];
    swatch.setAttribute('aria-hidden', 'true');
    const lbl = document.createElement('span');
    lbl.className = 'donut-legend-label';
    lbl.textContent = sev;
    const num = document.createElement('strong');
    num.className = 'donut-legend-count';
    num.textContent = String(cnt);
    btn.appendChild(swatch);
    btn.appendChild(lbl);
    btn.appendChild(num);
    btn.addEventListener('click', () => toggleSeverityFilter(sev));
    legend.appendChild(btn);
  });
}

function renderBarList(containerId, items, activeValue, onSelect, emptyText) {
  const container = document.getElementById(containerId);
  if (!container) return;
  container.textContent = '';
  if (items.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'diagram-empty';
    empty.textContent = emptyText;
    container.appendChild(empty);
    return;
  }
  const max = Math.max(...items.map(i => i.count), 1);
  items.forEach(item => {
    const active = activeValue === item.key;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `diagram-bar-btn${active ? ' is-active' : ''}`;
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    btn.setAttribute('aria-label', `${item.label} : ${item.count} alerte${item.count > 1 ? 's' : ''} ouverte${item.count > 1 ? 's' : ''}${item.hint ? ` (${item.hint})` : ''}${active ? ', filtre actif' : ''}`);
    if (item.hint) btn.title = `${item.label} — ${item.hint}`;

    const head = document.createElement('span');
    head.className = 'diagram-bar-head';
    const label = document.createElement('span');
    label.className = 'diagram-bar-label';
    label.textContent = item.label;
    const count = document.createElement('span');
    count.className = 'diagram-bar-count';
    count.textContent = String(item.count);
    head.appendChild(label);
    head.appendChild(count);

    const track = document.createElement('span');
    track.className = 'diagram-bar-track';
    const fill = document.createElement('span');
    fill.className = 'diagram-bar-fill';
    fill.style.width = `${Math.round((item.count / max) * 100)}%`;
    track.appendChild(fill);

    btn.appendChild(head);
    btn.appendChild(track);
    btn.addEventListener('click', () => onSelect(item.key));
    container.appendChild(btn);
  });
}

function renderCategoryBars() {
  const map = new Map();
  getOpenFindings().forEach(f => {
    const key = findingCategoryKey(f);
    if (!map.has(key)) map.set(key, { count: 0, cwes: new Set() });
    const entry = map.get(key);
    entry.count++;
    if (f.cwe) entry.cwes.add(f.cwe);
  });
  const items = Array.from(map.entries())
    .map(([key, v]) => ({ key, label: key, count: v.count, hint: Array.from(v.cwes).join(', ') }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
  renderBarList('categoryBars', items, FILTER_STATE.category, toggleCategoryFilter, 'Aucune catégorie détectée.');
}

function renderFileBars() {
  const map = new Map();
  getOpenFindings().forEach(f => {
    const key = findingFileKey(f);
    map.set(key, (map.get(key) || 0) + 1);
  });
  const items = Array.from(map.entries())
    .map(([key, count]) => ({ key, label: key, count, hint: '' }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
  renderBarList('fileBars', items, FILTER_STATE.file, toggleFileFilter, 'Aucun fichier analysé.');
}

function renderScoreCurve() {
  const wrap = document.getElementById('scoreCurveWrap');
  if (!wrap) return;
  wrap.textContent = '';

  const hist = loadHistory().slice(0, 10).reverse();
  const points = hist.map(h => ({
    score: Number(h.score) || 0,
    label: h.filename || 'Analyse',
    date: h.date || '',
    entry: h
  }));
  const currentScore = Number(STATE.lastSecScore) || 0;
  if (points.length === 0 || points[points.length - 1].score !== currentScore) {
    points.push({
      score: currentScore,
      label: STATE.currentFile?.name || 'Analyse actuelle',
      date: 'Maintenant',
      entry: null
    });
  }

  const W = 320, H = 104, padX = 18, padY = 14;
  const plotW = W - padX * 2, plotH = H - padY * 2;
  const xFor = i => points.length === 1 ? W / 2 : padX + (i * plotW / (points.length - 1));
  const yFor = s => padY + ((100 - Math.max(0, Math.min(100, s))) / 100) * plotH;

  const svg = svgEl('svg', {
    viewBox: `0 0 ${W} ${H}`, class: 'score-curve-svg', role: 'group',
    'aria-label': 'Courbe du score de sécurité sur les dernières analyses'
  });

  [0, 50, 100].forEach(val => {
    const y = yFor(val);
    svg.appendChild(svgEl('line', { x1: padX, y1: y, x2: W - padX, y2: y, class: 'score-curve-grid' }));
    const t = svgEl('text', { x: 2, y: y + 3, class: 'score-curve-axis' });
    t.textContent = String(val);
    svg.appendChild(t);
  });

  const coords = points.map((p, i) => `${xFor(i).toFixed(1)},${yFor(p.score).toFixed(1)}`);
  svg.appendChild(svgEl('polyline', { points: coords.join(' '), class: 'score-curve-line' }));

  points.forEach((p, i) => {
    const x = xFor(i), y = yFor(p.score);
    const clickable = !!p.entry;
    const dot = svgEl('circle', {
      cx: x, cy: y, r: clickable ? 4.5 : 5.5,
      class: `score-curve-dot${clickable ? ' is-clickable' : ''}${!clickable ? ' is-current' : ''}`,
      tabindex: '0', role: clickable ? 'button' : 'img',
      'aria-label': `Score ${p.score}/100 — ${p.label}${p.date ? ` (${p.date})` : ''}${clickable ? ', cliquer pour restaurer cette analyse' : ', analyse actuelle'}`
    });
    const title = svgEl('title');
    title.textContent = `${p.score}/100 — ${p.label}${p.date ? ` (${p.date})` : ''}`;
    dot.appendChild(title);
    if (clickable) {
      const activate = () => restoreFromHistory(p.entry);
      dot.addEventListener('click', activate);
      dot.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); activate(); }
      });
    }
    svg.appendChild(dot);
  });

  wrap.appendChild(svg);
}

function renderDiagrams() {
  const section = document.getElementById('diagramsSection');
  if (!section) return;
  section.classList.remove('hidden');
  renderSeverityDonut();
  renderCategoryBars();
  renderFileBars();
  renderScoreCurve();
}

function getAideGuidee(finding) {
  const engine = window.VibeCheckCorrecteur;
  if (!engine || typeof engine.aideManuelle !== 'function') return null;
  try {
    const aide = engine.aideManuelle(finding.ruleId, {
      code: STATE.currentFile.code || '',
      fichier: STATE.currentFile.name || '',
      line: (finding.status || 'open') === 'open' ? finding.line : undefined
    });
    return aide && aide.aAdapter ? aide : null;
  } catch (_) {
    return null;
  }
}

function copierDansPressePapiers(texte) {
  const valeur = String(texte || '');
  return new Promise(resolve => {
    const secours = () => {
      try {
        const zone = document.createElement('textarea');
        zone.value = valeur;
        zone.setAttribute('readonly', '');
        zone.style.position = 'fixed';
        zone.style.opacity = '0';
        document.body.appendChild(zone);
        zone.select();
        const ok = typeof document.execCommand === 'function' && document.execCommand('copy');
        zone.remove();
        resolve(Boolean(ok));
      } catch (_) {
        resolve(false);
      }
    };
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        navigator.clipboard.writeText(valeur).then(() => resolve(true), secours);
        return;
      }
    } catch (_) {}
    secours();
  });
}

function renderFindings() {
  const container = document.getElementById('vulnListContainer');
  if (!container) return;
  container.textContent = '';
  updateFilterUI();
  renderStatusTabs();

  const total = STATE.findings.length;
  const activeStatus = FILTER_STATE.statusTab || 'open';
  const statusTotals = {
    open: getOpenFindings().length,
    fixed: getFindingsByStatus('fixed').length,
    false_positive: getFindingsByStatus('false_positive').length
  };
  const tabTotal = statusTotals[activeStatus] || 0;
  const visible = getVisibleFindings();
  const fileName = STATE.currentFile?.name || 'source.code';
  const statusLabelText = activeStatus === 'open'
    ? 'ouverte' + (tabTotal > 1 ? 's' : '')
    : activeStatus === 'fixed'
      ? 'corrigée' + (tabTotal > 1 ? 's' : '')
      : 'ignorée' + (tabTotal > 1 ? 's' : '');

  const summaryCount = document.getElementById('vulnSummaryCount');
  if (summaryCount) {
    summaryCount.textContent = visible.length === tabTotal
      ? `${tabTotal} alerte${tabTotal > 1 ? 's' : ''} ${statusLabelText}`
      : `${visible.length} / ${tabTotal} alerte${tabTotal > 1 ? 's' : ''} ${statusLabelText}`;
  }

  if (total === 0) {
    const emptyBox = document.createElement('div');
    emptyBox.className = 'p-6 text-center text-emerald-400 text-xs font-mono';
    emptyBox.textContent = 'Aucune faille ouverte détectée.';
    container.appendChild(emptyBox);
    return;
  }

  if (visible.length === 0) {
    const hasFilter = !!FILTER_STATE.severity || !!FILTER_STATE.search.trim() || FILTER_STATE.hideFalsePositives || !!FILTER_STATE.category || !!FILTER_STATE.file;
    const emptyMessages = {
      open: 'Aucune faille ouverte détectée.',
      fixed: 'Aucune alerte corrigée.',
      false_positive: 'Aucune alerte ignorée : les faux positifs justifiés apparaîtront ici.'
    };
    const emptyBox = document.createElement('div');
    emptyBox.className = 'p-6 text-center text-slate-400 text-xs font-sans space-y-2';
    const msg = document.createElement('div');
    msg.textContent = hasFilter
      ? 'Aucune alerte ne correspond aux filtres actifs.'
      : (emptyMessages[activeStatus] || 'Aucune alerte.');
    emptyBox.appendChild(msg);
    if (hasFilter) {
      const reset = document.createElement('button');
      reset.type = 'button';
      reset.className = 'active-filter-reset';
      reset.textContent = 'Réinitialiser les filtres';
      reset.addEventListener('click', resetAllFilters);
      emptyBox.appendChild(reset);
    }
    container.appendChild(emptyBox);
    return;
  }

  const table = document.createElement('table');
  table.className = 'findings-table font-mono w-full text-left';

  const thead = document.createElement('thead');
  const trHead = document.createElement('tr');
  [
    { text: 'Gravité', width: 'w-28' },
    { text: 'Règle / CWE', width: 'w-36' },
    { text: 'Fichier', width: 'w-44' },
    { text: 'Description', width: 'flex-1' },
    { text: '', width: 'w-8' }
  ].forEach(col => {
    const th = document.createElement('th');
    th.className = `${col.width} text-[11px] font-semibold text-slate-400 p-2 border-b border-app-border`;
    th.textContent = col.text;
    trHead.appendChild(th);
  });
  thead.appendChild(trHead);
  table.appendChild(thead);

  const tbody = document.createElement('tbody');
  const ICONS = { 'CRITIQUE': '⛔', 'ÉLEVÉ': '▲', 'MOYEN': '●', 'FAIBLE': 'ℹ' };
  const BADGES = { 'CRITIQUE': 'badge-critique', 'ÉLEVÉ': 'badge-eleve', 'MOYEN': 'badge-moyen', 'FAIBLE': 'badge-faible' };

  const SEV_BORDER_CLASS = {
    'CRITIQUE': 'sev-border-critique',
    'ÉLEVÉ': 'sev-border-eleve',
    'MOYEN': 'sev-border-moyen',
    'FAIBLE': 'sev-border-faible'
  };
  visible.forEach((f, index) => {
    const detailId = `finding-detail-${index}`;
    const tr = document.createElement('tr');
    tr.className = `finding-row ${SEV_BORDER_CLASS[f.severity] || 'sev-border-faible'} border-b border-app-border/40 hover:bg-app-bg cursor-pointer`;
    tr.style.setProperty('--row-delay', `${Math.min(index * 40, 400)}ms`);

    // 1. Gravité : icône + libellé
    const tdSev = document.createElement('td');
    tdSev.className = 'p-2';
    const badge = document.createElement('span');
    badge.className = `${BADGES[f.severity] || 'badge-faible'} rounded-tool inline-flex items-center gap-1 text-[10px] font-mono`;
    const icon = document.createElement('span');
    icon.className = 'finding-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = ICONS[f.severity] || '•';
    const label = document.createElement('span');
    label.textContent = f.severity;
    badge.appendChild(icon);
    badge.appendChild(label);
    tdSev.appendChild(badge);
    if ((f.status || 'open') === 'fixed') {
      const check = document.createElement('span');
      check.className = 'finding-fixed-check';
      check.setAttribute('aria-label', 'Corrigée');
      check.textContent = '✓';
      tdSev.appendChild(check);
    }
    tr.appendChild(tdSev);

    // 2. Règle / CWE
    const tdRule = document.createElement('td');
    tdRule.className = 'p-2 text-slate-400 text-xs';
    const cweLine = document.createElement('div');
    cweLine.className = 'text-slate-300';
    cweLine.textContent = f.cwe || f.ruleId || 'OWASP';
    const ruleLine = document.createElement('div');
    ruleLine.className = 'text-[10px] text-slate-500 truncate max-w-[140px]';
    ruleLine.textContent = f.ruleId || f.category || '';
    tdRule.appendChild(cweLine);
    tdRule.appendChild(ruleLine);
    tr.appendChild(tdRule);

    // 3. Fichier : ligne
    const tdFile = document.createElement('td');
    tdFile.className = 'p-2';
    const btnFile = document.createElement('button');
    btnFile.type = 'button';
    btnFile.className = 'finding-file-link';
    btnFile.textContent = `${fileName}:${f.line}`;
    btnFile.setAttribute('aria-label', `Ouvrir ${fileName} à la ligne ${f.line} dans l'éditeur`);
    btnFile.addEventListener('click', (e) => {
      e.stopPropagation();
      switchTab('editor');
      highlightEditorLine(f.line);
    });
    tdFile.appendChild(btnFile);
    tr.appendChild(tdFile);

    // 4. Description + confiance
    const tdDesc = document.createElement('td');
    tdDesc.className = 'p-2 text-slate-200 text-xs font-sans';
    const titleLine = document.createElement('div');
    titleLine.textContent = f.title;
    const confLine = document.createElement('div');
    confLine.className = 'text-[10px] text-slate-500 font-mono';
    confLine.textContent = `Confiance ${f.confidence || 'HAUTE'}${isLikelyFalsePositive(f) ? ' · faux positif justifié' : ''}`;
    tdDesc.appendChild(titleLine);
    tdDesc.appendChild(confLine);
    if (f.status === 'false_positive' && f.statusReason) {
      const reasonLine = document.createElement('div');
      reasonLine.className = 'finding-status-reason';
      reasonLine.textContent = `Raison : ${f.statusReason}`;
      tdDesc.appendChild(reasonLine);
    }
    tr.appendChild(tdDesc);

    // 5. Bouton de dépliage
    const tdAction = document.createElement('td');
    tdAction.className = 'p-2 text-right';
    const btnToggle = document.createElement('button');
    btnToggle.type = 'button';
    btnToggle.className = 'vuln-toggle-btn finding-expand-btn';
    btnToggle.textContent = '▸';
    btnToggle.setAttribute('aria-expanded', 'false');
    btnToggle.setAttribute('aria-controls', detailId);
    btnToggle.setAttribute('aria-label', `Afficher les détails de ${f.title}`);
    tdAction.appendChild(btnToggle);
    tr.appendChild(tdAction);

    // Ligne de détails
    const trDetail = document.createElement('tr');
    trDetail.className = 'vuln-detail-row hidden bg-app-bg border-b border-app-border';
    trDetail.id = detailId;
    const tdDetail = document.createElement('td');
    tdDetail.colSpan = 5;
    tdDetail.className = 'p-3 space-y-2 font-sans';

    const pDesc = document.createElement('p');
    pDesc.className = 'text-xs text-slate-400 leading-relaxed';
    pDesc.textContent = f.desc;
    tdDetail.appendChild(pDesc);

    const grid = document.createElement('div');
    grid.className = 'finding-detail-grid';

    const colVuln = document.createElement('div');
    colVuln.className = 'finding-code-block finding-code-vuln';
    const labelVuln = document.createElement('div');
    labelVuln.className = 'finding-detail-label text-red-400';
    labelVuln.textContent = `Extrait signalé — ligne ${f.line}`;
    const preVuln = document.createElement('pre');
    preVuln.className = 'finding-snippet';
    const lineNo = document.createElement('span');
    lineNo.className = 'finding-snippet-line';
    lineNo.textContent = String(f.line);
    const codeMark = document.createElement('mark');
    codeMark.className = 'finding-snippet-code';
    codeMark.textContent = f.snippet || '';
    preVuln.appendChild(lineNo);
    preVuln.appendChild(codeMark);
    colVuln.appendChild(labelVuln);
    colVuln.appendChild(preVuln);

    const colFix = document.createElement('div');
    colFix.className = 'finding-code-block finding-code-fix';
    const labelFix = document.createElement('div');
    labelFix.className = 'finding-detail-label text-emerald-400';
    const guidee = getAideGuidee(f);
    labelFix.textContent = guidee ? 'Correction guidée ' : 'Correction recommandée';
    colFix.appendChild(labelFix);
    if (guidee) {
      const badge = document.createElement('span');
      badge.className = 'finding-guided-badge';
      badge.textContent = 'À adapter';
      labelFix.appendChild(badge);
      const preFix = document.createElement('pre');
      preFix.className = 'finding-guided-example';
      preFix.textContent = guidee.exemple || '';
      colFix.appendChild(preFix);
      const btnCopier = document.createElement('button');
      btnCopier.type = 'button';
      btnCopier.className = 'finding-editor-btn finding-copy-btn';
      btnCopier.textContent = 'Copier l’exemple';
      btnCopier.addEventListener('click', (e) => {
        e.stopPropagation();
        copierDansPressePapiers(guidee.exemple).then(ok => {
          showToast(
            ok ? 'Exemple copié : à adapter à votre code.' : 'Copie impossible : sélectionnez l’exemple manuellement.',
            ok ? 'success' : 'error'
          );
        });
      });
      colFix.appendChild(btnCopier);
      if (guidee.raison) {
        const note = document.createElement('div');
        note.className = 'finding-guided-note';
        note.textContent = guidee.raison;
        colFix.appendChild(note);
      }
    } else {
      const preFix = document.createElement('div');
      preFix.className = 'text-emerald-300 whitespace-pre-wrap break-words';
      preFix.textContent = f.fix;
      colFix.appendChild(preFix);
    }

    grid.appendChild(colVuln);
    grid.appendChild(colFix);
    tdDetail.appendChild(grid);

    // Statut de l'alerte : ouverte, corrigée ou faux positif justifié
    const currentStatus = f.status || 'open';
    const statusBox = document.createElement('div');
    statusBox.className = 'finding-status-box';

    const statusHead = document.createElement('div');
    statusHead.className = 'finding-status-head';
    const statusBadge = document.createElement('span');
    statusBadge.className = `finding-status-badge status-${currentStatus}`;
    statusBadge.textContent = QUALITY.statusLabel
      ? QUALITY.statusLabel(currentStatus)
      : (currentStatus === 'fixed' ? 'Corrigée' : currentStatus === 'false_positive' ? 'Faux positif' : 'Ouverte');
    statusHead.appendChild(statusBadge);
    if (currentStatus === 'false_positive') {
      const justifiedText = document.createElement('span');
      justifiedText.className = 'finding-status-justification';
      justifiedText.textContent = `Justifié : ${f.statusReason || 'raison non renseignée'}`;
      statusHead.appendChild(justifiedText);
    } else if (currentStatus === 'fixed') {
      const fixedText = document.createElement('span');
      fixedText.className = 'finding-status-justification';
      fixedText.textContent = f.statusSource === 'auto'
        ? 'Correction détectée lors de la ré-analyse.'
        : 'Marquée comme corrigée manuellement.';
      statusHead.appendChild(fixedText);
    }
    statusBox.appendChild(statusHead);

    const statusActions = document.createElement('div');
    statusActions.className = 'finding-status-actions';

    const handleStatusChange = (status, reason = '') => {
      const result = setFindingStatus(f, status, reason);
      if (!result.ok) showToast(result.message || 'Impossible de changer le statut.', 'error');
    };

    const makeStatusBtn = (label, className, onClick) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = `finding-status-btn ${className}`;
      b.textContent = label;
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        onClick();
      });
      return b;
    };

    const fpForm = document.createElement('form');
    fpForm.className = 'finding-fp-form hidden';
    const fpLabel = document.createElement('label');
    fpLabel.className = 'finding-fp-label';
    fpLabel.textContent = 'Raison du faux positif (10 caractères minimum)';
    const fpInput = document.createElement('textarea');
    fpInput.className = 'finding-fp-input';
    fpInput.rows = 2;
    fpInput.placeholder = 'Expliquez pourquoi cette alerte est un faux positif…';
    fpLabel.appendChild(fpInput);
    const fpError = document.createElement('div');
    fpError.className = 'finding-fp-error hidden';
    fpError.setAttribute('role', 'alert');
    const fpFormActions = document.createElement('div');
    fpFormActions.className = 'finding-fp-form-actions';
    const fpConfirm = makeStatusBtn('Confirmer le faux positif', 'is-fp', () => {});
    fpConfirm.type = 'submit';
    fpConfirm.addEventListener('click', (e) => e.stopPropagation());
    const fpCancel = makeStatusBtn('Annuler', 'is-neutral', () => {
      fpForm.classList.add('hidden');
      fpError.classList.add('hidden');
      fpInput.value = '';
    });
    fpForm.append(fpLabel, fpError, fpFormActions);
    fpFormActions.append(fpConfirm, fpCancel);
    fpForm.addEventListener('click', (e) => e.stopPropagation());
    fpForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const validation = QUALITY.validateFalsePositiveReason
        ? QUALITY.validateFalsePositiveReason(fpInput.value)
        : { ok: fpInput.value.trim().length >= 10, message: 'Raison obligatoire : 10 caractères minimum.' };
      if (!validation.ok) {
        fpError.textContent = validation.message;
        fpError.classList.remove('hidden');
        fpInput.focus();
        return;
      }
      handleStatusChange('false_positive', validation.reason || fpInput.value.trim());
    });

    if (currentStatus === 'open') {
      statusActions.appendChild(makeStatusBtn('Marquer corrigée', 'is-fixed', () => handleStatusChange('fixed')));
      statusActions.appendChild(makeStatusBtn('Marquer faux positif', 'is-fp', () => {
        fpForm.classList.remove('hidden');
        fpError.classList.add('hidden');
        fpInput.focus();
      }));
      statusBox.appendChild(statusActions);
      statusBox.appendChild(fpForm);
    } else {
      const reopenLabel = currentStatus === 'false_positive' ? 'Rouvrir l’alerte' : 'Rouvrir l’alerte';
      statusActions.appendChild(makeStatusBtn(reopenLabel, 'is-reopen', () => handleStatusChange('open')));
      statusBox.appendChild(statusActions);
    }
    tdDetail.appendChild(statusBox);

    const actions = document.createElement('div');
    actions.className = 'flex justify-end gap-2 pt-1';
    const btnEditor = document.createElement('button');
    btnEditor.type = 'button';
    btnEditor.className = 'finding-editor-btn';
    btnEditor.textContent = 'Aller dans l’éditeur';
    btnEditor.addEventListener('click', () => {
      switchTab('editor');
      highlightEditorLine(f.line);
    });
    actions.appendChild(btnEditor);
    if (ASSISTANT_UI) {
      const btnExplain = document.createElement('button');
      btnExplain.type = 'button';
      btnExplain.className = 'finding-editor-btn';
      btnExplain.textContent = 'Expliquer avec l’assistant';
      btnExplain.addEventListener('click', () => ASSISTANT_UI.expliquer(f));
      actions.appendChild(btnExplain);
    }
    tdDetail.appendChild(actions);
    if (currentStatus === 'open') ajouterCorrectifIA(f, actions, tdDetail);
    trDetail.appendChild(tdDetail);

    const toggle = () => {
      const isHidden = trDetail.classList.toggle('hidden');
      btnToggle.textContent = isHidden ? '▸' : '▾';
      btnToggle.setAttribute('aria-expanded', isHidden ? 'false' : 'true');
      btnToggle.setAttribute('aria-label', `${isHidden ? 'Afficher' : 'Masquer'} les détails de ${f.title}`);
      tr.classList.toggle('is-open', !isHidden);
    };

    // Le détail s'ouvre avec ▸ ; sélectionner du texte pour le copier ne change pas d'onglet
    tr.title = `Ouvrir l’éditeur à la ligne ${f.line}`;
    tr.addEventListener('click', (e) => {
      if (e.target.closest('button') || window.getSelection()?.toString()) return;
      switchTab('editor');
      highlightEditorLine(f.line);
    });
    btnToggle.addEventListener('click', (e) => {
      e.stopPropagation();
      toggle();
    });

    tbody.appendChild(tr);
    tbody.appendChild(trDetail);
  });

  table.appendChild(tbody);
  container.appendChild(table);
}

function highlightEditorLine(lineNumber) {
  const area = document.getElementById('codeEditorArea');
  if (!area) return;
  const lines = area.value.split('\n');
  lineNumber = Math.min(Math.max(1, Number(lineNumber) || 1), lines.length);
  let pos = 0;
  for (let i = 0; i < lineNumber - 1; i++) pos += lines[i].length + 1;
  area.focus();
  area.setSelectionRange(pos, pos + (lines[lineNumber - 1]?.length ?? 0));
  area.scrollTop = Math.max(0, (lineNumber - 4) * (parseFloat(getComputedStyle(area).lineHeight) || 24));
}

// ── Notifications Toast ───────────────────────────────────────────────────────
function showToast(msg, type = 'success') {
  const toast = document.getElementById('toast');
  const content = document.getElementById('toastContent');
  const msgEl = document.getElementById('toastMsg');
  if (!toast || !content || !msgEl) return;

  const styles = {
    success: 'border-emerald-700 text-emerald-300',
    warning: 'border-amber-700 text-amber-300',
    error:   'border-red-700 text-red-300',
    info:    'border-app-border text-slate-300'
  };

  content.className = `px-3 py-2 rounded-tool border bg-app-panel text-xs font-mono ${styles[type] || styles.info}`;
  msgEl.textContent = msg;
  toast.classList.remove('hidden');

  if (_toastTimer) clearTimeout(_toastTimer);
  _toastTimer = setTimeout(() => toast.classList.add('hidden'), 3500);
}

// ── Remédiation automatique : règles de correction (appliquées de bas en haut) ─
const AUTO_FIX_RULES = [
  {
    id: 'sql-node-query',
    label: 'Requête SQL paramétrée',
    ruleIds: ['owasp.a03.sqli'],
    regex: /const\s+query\s*=\s*`\s*SELECT[^\n`]*\$\{[^\n`]+\}[^\n`]*`;?/i,
    replace: () => 'const query = "SELECT id, username, role FROM users WHERE username = ?";'
  },
  {
    id: 'sql-node-params',
    label: 'Paramètres de requête liés',
    ruleIds: ['owasp.a03.sqli'],
    regex: /db\.all\s*\(\s*query\s*,\s*\[\s*\]\s*,/i,
    replace: () => 'db.all(query, [username],'
  },
  {
    id: 'xss-res',
    label: 'Échappement de la sortie HTML',
    ruleIds: ['owasp.a03.xss'],
    regex: /res\.(send|write)\s*\(\s*`[^\n`]*<[a-zA-Z]+[^\n`]*\$\{[^\n`]+\}[^\n`]*`\);?/i,
    replace: (m, source) => {
      const line = m[0];
      const indent = lineIndentAt(source, m.index);
      const escaped = line.replace(/\$\{([^}]+)\}/, (_, expr) => '` + _esc(' + expr + ') + `');
      return `${indent}const _esc = s => String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");\n${indent}${escaped}`;
    }
  },
  {
    id: 'sql-python-fstring',
    label: 'Requête SQL Python paramétrée',
    ruleIds: ['owasp.a03.sqli'],
    regex: /([A-Za-z_]\w*)\s*\.\s*execute(?:many)?\s*\(\s*f(["'])(SELECT|INSERT|UPDATE|DELETE)[^\n"']*\{[^}]+\}[^\n"']*\2\s*\)/i,
    replace: (m) => {
      const rawSql = m[0].match(/f(["'])([\s\S]*)\1/)[2];
      const built = buildPythonParameterizedSqlFromTemplate(rawSql);
      if (!built) return m[0];
      const call = m[0].match(/^([A-Za-z_]\w*\s*\.\s*execute(?:many)?)/)[1];
      return `${call}(${JSON.stringify(built.sql)}, (${built.params.join(', ')},))`;
    }
  },
  {
    id: 'sql-python-concat',
    label: 'Requête SQL Python paramétrée',
    ruleIds: ['owasp.a03.sqli'],
    regex: /([A-Za-z_]\w*)\s*\.\s*execute(?:many)?\s*\(\s*(["'])(?:SELECT|INSERT|UPDATE|DELETE)[^\n]*\+\s*[^\n)]+\)/i,
    replace: (m) => {
      const exprStart = m[0].indexOf('(') + 1;
      const exprEnd = m[0].lastIndexOf(')');
      const rawExpr = m[0].slice(exprStart, exprEnd).trim();
      const built = buildPythonParameterizedSqlFromConcat(rawExpr);
      if (!built) return m[0];
      const call = m[0].match(/^([A-Za-z_]\w*\s*\.\s*execute(?:many)?)/)[1];
      return `${call}(${JSON.stringify(built.sql)}, (${built.params.join(', ')},))`;
    }
  },
  {
    id: 'secrets-env',
    label: 'Secret déplacé en variable d\'environnement',
    ruleIds: ['owasp.a02.secrets'],
    regex: /\b([A-Za-z_]\w*(?:API_KEY|SECRET_KEY|JWT_SECRET|PRIVATE_KEY|ACCESS_KEY|DATABASE_PASSWORD|TOKEN|PASSWORD|SECRET))\s*=\s*["'][a-zA-Z0-9_\-.!@#$%^&*]{8,}["']/i,
    needsPythonImport: 'os',
    replace: (m) => {
      const varName = m[1];
      return `${varName} = os.environ.get("${varName.toUpperCase()}")`;
    }
  },
  {
    id: 'debug-python',
    label: 'Mode debug désactivé',
    ruleIds: ['owasp.a05.debug'],
    regex: /\b(DEBUG|debug)(\s*=\s*)True\b/,
    replace: (m) => `${m[1]}${m[2]}False  # Désactivé en production`
  },
  {
    id: 'debug-js',
    label: 'Mode debug désactivé',
    ruleIds: ['owasp.a05.debug'],
    regex: /\b(const|let|var)\s+debug\s*=\s*true\s*;?/i,
    replace: (m) => `${m[1]} debug = false; // Mode production`
  },
  {
    id: 'cookie-http-only',
    label: 'Cookie HttpOnly + Secure + SameSite',
    ruleIds: ['owasp.a07.cookie'],
    regex: /res\.cookie\s*\(\s*(['"])([a-zA-Z0-9_-]+)\1\s*,\s*([^,)]+)\s*\)\s*;?/i,
    replace: (m) => `res.cookie('${m[2]}', ${m[3].trim()}, { httpOnly: true, secure: true, sameSite: 'strict' });`
  },
  {
    id: 'rce-os-system',
    label: 'Commande système sans shell',
    ruleIds: ['owasp.a03.rce'],
    regex: /os\.system\s*\(\s*(?:f(["'])([^\n"']+)\1|(["'])([^\n"']+)\3\s*\+\s*([A-Za-z_][\w.()]*))\s*\)/,
    needsPythonImport: 'subprocess',
    replace: (m) => {
      if (m[2]) {
        const parts = splitCmdArgsFromTemplate(m[2]);
        return parts ? `subprocess.run([${parts.join(', ')}], check=True, capture_output=True)` : m[0];
      }
      const literalTokens = m[4].trim().split(/\s+/).filter(Boolean).map(t => JSON.stringify(t));
      return `subprocess.run([${literalTokens.join(', ')}, ${m[5].trim()}], check=True, capture_output=True)`;
    }
  },
  {
    id: 'rce-subprocess-shell',
    label: 'Commande système sans shell',
    ruleIds: ['owasp.a03.rce'],
    regex: /subprocess\.(run|call|Popen|check_call|check_output)\s*\(\s*(["'])([^\n"']+)\2\s*\+\s*([A-Za-z_][\w.()]*)\s*,\s*shell\s*=\s*True\s*\)/,
    needsPythonImport: 'subprocess',
    replace: (m) => {
      const literalTokens = m[3].trim().split(/\s+/).filter(Boolean).map(t => JSON.stringify(t));
      const extras = m[1] === 'run' ? ', check=True, capture_output=True' : '';
      return `subprocess.${m[1]}([${literalTokens.join(', ')}, ${m[4].trim()}]${extras})`;
    }
  },
  {
    id: 'logging-except-python',
    label: 'Journalisation de l\'erreur (Python)',
    ruleIds: ['owasp.a09.logging'],
    regex: /(\bexcept\b[^:\n]*:)([ \t]*)(return|pass)\b/,
    needsPythonImport: 'logging',
    replace: (m) => {
      const varMatch = m[1].match(/\bas\s+([A-Za-z_]\w*)/);
      const call = varMatch ? `logging.exception(${varMatch[1]})` : 'logging.exception("Erreur")';
      return `${m[1]} ${call}; ${m[3]}`;
    }
  },
  {
    id: 'logging-catch',
    label: 'Journalisation de l\'erreur',
    ruleIds: ['owasp.a09.logging'],
    regex: /catch\s*\(\s*([a-zA-Z0-9_$]+)\s*\)\s*\{\s*(return\s+res\.[^}]+;?\s*)\}/i,
    replace: (m) => `catch (${m[1]}) {\n        console.error("[Audit Log]", ${m[1]});\n        ${m[2]}\n    }`
  },
  {
    id: 'cors-wildcard',
    label: 'Origine CORS restreinte',
    ruleIds: ['owasp.a05.cors'],
    regex: /cors\(\s*\{\s*origin\s*:\s*['"]\*['"]\s*\}\s*\)/i,
    replace: () => "cors({ origin: ['https://mon-domaine.com'] })"
  },
  {
    id: 'hash-md5',
    label: 'Hachage MD5 remplacé par SHA-256',
    ruleIds: ['owasp.a02.weakcrypto'],
    // Un mot de passe n'est jamais migré vers SHA-256 : voir la correction guidée
    regex: /createHash\s*\(\s*['"]md5['"]\s*\)(?![^;]*(?:passw|pwd|mdp|mot_?de_?passe))/i,
    replace: () => "createHash('sha256')"
  }
];

// Supprime l'ancien cursor.execute(query) quand une requête Python a été paramétrée
AUTO_FIX_RULES.push({
  id: 'sql-python-dedupe',
  label: 'Suppression de l\'exécution obsolète',
  ruleIds: ['owasp.a03.sqli'],
  regex: /^[ \t]*cursor\.execute\s*\(\s*query\s*\)\s*;?[ \t]*(?:\r?\n|$)/im,
  conditional: true,
  condition: (covered) => covered.has('sql-python-fstring') || covered.has('sql-python-concat'),
  replace: () => ''
});

function buildPythonParameterizedSqlFromTemplate(rawSql) {
  const params = [];
  let identifiantDynamique = false;
  let sql = '';
  let last = 0;
  const re = /(['"]?)\{([^}:!]+)\}\1/g;
  let match;
  while ((match = re.exec(rawSql)) !== null) {
    const before = rawSql.slice(last, match.index);
    if (/\b(?:FROM|JOIN|INTO|UPDATE|TABLE|ORDER\s+BY|GROUP\s+BY|SELECT|SET)\s*$/i.test(sql + before)) {
      identifiantDynamique = true;
    }
    sql += before + '?';
    params.push(match[2].trim());
    last = match.index + match[0].length;
  }
  sql += rawSql.slice(last);
  if (identifiantDynamique || params.length === 0) return null;
  if (!/\b(?:SELECT|INSERT|UPDATE|DELETE)\b/i.test(sql)) return null;
  return { sql, params };
}

function buildPythonParameterizedSqlFromConcat(rawExpr) {
  const parts = rawExpr.split(/\s*\+\s*/).map(p => p.trim()).filter(Boolean);
  if (parts.length < 2) return null;
  const params = [];
  let sql = '';
  let identifiantDynamique = false;
  for (const part of parts) {
    const strMatch = part.match(/^(['"])([\s\S]*)\1$/);
    if (strMatch) {
      sql += strMatch[2];
    } else {
      if (/\b(?:FROM|JOIN|INTO|UPDATE|TABLE|ORDER\s+BY|GROUP\s+BY|SELECT|SET)\s*['"]?\s*$/i.test(sql)) {
        identifiantDynamique = true;
      }
      if (sql.endsWith("'") || sql.endsWith('"')) sql = sql.slice(0, -1);
      sql += '?';
      params.push(part);
    }
  }
  sql = sql.replace(/\?['"]/g, '?');
  if (identifiantDynamique || params.length === 0) return null;
  if (!/\b(?:SELECT|INSERT|UPDATE|DELETE)\b/i.test(sql)) return null;
  return { sql, params };
}

function splitCmdArgsFromTemplate(raw) {
  const tokens = raw.trim().split(/\s+/).filter(Boolean);
  if (!tokens.length) return null;
  const out = [];
  for (const t of tokens) {
    const onlyExpr = t.match(/^\{([^}:!]+)\}$/);
    if (onlyExpr) {
      out.push(onlyExpr[1].trim());
    } else if (/\{[^}]+\}/.test(t)) {
      return null;
    } else {
      out.push(JSON.stringify(t));
    }
  }
  return out;
}

function ensurePythonImport(code, moduleName) {
  const re = new RegExp(`^\\s*(?:import\\s+[^\\n]*\\b${moduleName}\\b|from\\s+${moduleName}\\b)`, 'm');
  if (re.test(code)) return code;
  return `import ${moduleName}\n${code}`;
}

function lineIndentAt(source, index) {
  const lineStart = source.lastIndexOf('\n', index - 1) + 1;
  const prefix = source.slice(lineStart, index);
  return (prefix.match(/^[ \t]*/) || [''])[0];
}

function collectRuleEdits(rule, source, edits) {
  const flags = rule.regex.flags.includes('g') ? rule.regex.flags : rule.regex.flags + 'g';
  const re = new RegExp(rule.regex.source, flags);
  let m;
  let guard = 0;
  while ((m = re.exec(source)) !== null && guard++ < 300) {
    if (m[0].length === 0) { re.lastIndex++; continue; }
    const replacement = rule.replace(m, source);
    if (replacement === m[0]) continue;
    edits.push({
      start: m.index,
      end: m.index + m[0].length,
      replacement,
      fixId: rule.id,
      needsPythonImport: rule.needsPythonImport || null,
      ruleId: rule.ruleIds[0],
      ruleIds: rule.ruleIds,
      label: rule.label
    });
  }
}

function computeAutomaticFixes(code) {
  const source = String(code ?? '');
  if (!source) return { edits: [], count: 0 };
  const raw = [];
  AUTO_FIX_RULES.forEach(rule => {
    if (!rule.conditional) collectRuleEdits(rule, source, raw);
  });
  const covered = new Set(raw.map(e => e.fixId || e.ruleId));
  AUTO_FIX_RULES.forEach(rule => {
    if (rule.conditional && rule.condition(covered)) collectRuleEdits(rule, source, raw);
  });

  // Tri de la dernière position vers la première (application descendante)
  raw.sort((a, b) => b.start - a.start || b.end - a.end);
  const accepted = [];
  let boundary = Infinity;
  raw.forEach(edit => {
    if (edit.end > boundary) return; // chevauchement : on garde la correction la plus basse
    accepted.push(edit);
    boundary = edit.start;
  });
  accepted.forEach(edit => {
    edit.line = source.slice(0, edit.start).split('\n').length;
  });
  return { edits: accepted, count: accepted.length };
}

function evaluateAvailableFixes(code) {
  return computeAutoFixState(code).count;
}

// ── Correcteur sûr (correcteur.js) : syntaxe + ré-analyse après chaque correctif ─
function computeCorrectionPlan(code, filename) {
  const source = String(code ?? '');
  const file = filename || STATE.currentFile.name || 'source.code';
  if (!source.trim()) {
    return { code: source, fichier: file, langue: '', appliquees: [], restantes: [], recommandations: [], fauxPositifsPossibles: [], bilan: { alertesAvant: 0, corrigees: 0, manuelles: 0, fauxPositifsPossibles: 0, passages: 0 } };
  }
  const key = `${file}\u0000${source}`;
  if (CORRECTION_PLAN_CACHE.has(key)) return CORRECTION_PLAN_CACHE.get(key);
  const engine = window.VibeCheckCorrecteur;
  if (typeof engine?.corriger !== 'function') return null;
  try {
    const plan = engine.corriger(source, file);
    CORRECTION_PLAN_CACHE.set(key, plan);
    if (CORRECTION_PLAN_CACHE.size > 8) CORRECTION_PLAN_CACHE.delete(CORRECTION_PLAN_CACHE.keys().next().value);
    return plan;
  } catch (err) {
    console.warn('[Correcteur]', err);
    return null;
  }
}

// Retourne { plan, edits, count }. Utilise correcteur.js s'il est chargé, sinon
// les correctifs de secours d'AUTO_FIX_RULES.
function computeAutoFixState(code, filename) {
  const source = String(code ?? '');
  const plan = computeCorrectionPlan(source, filename);
  if (plan) {
    const edits = (plan.appliquees || []).map(a => ({
      start: 0,
      end: 0,
      replacement: a.apres ?? '',
      avant: a.avant ?? '',
      apres: a.apres ?? '',
      ruleId: a.ruleId,
      ruleIds: a.ruleIds || [a.ruleId],
      label: a.label || a.ruleId,
      line: a.ligne ?? a.line ?? 1
    }));
    return { plan, edits, count: edits.length };
  }
  return { plan: null, ...computeAutomaticFixes(source) };
}

// ── États lisibles des boutons d'action (chargement / succès / erreur) ────────
function setActionButtonState(btn, state, idleLabel, loadingLabel) {
  if (!btn) return;
  if (btn._stateTimer) { clearTimeout(btn._stateTimer); btn._stateTimer = null; }
  if (idleLabel) btn.dataset.idleLabel = idleLabel;
  const label = btn.dataset.idleLabel || btn.textContent.trim();
  btn.disabled = state === 'loading';
  btn.setAttribute('aria-busy', state === 'loading' ? 'true' : 'false');
  btn.classList.remove('is-loading', 'is-success', 'is-error');
  if (state === 'loading') {
    btn.classList.add('is-loading');
    btn.textContent = loadingLabel || 'Traitement…';
  } else if (state === 'success') {
    btn.classList.add('is-success');
    btn.textContent = `✓ ${label}`;
    btn._stateTimer = setTimeout(() => setActionButtonState(btn, 'idle', label), 1600);
  } else if (state === 'error') {
    btn.classList.add('is-error');
    btn.textContent = `✕ ${label}`;
    btn._stateTimer = setTimeout(() => setActionButtonState(btn, 'idle', label), 2400);
  } else {
    btn.textContent = label;
  }
}



// ── Aperçu des différences avant application ─────────────────────────────────
function renderFixPreview(code, computed) {
  const preview = document.getElementById('fixDiffPreview');
  const badge = document.getElementById('fixCountBadge');
  if (!preview) return 0;
  const source = String(code ?? '');
  const state = computed && Array.isArray(computed.edits) ? computed : computeAutoFixState(source);
  const { edits } = state;
  preview.textContent = '';

  STATE.correctifsDisponibles = edits.length;
  if (STATE.fixesApplied > 0 && state.plan) STATE.fixesRemaining = state.plan.restantes.length + edits.length;
  if (badge) {
    badge.textContent = STATE.fixesApplied > 0
      ? bilanCorrections()
      : `${edits.length} correctif${edits.length > 1 ? 's' : ''} disponible${edits.length > 1 ? 's' : ''}`;
  }
  actualiserBoutons();

  if (edits.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'fix-diff-empty';
    empty.textContent = STATE.fixesApplied > 0
      ? 'Toutes les corrections automatiques sont appliquées.'
      : 'Aucune correction entièrement automatique disponible pour ce code.';
    preview.appendChild(empty);
    return 0;
  }

  const MAX_PREVIEW = 16;
  edits.slice(0, MAX_PREVIEW).forEach(edit => {
    const item = document.createElement('div');
    item.className = 'fix-diff-item';

    const head = document.createElement('div');
    head.className = 'fix-diff-head';
    head.textContent = `Ligne ${edit.line} · ${edit.label}`;
    item.appendChild(head);

    const oldText = edit.avant !== undefined ? String(edit.avant) : source.slice(edit.start, edit.end);
    const newText = edit.apres !== undefined ? String(edit.apres) : String(edit.replacement);

    const oldBlock = document.createElement('pre');
    oldBlock.className = 'fix-diff-old';
    oldBlock.textContent = oldText.split('\n').map(l => `- ${l}`).join('\n');
    item.appendChild(oldBlock);

    const newBlock = document.createElement('pre');
    newBlock.className = 'fix-diff-new';
    newBlock.textContent = newText.split('\n').map(l => `+ ${l}`).join('\n');
    item.appendChild(newBlock);

    preview.appendChild(item);
  });

  if (edits.length > MAX_PREVIEW) {
    const more = document.createElement('div');
    more.className = 'fix-diff-empty';
    const rest = edits.length - MAX_PREVIEW;
    more.textContent = `… et ${rest} autre${rest > 1 ? 's' : ''} correction${rest > 1 ? 's' : ''} appliquée${rest > 1 ? 's' : ''}.`;
    preview.appendChild(more);
  }
  return edits.length;
}

function renderManualFixMessage(coveredRuleIds, restantes, recommandations) {
  const msg = document.getElementById('fixManualMessage');
  if (!msg) return;
  const remaining = Array.isArray(restantes)
    ? restantes.map(r => ({
        title: r.title || r.ruleId,
        line: r.line ?? r.ligne,
        guidee: Boolean(r.aAdapter)
      }))
    : STATE.findings
      .filter(f => !coveredRuleIds || !coveredRuleIds.has(f.ruleId))
      .map(f => ({ title: f.title || f.ruleId, line: f.line, guidee: Boolean(getAideGuidee(f)) }));
  const conseils = Array.isArray(recommandations) ? recommandations.filter(Boolean) : [];
  if (remaining.length === 0 && conseils.length === 0) {
    msg.classList.add('hidden');
    msg.textContent = '';
    return;
  }
  const parts = [];
  if (remaining.length > 0) {
    const titles = remaining.slice(0, 4).map(f => `${f.title || f.ruleId}${f.line ? ` (L.${f.line})` : ''}`);
    const extra = remaining.length > 4 ? `, +${remaining.length - 4} autre${remaining.length - 4 > 1 ? 's' : ''}` : '';
    parts.push(`${remaining.length} faille${remaining.length > 1 ? 's' : ''} sans correction automatique : ${titles.join(', ')}${extra}. À corriger manuellement (voir la correction recommandée dans la liste des alertes).`);
    const guidees = remaining.filter(f => f.guidee).length;
    if (guidees > 0) {
      parts.push(`${guidees} correction${guidees > 1 ? 's' : ''} guidée${guidees > 1 ? 's' : ''} « À adapter » : exemple à copier dans le détail de l’alerte (le code n’est pas modifié automatiquement).`);
    }
  }
  if (conseils.length > 0) {
    parts.push(`Contrôles de sécurité logique à vérifier : ${conseils.join(' | ')}`);
  }
  msg.textContent = parts.join('\n');
  msg.style.whiteSpace = 'pre-line';
  msg.classList.remove('hidden');
}

function refreshRemediationPanel(code, showPanel = false) {
  const block = document.getElementById('fixConfirmationSection');
  if (!block) return 0;
  const computed = computeAutoFixState(code);
  renderFixPreview(code, computed);
  const covered = new Set();
  computed.edits.forEach(e => (e.ruleIds || [e.ruleId]).forEach(id => covered.add(id)));
  renderManualFixMessage(
    covered,
    computed.plan ? computed.plan.restantes : undefined,
    computed.plan ? computed.plan.recommandations : []
  );
  document.getElementById('btnUndoFix')?.classList.toggle('hidden', !STATE.undoFix);
  if (showPanel || STATE.undoFix || computed.edits.length > 0) {
    block.classList.remove('hidden');
  }
  updatePrimaryActionHighlight(computed.edits.length);
  return computed.edits.length;
}

// ── Application réelle des corrections vérifiées par correcteur.js ────────────
function applyAutomaticFixes() {
  if (operationEnCours()) return;
  const area = document.getElementById('codeEditorArea');
  if (!area) return;
  const originalCode = area.value || STATE.currentFile.code || '';
  STATE.currentFile.code = originalCode;
  const state = computeAutoFixState(originalCode);
  const { edits, plan } = state;

  if (edits.length === 0) {
    renderManualFixMessage(
      new Set(),
      plan ? plan.restantes : undefined,
      plan ? plan.recommandations : []
    );
    afficherMessage('remediation', 'rien', raisonAucunCorrectif());
    return;
  }

  try {

    let updated;
    let applied = edits.length;
    if (plan && typeof plan.code === 'string') {
      updated = plan.code;
    } else {
      updated = originalCode;
      let boundary = Infinity;
      applied = 0;
      const neededImports = new Set();
      edits.forEach(edit => {
        if (edit.end > boundary) return;
        updated = updated.slice(0, edit.start) + edit.replacement + updated.slice(edit.end);
        if (edit.needsPythonImport) neededImports.add(edit.needsPythonImport);
        boundary = edit.start;
        applied++;
      });
      if ((STATE.currentFile.name || '').toLowerCase().endsWith('.py')) {
        neededImports.forEach(mod => { updated = ensurePythonImport(updated, mod); });
      }
    }

    STATE.undoFix = { code: originalCode, filename: STATE.currentFile.name || 'source.code', dejaCorrigees: STATE.fixesApplied };
    STATE.fixesApplied += applied;
    STATE.fixesRemaining = plan && Array.isArray(plan.restantes) ? plan.restantes.length : 0;
    definirCodeCourant(updated);
    STATE.keepFixPanel = true;

    renderFixPreview(updated, computeAutoFixState(updated));
    document.getElementById('btnUndoFix')?.classList.remove('hidden');
    runFullAudit('remediation', {
      bouton: 'btnConfirmFix',
      texte: `${pluriel(applied, 'correctif')} en place, nouvelle analyse en cours…`,
      fin: () => ['reussi', `${bilanCorrections()}. « Annuler » restaure le code précédent.`]
    });
  } catch (err) {
    afficherMessage('remediation', 'echec', `Correctifs non appliqués : ${err.message}`);
  }
}

// ── Correctif IA : validé par correcteur.js, appliqué seulement avec l'accord de l'utilisateur ──
function ajouterCorrectifIA(finding, actions, parent, { suggestion = false } = {}) {
  const moteur = window.VibeCheckCorrecteur;
  const lireCode = () => document.getElementById('codeEditorArea')?.value || STATE.currentFile.code || '';
  const fichier = STATE.currentFile.name || 'source.code';
  if (!moteur?.resteACorriger) return;
  if (!suggestion && !moteur.resteACorriger(computeCorrectionPlan(STATE.currentFile.code || '', fichier), finding)) return;
  if (!moteur.fonctionConcernee(STATE.currentFile.code || '', fichier, finding.line)) return;

  const zoneApercu = document.createElement('div');
  zoneApercu.className = 'fix-diff-item hidden';
  zoneApercu.setAttribute('aria-live', 'polite');
  const creerBouton = (libelle, action) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'finding-editor-btn';
    b.textContent = libelle;
    b.addEventListener('click', action);
    return b;
  };
  const ajouter = (balise, classe, contenu) => {
    const el = document.createElement(balise);
    el.className = classe;
    el.textContent = contenu;
    zoneApercu.appendChild(el);
  };
  const afficherMessage = (message) => {
    zoneApercu.textContent = '';
    ajouter('div', 'fix-diff-head', message);
    zoneApercu.classList.remove('hidden');
  };

  const bouton = creerBouton('Proposer un correctif IA', async () => {
    const code = lireCode();
    const zone = moteur.fonctionConcernee(code, fichier, finding.line);
    if (!zone || code.replace(/\r\n/g, '\n') !== String(STATE.currentFile.code || '').replace(/\r\n/g, '\n')) {
      afficherMessage('Le code a changé depuis l’analyse : relancez-la avant de demander un correctif.');
      return;
    }
    if (operationEnCours()) return;
    _correctifIAEnCours = true;
    actualiserBoutons();
    setActionButtonState(bouton, 'loading', 'Proposer un correctif IA', 'Demande en cours…');
    try {
      const { fragment } = await appelerIA('corriger', {
        fragment: code.split('\n').slice(zone.debut - 1, zone.fin).join('\n'),
        filename: fichier,
        regle: finding.ruleId,
        titre: finding.title,
        ligne: finding.line - zone.debut + 1
      });
      const resultat = moteur.validerCorrectif(code, fichier, suggestion ? null : finding, zone, fragment);
      if (!resultat.ok) {
        afficherMessage(`Correctif IA refusé : ${resultat.raison}`);
        return;
      }
      afficherMessage(`Correctif IA, à vérifier · lignes ${zone.debut} à ${zone.fin} · syntaxe valide, ${suggestion
        ? 'aucune nouvelle alerte ; le moteur ne connaît pas cette faille, vérifiez qu’elle est bien corrigée'
        : 'alerte disparue à la nouvelle analyse'}`);
      ajouter('pre', 'fix-diff-old', resultat.avant.split('\n').map(l => `- ${l}`).join('\n'));
      ajouter('pre', 'fix-diff-new', resultat.apres.split('\n').map(l => `+ ${l}`).join('\n'));
      const choix = document.createElement('div');
      choix.className = 'flex justify-end gap-2 pt-1';
      choix.append(
        creerBouton('Ignorer', () => zoneApercu.classList.add('hidden')),
        creerBouton('Appliquer ce correctif', () => {
          if (lireCode() !== code) {
            afficherMessage('Le code a changé depuis la proposition : demandez un nouveau correctif.');
            return;
          }
          appliquerCorrectifIA(code, resultat.code, suggestion);
        })
      );
      zoneApercu.appendChild(choix);
    } catch (err) {
      afficherMessage(`Aucun correctif proposé : ${err.message}`);
    } finally {
      _correctifIAEnCours = false;
      actualiserBoutons();
      setActionButtonState(bouton, 'idle', 'Proposer un correctif IA');
    }
  });
  bouton.title = 'Envoie à OpenRouter la fonction concernée, secrets reconnus masqués. Rien n’est modifié sans votre accord.';
  actions.appendChild(bouton);
  parent.appendChild(zoneApercu);
}

function appliquerCorrectifIA(original, corrige, suggestion = false) {
  const area = document.getElementById('codeEditorArea');
  if (!area) return;
  if (operationEnCours()) return;
  STATE.undoFix = { code: original, filename: STATE.currentFile.name || 'source.code', dejaCorrigees: STATE.fixesApplied };
  if (!suggestion) STATE.fixesApplied += 1; // une suggestion n'est pas une alerte du moteur
  definirCodeCourant(corrige);
  STATE.keepFixPanel = true;
  refreshRemediationPanel(corrige, true);
  runFullAudit('remediation', {
    bouton: 'btnConfirmFix',
    texte: 'Correctif IA en place, nouvelle analyse en cours…',
    fin: () => ['reussi', `Correctif IA appliqué${suggestion ? '' : ` : ${bilanCorrections()}`}. « Annuler » restaure le code précédent.`]
  });
}

function undoAutomaticFixes() {
  const undo = STATE.undoFix;
  if (!undo || operationEnCours()) return;
  STATE.undoFix = null;
  STATE.fixesApplied = undo.dejaCorrigees || 0;
  STATE.fixesRemaining = 0;
  STATE.keepFixPanel = true;
  definirCodeCourant(undo.code);
  refreshRemediationPanel(undo.code, true);
  runFullAudit('remediation', {
    bouton: 'btnUndoFix',
    texte: 'Annulation, nouvelle analyse en cours…',
    fin: () => ['reussi', 'Corrections annulées : code précédent restauré.']
  });
}

// ── Optimisation par l'IA : contrôlée par optimisation-ia.js, appliquée seulement avec accord ──
let _optimisationRequete = 0;
let _propositionEnAttente = false;
let _codeOptimise = null; // code appliqué, tant que « Annuler » est proposé


function fermerApercuOptimisation() {
  _optimisationRequete++; // une réponse encore en route sera ignorée
  _codeOptimise = null;
  _propositionEnAttente = false;
  _optimisationEnCours = false;
  actualiserBoutons();
  const zone = document.getElementById('perfApercu');
  if (zone) {
    zone.textContent = '';
    zone.classList.add('hidden');
  }
  afficherMessage('optimisation', '', '');
}

const lireCodeEditeur = () =>
  (document.getElementById('codeEditorArea')?.value || STATE.currentFile.code || '').replace(/\r\n/g, '\n');

function boutonsOptimisation(zone, actions) {
  const barre = document.createElement('div');
  barre.className = 'flex justify-end gap-2 pt-1';
  actions.forEach(([libelle, action]) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'finding-editor-btn';
    b.textContent = libelle;
    b.addEventListener('click', action);
    barre.appendChild(b);
  });
  zone.appendChild(barre);
}

function remplacerCodeOptimise(code, texte, bilan) {
  definirCodeCourant(code);
  STATE.undoFix = null; // restaurer un état plus ancien effacerait ce changement
  runFullAudit('optimisation', { bouton: 'btnCleanCode', texte, fin: () => ['reussi', bilan] });
}

function appliquerOptimisation(avant, apres, gain) {
  if (operationEnCours()) return;
  if (lireCodeEditeur() !== avant) {
    fermerApercuOptimisation();
    afficherMessage('optimisation', 'echec', 'Le code a changé depuis la proposition : relancez l’optimisation.');
    return;
  }
  fermerApercuOptimisation();
  const zone = document.getElementById('perfApercu');
  boutonsOptimisation(zone, [['Annuler l’optimisation', () => {
    if (operationEnCours()) return;
    if (lireCodeEditeur() !== apres) {
      afficherMessage('optimisation', 'echec', 'Annulation impossible : le code a été modifié depuis l’optimisation.');
      return;
    }
    fermerApercuOptimisation();
    remplacerCodeOptimise(avant, 'Annulation, nouvelle analyse en cours…', 'Optimisation annulée : code précédent restauré.');
  }]]);
  zone.classList.remove('hidden');
  _codeOptimise = apres;
  remplacerCodeOptimise(apres, 'Optimisation en place, nouvelle analyse en cours…', `Optimisation appliquée : ${gain}.`);
}

function afficherApercuOptimisation(avant, apres, lignesGagnees) {
  const zone = document.getElementById('perfApercu');
  if (!zone) return;
  const s = Math.abs(lignesGagnees) > 1 ? 's' : '';
  const gain = lignesGagnees >= 0
    ? `${lignesGagnees} ligne${s} gagnée${s}`
    : `${-lignesGagnees} ligne${s} ajoutée${s}`;
  afficherMessage('optimisation', 'reussi', `Proposition de l’IA à vérifier : ${gain}. Relisez l’avant/après, le comportement n’est pas testé. Le fichier et son score ne changent qu’après « Appliquer ».`);
  const liste = document.createElement('div');
  liste.className = 'fix-diff-preview';
  window.VibeCheckOptimisationIA.differences(avant, apres).forEach(bloc => {
    const item = document.createElement('div');
    item.className = 'fix-diff-item';
    const ajouter = (balise, classe, texte) => {
      const el = document.createElement(balise);
      el.className = classe;
      el.textContent = texte;
      item.appendChild(el);
    };
    ajouter('div', 'fix-diff-head', `Ligne ${bloc.ligne}`);
    if (bloc.avant.length) ajouter('pre', 'fix-diff-old', bloc.avant.map(l => `- ${l}`).join('\n'));
    if (bloc.apres.length) ajouter('pre', 'fix-diff-new', bloc.apres.map(l => `+ ${l}`).join('\n'));
    liste.appendChild(item);
  });
  _propositionEnAttente = true;
  zone.textContent = '';
  zone.appendChild(liste);
  boutonsOptimisation(zone, [
    ['Annuler', () => { fermerApercuOptimisation(); afficherMessage('optimisation', 'rien', 'Proposition écartée : fichier inchangé.'); }],
    ['Appliquer', () => appliquerOptimisation(avant, apres, gain)]
  ]);
  zone.classList.remove('hidden');
}

function signalerEchecOptimisation(raison) {
  afficherMessage('optimisation', 'echec', `Échec de l’IA : ${raison} Aucune modification, le fichier et le score sont inchangés.`);
}

async function optimiserFichierAvecIA() {
  const moteur = window.VibeCheckOptimisationIA;
  const code = lireCodeEditeur();
  const fichier = STATE.currentFile.name || 'source.code';
  if (!moteur || !code.trim() || operationEnCours()) return;
  effacerMessages();
  if (code === _codeOptimise) {
    afficherMessage('optimisation', 'rien', 'Aucune optimisation à proposer');
    allerA('optimisation');
    return;
  }
  fermerApercuOptimisation();
  const requete = _optimisationRequete;
  if (!moteur.peutEtreOptimise(code, fichier)) {
    afficherMessage('optimisation', 'echec', 'Optimisation impossible : la syntaxe de ce fichier ne peut pas être vérifiée (JavaScript et Python seulement).');
    allerA('optimisation');
    return;
  }
  _optimisationEnCours = true;
  actualiserBoutons();
  afficherMessage('optimisation', 'encours', 'Demande envoyée à l’IA (60 secondes au plus)…');
  allerA('optimisation');
  try {
    const { code: propose } = await appelerIA('optimiser', { code, filename: fichier });
    if (requete !== _optimisationRequete) return;
    if (!propose) {
      afficherMessage('optimisation', 'rien', 'Aucune optimisation à proposer. Aucune modification.');
      return;
    }
    const controle = moteur.validerOptimisation(code, propose, fichier);
    if (controle.ok) afficherApercuOptimisation(code, propose, controle.lignesGagnees);
    else signalerEchecOptimisation(`proposition refusée, ${controle.raison}`);
  } catch (err) {
    if (requete === _optimisationRequete) signalerEchecOptimisation(err.message);
  } finally {
    if (requete === _optimisationRequete) {
      _optimisationEnCours = false;
      actualiserBoutons();
      allerA('optimisation');
    }
  }
}


// ── Exportation du rapport d'audit ────────────────────────────────────────────
function downloadReport() {
  if (!STATE.currentFile.name || STATE.findings === undefined) {
    showToast('Lancez une analyse avant de télécharger le rapport.', 'error');
    return;
  }

  const now = new Date();
  const dateStr = now.toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  const dateFile = now.toISOString().slice(0, 10);

  const quality = recomputeQualityState();
  const secScore = quality.score;
  const threshold = quality.threshold;
  const openFindings = getOpenFindings();
  const ignoredFindings = getFindingsByStatus('false_positive');
  const fixedFindings = getFindingsByStatus('fixed');

  const sevColor = { CRITIQUE: '#ef4444', 'ÉLEVÉ': '#f97316', MOYEN: '#f59e0b', FAIBLE: '#60a5fa' };
  const counts = { CRITIQUE: 0, 'ÉLEVÉ': 0, MOYEN: 0, FAIBLE: 0 };
  openFindings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });

  const ORDER = ['CRITIQUE', 'ÉLEVÉ', 'MOYEN', 'FAIBLE'];
  const sorted = [...STATE.findings].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
  const statusLabelFor = (status) => status === 'fixed' ? 'Corrigée' : status === 'false_positive' ? 'Faux positif' : 'Ouverte';
  const statusColorFor = (status) => status === 'fixed' ? '#22c55e' : status === 'false_positive' ? '#a78bfa' : '#f59e0b';

  const findingsHtml = sorted.length === 0
    ? '<p style="color:#22c55e;font-weight:bold;">Aucune alerte de sécurité détectée.</p>'
    : sorted.map((f) => {
      const status = f.status || 'open';
      const reasonHtml = status === 'false_positive'
        ? `<div style="margin-top:8px;background:#1e1b4b;border:1px solid #4c1d95;border-radius:4px;padding:8px;font-size:11px;color:#ddd6fe"><strong>Justification :</strong> ${escapeHtml(f.statusReason || '')}</div>`
        : '';
      return `
      <div style="margin-bottom:16px;border:1px solid #30363d;border-radius:6px;overflow:hidden;border-left:4px solid ${sevColor[f.severity] || '#60a5fa'}">
        <div style="background:#161b22;padding:10px 14px;display:flex;justify-content:space-between;align-items:flex-start">
          <div>
            <span style="background:${sevColor[f.severity]}22;color:${sevColor[f.severity]};border:1px solid ${sevColor[f.severity]}44;padding:2px 6px;border-radius:3px;font-size:10px;font-weight:700;font-family:monospace;text-transform:uppercase">${f.severity}</span>
            <span style="background:${statusColorFor(status)}22;color:${statusColorFor(status)};border:1px solid ${statusColorFor(status)}44;padding:2px 6px;border-radius:3px;font-size:10px;font-weight:700;font-family:monospace">${statusLabelFor(status)}</span>
            <span style="font-weight:700;color:#f1f5f9;margin-left:8px;font-size:13px">${escapeHtml(f.title)}</span>
          </div>
          <span style="font-size:10px;color:#64748b;font-family:monospace">${escapeHtml(f.category || '')} · ${escapeHtml(f.cwe || '')} · L.${f.line}</span>
        </div>
        <div style="padding:10px 14px;font-size:12px">
          <p style="color:#94a3b8;margin:0 0 8px">${escapeHtml(f.desc)}</p>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
            <div style="background:#0d1117;border:1px solid #3f0000;border-radius:4px;padding:8px">
              <div style="color:#f87171;font-size:10px;font-weight:700;margin-bottom:4px;text-transform:uppercase">Code vulnérable</div>
              <code style="color:#fca5a5;font-size:11px;font-family:monospace;word-break:break-all">${escapeHtml(f.snippet)}</code>
            </div>
            <div style="background:#0d1117;border:1px solid #003f1a;border-radius:4px;padding:8px">
              <div style="color:#4ade80;font-size:10px;font-weight:700;margin-bottom:4px;text-transform:uppercase">Correction recommandée</div>
              <span style="color:#86efac;font-size:11px">${escapeHtml(f.fix)}</span>
            </div>
          </div>
          ${reasonHtml}
        </div>
      </div>`;
    }).join('');

  const justifiedHtml = ignoredFindings.length === 0
    ? '<p style="color:#94a3b8;font-size:12px;margin:0">Aucune alerte critique ou autre justifiée comme faux positif.</p>'
    : `<ul style="margin:0;padding-left:18px;font-size:12px;color:#cbd5e1;line-height:1.7">${ignoredFindings.map(f =>
        `<li><strong style="color:#f1f5f9">${escapeHtml(f.title)}</strong> <span style="color:#94a3b8;font-family:monospace">(${escapeHtml(f.severity)} · ${escapeHtml(f.file || STATE.currentFile.name)}:${f.line})</span><br><span style="color:#ddd6fe">Raison : ${escapeHtml(f.statusReason || '')}</span></li>`
      ).join('')}</ul>`;

  const thresholdBanner = `<div style="margin-bottom:20px;padding:12px 14px;border-radius:6px;border:1px solid ${threshold.thresholdMet ? '#14532d' : '#7f1d1d'};background:${threshold.thresholdMet ? '#052e16' : '#450a0a'};color:${threshold.thresholdMet ? '#86efac' : '#fca5a5'};font-size:13px;font-weight:700">
    ${escapeHtml(threshold.message)}
  </div>`;

  const aiSection = '';

  const html = `<!DOCTYPE html>
<html lang="fr"><head><meta charset="UTF-8"><title>Rapport VibeCheck — ${escapeHtml(STATE.currentFile.name)}</title>
<style>
  *{box-sizing:border-box}
  body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0d1117;color:#e2e8f0;margin:0;padding:24px;line-height:1.5}
  h1,h2{margin:0}
  a{color:#60a5fa}
  @media print {
    body { background:#ffffff !important; color:#0f172a !important; padding:12px !important; }
    .no-print { display:none !important; }
  }
</style>
</head><body>
<div style="max-width:860px;margin:0 auto">
  <div class="no-print" style="margin-bottom:16px;display:flex;justify-content:flex-end">
    <button onclick="window.print()" style="padding:8px 16px;background:#2563eb;color:#fff;border:none;border-radius:6px;font-size:12px;font-weight:600;cursor:pointer">Imprimer / Sauvegarder en PDF</button>
  </div>
  <div style="border-bottom:1px solid #30363d;padding-bottom:16px;margin-bottom:20px;display:flex;justify-content:space-between;align-items:flex-end">
    <div>
      <div style="font-size:11px;color:#64748b;font-family:monospace;font-weight:700;text-transform:uppercase;letter-spacing:.08em;margin-bottom:4px">VibeCheck SAST Engine v2.1</div>
      <h1 style="font-size:20px;font-weight:700;color:#f1f5f9">Rapport d'Analyse de Sécurité</h1>
    </div>
    <div style="text-align:right;font-size:11px;color:#64748b;font-family:monospace">
      <div>${escapeHtml(STATE.currentFile.name)}</div>
      <div>${dateStr}</div>
    </div>
  </div>

  ${thresholdBanner}

  <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:20px">
    <div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:12px;text-align:center">
      <div style="font-size:10px;color:#64748b;text-transform:uppercase;font-weight:700;margin-bottom:4px">Sécurité</div>
      <div style="font-size:24px;font-weight:700;color:${secScore >= 80 ? '#22c55e' : secScore >= 50 ? '#f59e0b' : '#ef4444'}">${secScore}<span style="font-size:13px;color:#475569">/100</span></div>
    </div>
    <div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:12px;text-align:center">
      <div style="font-size:10px;color:#64748b;text-transform:uppercase;font-weight:700;margin-bottom:4px">Performance</div>
      <div style="font-size:24px;font-weight:700;color:${STATE.perfResult.perfScore >= 80 ? '#22c55e' : '#f59e0b'}">${STATE.perfResult.perfScore}<span style="font-size:13px;color:#475569">/100</span></div>
    </div>
    <div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:12px;text-align:center">
      <div style="font-size:10px;color:#64748b;text-transform:uppercase;font-weight:700;margin-bottom:4px">Alertes ouvertes</div>
      <div style="font-size:24px;font-weight:700;color:#f1f5f9">${openFindings.length}</div>
    </div>
    <div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:12px;text-align:center">
      <div style="font-size:10px;color:#64748b;text-transform:uppercase;font-weight:700;margin-bottom:4px">Corrigées / Justifiées</div>
      <div style="font-size:24px;font-weight:700;color:#f1f5f9">${fixedFindings.length} / ${ignoredFindings.length}</div>
    </div>
  </div>

  <h2 style="color:#94a3b8;font-size:13px;font-weight:700;margin:0 0 10px;text-transform:uppercase;letter-spacing:.05em">Alertes ouvertes par sévérité</h2>
  <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:20px">
    ${Object.entries(counts).map(([sev, cnt]) => `
    <div style="background:#161b22;border:1px solid ${sevColor[sev]}33;border-radius:6px;padding:10px;text-align:center">
      <div style="font-size:10px;color:${sevColor[sev]};font-weight:700;text-transform:uppercase;margin-bottom:4px">${sev}</div>
      <div style="font-size:22px;font-weight:700;color:${sevColor[sev]}">${cnt}</div>
    </div>`).join('')}
  </div>

  <h2 style="color:#94a3b8;font-size:13px;font-weight:700;margin:0 0 10px;text-transform:uppercase;letter-spacing:.05em">Alertes justifiées (faux positifs)</h2>
  <div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:12px 14px;margin-bottom:20px">${justifiedHtml}</div>

  <h2 style="color:#94a3b8;font-size:13px;font-weight:700;margin:0 0 10px;text-transform:uppercase;letter-spacing:.05em">Toutes les alertes</h2>
  ${findingsHtml}

  ${aiSection}

  <div style="margin-top:32px;padding-top:16px;border-top:1px solid #30363d;font-size:10px;color:#475569;text-align:center;font-family:monospace">
    Rapport d'audit généré par VibeCheck SAST Engine — ${dateStr}
  </div>
</div>
</body></html>`;

  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), {
    href: url,
    download: `vibecheck-rapport-${STATE.currentFile.name.replace(/\.[^.]+$/, '')}-${dateFile}.html`
  });
  a.click();
  URL.revokeObjectURL(url);
  showToast(`Rapport téléchargé : vibecheck-rapport-${dateFile}.html`, 'success');
}

function downloadCurrentFile() {
  if (!STATE.currentFile.name) { showToast('Aucun fichier chargé.', 'error'); return; }
  const area = document.getElementById('codeEditorArea');
  const texteCourant = area ? area.value : (STATE.currentFile.code || '');
  const { contenu: content, modifie } = window.VibeCheckFichier.contenuATelecharger(STATE.projectFiles, STATE.currentFile.name, texteCourant);
  const hasFixes = Number(STATE.fixesApplied) > 0;
  const remaining = Number(STATE.fixesRemaining) || 0;
  const baseName = STATE.currentFile.name.replace(/^(?:secured|partial)_/, '');
  const downloadName = !hasFixes
    ? STATE.currentFile.name
    : remaining > 0
      ? `partial_${baseName}`
      : `secured_${baseName}`;
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), { href: url, download: downloadName });
  a.click();
  URL.revokeObjectURL(url);
  if (_propositionEnAttente) {
    showToast(`La proposition de l’IA n’est pas appliquée : ${downloadName} téléchargé sans elle. Cliquez d’abord sur « Appliquer ».`, 'warning');
  } else if (!modifie) {
    showToast(`Aucune modification : ${downloadName} téléchargé, identique au fichier importé.`, 'warning');
  } else if (!hasFixes) {
    showToast(`Fichier modifié téléchargé : ${downloadName}`, 'success');
  } else if (remaining > 0) {
    showToast(`Correction partielle (${remaining} alerte${remaining > 1 ? 's' : ''} manuelle${remaining > 1 ? 's' : ''} restante${remaining > 1 ? 's' : ''}) : ${downloadName} téléchargé (non sécurisé).`, 'warning');
  } else {
    showToast(`Fichier corrigé téléchargé : ${downloadName}`, 'success');
  }
}

// ── Chargement dépôts GitHub (Publics & Privés) ─────────────────────────────
async function handleFetchGitHubRepo() {
  let val = document.getElementById('inputRepoUrl').value.trim();
  val = val.replace(/^https?:\/\/github\.com\//i, '').replace(/\.git$/i, '').replace(/^\/+|\/+$/g, '');
  if (!val || !val.includes('/')) {
    showToast('Format de dépôt invalide. Exemple attendu : owner/repository', 'error');
    return;
  }
  await loadRepositoryFiles(val);
}

async function loadRepositoryFiles(fullName) {
  const [owner, repo] = fullName.split('/');
  if (!owner || !repo) return;

  CURRENT_ACTIVE_REPO = fullName;
  const btn = document.getElementById('btnFetchRepo');
  if (btn) { btn.textContent = '...'; btn.disabled = true; }

  const treeContainer = document.getElementById('fileTreeContainer');
  if (treeContainer) {
    treeContainer.textContent = '';
    const loadingDiv = document.createElement('div');
    loadingDiv.className = 'px-3 py-3 text-slate-400 text-[11px] animate-pulse';
    loadingDiv.textContent = `Chargement des fichiers de ${fullName}...`;
    treeContainer.appendChild(loadingDiv);
  }

  try {
    showToast(`Chargement des fichiers de ${fullName}...`, 'info');

    // Appel à la route protégée GET /api/repos/:owner/:repo/files
    const res = await fetch(`${BACKEND}/api/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/files`, {
      credentials: 'include',
      cache: 'no-store'
    });

    const data = await res.json().catch(() => ({}));

    if (!res.ok) {
      if (res.status === 401) {
        showToast('Session expirée. Veuillez vous reconnecter.', 'error');
        performStrictLogout();
        return;
      }
      throw new Error(data.error || `Erreur serveur (${res.status})`);
    }

    if (data.warning) {
      showToast(data.warning, 'info');
    }

    const files = (data.files || []).map(f => ({
      name: f.name,
      path: f.path,
      size: f.size,
      language: detectLanguage(f.name),
      owner,
      repo
    }));

    if (files.length === 0) {
      showToast('Aucun fichier source (.js, .ts, .py, .php, .java, .go) trouvé dans ce dépôt.', 'info');
      if (treeContainer) {
        treeContainer.textContent = '';
        const emptyBox = document.createElement('div');
        emptyBox.className = 'px-3 py-3 text-slate-400 text-[11px] space-y-2';

        const p = document.createElement('p');
        p.textContent = 'Aucun fichier source exploitable trouvé dans ce dépôt.';

        const btnBack = document.createElement('button');
        btnBack.className = 'text-xs text-blue-400 hover:underline block font-mono';
        btnBack.textContent = 'Retour aux dépôts';
        btnBack.addEventListener('click', () => {
          if (USER_REPOS_CACHE.length > 0) renderReposInExplorer(USER_REPOS_CACHE);
          else loadUserRepositories();
        });

        emptyBox.appendChild(p);
        emptyBox.appendChild(btnBack);
        treeContainer.appendChild(emptyBox);
      }
      return;
    }

    STATE.projectFiles = files;
    renderFileTree();
    showToast(`${files.length} fichiers chargés depuis ${fullName}`, 'success');

    // Charger le premier fichier dans l'éditeur ; l'analyse reste déclenchée par l'utilisateur
    if (STATE.projectFiles[0]) {
      await fetchGitHubFileContent(STATE.projectFiles[0]);
    }
  } catch (err) {
    showToast(err.message, 'error');
    if (treeContainer) {
      treeContainer.textContent = '';
      const errBox = document.createElement('div');
      errBox.className = 'px-3 py-3 text-red-400 text-[11px] space-y-2';

      const msgP = document.createElement('p');
      msgP.textContent = `Erreur : ${err.message}`;

      const btnBack = document.createElement('button');
      btnBack.className = 'text-xs text-blue-400 hover:underline block font-mono';
      btnBack.textContent = 'Retour aux dépôts';
      btnBack.addEventListener('click', () => {
        if (USER_REPOS_CACHE.length > 0) renderReposInExplorer(USER_REPOS_CACHE);
        else loadUserRepositories();
      });

      errBox.appendChild(msgP);
      errBox.appendChild(btnBack);
      treeContainer.appendChild(errBox);
    }
  } finally {
    if (btn) { btn.textContent = 'Charger'; btn.disabled = false; }
  }
}

async function fetchGitHubFileContent(fileObj) {
  try {
    showToast(`Chargement de ${fileObj.name}...`, 'info');

    // Appel à la route protégée GET /api/repos/:owner/:repo/file?path=...
    const url = `${BACKEND}/api/repos/${encodeURIComponent(fileObj.owner)}/${encodeURIComponent(fileObj.repo)}/file?path=${encodeURIComponent(fileObj.path)}`;
    const res = await fetch(url, {
      credentials: 'include',
      cache: 'no-store'
    });

    const data = await res.json().catch(() => ({}));

    if (!res.ok) {
      if (res.status === 401) {
        showToast('Session expirée. Veuillez vous reconnecter.', 'error');
        performStrictLogout();
        return;
      }
      throw new Error(data.error || `Erreur récupération fichier (${res.status})`);
    }

    const content = data.content || '';
    fileObj.code = content;
    delete fileObj.original;

    // Charge dans l'Éditeur Source, sans lancer l'analyse (déclenchée par le bouton dédié)
    loadCodeIntoApp(content, fileObj.name);
    renderFileTree();
    showToast(`Fichier ${fileObj.name} chargé et prêt pour l'analyse.`, 'success');
  } catch (err) {
    showToast(`Erreur ouverture fichier : ${err.message}`, 'error');
  }
}

// ── Utilitaires ───────────────────────────────────────────────────────────────
function escapeHtml(str) {
  if (!str) return '';
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

// Supporte le chargement defer classique ET le chargement dynamique (après DOMContentLoaded)
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initApp);
} else {
  initApp();
}
