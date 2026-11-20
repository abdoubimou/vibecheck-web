/**
 * VibeCheck — SAST Engine Frontend (v2.1 Enterprise)
 * 
 * Sécurisation complète :
 * 1. Authentification OAuth GitHub standard (redirection vers /auth/github)
 * 2. Session serveur stricte avec cookies HttpOnly & headers Cache-Control: no-store
 * 3. Déconnexion stricte avec purge de session serveur et vidage mémoire client
 * 4. Vérification d'authentification à chaque chargement / navigation (anti-bfcache)
 * 5. Validation explicite de correction via grand bouton de confirmation en bas de page
 * 6. Moteur de détection heuristique renforcé (15 règles OWASP Top 10)
 */

const BACKEND = ''; // Même origine servi par server.js
const DEBUG_AUTH = typeof window !== 'undefined' && window.DEBUG_AUTH !== undefined ? window.DEBUG_AUTH : true;

const STATE = {
  user: null,
  currentFile: { name: '', code: '', language: '' },
  projectFiles: [],
  findings: [],
  perfResult: { perfScore: 100, issues: [] },
  activeTab: 'report',
  lastSecScore: 100,
  selectedMission: 'analyser',
  selectedRigor: 'standard',
  isScanning: false
};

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

// ── Historique persisté en localStorage ─────────────────────────────────────
const HISTORY_KEY = 'vibecheck_history';

function loadHistory() {
  try { return JSON.parse(localStorage.getItem(HISTORY_KEY)) || []; }
  catch { return []; }
}

function saveToHistory(entry) {
  const history = loadHistory();
  const filtered = history.filter(h => h.filename !== entry.filename);
  filtered.unshift(entry);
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
    info.className = 'truncate flex-1';

    const nameDiv = document.createElement('div');
    nameDiv.className = 'text-slate-200 truncate font-mono';
    nameDiv.textContent = h.filename; // textContent uniquement

    const metaDiv = document.createElement('div');
    metaDiv.className = 'text-slate-400 text-[10px]';
    metaDiv.textContent = `${h.date} — ${h.vulns} faille${h.vulns > 1 ? 's' : ''}, score ${h.score}/100`;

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

function restoreFromHistory(h) {
  STATE.currentFile = { name: h.filename, code: h.code, language: detectLanguage(h.filename) };
  STATE.findings = h.findings || [];
  STATE.perfResult = h.perfResult || { perfScore: 100, issues: [] };
  STATE.lastSecScore = h.score ?? 100;

  const area = document.getElementById('codeEditorArea');
  if (area) area.value = h.code;
  updateEditorGutter();

  showResults();
  renderReportView(h.score, h.perfResult?.perfScore ?? 100);
  if (h.aiSummary) document.getElementById('aiSummaryText').textContent = h.aiSummary;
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
  STATE.user = null;
  STATE.currentFile = { name: '', code: '', language: '' };
  STATE.findings = [];
  STATE.projectFiles = [];
  STATE.perfResult = { perfScore: 100, issues: [] };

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

  document.getElementById('emptyState')?.classList.remove('hidden');
  document.getElementById('severityChart')?.classList.add('hidden');
  document.getElementById('perfCard')?.classList.add('hidden');
  document.getElementById('vulnSection')?.classList.add('hidden');
  document.getElementById('aiSummaryBox')?.classList.add('hidden');
  document.getElementById('fixConfirmationSection')?.classList.add('hidden');
}

function showAuthScreen(pushHistory = false) {
  document.getElementById('authScreen')?.classList.remove('hidden');
  document.getElementById('appScreen')?.classList.add('hidden');
  // Nettoyer l'URL de tout paramètre résiduel (ex: ?auth=success)
  history.replaceState({ screen: 'auth' }, '', window.location.pathname);
}

function showAppScreen(isGuestFirstTime = false, pushHistory = true) {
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
function initApp() {
  handleAuthUrlParams();
  verifySession();
  initEventListeners();
  renderHistory();
}

// Supporte le chargement defer classique ET le chargement dynamique (après DOMContentLoaded)
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initApp);
} else {
  initApp();
}

// Protection stricte anti-cache (bfcache) : re-vérifie la session lors du retour arrière
window.addEventListener('pageshow', (event) => {
  if (event.persisted) {
    verifySession();
  }
});

window.addEventListener('popstate', (event) => {
  verifySession();
});

function handleAuthUrlParams() {
  const params = new URLSearchParams(window.location.search);
  const auth = params.get('auth');
  const error = params.get('error');

  if (!auth && !error) return; // Rien à traiter

  // Messages d'erreur pour chaque code renvoyé par server.js
  const ERROR_MESSAGES = {
    oauth_not_configured:  'GitHub OAuth non configuré dans .env. Renseignez GITHUB_CLIENT_ID et GITHUB_CLIENT_SECRET.',
    session_error:         'Erreur de session lors de la connexion GitHub. Réessayez.',
    invalid_state:         'Erreur de sécurité CSRF : paramètre state invalide. Reconnectez-vous.',
    missing_code:          'Code d\'autorisation GitHub manquant. Reconnectez-vous.',
    token_exchange_failed: 'Échec de l\'échange du code GitHub contre un token. Vérifiez GITHUB_CLIENT_SECRET.',
    user_info_failed:      'Impossible de récupérer votre profil GitHub. Réessayez.',
    session_regen_error:   'Erreur interne lors de la création de la session. Réessayez.',
    oauth_exception:       'Erreur inattendue durant le flux OAuth. Réessayez.',
    oauth_failed:          'Échec de l\'authentification GitHub OAuth.'
  };

  if (auth === 'success') {
    showToast('Authentification GitHub réussie.', 'success');
  } else if (error && ERROR_MESSAGES[error]) {
    showToast(ERROR_MESSAGES[error], 'error');
  } else if (error) {
    showToast(`Erreur d'authentification : ${error}`, 'error');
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
function showResults() {
  // Basculer vers l'onglet Rapport
  switchTab('report');

  // Mettre en surbrillance les lignes vulnérables dans le gutter
  clearGutterHighlights();
  STATE.findings.forEach(f => {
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
  document.getElementById('btnAuthGuest')?.addEventListener('click', async () => {
    try {
      const res = await fetch(`${BACKEND}/auth/guest`, {
        method: 'POST',
        cache: 'no-store',
        credentials: 'include'
      });
      const data = await res.json();
      if (res.ok && data.success && data.user) {
        STATE.user = data.user;
        showAppScreen(true, true);
      } else {
        showToast('Erreur serveur : impossible d\'initialiser la session invitée.', 'error');
      }
    } catch (err) {
      showToast('Impossible d\'accéder à la plateforme : le serveur ne répond pas.', 'error');
      // Aucun accès client sans validation serveur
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

  // Zone de glisser-déposer (Drag & Drop)
  const dropZone = document.getElementById('dropZone');
  if (dropZone) {
    dropZone.addEventListener('click', () => {
      document.getElementById('inputLocalFile')?.click();
    });

    ['dragenter', 'dragover'].forEach(eventName => {
      dropZone.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropZone.classList.add('border-blue-500', 'bg-slate-800/40');
      });
    });

    ['dragleave', 'drop'].forEach(eventName => {
      dropZone.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropZone.classList.remove('border-blue-500', 'bg-slate-800/40');
      });
    });

    dropZone.addEventListener('drop', (e) => {
      const files = e.dataTransfer?.files;
      if (files && files.length > 0) {
        handleDroppedFile(files[0]);
      }
    });
  }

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
      showToast(`Code collé sous le nom ${detectedName}.`, 'success');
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
  codeArea?.addEventListener('input', updateEditorGutter);
  codeArea?.addEventListener('scroll', () => {
    const gutter = document.getElementById('editorGutter');
    if (gutter && codeArea) gutter.scrollTop = codeArea.scrollTop;
  });

  // Re-scanner
  document.getElementById('btnRescan')?.addEventListener('click', () => {
    if (codeArea) STATE.currentFile.code = codeArea.value;
    runFullAudit();
    switchTab('report');
  });

  // Exigence 3 : Boutons de confirmation explicite du bloc de remédiation en bas de page
  document.getElementById('btnConfirmFix')?.addEventListener('click', () => {
    applyAutomaticFixes();
    document.getElementById('fixConfirmationSection')?.classList.add('hidden');
  });

  document.getElementById('btnDismissFix')?.addEventListener('click', () => {
    document.getElementById('fixConfirmationSection')?.classList.add('hidden');
    showToast('Application des corrections ignorée. Le code source est inchangé.', 'info');
  });

  // Optimisation performance & exports
  document.getElementById('btnCleanCode')?.addEventListener('click', cleanPerformanceIssues);
  document.getElementById('btnDownload')?.addEventListener('click', downloadCurrentFile);
  document.getElementById('btnDownloadReport')?.addEventListener('click', downloadReport);
  document.getElementById('btnDownloadSarif')?.addEventListener('click', downloadSarifReport);
  document.getElementById('btnAskAi')?.addEventListener('click', triggerGeminiAnalysis);
  document.getElementById('btnClearHistory')?.addEventListener('click', () => {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
  });

  document.getElementById('btnExpandAll')?.addEventListener('click', () => {
    document.querySelectorAll('.vuln-detail-row').forEach(el => el.classList.remove('hidden'));
    document.querySelectorAll('.vuln-toggle-btn').forEach(el => el.textContent = 'Masquer');
  });

  document.getElementById('btnCollapseAll')?.addEventListener('click', () => {
    document.querySelectorAll('.vuln-detail-row').forEach(el => el.classList.add('hidden'));
    document.querySelectorAll('.vuln-toggle-btn').forEach(el => el.textContent = 'Détails');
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
  startServerScan();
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
    addFileToProject(file.name, ev.target.result);
    showToast(`Fichier ${file.name} importé et prêt pour l'analyse.`, 'success');
  };
  reader.onerror = () => {
    showToast(`Erreur lors de la lecture du fichier ${file.name}.`, 'error');
  };
  reader.readAsText(file);
}

function addFileToProject(fileName, code) {
  const existing = STATE.projectFiles.find(f => f.name === fileName);
  if (!existing) STATE.projectFiles.push({ name: fileName, path: fileName, language: detectLanguage(fileName), code });
  else existing.code = code;
  renderFileTree();
  loadCodeIntoApp(code, fileName);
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

    // Au clic sur un fichier : charge son code et lance automatiquement le scan existant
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
  document.getElementById('scanProgressPanel')?.classList.add('hidden');
  STATE.isScanning = false;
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
      });
    });
  }

  document.getElementById('btnStartMission')?.addEventListener('click', () => {
    const area = document.getElementById('codeEditorArea');
    if (area && area.value) STATE.currentFile.code = area.value;
    startServerScan();
  });

  document.getElementById('btnCancelScan')?.addEventListener('click', cancelActiveScan);
}

// ── Gestionnaire de Scan Temps Réel SSE & Annulation (Exigence 1 & 3) ─────────
let CURRENT_ACTIVE_SCAN_ID = null;
let CURRENT_SSE_SOURCE = null;

async function cancelActiveScan() {
  if (!CURRENT_ACTIVE_SCAN_ID) return;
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
    showToast('Scan interrompu côté serveur.', 'info');
  }
}

async function startServerScan() {
  const codeArea = document.getElementById('codeEditorArea');
  if (codeArea && codeArea.value) {
    STATE.currentFile.code = codeArea.value;
  }
  const code = STATE.currentFile.code || '';
  if (!code.trim()) {
    showToast('Veuillez d\'abord importer un fichier ou saisir du code dans l\'éditeur.', 'error');
    return;
  }

  if (CURRENT_ACTIVE_SCAN_ID) {
    await cancelActiveScan();
  }

  STATE.isScanning = true;

  const fileBadge = document.getElementById('missionCurrentFileBadge');
  if (fileBadge) {
    fileBadge.textContent = STATE.currentFile.name || 'Code direct';
  }

  const progressPanel = document.getElementById('scanProgressPanel');
  const progressBar = document.getElementById('scanProgressBarFill');
  const percentText = document.getElementById('scanPercentText');
  const stepNameText = document.getElementById('scanStepName');
  const findingsBadge = document.getElementById('scanLiveFindingsCount');

  if (progressPanel) progressPanel.classList.remove('hidden');
  if (progressBar) progressBar.style.width = '0%';
  if (percentText) percentText.textContent = '0%';
  if (stepNameText) stepNameText.textContent = 'Initialisation du scan...';
  if (findingsBadge) findingsBadge.textContent = '0 faille détectée';

  const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const beam = document.getElementById('editorScannerBeam');
  if (beam && !prefersReduced) {
    beam.classList.remove('hidden');
  }

  clearGutterHighlights();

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
        if (progressBar) progressBar.style.width = `${data.percent}%`;
        if (percentText) percentText.textContent = `${data.percent}%`;
        if (stepNameText) stepNameText.textContent = data.stepName || '';
        if (findingsBadge) {
          findingsBadge.textContent = `${data.findingsCount} vulnérabilité${data.findingsCount > 1 ? 's' : ''} trouvée${data.findingsCount > 1 ? 's' : ''}`;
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

        if (progressBar) progressBar.style.width = '100%';
        if (percentText) percentText.textContent = '100%';
        if (stepNameText) stepNameText.textContent = 'Terminé';
        stopScanVisuals();

        STATE.findings = data.findings || [];
        STATE.perfResult = data.perfResult || { perfScore: 100, issues: [] };

        const oldScore = STATE.lastSecScore ?? 100;
        const newScore = data.secScore ?? 100;
        STATE.lastSecScore = newScore;

        showResults();
        renderReportView(newScore, data.perfResult?.perfScore ?? 100, oldScore);

        if (data.mission === 'optimiser') {
          showToast(`Optimisation terminée : score qualité ${data.perfResult?.perfScore ?? 100}/100.`, 'success');
        } else if (data.mission === 'durcir') {
          const avail = evaluateAvailableFixes(code);
          const fixBlock = document.getElementById('fixConfirmationSection');
          if (fixBlock && avail > 0) {
            fixBlock.classList.remove('hidden');
            document.getElementById('fixCountBadge').textContent = `${avail} correctif${avail > 1 ? 's' : ''} disponible${avail > 1 ? 's' : ''}`;
            showToast(`Remédiation : ${avail} correctif${avail > 1 ? 's' : ''} disponible${avail > 1 ? 's' : ''}.`, 'info');
          }
        } else {
          showToast(`Analyse terminée : ${STATE.findings.length} vulnérabilité${STATE.findings.length > 1 ? 's' : ''} détectée${STATE.findings.length > 1 ? 's' : ''}.`, 'success');
        }

        saveToHistory({
          filename: STATE.currentFile.name || 'code_source',
          code: STATE.currentFile.code,
          findings: STATE.findings,
          perfResult: STATE.perfResult,
          score: newScore,
          vulns: STATE.findings.length,
          date: new Date().toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }),
          aiSummary: ''
        });
      } catch (parseErr) {
        console.error('[SSE Complete Parse Error]', parseErr);
      }
    });

    evtSource.addEventListener('cancelled', () => {
      evtSource.close();
      CURRENT_SSE_SOURCE = null;
      CURRENT_ACTIVE_SCAN_ID = null;
      stopScanVisuals();
      showToast('Scan annulé.', 'info');
    });

    evtSource.addEventListener('error', (err) => {
      evtSource.close();
      CURRENT_SSE_SOURCE = null;
      CURRENT_ACTIVE_SCAN_ID = null;
      stopScanVisuals();
      console.warn('[SSE Connection Closed or Error]', err);

      // Afficher un état d'échec visible dans le panneau de progression
      const stepNameText = document.getElementById('scanStepName');
      const percentText = document.getElementById('scanPercentText');
      const progressPanel = document.getElementById('scanProgressPanel');
      if (stepNameText) stepNameText.textContent = 'Echec de connexion au serveur';
      if (percentText) percentText.textContent = '';
      if (progressPanel) progressPanel.classList.remove('hidden');

      showToast('Erreur de connexion au serveur. Nouvelle tentative en local.', 'error');

      // Fallback automatique vers le scan local
      runFullAuditLocal();
    });

  } catch (err) {
    stopScanVisuals();
    console.warn('[Fallback Local Scan]', err.message);
    runFullAuditLocal();
  }
}

function runFullAuditLocal() {
  const code = STATE.currentFile.code || '';
  const scanFn = (typeof scanCode === 'function') ? scanCode : (typeof window !== 'undefined' ? window.scanCode : null);
  const findings = scanFn ? scanFn(code, STATE.currentFile.name) : [];
  STATE.findings = findings;

  const lines = code.split('\n');
  const perfIssues = [];
  let deductions = 0;
  let dupes = 0;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i].trim().length > 3 && lines[i].trim() === lines[i - 1].trim()) dupes++;
  }
  if (dupes > 0) {
    perfIssues.push({ title: `${dupes} ligne(s) dupliquée(s)`, desc: 'Répétitions consécutives inutiles.' });
    deductions += dupes * 5;
  }

  let blankRun = 0, excessBlanks = 0;
  lines.forEach(l => { blankRun = l.trim() === '' ? blankRun + 1 : 0; if (blankRun >= 3) excessBlanks++; });
  if (excessBlanks > 0) {
    perfIssues.push({ title: `${excessBlanks} bloc(s) de lignes vides excessifs`, desc: 'Non conforme PEP8 / Clean Code.' });
    deductions += excessBlanks * 3;
  }

  STATE.perfResult = { perfScore: Math.max(0, 100 - deductions), issues: perfIssues };

  let secScore = 100;
  findings.forEach(f => {
    if (f.severity === 'CRITIQUE') secScore -= 25;
    else if (f.severity === 'ÉLEVÉ') secScore -= 15;
    else if (f.severity === 'MOYEN') secScore -= 10;
    else if (f.severity === 'FAIBLE') secScore -= 5;
  });
  secScore = Math.max(0, secScore);
  const oldScore = STATE.lastSecScore ?? 100;
  STATE.lastSecScore = secScore;

  showResults();
  renderReportView(secScore, STATE.perfResult.perfScore);
}

function runFullAudit() {
  startServerScan();
}

// ── Rendu du rapport d'audit ──────────────────────────────────────────────────
const SEV_CONFIG = {
  'CRITIQUE': { bar: 'barCritique', count: 'countCritique', badge: 'bg-red-950 text-red-400 border border-red-800',    border: 'border-red-900/60',    dot: 'bg-red-500'    },
  'ÉLEVÉ':    { bar: 'barEleve',    count: 'countEleve',    badge: 'bg-orange-950 text-orange-400 border border-orange-800', border: 'border-orange-900/50', dot: 'bg-orange-500'  },
  'MOYEN':    { bar: 'barMoyen',    count: 'countMoyen',    badge: 'bg-amber-950 text-amber-400 border border-amber-800',   border: 'border-amber-900/40',  dot: 'bg-amber-500'   },
  'FAIBLE':   { bar: 'barFaible',   count: 'countFaible',   badge: 'bg-blue-950 text-blue-400 border border-blue-800',     border: 'border-blue-900/40',   dot: 'bg-blue-500'    },
};

function renderReportView(secScore, perfScore, oldScore) {
  const sc = el => document.getElementById(el);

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
    if (oldScore !== undefined && oldScore !== null && oldScore !== secScore) {
      transitionText.textContent = `Score : ${oldScore} -> ${secScore}`;
    } else {
      transitionText.textContent = `Score : ${secScore} / 100`;
    }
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

  // Diagramme de sévérité
  const counts = { CRITIQUE: 0, 'ÉLEVÉ': 0, MOYEN: 0, FAIBLE: 0 };
  STATE.findings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });
  const total = STATE.findings.length;

  sc('chartTotalLabel').textContent = `${total} résultat${total > 1 ? 's' : ''}`;

  const maxCount = Math.max(...Object.values(counts), 1);
  ['CRITIQUE', 'ÉLEVÉ', 'MOYEN', 'FAIBLE'].forEach(sev => {
    const cfg = {
      'CRITIQUE': { bar: 'barCritique', count: 'countCritique' },
      'ÉLEVÉ':    { bar: 'barEleve',    count: 'countEleve' },
      'MOYEN':    { bar: 'barMoyen',    count: 'countMoyen' },
      'FAIBLE':   { bar: 'barFaible',   count: 'countFaible' }
    }[sev];
    const cnt = counts[sev] || 0;
    const barEl = sc(cfg.bar);
    const countEl = sc(cfg.count);
    if (barEl) barEl.style.width = `${(cnt / maxCount) * 100}%`;
    if (countEl) countEl.textContent = cnt;
  });

  const urgent = counts['CRITIQUE'] + counts['ÉLEVÉ'];
  let summary = '';
  if (total === 0) summary = 'Aucun résultat signalé. Code conforme aux règles analysées.';
  else if (urgent > 0) summary = `${urgent} résultat${urgent > 1 ? 's' : ''} prioritaire${urgent > 1 ? 's' : ''} (Critique / Élevé). Score de sécurité : ${secScore}/100.`;
  else summary = `${total} résultat${total > 1 ? 's' : ''} de sévérité moyenne ou faible. Score de sécurité : ${secScore}/100.`;
  sc('chartSummaryText').textContent = summary;

  sc('vulnSummaryCount').textContent = `${total} résultat${total > 1 ? 's' : ''}`;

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

  // Tableau dense et aligné des résultats (style GitHub Code Scanning / SonarQube)
  const container = sc('vulnListContainer');
  container.textContent = ''; // Sécurité : aucun innerHTML
  if (total === 0) {
    const emptyBox = document.createElement('div');
    emptyBox.className = 'p-6 text-center text-emerald-400 text-xs font-mono';
    emptyBox.textContent = 'Aucune vulnérabilité détectée.';
    container.appendChild(emptyBox);
    return;
  }

  const table = document.createElement('table');
  table.className = 'findings-table font-mono w-full text-left';

  const thead = document.createElement('thead');
  const trHead = document.createElement('tr');
  [
    { text: 'Sévérité', width: 'w-24' },
    { text: 'Règle', width: 'w-32' },
    { text: 'Ligne', width: 'w-16' },
    { text: 'Description', width: 'flex-1' },
    { text: 'Action', width: 'w-20 text-right' }
  ].forEach(col => {
    const th = document.createElement('th');
    th.className = `${col.width} text-[11px] font-semibold text-slate-400 p-2 border-b border-app-border`;
    th.textContent = col.text;
    trHead.appendChild(th);
  });
  thead.appendChild(trHead);
  table.appendChild(thead);

  const tbody = document.createElement('tbody');

  const ORDER = ['CRITIQUE', 'ÉLEVÉ', 'MOYEN', 'FAIBLE'];
  const sorted = [...STATE.findings].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));

  sorted.forEach((f) => {
    const tr = document.createElement('tr');
    tr.className = 'border-b border-app-border/40 hover:bg-app-bg transition cursor-pointer select-none';

    // 1. Sévérité
    const tdSev = document.createElement('td');
    tdSev.className = 'p-2';
    const badge = document.createElement('span');
    const badgeClass = {
      'CRITIQUE': 'badge-critique',
      'ÉLEVÉ': 'badge-eleve',
      'MOYEN': 'badge-moyen',
      'FAIBLE': 'badge-faible'
    }[f.severity] || 'badge-faible';
    badge.className = `${badgeClass} rounded-tool inline-block text-[10px] font-mono`;
    badge.textContent = f.severity;
    tdSev.appendChild(badge);
    tr.appendChild(tdSev);

    // 2. Règle
    const tdRule = document.createElement('td');
    tdRule.className = 'p-2 text-slate-400 text-xs truncate max-w-[130px]';
    tdRule.textContent = f.cwe || f.ruleId || 'OWASP';
    tr.appendChild(tdRule);

    // 3. Ligne
    const tdLine = document.createElement('td');
    tdLine.className = 'p-2';
    const btnLine = document.createElement('button');
    btnLine.type = 'button';
    btnLine.className = 'text-xs text-blue-400 hover:underline font-mono';
    btnLine.textContent = `L.${f.line}`;
    btnLine.addEventListener('click', (e) => {
      e.stopPropagation();
      switchTab('editor');
      highlightEditorLine(f.line);
    });
    tdLine.appendChild(btnLine);
    tr.appendChild(tdLine);

    // 4. Description
    const tdDesc = document.createElement('td');
    tdDesc.className = 'p-2 text-slate-200 text-xs font-sans';
    tdDesc.textContent = f.title;
    tr.appendChild(tdDesc);

    // 5. Action
    const tdAction = document.createElement('td');
    tdAction.className = 'p-2 text-right';
    const btnToggle = document.createElement('button');
    btnToggle.type = 'button';
    btnToggle.className = 'vuln-toggle-btn text-[11px] px-2 py-0.5 border border-app-border hover:bg-app-card text-slate-400 hover:text-slate-200 rounded-tool font-sans transition';
    btnToggle.textContent = 'Détails';
    tdAction.appendChild(btnToggle);
    tr.appendChild(tdAction);

    // Ligne de détails
    const trDetail = document.createElement('tr');
    trDetail.className = 'vuln-detail-row hidden bg-app-bg border-b border-app-border';
    const tdDetail = document.createElement('td');
    tdDetail.colSpan = 5;
    tdDetail.className = 'p-3 space-y-2 font-sans';

    const pDesc = document.createElement('p');
    pDesc.className = 'text-xs text-slate-400 leading-relaxed';
    pDesc.textContent = f.desc;
    tdDetail.appendChild(pDesc);

    const grid = document.createElement('div');
    grid.className = 'grid grid-cols-1 md:grid-cols-2 gap-2 text-xs font-mono pt-1';

    const colVuln = document.createElement('div');
    colVuln.className = 'bg-app-panel border border-red-900/40 rounded-tool p-2';
    const labelVuln = document.createElement('div');
    labelVuln.className = 'text-[10px] text-red-400 font-semibold mb-1';
    labelVuln.textContent = `Code signalé (Ligne ${f.line})`;
    const preVuln = document.createElement('div');
    preVuln.className = 'text-red-300 whitespace-pre-wrap break-all';
    preVuln.textContent = f.snippet;
    colVuln.appendChild(labelVuln);
    colVuln.appendChild(preVuln);

    const colFix = document.createElement('div');
    colFix.className = 'bg-app-panel border border-emerald-900/40 rounded-tool p-2';
    const labelFix = document.createElement('div');
    labelFix.className = 'text-[10px] text-emerald-400 font-semibold mb-1';
    labelFix.textContent = 'Correction recommandée';
    const preFix = document.createElement('div');
    preFix.className = 'text-emerald-300 whitespace-pre-wrap break-all';
    preFix.textContent = f.fix;
    colFix.appendChild(labelFix);
    colFix.appendChild(preFix);

    grid.appendChild(colVuln);
    grid.appendChild(colFix);
    tdDetail.appendChild(grid);
    trDetail.appendChild(tdDetail);

    const toggle = () => {
      const isHidden = trDetail.classList.toggle('hidden');
      btnToggle.textContent = isHidden ? 'Détails' : 'Masquer';
    };

    tr.addEventListener('click', (e) => {
      if (e.target.closest('button')) return;
      toggle();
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
  let pos = 0;
  for (let i = 0; i < lineNumber - 1; i++) pos += lines[i].length + 1;
  area.focus();
  area.setSelectionRange(pos, pos + (lines[lineNumber - 1]?.length ?? 0));
  area.scrollTop = Math.max(0, (lineNumber - 4) * 20);
}

// ── Synthèse Gemini IA Structurée ─────────────────────────────────────────────
async function triggerGeminiAnalysis() {
  const summaryElem = document.getElementById('aiSummaryText');
  const btn = document.getElementById('btnAskAi');
  btn.textContent = 'Analyse...';
  btn.disabled = true;
  summaryElem.textContent = 'Génération de l\'audit structuré via Gemini...';

  try {
    const response = await fetch(`${BACKEND}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({
        code: STATE.currentFile.code,
        language: STATE.currentFile.language,
        filename: STATE.currentFile.name,
        findings: STATE.findings
      })
    });

    const data = await response.json();
    if (!response.ok) {
      if (data.require_login) {
        showToast('Session expirée. Reconnexion requise.', 'error');
        showAuthScreen(true);
        return;
      }
      throw new Error(data.error || `Erreur HTTP ${response.status}`);
    }

    let analysisText = '';
    if (data.structured && data.structured.summary) {
      const s = data.structured;
      const findingsList = (s.prioritizedFindings || [])
        .map(f => `  [#${f.rank}] ${f.severity} — ${f.title} (${f.cwe || 'CWE'})\n      Impact : ${f.impact || 'N/A'}\n      Fix    : ${f.fix || 'N/A'}`)
        .join('\n\n');

      analysisText = `RISQUE GLOBAL : ${s.globalRisk || 'N/A'} (Score : ${s.securityScore !== undefined ? s.securityScore : 'N/A'}/100)\n\n`
        + `SYNTHÈSE :\n${s.summary}\n\n`
        + (findingsList ? `VULNÉRABILITÉS PRIORISÉES :\n${findingsList}\n\n` : '')
        + `RECOMMANDATIONS DÉFENSIVES :\n${s.defenseRecommendation || 'Appliquer les correctifs recommandés.'}`;
    } else {
      analysisText = data.rawAnalysis || 'Audit Gemini complété avec succès.';
    }

    summaryElem.textContent = analysisText;

    const history = loadHistory();
    const idx = history.findIndex(h => h.filename === STATE.currentFile.name);
    if (idx !== -1) {
      history[idx].aiSummary = analysisText;
      localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
    }

  } catch (err) {
    summaryElem.textContent = `Erreur : ${err.message}`;
  } finally {
    btn.textContent = 'Générer';
    btn.disabled = false;
  }
}

// ── Notifications Toast ───────────────────────────────────────────────────────
let _toastTimer = null;
function showToast(msg, type = 'success') {
  const toast = document.getElementById('toast');
  const content = document.getElementById('toastContent');
  const msgEl = document.getElementById('toastMsg');
  if (!toast || !content || !msgEl) return;

  const styles = {
    success: 'border-emerald-700 text-emerald-300',
    error:   'border-red-700 text-red-300',
    info:    'border-app-border text-slate-300'
  };

  content.className = `px-3 py-2 rounded-tool border bg-app-panel text-xs font-mono ${styles[type] || styles.info}`;
  msgEl.textContent = msg;
  toast.classList.remove('hidden');

  if (_toastTimer) clearTimeout(_toastTimer);
  _toastTimer = setTimeout(() => toast.classList.add('hidden'), 3500);
}

// ── Évaluation des correctifs automatiques disponibles ────────────────────────
function evaluateAvailableFixes(code) {
  if (!code) return 0;
  let count = 0;
  if (/const\s+query\s*=\s*`\s*SELECT[^\n`]*\$\{[^\n`]+\}[^\n`]*`;?/i.test(code)) count++;
  if (/res\.(send|write)\s*\(\s*`[^\n`]*<[a-zA-Z]+[^\n`]*\$\{[^\n`]+\}[^\n`]*`\);?/i.test(code)) count++;
  if (/query\s*=\s*f["']SELECT[^\n"']*\{user_id\}["']/i.test(code)) count++;
  if (/query\s*=\s*["']SELECT[^\n"']*WHERE[^\n"']*["']\s*\+\s*str\([a-zA-Z0-9_$]+\)/i.test(code)) count++;
  if (/cursor\.execute\s*\(\s*["']SELECT[^\n"']*["']\s*\+\s*[a-zA-Z0-9_$]+\s*\)/i.test(code)) count++;
  if (/(?:API_KEY|SECRET_KEY|TOKEN|PASSWORD|AWS_ACCESS_KEY_ID|DATABASE_PASSWORD)\s*=\s*["'][a-zA-Z0-9_\-.!@#$%^&*]{8,}["']/i.test(code)) count++;
  if (/\bDEBUG\s*=\s*True\b|\bdebug\s*=\s*true;?/i.test(code)) count++;
  if (/res\.cookie\s*\(\s*['"][a-zA-Z0-9_-]+['"]\s*,\s*[^,)]+\s*\);?/i.test(code)) count++;
  if (/os\.system\s*\(\s*["'][^"']+["']\s*\+\s*[a-zA-Z0-9_$]+\s*\)/i.test(code)) count++;
  if (/subprocess\.run\s*\([^)]*shell\s*=\s*True\s*\)/i.test(code)) count++;
  if (/catch\s*\(\s*[a-zA-Z0-9_$]+\s*\)\s*\{\s*return\s+res\.[^}]+;?\s*\}/i.test(code)) count++;
  if (/cors\(\s*\{\s*origin\s*:\s*['"]\*['"]\s*\}\s*\)/i.test(code)) count++;
  if (/createHash\s*\(\s*['"]md5['"]\s*\)/i.test(code)) count++;
  return count;
}

// ── Application réelle des corrections (Exigence 3) ──────────────────────────
function applyAutomaticFixes() {
  const area = document.getElementById('codeEditorArea');
  STATE.currentFile.code = area.value || STATE.currentFile.code;

  let code = STATE.currentFile.code;
  const originalCode = code;
  let fixCount = 0;

  // 1. SQL Injection Node.js (requête préparée paramétrée)
  const sqlFixed = code.replace(/const\s+query\s*=\s*`\s*SELECT[^\n`]*\$\{[^\n`]+\}[^\n`]*`;?/i,
    'const query = "SELECT id, username, role FROM users WHERE username = ?";');
  if (sqlFixed !== code) { code = sqlFixed; fixCount++; }

  // 2. Paramètre requête
  const paramFixed = code.replace(/db\.all\s*\(\s*query\s*,\s*\[\s*\]\s*,/i, 'db.all(query, [username],');
  if (paramFixed !== code) { code = paramFixed; fixCount++; }

  // 3. XSS Réfléchi
  const xssFixed = code.replace(/res\.(send|write)\s*\(\s*`[^\n`]*<[a-zA-Z]+[^\n`]*\$\{[^\n`]+\}[^\n`]*`\);?/i,
    'const _esc = s => String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");\n    res.send(`<h1>Bienvenue, ${_esc(name)} !</h1>`);');
  if (xssFixed !== code) { code = xssFixed; fixCount++; }

  // 4a. SQL Injection Python (f-string)
  const pyFixed = code.replace(/query\s*=\s*f["']SELECT[^\n"']*\{user_id\}["']/i,
    'query = "SELECT * FROM users WHERE id = ?"\n    cursor.execute(query, (user_id,))');
  if (pyFixed !== code) { code = pyFixed; fixCount++; }

  // 4b. SQL Injection Python (concaténation +)
  const pyConcatFixed = code.replace(/query\s*=\s*["']SELECT[^\n"']*WHERE\s*id\s*=\s*['"]\s*\+\s*str\(user_id\)\s*\+\s*["']\s*['"]/i,
    'query = "SELECT * FROM users WHERE id = ?"\n    cursor.execute(query, (user_id,))');
  if (pyConcatFixed !== code) { code = pyConcatFixed; fixCount++; }

  const pyLogsFixed = code.replace(/cursor\.execute\s*\(\s*["']SELECT\s+\*\s+FROM\s+logs\s+WHERE\s+message\s*=\s*['"]\s*\+\s*user_input\s*\+\s*["']\s*['"]\s*\)/i,
    'cursor.execute("SELECT * FROM logs WHERE message = ?", (user_input,))');
  if (pyLogsFixed !== code) { code = pyLogsFixed; fixCount++; }

  code = code.replace(/cursor\.execute\(query\)\n/i, '');

  // 5. Secret codé en dur -> variable d'environnement
  const secretFixed = code.replace(/(?:API_KEY|SECRET_KEY|TOKEN|PASSWORD|AWS_ACCESS_KEY_ID|DATABASE_PASSWORD)\s*=\s*["'][a-zA-Z0-9_\-.!@#$%^&*]{8,}["']/gi,
    (match, p1) => {
      const varName = match.split('=')[0].trim();
      return `${varName} = os.environ.get("${varName}")`;
    });
  if (secretFixed !== code) { code = secretFixed; fixCount++; }

  // 6. Mode Debug
  const debugFixed = code.replace(/\bDEBUG\s*=\s*True\b/g, 'DEBUG = False  # Désactivé en production')
                         .replace(/\b(?:const|let|var)\s+debug\s*=\s*true;?/gi, 'const debug = false; // Mode production');
  if (debugFixed !== code) { code = debugFixed; fixCount++; }

  // 7. Cookie sécurisé HttpOnly
  const cookieFixed = code.replace(/res\.cookie\s*\(\s*['"]([a-zA-Z0-9_-]+)['"]\s*,\s*([^,)]+)\s*\);?/i,
    "res.cookie('$1', $2, { httpOnly: true, secure: true, sameSite: 'strict' });");
  if (cookieFixed !== code) { code = cookieFixed; fixCount++; }

  // 8a. OS Command Injection (os.system)
  const rceFixed = code.replace(/os\.system\s*\(\s*["']ping\s+-c\s+1\s*["']\s*\+\s*host\s*\)/i,
    'subprocess.run(["ping", "-c", "1", host], check=True, capture_output=True)');
  if (rceFixed !== code) { code = rceFixed; fixCount++; }

  // 8b. OS Command Injection (subprocess avec shell=True)
  const subprocFixed = code.replace(/subprocess\.run\s*\(\s*["']cat\s*["']\s*\+\s*filepath\s*,\s*shell\s*=\s*True\s*\)/i,
    'subprocess.run(["cat", filepath], check=True, capture_output=True)');
  if (subprocFixed !== code) { code = subprocFixed; fixCount++; }

  // 9. Absence de logging
  const logFixed = code.replace(/catch\s*\(\s*([a-zA-Z0-9_$]+)\s*\)\s*\{\s*(return\s+res\.[^}]+;?\s*)\}/i,
    'catch ($1) {\n        console.error("[Audit Log]", $1);\n        $2\n    }');
  if (logFixed !== code) { code = logFixed; fixCount++; }

  // 10. CORS Wildcard
  const corsFixed = code.replace(/cors\(\s*\{\s*origin\s*:\s*['"]\*['"]\s*\}\s*\)/i,
    "cors({ origin: ['https://mon-domaine.com'] })");
  if (corsFixed !== code) { code = corsFixed; fixCount++; }

  // 11. Hachage MD5 -> SHA-256
  const hashFixed = code.replace(/createHash\s*\(\s*['"]md5['"]\s*\)/gi, "createHash('sha256')");
  if (hashFixed !== code) { code = hashFixed; fixCount++; }

  if (code === originalCode) {
    showToast('Aucune correction automatique applicable sur ce code.', 'info');
    return;
  }

  area.value = code;
  STATE.currentFile.code = code;
  updateEditorGutter();
  runFullAudit();

  showToast(`Validation confirmée : ${fixCount} correction${fixCount > 1 ? 's' : ''} appliquée${fixCount > 1 ? 's' : ''}.`, 'success');
}

function cleanPerformanceIssues() {
  const area = document.getElementById('codeEditorArea');
  STATE.currentFile.code = area.value || STATE.currentFile.code;
  const lines = STATE.currentFile.code.split('\n');
  const before = lines.length;
  const cleaned = lines.filter((cur, i) => {
    if (i > 0 && cur.trim().length > 3 && cur.trim() === lines[i - 1].trim()) return false;
    return true;
  });

  const finalLines = [];
  let blankCount = 0;
  cleaned.forEach(l => {
    if (l.trim() === '') {
      blankCount++;
      if (blankCount <= 2) finalLines.push(l);
    } else {
      blankCount = 0;
      finalLines.push(l);
    }
  });

  const removed = before - finalLines.length;
  area.value = finalLines.join('\n');
  STATE.currentFile.code = area.value;
  updateEditorGutter();
  runFullAudit();
  if (removed > 0) showToast(`${removed} ligne${removed > 1 ? 's' : ''} nettoyée${removed > 1 ? 's' : ''}.`, 'success');
  else showToast('Aucun problème de performance détecté.', 'info');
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

  const sevColor = { CRITIQUE: '#ef4444', 'ÉLEVÉ': '#f97316', MOYEN: '#f59e0b', FAIBLE: '#60a5fa' };
  const counts = { CRITIQUE: 0, 'ÉLEVÉ': 0, MOYEN: 0, FAIBLE: 0 };
  STATE.findings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });

  const ORDER = ['CRITIQUE', 'ÉLEVÉ', 'MOYEN', 'FAIBLE'];
  const sorted = [...STATE.findings].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));

  const findingsHtml = sorted.length === 0
    ? '<p style="color:#22c55e;font-weight:bold;">Aucun finding de sécurité détecté.</p>'
    : sorted.map((f) => `
      <div style="margin-bottom:16px;border:1px solid #30363d;border-radius:6px;overflow:hidden;border-left:4px solid ${sevColor[f.severity] || '#60a5fa'}">
        <div style="background:#161b22;padding:10px 14px;display:flex;justify-content:space-between;align-items:flex-start">
          <div>
            <span style="background:${sevColor[f.severity]}22;color:${sevColor[f.severity]};border:1px solid ${sevColor[f.severity]}44;padding:2px 6px;border-radius:3px;font-size:10px;font-weight:700;font-family:monospace;text-transform:uppercase">${f.severity}</span>
            <span style="font-weight:700;color:#f1f5f9;margin-left:8px;font-size:13px">${escapeHtml(f.title)}</span>
          </div>
          <span style="font-size:10px;color:#64748b;font-family:monospace">${f.category} · ${f.cwe} · L.${f.line}</span>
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
        </div>
      </div>`).join('');

  const aiSummary = document.getElementById('aiSummaryText').textContent.trim();
  const aiSection = aiSummary && aiSummary !== 'Cliquez sur "Générer" pour obtenir une synthèse d\'expertise.'
    ? `<h2 style="color:#60a5fa;font-size:13px;font-weight:700;margin:24px 0 10px;text-transform:uppercase;letter-spacing:.05em">Synthèse d'Expertise Gemini AI</h2>
       <div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:14px;font-size:12px;color:#cbd5e1;white-space:pre-wrap;line-height:1.6">${escapeHtml(aiSummary)}</div>`
    : '';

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

  <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:20px">
    <div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:12px;text-align:center">
      <div style="font-size:10px;color:#64748b;text-transform:uppercase;font-weight:700;margin-bottom:4px">Sécurité</div>
      <div style="font-size:24px;font-weight:700;color:${STATE.lastSecScore >= 80 ? '#22c55e' : STATE.lastSecScore >= 50 ? '#f59e0b' : '#ef4444'}">${STATE.lastSecScore ?? '—'}<span style="font-size:13px;color:#475569">/100</span></div>
    </div>
    <div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:12px;text-align:center">
      <div style="font-size:10px;color:#64748b;text-transform:uppercase;font-weight:700;margin-bottom:4px">Performance</div>
      <div style="font-size:24px;font-weight:700;color:${STATE.perfResult.perfScore >= 80 ? '#22c55e' : '#f59e0b'}">${STATE.perfResult.perfScore}<span style="font-size:13px;color:#475569">/100</span></div>
    </div>
    <div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:12px;text-align:center">
      <div style="font-size:10px;color:#64748b;text-transform:uppercase;font-weight:700;margin-bottom:4px">Findings</div>
      <div style="font-size:24px;font-weight:700;color:#f1f5f9">${STATE.findings.length}</div>
    </div>
  </div>

  <h2 style="color:#94a3b8;font-size:13px;font-weight:700;margin:0 0 10px;text-transform:uppercase;letter-spacing:.05em">Répartition par Sévérité</h2>
  <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:20px">
    ${Object.entries(counts).map(([sev, cnt]) => `
    <div style="background:#161b22;border:1px solid ${sevColor[sev]}33;border-radius:6px;padding:10px;text-align:center">
      <div style="font-size:10px;color:${sevColor[sev]};font-weight:700;text-transform:uppercase;margin-bottom:4px">${sev}</div>
      <div style="font-size:22px;font-weight:700;color:${sevColor[sev]}">${cnt}</div>
    </div>`).join('')}
  </div>

  <h2 style="color:#94a3b8;font-size:13px;font-weight:700;margin:0 0 10px;text-transform:uppercase;letter-spacing:.05em">Findings de Sécurité</h2>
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

/**
 * Exporte les résultats d'audit au format standard SARIF v2.1.0 (OASIS)
 */
function downloadSarifReport() {
  if (!STATE.currentFile.name || !STATE.findings || STATE.findings.length === 0) {
    showToast('Aucun résultat d\'analyse à exporter en SARIF.', 'error');
    return;
  }

  const dateFile = new Date().toISOString().slice(0, 10);
  const sarifData = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'VibeCheck SAST Engine',
          version: '3.2.0',
          informationUri: 'https://github.com/vibecheck',
          rules: Array.from(new Set(STATE.findings.map(f => f.ruleId))).map(id => {
            const f = STATE.findings.find(item => item.ruleId === id);
            return {
              id: f.ruleId,
              name: f.title,
              shortDescription: { text: f.title },
              fullDescription: { text: f.desc },
              help: { text: f.fix },
              properties: {
                cwe: f.cwe,
                category: f.category,
                confidence: f.confidence || 'HAUTE'
              }
            };
          })
        }
      },
      results: STATE.findings.map(f => ({
        ruleId: f.ruleId,
        level: (f.severity === 'CRITIQUE' || f.severity === 'ÉLEVÉ') ? 'error' : 'warning',
        message: { text: `${f.title} — ${f.desc}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: STATE.currentFile.name },
            region: {
              startLine: f.line,
              snippet: { text: f.snippet }
            }
          }
        }],
        properties: {
          cwe: f.cwe,
          confidence: f.confidence || 'HAUTE',
          recommendedFix: f.fix
        }
      }))
    }]
  };

  const blob = new Blob([JSON.stringify(sarifData, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), {
    href: url,
    download: `vibecheck-${STATE.currentFile.name.replace(/\.[^.]+$/, '')}-${dateFile}.sarif`
  });
  a.click();
  URL.revokeObjectURL(url);
  showToast(`Rapport SARIF téléchargé : vibecheck-${dateFile}.sarif`, 'success');
}

function downloadCurrentFile() {
  if (!STATE.currentFile.name) { showToast('Aucun fichier chargé.', 'error'); return; }
  const blob = new Blob([document.getElementById('codeEditorArea').value], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), { href: url, download: `secured_${STATE.currentFile.name}` });
  a.click();
  URL.revokeObjectURL(url);
  showToast(`Fichier téléchargé : secured_${STATE.currentFile.name}`, 'success');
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

    // Charger et lancer automatiquement le scan existant sur le premier fichier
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

    // Charge dans l'Éditeur Source et lance automatiquement le scan existant
    loadCodeIntoApp(content, fileObj.name);
    renderFileTree();
    showToast(`Fichier ${fileObj.name} chargé et analysé.`, 'success');
  } catch (err) {
    showToast(`Erreur ouverture fichier : ${err.message}`, 'error');
  }
}

// ── Utilitaires ───────────────────────────────────────────────────────────────
function escapeHtml(str) {
  if (!str) return '';
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}
