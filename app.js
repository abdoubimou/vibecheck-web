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

const STATE = {
  user: null,
  currentFile: { name: '', code: '', language: '' },
  projectFiles: [],
  findings: [],
  perfResult: { perfScore: 100, issues: [] },
  activeTab: 'report',
  lastSecScore: 100
};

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
    btnDel.className = 'text-[10px] text-slate-400 hover:text-red-400 ml-2 opacity-0 group-hover:opacity-100 transition';
    btnDel.textContent = '×';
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

    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    if (data.authenticated && data.user) {
      STATE.user = data.user;
      showAppScreen(false, false);
      renderSidebarAuth();
    } else {
      // Session invalide ou déconnectée : redirection immédiate vers l'écran de login
      purgeClientSessionData();
      showAuthScreen(false);
    }
  } catch (err) {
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
 * Réinitialise complètement l'état applicatif en mémoire
 */
function purgeClientSessionData() {
  STATE.user = null;
  STATE.currentFile = { name: '', code: '', language: '' };
  STATE.findings = [];
  STATE.projectFiles = [];
  STATE.perfResult = { perfScore: 100, issues: [] };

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
  if (pushHistory) {
    history.pushState({ screen: 'auth' }, '', window.location.pathname);
  }
}

function showAppScreen(isGuestFirstTime = false, pushHistory = true) {
  document.getElementById('authScreen')?.classList.add('hidden');
  document.getElementById('appScreen')?.classList.remove('hidden');
  renderSidebarAuth();

  if (pushHistory) {
    history.pushState({ screen: 'app' }, '', window.location.pathname);
  }

  if (isGuestFirstTime) {
    setTimeout(() => {
      const input = document.getElementById('inputLocalFile');
      if (input) input.click();
    }, 200);
    showToast('Session invitée active. Sélectionnez un fichier source.', 'info');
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
        opt.textContent = `${r.private ? '🔒' : '🌐'} ${r.name}${r.language ? ` (${r.language})` : ''}`;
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

    const iconSpan = document.createElement('span');
    iconSpan.className = 'text-xs text-blue-400';
    iconSpan.textContent = r.private ? '🔒' : '📁';

    const nameSpan = document.createElement('span');
    nameSpan.className = 'truncate font-mono group-hover:text-blue-300';
    nameSpan.textContent = r.name; // textContent uniquement

    left.appendChild(iconSpan);
    left.appendChild(nameSpan);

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
document.addEventListener('DOMContentLoaded', () => {
  handleAuthUrlParams();
  verifySession();
  initEventListeners();
  renderHistory();
});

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
    showToast('Authentification GitHub OAuth validée. Bienvenue !', 'success');
  } else if (error && ERROR_MESSAGES[error]) {
    showToast(ERROR_MESSAGES[error], 'error');
  } else if (error) {
    showToast(`Erreur d'authentification : ${error}`, 'error');
  }

  // Nettoyer l'URL dans tous les cas
  history.replaceState({}, document.title, window.location.pathname);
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
      const file = e.target.files[0];
      const reader = new FileReader();
      reader.onload = (ev) => addFileToProject(file.name, ev.target.result);
      reader.readAsText(file);
      e.target.value = '';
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
  document.getElementById('btnAskAi')?.addEventListener('click', triggerGeminiAnalysis);
  document.getElementById('btnClearHistory')?.addEventListener('click', () => {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
  });

  document.getElementById('btnExpandAll')?.addEventListener('click', () => {
    document.querySelectorAll('.vuln-body').forEach(el => el.classList.remove('hidden'));
    document.querySelectorAll('.vuln-toggle').forEach(el => el.textContent = '▲');
  });

  document.getElementById('btnCollapseAll')?.addEventListener('click', () => {
    document.querySelectorAll('.vuln-body').forEach(el => el.classList.add('hidden'));
    document.querySelectorAll('.vuln-toggle').forEach(el => el.textContent = '▼');
  });
}

// ── Chargement de code ────────────────────────────────────────────────────────
function loadCodeIntoApp(code, fileName) {
  STATE.currentFile = { name: fileName, code, language: detectLanguage(fileName) };
  const area = document.getElementById('codeEditorArea');
  if (area) area.value = code;
  updateEditorGutter();
  runFullAudit();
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
    backSpan.textContent = '← Changer de dépôt';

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

function updateEditorGutter() {
  const area = document.getElementById('codeEditorArea');
  const gutter = document.getElementById('editorGutter');
  if (!area || !gutter) return;
  const count = area.value.split('\n').length;
  let html = '';
  for (let i = 1; i <= count; i++) html += `<div>${i}</div>`;
  gutter.innerHTML = html;
}

// ── Navigation entre onglets ─────────────────────────────────────────────────
function switchTab(name) {
  STATE.activeTab = name;
  const isReport = name === 'report';
  document.getElementById('viewReport')?.classList.toggle('hidden', !isReport);
  document.getElementById('viewEditor')?.classList.toggle('hidden', isReport);
  document.getElementById('tabReport').className = `tab-btn py-2 px-3 border-b-2 font-medium transition ${isReport ? 'border-blue-500 text-blue-400' : 'border-transparent text-slate-400 hover:text-slate-200'}`;
  document.getElementById('tabEditor').className = `tab-btn py-2 px-3 border-b-2 font-medium transition ${!isReport ? 'border-blue-500 text-blue-400' : 'border-transparent text-slate-400 hover:text-slate-200'}`;
  if (!isReport) updateEditorGutter();
}

function showResults() {
  document.getElementById('emptyState')?.classList.add('hidden');
  document.getElementById('severityChart')?.classList.remove('hidden');
  document.getElementById('perfCard')?.classList.remove('hidden');
  document.getElementById('vulnSection')?.classList.remove('hidden');
  document.getElementById('aiSummaryBox')?.classList.remove('hidden');
}

// ── 6. Moteur d'Audit Statique OWASP Renforcé (Exigence 3) ───────────────────
function runFullAudit() {
  const code = STATE.currentFile.code;
  const lines = code.split('\n');

  // 15 règles étendues couvrant l'ensemble du Top 10 OWASP
  const OWASP_RULES = [
    // A03:2021 Injection SQL
    {
      id: 'owasp.a03.sqli', category: 'A03:2021 Injection', cwe: 'CWE-89',
      severity: 'CRITIQUE', title: 'SQL Injection — Interpolation directe',
      desc: 'Requête SQL construite par concaténation ou template literal avec des entrées utilisateur.',
      regex: /`\s*(SELECT|INSERT|UPDATE|DELETE|DROP)\b[^\n`]*\$\{[^\n`]+\}[^\n`]*`|f["']\s*(SELECT|INSERT|UPDATE|DELETE)\b[^\n"']*\{[^\n"']+\}/i,
      fix: 'Utiliser des requêtes préparées paramétrées avec placeholders (?) au lieu de concaténer.'
    },
    // A03:2021 Injection NoSQL
    {
      id: 'owasp.a03.nosql', category: 'A03:2021 Injection', cwe: 'CWE-943',
      severity: 'CRITIQUE', title: 'Injection NoSQL potentielle',
      desc: 'Passage direct d\'un objet utilisateur (req.body) dans une fonction find/findOne sans typage.',
      regex: /\.(find|findOne|update|remove)\s*\(\s*(?:req\.body|req\.query)\s*\)/i,
      fix: 'Sanitiser et valider strictement les clés (ex: mongo-sanitize pour éliminer les opérateurs $).'
    },
    // A03:2021 OS Command Injection
    {
      id: 'owasp.a03.rce', category: 'A03:2021 Injection', cwe: 'CWE-78',
      severity: 'CRITIQUE', title: 'OS Command Injection (RCE)',
      desc: 'Exécution d\'une commande système shell avec une variable non filtrée.',
      regex: /(?:os\.system|exec|spawn|popen)\s*\(\s*["'][^"']*["']\s*\+\s*[a-zA-Z_$]/i,
      fix: 'Utiliser une exécution sans shell avec tableau d\'arguments (subprocess.run([...]) ou execFile).'
    },
    // A02:2021 Secrets en dur
    {
      id: 'owasp.a02.secrets', category: 'A02:2021 Cryptographic Failures', cwe: 'CWE-798',
      severity: 'CRITIQUE', title: 'Secret ou clé API codé en dur',
      desc: 'Présence d\'une clé secrète, jeton ou mot de passe en clair dans les sources.',
      regex: /(API_KEY|SECRET|TOKEN|PASSWORD|JWT_SECRET|PRIVATE_KEY)\s*=\s*["'][a-zA-Z0-9_\-.]{8,}["']/i,
      fix: 'Stocker le secret dans les variables d\'environnement (.env) et appeler process.env / os.environ.'
    },
    // A02:2021 Chiffrement obsolète
    {
      id: 'owasp.a02.weakcrypto', category: 'A02:2021 Cryptographic Failures', cwe: 'CWE-327',
      severity: 'MOYEN', title: 'Fonction de hachage vulnérable (MD5/SHA1)',
      desc: 'MD5 et SHA-1 sont vulnérables aux collisions et inadaptés pour la sécurité.',
      regex: /createHash\s*\(\s*['"](md5|sha1)['"]\s*\)|hashlib\.(md5|sha1)\s*\(/i,
      fix: 'Migrer vers SHA-256 (SHA-2) ou bcrypt/argon2 pour les mots de passe.'
    },
    // A03:2021 XSS Réfléchi
    {
      id: 'owasp.a03.xss', category: 'A03:2021 Injection', cwe: 'CWE-79',
      severity: 'ÉLEVÉ', title: 'Cross-Site Scripting (XSS) réfléchi',
      desc: 'Données utilisateur injectées directement dans le flux HTML de sortie HTTP.',
      regex: /res\.(send|write)\s*\(\s*`[^\n`]*<[a-zA-Z]+[^\n`]*\$\{[^\n`]+\}[^\n`]*`|\.innerHTML\s*=\s*[^;\n]*(?:req\.|params|query)/i,
      fix: 'Échapper les entités HTML (<, >, &, ") ou utiliser textContent au lieu de innerHTML.'
    },
    // A01:2021 IDOR
    {
      id: 'owasp.a01.idor', category: 'A01:2021 Broken Access Control', cwe: 'CWE-639',
      severity: 'ÉLEVÉ', title: 'Contrôle d\'Accès Défaillant (IDOR)',
      desc: 'Accès direct à une ressource par paramètre URL sans contrôle des droits de session.',
      regex: /app\.(get|post|put|delete)\s*\(\s*['"]\/(api\/)?(user|profile|account|document|order)s?\/:id['"]/i,
      fix: 'Valider que l\'identifiant de session correspond aux autorisations requises sur la ressource.'
    },
    // A01:2021 Path Traversal
    {
      id: 'owasp.a01.path', category: 'A01:2021 Broken Access Control', cwe: 'CWE-22',
      severity: 'ÉLEVÉ', title: 'Traversée de répertoire (Path Traversal)',
      desc: 'Ouverture de fichier avec un chemin d\'accès influencé par une entrée utilisateur.',
      regex: /(?:fs\.readFile|fs\.readFileSync|open)\s*\([^)]*(?:req\.query|req\.params|request\.args)/i,
      fix: 'Valider le chemin canonique avec path.basename() et restreindre au dossier autorisé.'
    },
    // A10:2021 SSRF
    {
      id: 'owasp.a10.ssrf', category: 'A10:2021 Server-Side Request Forgery', cwe: 'CWE-918',
      severity: 'ÉLEVÉ', title: 'Server-Side Request Forgery (SSRF)',
      desc: 'Requête HTTP externe exécutée vers une URL passée en paramètre sans validation.',
      regex: /(?:fetch|axios\.get|requests\.get)\s*\(\s*(?:req\.query|request\.args|req\.body)[^)]*\)/i,
      fix: 'Utiliser une liste blanche stricte de domaines autorisés et bloquer les IP privées/locales.'
    },
    // A06:2021 Eval dangereux
    {
      id: 'owasp.a06.eval', category: 'A06:2021 Vulnerable Components', cwe: 'CWE-95',
      severity: 'CRITIQUE', title: 'Exécution dynamique de code arbitraire (Eval)',
      desc: 'L\'utilisation de eval() ou Function() permet l\'exécution directe d\'instructions non fiables.',
      regex: /\beval\s*\(|\bnew\s+Function\s*\(|pickle\.loads\s*\(/i,
      fix: 'Supprimer eval() au profit de parseurs sûrs (JSON.parse) ou de sérialisation JSON sécurisée.'
    },
    // A05:2021 Mode Debug
    {
      id: 'owasp.a05.debug', category: 'A05:2021 Security Misconfiguration', cwe: 'CWE-16',
      severity: 'MOYEN', title: 'Mode Debug activé en production',
      desc: 'Le mode debug expose les traces d\'exécution et variables internes aux attaquants.',
      regex: /\bDEBUG\s*=\s*True\b|\bdebug\s*:\s*true\b|\b(?:const|let|var)\s+debug\s*=\s*true\b/i,
      fix: 'Désactiver le debug en production via les variables d\'environnement (NODE_ENV / FLASK_ENV).'
    },
    // A07:2021 Cookies insécurisés
    {
      id: 'owasp.a07.cookie', category: 'A07:2021 Identification Failures', cwe: 'CWE-1004',
      severity: 'MOYEN', title: 'Cookie sans flag HttpOnly / Secure',
      desc: 'Cookie de session lisible via JavaScript (vulnérable au vol par XSS).',
      regex: /res\.cookie\s*\([^,]+,[^,]+(?:\)|,\s*\{(?!.*httpOnly)[^}]*\})/i,
      fix: 'Définir { httpOnly: true, secure: true, sameSite: "strict" } pour tous les cookies sensibles.'
    },
    // A05:2021 CORS Wildcard
    {
      id: 'owasp.a05.cors', category: 'A05:2021 Security Misconfiguration', cwe: 'CWE-942',
      severity: 'FAIBLE', title: 'Politique CORS permissive (*)',
      desc: 'L\'autorisation universelle (*) expose les endpoints API à tous les domaines tiers.',
      regex: /['"]Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]|cors\(\s*\{\s*origin\s*:\s*['"]\*['"]/i,
      fix: 'Restreindre les origines autorisées à une liste blanche de domaines de confiance.'
    },
    // A08:2021 Prototype Pollution
    {
      id: 'owasp.a08.proto', category: 'A08:2021 Software and Data Integrity Failures', cwe: 'CWE-1321',
      severity: 'MOYEN', title: 'Risque de Prototype Pollution',
      desc: 'Fusion non protégée d\'objets utilisateur vers Object.prototype.',
      regex: /Object\.assign\s*\([^,]+,\s*(?:req\.body|data)\[/i,
      fix: 'Créer des dictionnaires sans prototype via Object.create(null) ou geler les prototypes.'
    },
    // A09:2021 Logging manquant
    {
      id: 'owasp.a09.logging', category: 'A09:2021 Security Logging Failures', cwe: 'CWE-778',
      severity: 'FAIBLE', title: 'Absence de journalisation des erreurs (Catch silencieux)',
      desc: 'Le bloc catch/except ne trace pas l\'erreur, masquant les tentatives d\'exploitation.',
      regex: /catch\s*\([^)]*\)\s*\{\s*(return|res\.|next\()\s*|except\s*(?:Exception)?(?:\s+as\s+\w+)?:\s*(?:return|pass)/i,
      fix: 'Ajouter console.error() ou logging.error() pour conserver une trace d\'audit.'
    }
  ];

  const findings = [];
  lines.forEach((lineText, idx) => {
    const trimmed = lineText.trim();
    if (trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('/*')) return;
    OWASP_RULES.forEach(rule => {
      if (rule.regex.test(lineText)) {
        findings.push({
          ruleId: rule.id,
          category: rule.category,
          cwe: rule.cwe,
          severity: rule.severity,
          title: rule.title,
          desc: rule.desc,
          line: idx + 1,
          snippet: trimmed,
          fix: rule.fix
        });
      }
    });
  });
  STATE.findings = findings;

  // 2. Performance et qualité de code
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
  STATE.lastSecScore = secScore;

  showResults();
  renderReportView(secScore, STATE.perfResult.perfScore);

  // Évaluation du nombre de corrections automatiques applicables (Exigence 3)
  const availableFixes = evaluateAvailableFixes(code);
  const fixBlock = document.getElementById('fixConfirmationSection');
  if (fixBlock) {
    if (availableFixes > 0) {
      fixBlock.classList.remove('hidden');
      document.getElementById('fixCountBadge').textContent = availableFixes;
    } else {
      fixBlock.classList.add('hidden');
    }
  }

  // Sauvegarde automatique en historique
  saveToHistory({
    filename: STATE.currentFile.name,
    code: STATE.currentFile.code,
    findings,
    perfResult: STATE.perfResult,
    score: secScore,
    vulns: findings.length,
    date: new Date().toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }),
    aiSummary: ''
  });
}

// ── Rendu du rapport d'audit ──────────────────────────────────────────────────
const SEV_CONFIG = {
  'CRITIQUE': { bar: 'barCritique', count: 'countCritique', badge: 'bg-red-950 text-red-400 border border-red-800',    border: 'border-red-900/60',    dot: 'bg-red-500'    },
  'ÉLEVÉ':    { bar: 'barEleve',    count: 'countEleve',    badge: 'bg-orange-950 text-orange-400 border border-orange-800', border: 'border-orange-900/50', dot: 'bg-orange-500'  },
  'MOYEN':    { bar: 'barMoyen',    count: 'countMoyen',    badge: 'bg-amber-950 text-amber-400 border border-amber-800',   border: 'border-amber-900/40',  dot: 'bg-amber-500'   },
  'FAIBLE':   { bar: 'barFaible',   count: 'countFaible',   badge: 'bg-blue-950 text-blue-400 border border-blue-800',     border: 'border-blue-900/40',   dot: 'bg-blue-500'    },
};

function renderReportView(secScore, perfScore) {
  const sc = el => document.getElementById(el);

  // Scores sidebar
  sc('scoreOwasp').textContent = `${secScore} / 100`;
  sc('scoreOwasp').className = `text-sm font-bold font-mono ${secScore >= 80 ? 'text-emerald-400' : secScore >= 50 ? 'text-amber-400' : 'text-red-400'}`;
  sc('scorePerf').textContent = `${perfScore} / 100`;
  sc('scorePerf').className = `text-sm font-bold font-mono ${perfScore >= 80 ? 'text-emerald-400' : 'text-amber-400'}`;

  const risk = sc('badgeGlobalRisk');
  if (secScore >= 85)      { risk.textContent = 'Sécurisé';      risk.className = 'text-[10px] font-bold px-2 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-800 uppercase'; }
  else if (secScore >= 60) { risk.textContent = 'Risque Modéré'; risk.className = 'text-[10px] font-bold px-2 py-0.5 rounded bg-amber-950 text-amber-400 border border-amber-800 uppercase'; }
  else                     { risk.textContent = 'Risque Élevé';  risk.className = 'text-[10px] font-bold px-2 py-0.5 rounded bg-red-950 text-red-400 border border-red-800 uppercase'; }

  // Diagramme de sévérité
  const counts = { CRITIQUE: 0, 'ÉLEVÉ': 0, MOYEN: 0, FAIBLE: 0 };
  STATE.findings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++; });
  const total = STATE.findings.length;

  sc('chartTotalLabel').textContent = `${total} finding${total > 1 ? 's' : ''} au total`;

  const maxCount = Math.max(...Object.values(counts), 1);
  Object.entries(counts).forEach(([sev, cnt]) => {
    const cfg = SEV_CONFIG[sev];
    if (!cfg) return;
    sc(cfg.bar).style.width = `${(cnt / maxCount) * 100}%`;
    sc(cfg.count).textContent = cnt;
  });

  const urgent = counts['CRITIQUE'] + counts['ÉLEVÉ'];
  let summary = '';
  if (total === 0) summary = 'Aucun finding détecté — code conforme aux règles analysées.';
  else if (urgent > 0) summary = `${urgent} finding${urgent > 1 ? 's' : ''} à traiter en priorité (CRITIQUE / ÉLEVÉ). Score de sécurité : ${secScore}/100.`;
  else summary = `Aucune faille critique. ${total} finding${total > 1 ? 's' : ''} de niveau moyen ou faible à corriger. Score de sécurité : ${secScore}/100.`;
  sc('chartSummaryText').textContent = summary;

  sc('vulnSummaryCount').textContent = `${total} finding${total > 1 ? 's' : ''} détecté${total > 1 ? 's' : ''}`;

  // Diagnostics Performance
  const perfC = sc('perfDetailsList');
  perfC.textContent = ''; // Sécurité : aucun innerHTML
  if (STATE.perfResult.issues.length === 0) {
    const s = document.createElement('span');
    s.className = 'text-emerald-400 text-[11px] font-mono';
    s.textContent = 'Aucun défaut structurel détecté.';
    perfC.appendChild(s);
  } else {
    STATE.perfResult.issues.forEach(i => {
      const row = document.createElement('div');
      row.className = 'flex items-center justify-between text-[11px] p-2 bg-app-card rounded border border-app-border font-mono';
      const t = document.createElement('span');
      t.className = 'text-amber-300';
      t.textContent = i.title;
      const d = document.createElement('span');
      d.className = 'text-slate-500';
      d.textContent = i.desc;
      row.appendChild(t);
      row.appendChild(d);
      perfC.appendChild(row);
    });
  }

  // Cartes de vulnérabilités (affichage 100% textContent)
  const vc2 = sc('vulnListContainer');
  vc2.textContent = ''; // Sécurité : aucun innerHTML
  if (total === 0) {
    const emptyBox = document.createElement('div');
    emptyBox.className = 'p-6 text-center bg-app-panel border border-app-border rounded';
    const emptySpan = document.createElement('span');
    emptySpan.className = 'text-[11px] font-bold text-emerald-400 uppercase tracking-wider';
    emptySpan.textContent = 'Aucun finding de sécurité détecté.';
    emptyBox.appendChild(emptySpan);
    vc2.appendChild(emptyBox);
    return;
  }

  const ORDER = ['CRITIQUE', 'ÉLEVÉ', 'MOYEN', 'FAIBLE'];
  const sorted = [...STATE.findings].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));

  sorted.forEach((f) => {
    const cfg = SEV_CONFIG[f.severity] || SEV_CONFIG['FAIBLE'];
    const card = document.createElement('div');
    card.className = `bg-app-panel border rounded transition hover:border-slate-500 ${cfg.border}`;

    const header = document.createElement('div');
    header.className = 'flex items-center justify-between gap-3 p-3 cursor-pointer select-none';

    const left = document.createElement('div');
    left.className = 'flex items-center gap-2.5 flex-1 min-w-0';

    const dot = document.createElement('span');
    dot.className = `w-2 h-2 rounded-full flex-shrink-0 ${cfg.dot}`;

    const sevBadge = document.createElement('span');
    sevBadge.className = `text-[10px] font-mono font-bold px-1.5 py-0.5 rounded uppercase flex-shrink-0 ${cfg.badge}`;
    sevBadge.textContent = f.severity;

    const titleSpan = document.createElement('span');
    titleSpan.className = 'text-xs font-bold text-slate-100 truncate';
    titleSpan.textContent = f.title; // textContent exclusivement

    const metaSpan = document.createElement('span');
    metaSpan.className = 'text-[10px] text-slate-500 font-mono hidden sm:inline';
    metaSpan.textContent = `${f.category || 'OWASP'} · ${f.cwe || 'CWE'}`;

    left.appendChild(dot);
    left.appendChild(sevBadge);
    left.appendChild(titleSpan);
    left.appendChild(metaSpan);

    const right = document.createElement('div');
    right.className = 'flex items-center gap-2 flex-shrink-0';

    const btnLine = document.createElement('button');
    btnLine.className = 'btn-goto-line text-[11px] px-2 py-0.5 bg-app-card hover:bg-slate-700 text-blue-400 font-mono rounded border border-app-border transition';
    btnLine.textContent = `L.${f.line}`;
    btnLine.dataset.line = f.line;

    const toggle = document.createElement('span');
    toggle.className = 'vuln-toggle text-slate-500 text-xs w-4 text-center';
    toggle.textContent = total > 3 ? '▼' : '▲';

    right.appendChild(btnLine);
    right.appendChild(toggle);

    header.appendChild(left);
    header.appendChild(right);

    const body = document.createElement('div');
    body.className = `vuln-body border-t border-app-border/50 p-3 space-y-2 ${total > 3 ? 'hidden' : ''}`;

    const descP = document.createElement('p');
    descP.className = 'text-[11px] text-slate-400 leading-relaxed';
    descP.textContent = f.desc; // textContent exclusivement
    body.appendChild(descP);

    const grid = document.createElement('div');
    grid.className = 'grid grid-cols-2 gap-2 text-[11px] font-mono';

    const colVuln = document.createElement('div');
    colVuln.className = 'bg-app-bg border border-red-900/30 rounded p-2';
    const labelVuln = document.createElement('div');
    labelVuln.className = 'text-[10px] text-red-400 uppercase font-bold tracking-wider mb-1';
    labelVuln.textContent = `Code vulnérable · L.${f.line}`;
    const snippetDiv = document.createElement('div');
    snippetDiv.className = 'text-red-300 overflow-x-auto whitespace-pre-wrap';
    snippetDiv.textContent = f.snippet; // textContent exclusivement
    colVuln.appendChild(labelVuln);
    colVuln.appendChild(snippetDiv);

    const colFix = document.createElement('div');
    colFix.className = 'bg-app-bg border border-emerald-900/30 rounded p-2';
    const labelFix = document.createElement('div');
    labelFix.className = 'text-[10px] text-emerald-400 uppercase font-bold tracking-wider mb-1';
    labelFix.textContent = 'Correction recommandée';
    const fixDiv = document.createElement('div');
    fixDiv.className = 'text-emerald-300 overflow-x-auto whitespace-pre-wrap';
    fixDiv.textContent = f.fix; // textContent exclusivement
    colFix.appendChild(labelFix);
    colFix.appendChild(fixDiv);

    grid.appendChild(colVuln);
    grid.appendChild(colFix);
    body.appendChild(grid);

    header.addEventListener('click', (e) => {
      if (e.target.classList.contains('btn-goto-line')) return;
      const isHidden = body.classList.toggle('hidden');
      toggle.textContent = isHidden ? '▼' : '▲';
    });

    btnLine.addEventListener('click', (e) => {
      e.stopPropagation();
      switchTab('editor');
      highlightEditorLine(f.line);
    });

    card.appendChild(header);
    card.appendChild(body);
    vc2.appendChild(card);
  });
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

    summaryElem.textContent = data.analysis;

    const history = loadHistory();
    const idx = history.findIndex(h => h.filename === STATE.currentFile.name);
    if (idx !== -1) {
      history[idx].aiSummary = data.analysis;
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
  const icon = document.getElementById('toastIcon');
  const msgEl = document.getElementById('toastMsg');
  if (!toast || !content) return;

  const styles = {
    success: 'bg-emerald-950 border-emerald-700 text-emerald-300',
    error:   'bg-red-950 border-red-700 text-red-300',
    info:    'bg-app-panel border-app-border text-slate-300'
  };
  const icons = { success: '✓', error: '✕', info: 'i' };

  content.className = `flex items-center gap-3 px-4 py-3 rounded border text-xs font-mono shadow-2xl ${styles[type] || styles.info}`;
  icon.textContent = icons[type] || 'i';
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
  if (/(API_KEY|SECRET_KEY|TOKEN|PASSWORD)\s*=\s*["'][a-zA-Z0-9_\-.]{8,}["']/i.test(code)) count++;
  if (/\bDEBUG\s*=\s*True\b|\bdebug\s*=\s*true;?/i.test(code)) count++;
  if (/res\.cookie\s*\(\s*['"][a-zA-Z0-9_-]+['"]\s*,\s*[^,)]+\s*\);?/i.test(code)) count++;
  if (/os\.system\s*\(\s*["']ping\s+-c\s+1\s*["']\s*\+\s*host\s*\)/i.test(code)) count++;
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

  // 4. SQL Injection Python (paramètre tuple)
  const pyFixed = code.replace(/query\s*=\s*f["']SELECT[^\n"']*\{user_id\}["']/i,
    'query = "SELECT * FROM users WHERE id = ?"\n    cursor.execute(query, (user_id,))');
  if (pyFixed !== code) { code = pyFixed; fixCount++; }
  code = code.replace(/cursor\.execute\(query\)\n/i, '');

  // 5. Secret codé en dur -> variable d'environnement
  const secretFixed = code.replace(/(API_KEY|SECRET_KEY|TOKEN|PASSWORD)\s*=\s*["'][a-zA-Z0-9_\-.]{8,}["']/i,
    '$1 = os.environ.get("$1")');
  if (secretFixed !== code) { code = secretFixed; fixCount++; }

  // 6. Mode Debug
  const debugFixed = code.replace(/\bDEBUG\s*=\s*True\b/g, 'DEBUG = False  # Désactivé en production')
                         .replace(/\b(?:const|let|var)\s+debug\s*=\s*true;?/gi, 'const debug = false; // Mode production');
  if (debugFixed !== code) { code = debugFixed; fixCount++; }

  // 7. Cookie sécurisé HttpOnly
  const cookieFixed = code.replace(/res\.cookie\s*\(\s*['"]([a-zA-Z0-9_-]+)['"]\s*,\s*([^,)]+)\s*\);?/i,
    "res.cookie('$1', $2, { httpOnly: true, secure: true, sameSite: 'strict' });");
  if (cookieFixed !== code) { code = cookieFixed; fixCount++; }

  // 8. OS Command Injection
  const rceFixed = code.replace(/os\.system\s*\(\s*["']ping\s+-c\s+1\s*["']\s*\+\s*host\s*\)/i,
    'subprocess.run(["ping", "-c", "1", host], check=True, capture_output=True)');
  if (rceFixed !== code) { code = rceFixed; fixCount++; }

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
        btnBack.textContent = '← Retour à la liste des dépôts';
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
      btnBack.textContent = '← Retour à la liste des dépôts';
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
    showToast(`Fichier ${fileObj.name} chargé et analysé !`, 'success');
  } catch (err) {
    showToast(`Erreur ouverture fichier : ${err.message}`, 'error');
  }
}

// ── Utilitaires ───────────────────────────────────────────────────────────────
function escapeHtml(str) {
  if (!str) return '';
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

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
