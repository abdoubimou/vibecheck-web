/**
 * VibeCheck — Backend SAST API & Authentication Server v3.1
 *
 * Implémentation stricte :
 * 1. Scope OAuth = "read:user"
 * 2. Validation owner/repo : regex /^[\w.-]+$/ + rejet de "." et ".."
 * 3. Validation state CSRF non vide + suppression après usage
 * 4. Validation path anti-traversal ("..") + encodage par segment via encodeURIComponent
 * 5. Régénération de session (req.session.regenerate) avant écriture user / githubToken
 * 6. Plafond de taille (1 Mo), gestion truncated:true, pagination repos et rejet dossier
 * 7. Distinction 403 Rate Limit vs 403 Droits insuffisants
 * 8. Port unique et cohérent (3000)
 */

import 'dotenv/config';
import express from 'express';
import session from 'express-session';
import cors from 'cors';
import multer from 'multer';
import crypto from 'crypto';
import SqliteStore from 'better-sqlite3-session-store';
import { db, upsertUser } from './db.js';

const app = express();

// ─── 0. Lecture stricte et vérification des variables d'environnement ─────────
if (!process.env.PORT) {
  console.error("❌ [ERREUR CONFIGURATION .env] La variable PORT n'est pas définie dans .env.");
  process.exit(1);
}
const PORT = parseInt(process.env.PORT, 10);
if (isNaN(PORT) || PORT <= 0 || PORT > 65535) {
  console.error(`❌ [ERREUR CONFIGURATION .env] Valeur invalide pour PORT dans .env : "${process.env.PORT}".`);
  process.exit(1);
}

const GITHUB_CALLBACK_URL = process.env.GITHUB_CALLBACK_URL;
if (!GITHUB_CALLBACK_URL || GITHUB_CALLBACK_URL.trim() === '') {
  console.error("❌ [ERREUR CONFIGURATION .env] La variable GITHUB_CALLBACK_URL n'est pas définie dans .env.");
  process.exit(1);
}

const GITHUB_CLIENT_ID = process.env.GITHUB_CLIENT_ID;
const GITHUB_CLIENT_SECRET = process.env.GITHUB_CLIENT_SECRET;

const criticalEnvVars = [];
if (!GITHUB_CLIENT_ID || GITHUB_CLIENT_ID.length < 5 || GITHUB_CLIENT_ID.includes('votre_')) {
  criticalEnvVars.push('GITHUB_CLIENT_ID (requis pour l\'authentification OAuth)');
}
if (!GITHUB_CLIENT_SECRET || GITHUB_CLIENT_SECRET.length < 5 || GITHUB_CLIENT_SECRET.includes('votre_')) {
  criticalEnvVars.push('GITHUB_CLIENT_SECRET (requis pour l\'échange de jeton OAuth)');
}
if (!process.env.SESSION_SECRET) {
  criticalEnvVars.push('SESSION_SECRET (clé de signature des sessions)');
}

if (criticalEnvVars.length > 0) {
  console.error(`\n❌ [ERREUR CONFIGURATION .env] Variable(s) manquante(s) ou invalide(s) au démarrage :`);
  criticalEnvVars.forEach(v => console.error(`   - ${v}`));
  console.error(`   👉 Renseignez-les dans le fichier .env pour que la connexion GitHub fonctionne.\n`);
  process.exit(1);
} else {
  console.log(`✅ [CONFIGURATION .env] Toutes les variables sont correctement chargées.`);
}

const isOAuthConfigured = Boolean(
  GITHUB_CLIENT_ID &&
  GITHUB_CLIENT_SECRET &&
  GITHUB_CLIENT_ID.length > 5 &&
  !GITHUB_CLIENT_ID.includes('votre_')
);

const MAX_FILE_SIZE = 1 * 1024 * 1024; // Plafond à 1 Mo
const SessionStore = SqliteStore(session);

// ─── 1. En-têtes de sécurité & Anti-Cache stricts ────────────────────────────
app.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  next();
});

// ─── 2. Middleware de parsing & CORS ──────────────────────────────────────────
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '5mb' }));
app.use(express.urlencoded({ extended: true }));

// ─── 3. Gestion des sessions serveur (SQLite) ────────────────────────────────
app.use(session({
  name: 'vibecheck.sid',
  store: new SessionStore({ client: db, expired: { clear: true, intervalMs: 900_000 } }),
  secret: process.env.SESSION_SECRET || 'vibecheck_secret_2026',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 24 * 60 * 60 * 1000 // 24 heures
  }
}));

// ─── 4. Fichiers statiques & Protection des fichiers sensibles ───────────────
app.use((req, res, next) => {
  const sensitiveFiles = ['.env', 'server.js', 'db.js', 'vibecheck.db', 'package.json', 'package-lock.json', 'repos.html'];
  const reqPath = req.path.toLowerCase().replace(/^\/+/, '');
  if (sensitiveFiles.some(f => reqPath === f || reqPath.startsWith(f + '/') || reqPath.startsWith('.'))) {
    return res.status(403).send('Accès interdit.');
  }
  next();
});
app.use(express.static('.'));

// ─── 5. Utilitaires de validation & Gestion des erreurs GitHub ────────────────

/**
 * Valide un owner ou un repository GitHub :
 * Doit matcher /^[\w.-]+$/ et NE PAS être égal à "." ou ".."
 */
function isValidRepoParam(param) {
  if (!param || typeof param !== 'string') return false;
  if (param === '.' || param === '..') return false;
  return /^[\w.-]+$/.test(param);
}

/**
 * Traite et distingue les erreurs de l'API GitHub :
 * 401: Token expiré / révoqué
 * 403: Rate limit vs Droits insuffisants
 * 404: Non trouvé
 */
function handleGitHubApiError(status, headers, bodyData, res) {
  if (status === 401) {
    return res.status(401).json({
      error: 'Session GitHub expirée ou révoquée. Veuillez vous reconnecter.',
      require_login: true
    });
  }

  if (status === 403) {
    const remaining = headers?.get ? headers.get('x-ratelimit-remaining') : null;
    const msg = (bodyData?.message || '').toLowerCase();

    if (remaining === '0' || msg.includes('rate limit') || msg.includes('api rate limit exceeded')) {
      const resetTime = headers?.get ? headers.get('x-ratelimit-reset') : null;
      const resetMsg = resetTime ? ` Réinitialisation prévue à ${new Date(resetTime * 1000).toLocaleTimeString()}.` : '';
      return res.status(403).json({
        error: `Limite de requêtes GitHub API atteinte (rate limit).${resetMsg}`,
        rate_limit: true
      });
    }

    return res.status(403).json({
      error: 'Accès refusé par GitHub (permissions insuffisantes avec le scope read:user).'
    });
  }

  if (status === 404) {
    return res.status(404).json({
      error: 'Ressource introuvable sur GitHub (dépôt vide ou inexistant).'
    });
  }

  return res.status(status).json({
    error: `Erreur API GitHub (${status}) : ${bodyData?.message || 'Erreur inattendue'}`
  });
}

// ─── 6. Middlewares de garde de session ───────────────────────────────────────
function requireSession(req, res, next) {
  if (req.session?.user) return next();
  return res.status(401).json({ error: 'Non authentifié.', require_login: true });
}

function requireGitHubSession(req, res, next) {
  if (req.session?.user && req.session?.githubToken) return next();
  return res.status(401).json({ error: 'Connexion GitHub requise.', require_login: true });
}

// ─── 7. PARTIE 1 : Boucle OAuth GitHub Sécurisée ─────────────────────────────

// Étape A : Redirection vers GitHub avec scope = "read:user" et state CSRF
app.get('/auth/github', (req, res) => {
  if (!isOAuthConfigured) {
    return res.redirect('/index.html?error=oauth_not_configured');
  }

  const state = crypto.randomBytes(24).toString('hex');
  req.session.oauthState = state;

  req.session.save(err => {
    if (err) {
      console.error('[OAuth Session Error]', err);
      return res.redirect('/index.html?error=session_error');
    }

    const params = new URLSearchParams({
      client_id:    GITHUB_CLIENT_ID,
      redirect_uri: GITHUB_CALLBACK_URL,
      scope:        'read:user', // Scope strict : read:user uniquement
      state,
      prompt:       'select_account' // Force le sélecteur de compte GitHub à chaque connexion
    });

    res.redirect(`https://github.com/login/oauth/authorize?${params.toString()}`);
  });
});

// Étape B : Callback OAuth — Validation state, échange token & régénération session
app.get('/auth/github/callback', async (req, res) => {
  const { code, state } = req.query;

  // Validation CSRF : state obligatoire, non vide, et identique à la session
  if (!state || typeof state !== 'string' || !req.session?.oauthState || state !== req.session.oauthState) {
    if (req.session) delete req.session.oauthState;
    return res.redirect('/index.html?error=invalid_state');
  }

  // Suppression immédiate du state après usage
  delete req.session.oauthState;

  if (!code || typeof code !== 'string') {
    return res.redirect('/index.html?error=missing_code');
  }

  try {
    // 1. Échange du code temporaire contre le token d'accès côté serveur
    const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json'
      },
      body: JSON.stringify({
        client_id: GITHUB_CLIENT_ID,
        client_secret: GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: GITHUB_CALLBACK_URL
      })
    });

    const tokenData = await tokenRes.json();
    if (!tokenRes.ok || !tokenData.access_token) {
      console.error('[GitHub Token Exchange Error]', tokenData);
      return res.redirect('/index.html?error=token_exchange_failed');
    }

    const accessToken = tokenData.access_token;

    // 2. Récupération de l'identité via api.github.com/user
    const userRes = await fetch('https://api.github.com/user', {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'VibeCheck-SAST-Platform'
      }
    });

    if (!userRes.ok) {
      return res.redirect('/index.html?error=user_info_failed');
    }

    const userData = await userRes.json();

    // 3. Régénération obligatoire de l'ID de session avant d'écrire les données
    req.session.regenerate(regenErr => {
      if (regenErr) {
        console.error('[Session Regenerate Error]', regenErr);
        return res.redirect('/index.html?error=session_regen_error');
      }

      // Stocker le token GitHub UNIQUEMENT en session serveur
      req.session.githubToken = accessToken;
      req.session.user = {
        id: userData.id,
        username: userData.login,
        displayName: userData.name || userData.login,
        avatar: userData.avatar_url || `https://github.com/${userData.login}.png`,
        email: userData.email || null,
        provider: 'github'
      };

      // Sauvegarde SQLite
      try {
        upsertUser({
          githubId: String(userData.id),
          username: userData.login,
          displayName: userData.name || userData.login,
          email: userData.email || null,
          avatarUrl: userData.avatar_url || `https://github.com/${userData.login}.png`,
          accessToken
        });
      } catch (dbErr) {
        console.warn('[DB Upsert Info]', dbErr.message);
      }

      req.session.save(saveErr => {
        if (saveErr) console.error('[Session Save Error]', saveErr);
        res.redirect('/index.html?auth=success');
      });
    });
  } catch (err) {
    console.error('[OAuth Callback Exception]', err);
    res.redirect('/index.html?error=oauth_exception');
  }
});

// Session invité (sans compte GitHub)
app.post('/auth/guest', (req, res) => {
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Erreur création session invitée.' });

    req.session.guest = true;
    req.session.user = {
      username: 'invite',
      displayName: 'Utilisateur Invité',
      avatar: null,
      provider: 'guest'
    };

    req.session.save(() => {
      res.json({ success: true, user: req.session.user });
    });
  });
});

// Déconnexion
app.all('/auth/logout', (req, res) => {
  req.session?.destroy(() => {
    res.clearCookie('vibecheck.sid');
    res.json({ success: true });
  });
});

// Statut de session (ne renvoie JAMAIS le token GitHub)
app.get('/auth/status', (req, res) => {
  if (req.session?.user) {
    res.json({
      authenticated: true,
      provider: req.session.user.provider,
      user: {
        username:    req.session.user.username,
        displayName: req.session.user.displayName,
        avatar:      req.session.user.avatar,
        email:       req.session.user.email,
        provider:    req.session.user.provider   // requis par app.js (user.provider === 'github')
      }
    });
  } else {
    res.json({ authenticated: false, user: null, github_configured: isOAuthConfigured });
  }
});

// ─── 8. PARTIE 2 : Routes Dépôts & Fichiers Protégées ────────────────────────

// Route 1 : GET /api/repos (Liste paginée des dépôts de l'utilisateur)
app.get('/api/repos', requireGitHubSession, async (req, res) => {
  const token = req.session.githubToken;
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const perPage = Math.min(100, Math.max(10, parseInt(req.query.per_page, 10) || 100));

  try {
    const response = await fetch(
      `https://api.github.com/user/repos?per_page=${perPage}&page=${page}&sort=updated&affiliation=owner,collaborator`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'VibeCheck-SAST-Platform'
        }
      }
    );

    const bodyText = await response.text();
    let data;
    try { data = JSON.parse(bodyText); } catch { data = { message: bodyText }; }

    if (!response.ok) {
      return handleGitHubApiError(response.status, response.headers, data, res);
    }

    const repos = (Array.isArray(data) ? data : []).map(r => ({
      id:             r.id,
      name:           r.name,
      full_name:      r.full_name,
      owner:          r.owner?.login,
      description:    r.description,
      private:        r.private,
      language:       r.language,
      updated_at:     r.updated_at,
      default_branch: r.default_branch || 'main'
    }));

    const linkHeader = response.headers.get('link') || '';
    const hasNext = linkHeader.includes('rel="next"');

    res.json({
      repos,
      page,
      hasNext,
      total: repos.length
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Route 2 : GET /api/repos/:owner/:repo/files (Fichiers source via git/trees)
app.get('/api/repos/:owner/:repo/files', requireGitHubSession, async (req, res) => {
  const { owner, repo } = req.params;

  // Validation owner/repo
  if (!isValidRepoParam(owner) || !isValidRepoParam(repo)) {
    return res.status(400).json({ error: 'Identifiant owner ou repository invalide.' });
  }

  const token = req.session.githubToken;

  try {
    // 1. Déterminer la branche par défaut
    let branch = req.query.branch;
    if (!branch) {
      const repoRes = await fetch(`https://api.github.com/repos/${owner}/${repo}`, {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'VibeCheck-SAST-Platform'
        }
      });

      if (!repoRes.ok) {
        const repoErr = await repoRes.json().catch(() => ({}));
        return handleGitHubApiError(repoRes.status, repoRes.headers, repoErr, res);
      }

      const repoData = await repoRes.json();
      branch = repoData.default_branch || 'main';
    }

    // 2. Récupérer l'arborescence récursive
    let treeRes = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`, {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'VibeCheck-SAST-Platform'
      }
    });

    // Fallback master si main échoue
    if (!treeRes.ok && branch === 'main') {
      treeRes = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/trees/master?recursive=1`, {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'VibeCheck-SAST-Platform'
        }
      });
      if (treeRes.ok) branch = 'master';
    }

    const treeBody = await treeRes.text();
    let treeData;
    try { treeData = JSON.parse(treeBody); } catch { treeData = { message: treeBody }; }

    if (!treeRes.ok) {
      return handleGitHubApiError(treeRes.status, treeRes.headers, treeData, res);
    }

    // Filtrage strict des extensions demandées : .js, .ts, .py, .php, .java, .go
    const allowedExtensions = ['.js', '.ts', '.py', '.php', '.java', '.go'];
    const files = (treeData.tree || [])
      .filter(item => item.type === 'blob' && allowedExtensions.some(ext => item.path.toLowerCase().endsWith(ext)))
      .map(item => ({
        path: item.path,
        name: item.path.split('/').pop(),
        size: item.size
      }));

    res.json({
      branch,
      files,
      total: files.length,
      truncated: Boolean(treeData.truncated),
      warning: treeData.truncated ? 'Le dépôt contient trop d’éléments ; l’arborescence a été tronquée par GitHub.' : null,
      owner,
      repo
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Route 3 : GET /api/repos/:owner/:repo/file?path=... (Contenu décodé du fichier)
app.get('/api/repos/:owner/:repo/file', requireGitHubSession, async (req, res) => {
  const { owner, repo } = req.params;
  const filePath = req.query.path;

  // Validation owner/repo
  if (!isValidRepoParam(owner) || !isValidRepoParam(repo)) {
    return res.status(400).json({ error: 'Identifiant owner ou repository invalide.' });
  }

  // Validation path anti-traversal et non vide
  if (!filePath || typeof filePath !== 'string' || filePath.trim() === '') {
    return res.status(400).json({ error: 'Paramètre path manquant ou invalide.' });
  }

  if (filePath.includes('..') || filePath.startsWith('/') || filePath.startsWith('\\')) {
    return res.status(400).json({ error: 'Chemin de fichier interdit (traversal détecté).' });
  }

  // Encodage strict de chaque segment du path
  const encodedPath = filePath
    .split('/')
    .map(seg => encodeURIComponent(seg))
    .join('/');

  const token = req.session.githubToken;

  try {
    const response = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${encodedPath}`, {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'VibeCheck-SAST-Platform'
      }
    });

    const bodyText = await response.text();
    let data;
    try { data = JSON.parse(bodyText); } catch { data = { message: bodyText }; }

    if (!response.ok) {
      return handleGitHubApiError(response.status, response.headers, data, res);
    }

    // Gestion du cas où le chemin correspond à un dossier
    if (Array.isArray(data) || data.type === 'dir') {
      return res.status(400).json({ error: 'Le chemin spécifié correspond à un dossier, pas à un fichier.' });
    }

    // Plafonner la taille des fichiers analysés à 1 Mo
    if (typeof data.size === 'number' && data.size > MAX_FILE_SIZE) {
      return res.status(413).json({
        error: `Le fichier dépasse le plafond maximal d'analyse (1 Mo). Taille du fichier : ${(data.size / 1024).toFixed(1)} Ko.`
      });
    }

    // Décodage Base64 vers UTF-8
    let content = '';
    if (data.encoding === 'base64' && data.content) {
      content = Buffer.from(data.content.replace(/\r?\n/g, ''), 'base64').toString('utf-8');
    } else {
      content = data.content || '';
    }

    res.json({
      name: data.name,
      path: data.path,
      size: data.size,
      content
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── 9. Route : upload direct de fichier local ────────────────────────────────
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_SIZE }
});

app.post('/api/upload', requireSession, upload.single('file'), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'Aucun fichier reçu.' });
  }
  const content = req.file.buffer.toString('utf-8');
  res.json({
    name:     req.file.originalname,
    content,
    size:     req.file.size,
    mimetype: req.file.mimetype
  });
});

// ─── 10. Route d'analyse Gemini SAST ──────────────────────────────────────────
app.post('/api/analyze', requireSession, async (req, res) => {
  const { code, language, filename, findings } = req.body;
  if (!code) return res.status(400).json({ error: 'Paramètre code manquant.' });

  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) return res.status(503).json({ error: 'Clé Gemini non configurée.' });

  const findingsSummary = (findings || []).length > 0
    ? findings.map(f => `  - Ligne ${f.line} [${f.severity}] : ${f.title}`).join('\n')
    : '  Aucune vulnérabilité détectée localement.';

  const prompt = `Tu es un auditeur cybersécurité senior (OWASP Top 10, CWE).
FICHIER : ${filename || 'inconnu'} (${language || 'inconnu'})
ANALYSE HEURISTIQUE :
${findingsSummary}
CODE :
\`\`\`${language || ''}
${code.slice(0, 6000)}
\`\`\`
Réponds en JSON strict :
{
  "globalRisk": "CRITIQUE"|"ÉLEVÉ"|"MOYEN"|"FAIBLE"|"SÉCURISÉ",
  "securityScore": <0-100>,
  "summary": "<2-3 phrases>",
  "prioritizedFindings": [{"rank":1,"severity":"...","cwe":"...","owasp":"...","title":"...","line":null,"impact":"...","fix":"..."}],
  "defenseRecommendation": "<recommandation>"
}`;

  try {
    const response = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${apiKey}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: { temperature: 0.2, maxOutputTokens: 1024 }
        })
      }
    );

    if (!response.ok) {
      return res.status(502).json({ error: `Gemini API error ${response.status}` });
    }

    const data = await response.json();
    const rawText = data.candidates?.[0]?.content?.parts?.[0]?.text || '';
    let structured = null;
    try {
      const match = rawText.match(/\{[\s\S]*\}/);
      if (match) structured = JSON.parse(match[0]);
    } catch (_) {}

    res.json({ rawAnalysis: rawText, structured });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Santé du serveur
app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    port: PORT,
    gemini: !!process.env.GEMINI_API_KEY,
    oauth: isOAuthConfigured,
    db: 'sqlite'
  });
});

// Démarrage du serveur sur le port strict de .env
const server = app.listen(PORT, () => {
  console.log(`\n  =========================================`);
  console.log(`  ⚡ VibeCheck SAST Platform v3.2`);
  console.log(`  Port serveur : http://localhost:${PORT}`);
  console.log(`  Callback URL : ${GITHUB_CALLBACK_URL}`);
  console.log(`  OAuth Scope  : read:user`);
  console.log(`  Sécurité     : Port strict, Session SQLite, CSRF`);
  console.log(`  =========================================\n`);
});

// En cas de port déjà occupé : quitter immédiatement sans en chercher un autre
server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`\n❌ [ERREUR : PORT ${PORT} DÉJÀ OCCUPÉ]`);
    console.error(`   Le port ${PORT} spécifié dans .env est actuellement utilisé par un autre processus.`);
    console.error(`   Le serveur ne changera JAMAIS de port automatiquement.`);
    console.error(`   👉 Veuillez libérer le port ${PORT} (arrêter le processus existant) avant de relancer.\n`);
    process.exit(1);
  } else {
    console.error(`\n❌ [ERREUR SERVEUR]`, err.message);
    process.exit(1);
  }
});
