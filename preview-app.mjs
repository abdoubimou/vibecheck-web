// Lance l'aperçu complet de VibeCheck depuis ce dossier.
// Ce dossier est autonome : il contient le backend, le moteur, les tests
// et la refonte de public/. Le dépôt d'origine n'est pas touché.
//
// Usage : node preview-app.mjs   (ou double-clic sur apercu.cmd)

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { spawn, exec } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const appRoot = path.dirname(fileURLToPath(import.meta.url));
const serverFile = path.join(appRoot, 'server.js');

if (!fs.existsSync(serverFile)) {
  console.error('\n[aperçu] server.js introuvable dans :', appRoot);
  console.error('         Ce lanceur doit rester à la racine du projet.\n');
  process.exit(1);
}

// ── Choisir un port libre (3000 en priorité pour que le callback OAuth corresponde) ──
function canConnect(host, port) {
  return new Promise(resolve => {
    const socket = net.connect({ port, host });
    const done = value => { socket.destroy(); resolve(value); };
    socket.setTimeout(450);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
  });
}

async function isPortFree(port) {
  if (await canConnect('127.0.0.1', port)) return false;
  if (await canConnect('::1', port)) return false;
  return true;
}

async function pickPort() {
  const forced = Number(process.env.VIBECHECK_PREVIEW_PORT);
  if (forced) return { port: forced, oauthReady: forced === 3000 };
  if (await isPortFree(3000)) return { port: 3000, oauthReady: true };
  if (await isPortFree(3100)) return { port: 3100, oauthReady: false };
  if (await isPortFree(3200)) return { port: 3200, oauthReady: false };
  throw new Error('Aucun port libre parmi 3000, 3100 et 3200.');
}

function openBrowser(url) {
  if (process.platform === 'win32') {
    exec(`start "" "${url}"`);
  } else if (process.platform === 'darwin') {
    exec(`open "${url}"`);
  } else {
    exec(`xdg-open "${url}"`);
  }
}

let serverProcess = null;

try {
  const { port, oauthReady } = await pickPort();
  const url = `http://localhost:${port}`;

  console.log('\n[aperçu] Dossier :', appRoot);
  console.log(`[aperçu] Démarrage du serveur réel sur ${url}`);
  if (!oauthReady) {
    console.log('[aperçu] Le port 3000 est occupé : la connexion GitHub n\'est pas testable ici,');
    console.log('         mais le mode « Essayer sans compte » et tout le tableau de bord fonctionnent.');
  } else {
    console.log('[aperçu] Port 3000 disponible : la connexion GitHub et le mode invité fonctionnent.');
  }
  console.log('[aperçu] Ctrl+C pour arrêter.\n');

  serverProcess = spawn(process.execPath, [serverFile], {
    cwd: appRoot,
    stdio: 'inherit',
    env: { ...process.env, PORT: String(port) }
  });

  serverProcess.on('exit', code => {
    process.exit(code ?? 0);
  });

  serverProcess.on('error', err => {
    console.error('[aperçu] Impossible de démarrer le serveur :', err.message);
    process.exit(1);
  });

  // Laisser au serveur le temps d'écouter avant d'ouvrir le navigateur.
  setTimeout(() => { if (!process.env.NO_OPEN) openBrowser(url); }, 1400);

  const stop = () => {
    if (serverProcess && !serverProcess.killed) serverProcess.kill();
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
} catch (err) {
  console.error('[aperçu] Erreur :', err.message);
  process.exit(1);
}
