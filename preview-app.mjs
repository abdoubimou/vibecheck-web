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

// ── Choisir un port libre et bindable (3000 en priorité pour OAuth) ───────────
const CANDIDATE_PORTS = [3000, 3100, 3200, 3300, 4000, 4100, 4200, 5000, 8080];

function probeBind(port) {
  return new Promise(resolve => {
    const tester = net.createServer();
    tester.unref();
    tester.once('error', err => {
      resolve({ ok: false, code: err.code || 'UNKNOWN', message: err.message });
    });
    // Même mode d'écoute que Express `app.listen(PORT)`
    // Permet de détecter à la fois EADDRINUSE (occupé) et EACCES (port réservé/exclu Windows).
    tester.listen({ port, exclusive: true }, () => {
      tester.close(() => resolve({ ok: true, code: null, message: null }));
    });
  });
}

function describePortError(code) {
  if (code === 'EADDRINUSE') return 'déjà occupé';
  if (code === 'EACCES') return 'réservé/exclu par Windows (Hyper-V, WSL ou droits)';
  return `indisponible (${code})`;
}

async function pickPort() {
  const rawForced = process.env.VIBECHECK_PREVIEW_PORT;
  if (rawForced) {
    const forced = Number(rawForced);
    if (!Number.isInteger(forced) || forced <= 0 || forced > 65535) {
      throw new Error(`VIBECHECK_PREVIEW_PORT invalide : "${rawForced}".`);
    }
    const check = await probeBind(forced);
    if (!check.ok) {
      throw new Error(
        `Le port forcé ${forced} est ${describePortError(check.code)}. ` +
        `Vérifiez avec : netsh interface ipv4 show excludedportrange protocol=tcp`
      );
    }
    return { port: forced };
  }

  const skipped = [];
  for (const port of CANDIDATE_PORTS) {
    const check = await probeBind(port);
    if (check.ok) {
      return { port };
    }
    skipped.push({ port, code: check.code });
  }

  const details = skipped.map(s => `${s.port} (${describePortError(s.code)})`).join(', ');
  throw new Error(
    `Aucun port libre utilisable parmi : ${details}.\n` +
    `         Vérifiez les plages exclues Windows : netsh interface ipv4 show excludedportrange protocol=tcp`
  );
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
let browserTimer = null;

try {
  const { port } = await pickPort();
  const url = `http://localhost:${port}`;

  console.log('\n[aperçu] Dossier :', appRoot);
  console.log(`[aperçu] Démarrage du serveur réel sur ${url}`);
  console.log('[aperçu] Ctrl+C pour arrêter.\n');

  serverProcess = spawn(process.execPath, [serverFile], {
    cwd: appRoot,
    stdio: 'inherit',
    env: { ...process.env, PORT: String(port) }
  });

  serverProcess.on('exit', code => {
    if (browserTimer) clearTimeout(browserTimer);
    process.exit(code ?? 0);
  });

  serverProcess.on('error', err => {
    if (browserTimer) clearTimeout(browserTimer);
    console.error('[aperçu] Impossible de démarrer le serveur :', err.message);
    process.exit(1);
  });

  // Laisser au serveur le temps d'écouter avant d'ouvrir le navigateur.
  browserTimer = setTimeout(() => { if (!process.env.NO_OPEN) openBrowser(url); }, 1400);

  const stop = () => {
    if (serverProcess && !serverProcess.killed) serverProcess.kill();
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
} catch (err) {
  console.error('[aperçu] Erreur :', err.message);
  process.exit(1);
}
