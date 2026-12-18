# VibeCheck — Plateforme d'audit de sécurité du code

Mini-projet L3 (ISET'Com) : analyse statique de sécurité (SAST) assistée par IA pour du code importé depuis un fichier local ou un dépôt GitHub public.

## Prérequis

- Node.js 18 ou plus récent
- Un fichier `.env` à la racine, créé à partir de `.env.example`

Variables attendues : `GEMINI_API_KEY`, `PORT`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_CALLBACK_URL`, `SESSION_SECRET`.
Le secret de session doit contenir au moins 32 caractères aléatoires. L'URL de callback GitHub doit être `http://localhost:<PORT>/auth/github/callback` (même port que `PORT`).

## Lancement

```bash
npm install
npm start
```

Ouvrir ensuite `http://localhost:<PORT>`, avec le même nom d'hôte que celui utilisé dans `GITHUB_CALLBACK_URL` (`localhost` ou `127.0.0.1`).

## Architecture

- `server.js` : API Express, OAuth GitHub (scope `read:user`), sessions SQLite, proxy GitHub, Gemini (double passe JSON structuré), scan SSE annulable.
- `db.js` : base SQLite `vibecheck.db` (utilisateurs sans token, sessions). Ne pas servir ce fichier.
- `public/index.html`, `public/app.js`, `public/engine.js`, `public/style.css` : seuls fichiers servis par le serveur. Le moteur applique les règles OWASP/CWE avec trois niveaux de rigueur (`rapide`, `standard`, `approfondi`).
- `tests/engine.test.js` : jeu de cas étiquetés et mesure précision/rappel (`npm test`).

## Sécurité

- Le token GitHub n'est conservé que dans la session serveur, jamais renvoyé au navigateur ni stocké dans `users`.
- Toute réponse d'erreur détaillée doit rester côté serveur ; ne jamais journaliser de token ni de clé.
- `vibecheck.db`, `.env` et le dossier `.git` ne doivent jamais être placés dans `public/`.
