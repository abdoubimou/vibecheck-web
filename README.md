# VibeCheck — Plateforme d'audit de sécurité du code

Mini-projet L3 (ISET'Com) : analyse statique de sécurité (SAST) assistée par IA pour du code importé depuis un fichier local ou un dépôt GitHub public.

## Prérequis

- Node.js 22.18+ ou 24.11+ (testé sur Node 24 ; le parseur AST embarqué `@babel/parser` 8.1.9 exige cette version)
- Un fichier `.env` à la racine, créé à partir de `.env.example`

Variables attendues : `GEMINI_API_KEY`, `OPENROUTER_API_KEY` (facultative, option « Compléter avec l'IA »), `PORT`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_CALLBACK_URL`, `SESSION_SECRET`.
Le secret de session doit contenir au moins 32 caractères aléatoires. L'URL de callback GitHub doit être `http://localhost:<PORT>/auth/github/callback` (même port que `PORT`).

## Lancement

```bash
npm install
npm start
```

Ouvrir ensuite `http://localhost:<PORT>`, avec le même nom d'hôte que celui utilisé dans `GITHUB_CALLBACK_URL` (`localhost` ou `127.0.0.1`).

## Architecture

- `server.js` : API Express, OAuth GitHub (scope `read:user`), sessions SQLite, proxy GitHub, endpoint optionnel `/api/analyze` (Gemini, double passe JSON structuré, non utilisé par l'interface actuelle), scan SSE annulable.
- `ia.js` : fonctions IA facultatives via OpenRouter (suggestions, correctifs, optimisation, questions), secrets reconnus masqués avant envoi, jamais comptées dans le score.
- `db.js` : base SQLite `vibecheck.db` (utilisateurs sans token, sessions). Ne pas servir ce fichier.
- `public/index.html`, `public/app.js`, `public/style.css` : interface servie par le serveur ; `app.js` pilote le scan, le rapport, le plan de remédiation (`correcteur.js`) et l'assistant explicatif (`assistant.js`).
- `public/engine-hybrid.js` : moteur de détection actif (AST `@babel/parser` + règles syntaxiques de `public/engine.js`), avec repli sur `engine.js` pour les langages non JavaScript. Il applique les règles OWASP/CWE avec trois niveaux de rigueur (`rapide`, `standard`, `approfondi`).
- `public/babel-parser.js` : copie ESM navigateur de `@babel/parser` 8.1.9 (MIT), servie avec le moteur hybride.
- `public/correcteur.js` : corrections automatiques (SQLi, RCE, secrets, chiffrement faible, XSS, debug, cookie, CORS, journalisation), validées par contrôle de syntaxe et ré-analyse avec le moteur hybride, branchées dans le plan de remédiation.
- `public/assistant.js`, `public/assistant-moteur.js`, `public/assistant-connaissances.js`, `public/assistant.css` : assistant explicatif local à base de règles (bulle, panneau, bouton « Expliquer avec l'assistant »), sans clé API ni appel réseau.
- `public/quality.js` : statuts, empreintes, score et seuil qualité.
- `tests/*.test.js` : 70 tests automatisés (`npm test`) : moteurs, correcteur, qualité, historique, fichier courant et fonctions IA (API simulée).
- `scripts/mesure.js` : mesure du corpus étiqueté (`tests/corpus`, 149 fichiers, gardé en local et absent du dépôt).

## Tests

```bash
npm test
node scripts/mesure.js
```

`npm test` exécute 70 tests. `scripts/bench.js` réécrit `public/bench-stats.js` : ne le lancer qu'en connaissance de cause.

## Sécurité

- Le token GitHub n'est conservé que dans la session serveur, jamais renvoyé au navigateur ni stocké dans `users`.
- Toute réponse d'erreur détaillée doit rester côté serveur ; ne jamais journaliser de token ni de clé.
- `vibecheck.db`, `.env` et le dossier `.git` ne doivent jamais être placés dans `public/`.
