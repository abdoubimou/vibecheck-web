/**
 * Base de connaissances de l'assistant VibeCheck.
 *
 * FICHES : une fiche par règle de engine.js, reliée à l'alerte par son numéro CWE.
 * AUTRES_FAILLES : failles connues, mais sans règle dans engine.js. L'assistant
 * les explique et précise que VibeCheck ne les signale pas.
 *
 *   mots            façons de nommer la faille (en minuscules, sans accents)
 *   quoi, risque    explication et conséquence
 *   attaque         scénario simple
 *   corriger        conseil, illustré par avant / apres
 *   python, variante   autre exemple, pour un fichier .py ou une autre forme de ligne
 *   vrai, faux      ce qui confirme l'alerte ou en fait un faux positif
 *   rate            ce que la règle ne détecte pas (faux négatifs)
 *   motif           forme de la ligne concernée
 *   flux            true si le danger dépend de l'origine d'une donnée
 *   sur, danger     [motif, raison] qui infirment ou confirment l'alerte
 */
export const FICHES = [
  {
    id: 'sqli', cwe: [89, 564], regles: ['sqli', 'sql'], nom: 'Injection SQL',
    mots: ['injection sql', 'sql', 'sqli', 'requete sql', 'base de donnees'],
    quoi: "La requête SQL est construite en collant une variable dans le texte. La base ne peut plus distinguer votre commande de la donnée reçue.",
    risque: "Un attaquant peut lire, modifier ou supprimer des données, ou contourner une page de connexion.",
    attaque: "Dans un champ de connexion, la valeur `' OR '1'='1` transforme la condition en une condition toujours vraie : la requête renvoie alors tous les utilisateurs.",
    corriger: "Utilisez une requête paramétrée : la valeur est transmise à part et n'est jamais lue comme du SQL.",
    avant: "db.query(`SELECT * FROM users WHERE id = ${id}`)",
    apres: "db.query('SELECT * FROM users WHERE id = ?', [id])",
    python: { avant: 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")', apres: 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))' },
    vrai: "la variable vient d'une requête HTTP, d'un formulaire, d'un fichier ou d'une autre source que vous ne contrôlez pas",
    faux: "la valeur est fixée dans le code, convertie en nombre, ou choisie dans une liste fermée",
    rate: "une requête construite dans un autre fichier, ou dont la valeur passe par une variable intermédiaire non suivie",
    motif: /\b(select|insert|update|delete|drop|where)\b[\s\S]*(\$\{|["'`]\s*(\+|%|\.format)|\{\w)|\b(query|execute|raw)\s*\([^)]*(\$\{|["'`]\s*[+%])/i,
    flux: true,
    sur: [[/(\?|\$\d|%s|:\w+)[^"'`]*["'`]\s*,\s*[\[({]/, 'la ligne contient des emplacements de paramètres (`?`, `$1` ou `%s`), signe d\'une requête paramétrée']]
  },
  {
    id: 'nosql', cwe: [943], regles: ['nosql'], nom: 'Injection NoSQL',
    mots: ['nosql', 'injection nosql', 'mongo', 'mongodb'],
    quoi: "Un objet envoyé par l'utilisateur est passé tel quel à une recherche MongoDB. Il peut contenir des opérateurs, pas seulement des valeurs.",
    risque: "Un attaquant peut élargir la recherche, contourner une connexion ou lire les données d'autres utilisateurs.",
    attaque: "À la place d'un mot de passe, l'attaquant envoie l'objet `{ \"$ne\": null }`, qui signifie « différent de vide ». La condition est alors vraie pour presque tous les comptes.",
    corriger: "Choisissez vous-même les champs acceptés et convertissez chaque valeur en texte.",
    avant: "User.findOne(req.body)",
    apres: "User.findOne({ email: String(req.body.email) })",
    vrai: "l'objet reçu n'est ni filtré ni validé avant la recherche",
    faux: "un middleware contrôle déjà le contenu, par exemple avec un schéma de validation",
    rate: "un seul champ transmis sans conversion, comme `find({ nom: req.body.nom })`",
    motif: /\.(find|findOne|update|updateOne|remove|deleteOne)\s*\(/, flux: true
  },
  {
    id: 'cmd', cwe: [78, 77, 88], regles: ['cmdi', 'cmd', 'command', 'exec', 'rce'], nom: 'Injection de commande système',
    mots: ['injection de commande', 'commande systeme', 'commande', 'shell', 'child process', 'os system'],
    quoi: "Une commande du système d'exploitation est construite avec une variable. Le shell interprète aussi les caractères spéciaux de cette variable.",
    risque: "L'attaquant peut exécuter ses propres commandes sur le serveur et en prendre le contrôle.",
    attaque: "Si le code lance `ping` suivi d'une adresse saisie, la valeur `8.8.8.8; ls` fait exécuter une deuxième commande.",
    corriger: "N'appelez pas de shell : passez le programme et ses arguments séparément, et validez les valeurs.",
    avant: "exec('ping ' + hote)",
    apres: "execFile('ping', ['-c', '1', hote])",
    python: { avant: 'os.system("ping -c 1 " + hote)', apres: 'subprocess.run(["ping", "-c", "1", hote], check=True)' },
    vrai: "une partie de la commande vient de l'utilisateur",
    faux: "la commande est entièrement fixe, ou les arguments sont passés dans un tableau sans shell",
    rate: "une commande dont une partie vient d'un appel de fonction non suivi, ou d'une bibliothèque tierce",
    motif: /\b(exec|execSync|spawn|spawnSync|system|popen|call|run|check_output)\s*\(/i,
    flux: true,
    danger: [[/shell\s*[=:]\s*true/i, "l'option `shell=True` fait interpréter la commande par le shell"]],
    sur: [[/execFile(Sync)?\s*\(/, 'le programme est lancé avec `execFile`, sans shell']]
  },
  {
    id: 'secret', cwe: [798, 259, 321, 547], regles: ['secret', 'secrets', 'hardcoded', 'credentials', 'password'], nom: 'Secret écrit dans le code',
    mots: ['secret', 'mot de passe en dur', 'cle api', 'identifiants en dur', 'mot de passe', 'token'],
    quoi: "Un mot de passe, une clé ou un jeton semble écrit directement dans le code source.",
    risque: "Toute personne qui lit le code ou l'historique Git peut utiliser ce secret.",
    attaque: "Des robots parcourent les dépôts publics à la recherche de clés. Une clé publiée peut être utilisée très vite, même si elle est supprimée ensuite.",
    corriger: "Placez le secret dans une variable d'environnement. S'il a déjà été publié, remplacez-le : le supprimer du code ne suffit pas.",
    avant: "const API_KEY = 'valeur-secrete';", apres: "const API_KEY = process.env.API_KEY;",
    python: { avant: "API_KEY = 'valeur-secrete'", apres: "API_KEY = os.environ['API_KEY']" },
    vrai: "la valeur est un vrai secret, utilisé par un service",
    faux: "c'est un exemple, une valeur de test ou le simple nom d'un champ",
    rate: "un secret écrit dans un objet avec deux points, comme `password: '...'`, ou de moins de 8 caractères",
    motif: /(secret|passw|pwd|token|api_?key|cle|private)\w*["']?\s*[:=]/i,
    danger: [[/\bghp_|\bAKIA|\bAIza|\bsk_live|eyJ[\w-]+\.eyJ|PRIVATE KEY/, "la valeur a la forme d'une vraie clé (GitHub, AWS, Google, Stripe ou JWT)"]],
      sur: [[/process\.env|os\.environ|getenv/, "la valeur est lue dans les variables d'environnement"],
      [/["'`][^"'`]*(example|exemple|changeme|your[_-]|votre|xxxx|placeholder|dummy|test)[^"'`]*["'`]/i, 'la valeur ressemble à un exemple ou à une valeur de test'],
      [/[:=]\s*(""|''|``)\s*[;,]?\s*$/, 'la valeur est vide']]
  },
  {
    id: 'crypto', cwe: [327, 328, 326, 916, 759, 760], regles: ['weakcrypto', 'crypto', 'hash', 'weakhash'], nom: 'Cryptographie faible (MD5, SHA1)',
    mots: ['hachage', 'hash', 'md5', 'sha1', 'crypto', 'cryptographie', 'chiffrement'],
    quoi: "Le code utilise un algorithme dépassé. MD5 et SHA-1 ne résistent plus aux collisions et se calculent trop vite pour protéger un mot de passe.",
    risque: "Des mots de passe hachés peuvent être retrouvés, et un fichier peut être remplacé par un autre de même empreinte.",
    attaque: "Après une fuite de la base, l'attaquant calcule l'empreinte de millions de mots de passe courants et compare les résultats.",
    corriger: "Pour un mot de passe, utilisez bcrypt, scrypt ou Argon2. Pour une empreinte de sécurité, utilisez SHA-256.",
    avant: "crypto.createHash('md5').update(motDePasse).digest('hex')", apres: "await bcrypt.hash(motDePasse, 12)",
    python: { avant: 'hashlib.md5(mot_de_passe.encode()).hexdigest()', apres: 'bcrypt.hashpw(mot_de_passe.encode(), bcrypt.gensalt())' },
    vrai: "l'empreinte protège un mot de passe, un jeton ou une signature",
    faux: "l'empreinte sert à un usage sans enjeu de sécurité, comme une clé de cache ou la recherche de doublons",
    rate: "les autres algorithmes faibles, comme DES ou RC4 : la règle ne cherche que MD5 et SHA-1",
    motif: /md5|sha-?1\b|\bdes\b|rc4|\becb\b/i,
    danger: [[/passw|pwd|mot_?de_?passe|mdp|token|secret|signature/i, 'la ligne manipule un mot de passe, un jeton ou un secret']],
    sur: [[/etag|cache|checksum|usedforsecurity\s*=\s*False|dedup|doublon/i, "l'empreinte semble servir à un cache ou à un contrôle simple, sans rôle de sécurité"]]
  },
  {
    id: 'xss', cwe: [79, 80, 116], regles: ['xss'], nom: 'Cross-Site Scripting (XSS)',
    mots: ['xss', 'cross site scripting', 'innerhtml', 'script injecte'],
    quoi: "Une donnée est insérée dans une page HTML sans être échappée. Si elle contient des balises, le navigateur les exécute.",
    risque: "Le script injecté agit au nom de la victime : vol de session, faux formulaire, actions sur son compte.",
    attaque: "Un attaquant envoie un lien dont un paramètre contient `<img src=x onerror=...>`. Le serveur recopie ce paramètre dans la page et le navigateur de la victime exécute le code.",
    corriger: "Affichez la donnée comme du texte avec `textContent`, ou échappez-la avant de l'insérer dans le HTML.",
    avant: "element.innerHTML = commentaire;",
    apres: "element.textContent = commentaire;",
    variante: { si: /\.(send|write)\s*\(/, avant: 'res.send(`<h1>Bonjour ${nom}</h1>`)', apres: "const echapper = (t) => String(t).replace(/[&<>\"']/g, (c) => `&#${c.charCodeAt(0)};`);\nres.send('<h1>Bonjour ' + echapper(nom) + '</h1>')" },
    vrai: "la valeur affichée vient de l'URL, d'un formulaire ou de la base de données",
    faux: "le contenu est entièrement écrit dans le code, ou il passe par une fonction d'échappement ou par DOMPurify",
    rate: "une page assemblée par un moteur de gabarit non reconnu, ou une valeur nettoyée par une fonction maison non reconnue",
    motif: /innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML|\.(send|write|end)\s*\(|\|\s*safe|Markup\(|v-html/i,
    flux: true,
    sur: [[/dompurify|sanitiz|escapehtml|\bescape\(|encodeuricomponent|htmlspecialchars|echapp/i, "la valeur passe par une fonction de nettoyage ou d'échappement"]]
  },
  {
    id: 'idor', cwe: [639, 862, 863, 284, 285, 566], regles: ['idor', 'access', 'accesscontrol', 'authz'], nom: "Contrôle d'accès manquant (IDOR)",
    mots: ['idor', 'controle d acces', 'acces direct', 'autorisation'],
    quoi: "Une ressource est récupérée grâce à un identifiant reçu, sans vérifier visiblement que l'utilisateur y a droit.",
    risque: "Un utilisateur peut consulter ou modifier les données d'un autre en changeant un numéro.",
    attaque: "Un client ouvre `/factures/41`, remplace 41 par 42, et lit la facture d'une autre personne.",
    corriger: "Exigez une session, puis vérifiez que la ressource appartient à l'utilisateur connecté.",
    avant: "app.get('/orders/:id', (req, res) => lire(req.params.id))",
    apres: "app.get('/orders/:id', requireAuth, async (req, res) => {\n  const commande = await lire(req.params.id);\n  if (!commande || commande.userId !== req.session.userId) return res.sendStatus(403);\n  res.json(commande);\n})",
    vrai: "aucune vérification du propriétaire n'existe entre la lecture de l'identifiant et la réponse",
    faux: "la ressource est publique, ou la vérification est faite dans un middleware dont le nom n'est pas reconnu par le moteur",
    rate: "les routes sans paramètre dans le chemin, ou dont le contrôle d'accès se trouve dans une couche invisible au moteur",
    motif: /(params|query|args)\b[\s\S]*\bid\b|:id\b|<(int:)?id>/i,
    sur: [[/requireAuth|isAuthenticated|ensureAuth|login_required|authorize|checkOwner/i, "un contrôle d'accès est visible sur la ligne. Vérifiez qu'il contrôle aussi le propriétaire"]]
  },
  {
    id: 'path', cwe: [22, 23, 36, 73, 98], regles: ['path', 'traversal', 'lfi', 'pathtraversal'], nom: 'Traversée de répertoires',
    mots: ['traversee', 'path traversal', 'chemin de fichier', 'repertoire', 'chemin'],
    quoi: "Un chemin de fichier est construit avec une valeur reçue. La séquence `../` permet de sortir du dossier prévu.",
    risque: "Des fichiers privés du serveur peuvent être lus, voire modifiés : configuration, clés, code source.",
    attaque: "À la place de `photo.png`, l'attaquant demande `../../.env` et reçoit le fichier de configuration.",
    corriger: "Résolvez le chemin complet, puis vérifiez qu'il reste dans le dossier autorisé.",
    avant: "fs.readFile('./docs/' + req.query.nom, suite)",
    apres: "const base = path.resolve('docs');\nconst cible = path.resolve(base, req.query.nom);\nif (!cible.startsWith(base + path.sep)) throw new Error('Chemin refusé');\nfs.readFile(cible, suite);",
    python: { avant: "open('docs/' + request.args.get('nom'))", apres: "nom = os.path.basename(request.args.get('nom', ''))\nopen(os.path.join('docs', nom))" },
    vrai: "le nom du fichier vient de l'utilisateur et n'est pas contrôlé",
    faux: "le chemin est fixe, ou la valeur est réduite à un simple nom avec `path.basename`",
    rate: "un chemin construit par une bibliothèque tierce, ou une variable qui transite par un tableau ou un retour de fonction",
    motif: /readFile|createReadStream|sendFile|writeFile|\bopen\s*\(|path\.join|unlink|\.download\(/i,
    flux: true,
    sur: [[/basename\s*\(|secure_filename/, 'le nom est réduit par `basename` ou `secure_filename`, ce qui retire les `../`']]
  },
  {
    id: 'ssrf', cwe: [918], regles: ['ssrf'], nom: 'Requête forgée côté serveur (SSRF)',
    mots: ['ssrf', 'requete sortante', 'requete forgee cote serveur'],
    quoi: "Le serveur ouvre une adresse choisie, en tout ou en partie, par l'utilisateur.",
    risque: "L'attaquant se sert du serveur pour atteindre des services internes qui ne sont pas exposés sur Internet.",
    attaque: "Dans un champ « adresse de l'image », il saisit `http://localhost:8080/admin`. C'est le serveur qui fait la requête et qui lui renvoie la réponse.",
    corriger: "Comparez l'hôte demandé à une liste d'hôtes autorisés avant d'envoyer la requête.",
    avant: "const reponse = await fetch(req.query.url);",
    apres: "const cible = new URL(req.query.url);\nif (!HOTES_AUTORISES.includes(cible.hostname)) return res.sendStatus(400);\nconst reponse = await fetch(cible);",
    python: { avant: "requests.get(request.args.get('url'))", apres: "url = request.args.get('url', '')\nif urlparse(url).hostname not in HOTES_AUTORISES:\n    abort(400)\nrequests.get(url)" },
    vrai: "l'adresse ou le nom d'hôte vient de l'utilisateur",
    faux: "l'adresse est fixe, ou l'hôte est vérifié dans une liste autorisée",
    rate: "`axios.post`, ou une adresse qui transite par un intermédiaire non suivi (tableau, retour de fonction)",
    motif: /\b(fetch|axios|request|urlopen|got|needle)\b|https?\.(get|request)|requests\.\w+/i, flux: true
  },
  {
    id: 'code', cwe: [94, 95, 96], regles: ['eval', 'codeinj', 'code'], nom: 'Exécution de code dynamique (eval, pickle)',
    mots: ['eval', 'code dynamique', 'injection de code', 'new function', 'pickle'],
    quoi: "`eval` exécute du texte comme s'il faisait partie du programme. `pickle.loads` peut lui aussi exécuter du code pendant la lecture des données.",
    risque: "Si ce texte est modifiable par un utilisateur, celui-ci exécute le code de son choix.",
    attaque: "Une calculatrice qui évalue directement la saisie exécute aussi une instruction qui lit les variables d'environnement du serveur.",
    corriger: "Évitez `eval` et `pickle`. Pour lire des données, utilisez `JSON.parse` ou, en Python, `ast.literal_eval`.",
    avant: "const donnees = eval('(' + texte + ')');",
    apres: "const donnees = JSON.parse(texte);",
    python: { avant: 'donnees = pickle.loads(contenu)', apres: 'donnees = json.loads(contenu)' },
    vrai: "le texte évalué dépend d'une donnée extérieure",
    faux: "le texte évalué est une constante écrite dans le code",
    rate: "`setTimeout` avec une chaîne ou `exec()` en Python",
    motif: /pickle\.loads|\b(eval|Function|exec|setTimeout|setInterval|compile|runInNewContext)\s*\(/,
    flux: true,
    sur: [[/literal_eval/, '`ast.literal_eval` lit des valeurs simples sans exécuter de code']]
  },
  {
    id: 'debug', cwe: [16, 489, 11, 215], regles: ['debug', 'misconfig'], nom: 'Mode debug activé',
    mots: ['debug', 'mode debug', 'debogage'],
    quoi: "Le mode debug est destiné au développement. En production, il affiche des informations internes.",
    risque: "Les erreurs révèlent des chemins, des variables et parfois une console d'exécution, comme dans Flask.",
    attaque: "Le visiteur provoque une erreur et lit dans la réponse la structure du projet et les versions utilisées.",
    corriger: "Faites dépendre le mode debug d'une variable d'environnement, désactivée par défaut.",
    avant: "const DEBUG = true;", apres: "const DEBUG = process.env.NODE_ENV === 'development';",
    python: { avant: 'app.run(debug=True)', apres: "app.run(debug=os.environ.get('FLASK_DEBUG') == '1')" },
    vrai: "ce réglage est utilisé tel quel en production", faux: "le fichier ne sert qu'en local, ou le réglage est remplacé au déploiement",
    rate: "un mode debug activé par une variable d'environnement ou par la configuration du serveur", motif: /debug/i,
    danger: [[/\.run\s*\([^)]*debug\s*=\s*True/, 'la ligne démarre réellement le serveur en mode debug']],
    sur: [[/process\.env|os\.environ|getenv/, "la valeur dépend d'une variable d'environnement"], [/debug\w*\s*[:=]\s*(false|0)\b/i, 'le mode debug est désactivé sur cette ligne']]
  },
  {
    id: 'cookie', cwe: [1004, 614, 1275], regles: ['cookie', 'session'], nom: 'Cookie sans protection',
    mots: ['cookie', 'httponly', 'samesite'],
    quoi: "Le cookie est créé sans `HttpOnly` ou sans `Secure`. Il peut être lu par un script ou envoyé sans chiffrement.",
    risque: "Si ce cookie contient la session, son vol permet de se faire passer pour l'utilisateur.",
    attaque: "Une faille XSS lit `document.cookie` et envoie la session à l'attaquant. `HttpOnly` empêche cette lecture.",
    corriger: "Ajoutez les options `httpOnly`, `secure` et `sameSite`.",
    avant: "res.cookie('session', id)", apres: "res.cookie('session', id, {\n  httpOnly: true, secure: true, sameSite: 'lax'\n})",
    vrai: "le cookie contient une session ou une donnée personnelle", faux: "le cookie garde une simple préférence, comme le thème",
    rate: "un cookie défini par une bibliothèque tierce, ou dont les options sont construites dynamiquement", motif: /cookie/i,
    danger: [[/session|token|jeton|auth|sid\b/i, 'le nom du cookie évoque une session ou un jeton'], [/httponly\s*[:=]\s*false/i, '`HttpOnly` est désactivé explicitement']],
    sur: [[/(?=.*httponly\s*[:=]\s*true)(?=.*secure\s*[:=]\s*true)/i, '`HttpOnly` et `Secure` sont tous les deux activés sur la ligne'], [/theme|langue|lang\b|locale/i, 'le cookie semble garder une préférence']]
  },
  {
    id: 'cors', cwe: [942, 346], regles: ['cors'], nom: 'Politique CORS permissive',
    mots: ['cors', 'origine', 'access control allow origin'],
    quoi: "Le serveur autorise tous les sites (`*`) à lire ses réponses depuis un navigateur.",
    risque: "Un site quelconque peut lire les données de l'API accessibles sans cookie, y compris une API ouverte sur un réseau interne.",
    attaque: "Une page piégée interroge depuis le navigateur de la victime une API interne sans authentification, puis en récupère la réponse.",
    corriger: "Indiquez précisément les origines autorisées.",
    avant: "app.use(cors({ origin: '*' }))", apres: "app.use(cors({ origin: 'https://mon-site.example' }))",
    vrai: "l'API renvoie des données privées, ou n'est protégée que par le réseau", faux: "l'API est publique par choix et ne renvoie rien de personnel",
    rate: "`cors()` sans option, qui autorise aussi toutes les origines, ou une origine recopiée depuis la requête", motif: /cors|allow-origin/i,
    sur: [[/origin\s*:\s*["'`]https?:\/\//i, 'une origine précise est indiquée']]
  },
  {
    id: 'proto', cwe: [1321], regles: ['proto', 'prototype'], nom: 'Pollution de prototype',
    mots: ['prototype', 'proto', 'prototype pollution', 'pollution'],
    quoi: "Un objet reçu est fusionné dans un objet du programme. En JavaScript, certaines clés comme `__proto__` peuvent modifier le modèle commun à tous les objets.",
    risque: "Un attaquant peut ajouter une propriété partout, par exemple `estAdmin`, ou faire planter le serveur.",
    attaque: "L'attaquant envoie un JSON qui contient la clé `__proto__` avec `estAdmin: true`. Une fusion mal protégée donne alors ce droit à tous les objets.",
    corriger: "Copiez seulement les champs attendus, ou refusez les clés `__proto__`, `constructor` et `prototype`.",
    avant: "Object.assign(config, req.body['options'])",
    apres: "const { langue, theme } = req.body.options;\nObject.assign(config, { langue, theme });",
    vrai: "les clés de l'objet reçu ne sont pas contrôlées",
    faux: "l'objet est validé avant la fusion, ou il est créé par votre code",
    rate: "les fusions faites par une bibliothèque ou par une boucle, comme `_.merge`",
    motif: /Object\.assign|\bmerge\b|__proto__/
  },
  {
    id: 'log', cwe: [778, 390, 391], regles: ['logging'], nom: 'Erreur non journalisée (catch silencieux)',
    mots: ['journalisation', 'journal', 'catch', 'catch silencieux', 'logs', 'except'],
    quoi: "Le bloc `catch` ou `except` traite l'erreur sans l'enregistrer. Personne ne saura qu'elle s'est produite.",
    risque: "Une attaque ou une panne peut passer inaperçue, et il devient difficile de comprendre ce qui s'est passé.",
    attaque: "Un attaquant envoie des centaines de requêtes pour chercher une faille. Chacune provoque une erreur, mais aucune n'apparaît dans les journaux.",
    corriger: "Enregistrez l'erreur côté serveur avant de répondre, sans y écrire de mot de passe ni de jeton.",
    avant: "catch (err) { return res.sendStatus(400); }",
    apres: "catch (err) {\n  console.error('Lecture impossible', err);\n  return res.sendStatus(400);\n}",
    python: { avant: 'except Exception: pass', apres: "except Exception:\n    logging.exception('Traitement impossible')\n    raise" },
    vrai: "l'erreur n'est enregistrée nulle part et concerne une action importante",
    faux: "l'erreur est attendue et sans enjeu, ou elle est enregistrée par une autre fonction",
    rate: "un bloc qui journalise via une fonction maison dont le nom n'est pas reconnu",
    motif: /\bcatch\b|\bexcept\b/,
    sur: [[/console\.(error|warn)|logg(er|ing)\./, "l'erreur est enregistrée sur la même ligne"]]
  },
  {
    id: 'yaml', cwe: [502], regles: ['yaml', 'deserialisation'], nom: 'Désérialisation YAML non sûre (yaml.load)',
    mots: ['yaml', 'yaml load', 'deserialisation yaml', 'deserialisation'],
    quoi: "`yaml.load()` sans chargeur sûr peut construire des objets Python arbitraires à partir du document YAML.",
    risque: "Un document YAML piégé exécute des fonctions du serveur pendant la lecture : lecture de fichiers, commande système.",
    attaque: "L'attaquant envoie un YAML contenant une balise `!!python/object/apply` visant `os.system`. Au chargement, la commande est exécutée.",
    corriger: "Utilisez `yaml.safe_load()`, ou précisez `Loader=yaml.SafeLoader`.",
    avant: "flux = yaml.load(contenu_recu)",
    apres: "flux = yaml.safe_load(contenu_recu)",
    vrai: "le document YAML vient d'un utilisateur ou d'une source non maîtrisée",
    faux: "le document est une constante du projet, ou un chargeur sûr (SafeLoader) est utilisé",
    rate: "un document YAML lu par une bibliothèque tierce sans chargeur sûr",
    motif: /yaml\.(?:load|load_all)\s*\(/i,
    danger: [[/yaml\.(?:load|load_all)\s*\(/, 'le chargement YAML ne précise aucun chargeur sûr']],
    sur: [[/yaml\.safe_load|Loader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader|BaseLoader)|SafeLoader/, 'un chargeur sûr (`safe_load` ou `Loader=yaml.SafeLoader`) est utilisé']]
  },
  {
    id: 'tls', cwe: [295, 319, 311, 312], regles: ['tls', 'ssl', 'certificat'], nom: 'Vérification des certificats TLS désactivée',
    mots: ['tls', 'ssl', 'certificat', 'verify false', 'rejectunauthorized', 'https', 'en clair'],
    quoi: "La vérification du certificat est désactivée (`verify=False`, `rejectUnauthorized: false`, `CERT_NONE`, `NODE_TLS_REJECT_UNAUTHORIZED=0`). Le client accepte alors n'importe quel serveur.",
    risque: "Une personne placée sur le réseau peut se faire passer pour le site et lire ou modifier les échanges.",
    attaque: "L'attaquant détourne la connexion vers un faux serveur muni d'un certificat auto-signé. Sans vérification, la requête lui est envoyée avec ses données.",
    corriger: "Laissez la vérification activée (`verify=True` par défaut, `rejectUnauthorized: true`) et déclarez votre autorité de certification si besoin.",
    avant: "requests.get(url, verify=False)",
    apres: "requests.get(url)  # verify=True par défaut",
    variante: { si: /rejectUnauthorized|NODE_TLS|https\.Agent|https\.request/i, avant: "new https.Agent({ rejectUnauthorized: false })", apres: "new https.Agent({ rejectUnauthorized: true })" },
    vrai: "le réglage s'applique à du code exécuté en production",
    faux: "la désactivation est limitée à un test local sur un serveur sans enjeu",
    rate: "une désactivation de TLS par un autre nom d'option, comme `check_hostname = False`",
    motif: /verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CERT_NONE|NODE_TLS_REJECT_UNAUTHORIZED/i,
    danger: [[/verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CERT_NONE|NODE_TLS_REJECT_UNAUTHORIZED/i, 'le réglage désactive explicitement la vérification du certificat']],
    sur: [[/verify\s*=\s*True|rejectUnauthorized\s*:\s*true/i, 'la vérification du certificat est activée sur cette ligne']]
  },
  {
    id: 'redirect', cwe: [601], regles: ['redirect', 'openredirect'], nom: 'Redirection ouverte (Open Redirect)',
    mots: ['redirection ouverte', 'redirection', 'open redirect', 'redirect'],
    quoi: "La destination d'une redirection vient de la requête (paramètre `next`, `returnTo`, ...) sans être validée. Le lien affiché pointe vers votre site, mais il redirige ailleurs.",
    risque: "Le lien sert de tremplin à une attaque d'hameçonnage, ou permet de voler un jeton placé dans l'URL.",
    attaque: "L'attaquant envoie un lien vers votre domaine avec `?next=https://faux-site.example`. Après connexion, la victime est envoyée sur le faux site.",
    corriger: "N'acceptez que des chemins internes : vérifiez que la cible commence par `/` et pas par `//`, ou comparez-la à une liste blanche.",
    avant: "res.redirect(req.query.next)",
    apres: "const cible = req.query.next || '/';\nif (!cible.startsWith('/') || cible.startsWith('//')) return res.sendStatus(400);\nres.redirect(cible)",
    python: { avant: "return redirect(request.args.get('next'))", apres: "cible = request.args.get('next', '/')\nif not cible.startswith('/') or cible.startswith('//'): abort(400)\nreturn redirect(cible)" },
    vrai: "la destination vient de l'URL ou d'un formulaire et aucune liste blanche n'est visible",
    faux: "la destination est une constante du code, ou elle est comparée à une liste de destinations autorisées",
    rate: "une redirection dont la cible passe par une bibliothèque ou une fonction intermédiaire",
    motif: /redirect\s*\(/i,
    flux: true,
    sur: [[/startsWith\s*\(\s*['"]\/['"]\s*\)|ALLOWED|DESTINATIONS|allowlist|liste_?blanche|\bnot\s+in\b/i, 'la cible est contrôlée par une liste blanche ou une vérification de chemin']]
  },
  {
    id: 'random', cwe: [338, 330, 331, 340], regles: ['random', 'aleatoire'], nom: 'Aléatoire prévisible pour un jeton',
    mots: ['aleatoire', 'math random', 'random', 'otp', 'jeton'],
    quoi: "`Math.random()` et le module `random` de Python ne sont pas cryptographiques : leur suite peut être devinée ou énumérée.",
    risque: "Un jeton de session, un code OTP ou un lien de réinitialisation peut être prédit par un attaquant.",
    attaque: "Un attaquant observe quelques valeurs produites, retrouve l'état du générateur et calcule le code de réinitialisation envoyé à la victime.",
    corriger: "Utilisez le générateur cryptographique : `crypto.randomBytes` ou `crypto.randomInt` en Node.js, `secrets` en Python.",
    avant: "const jeton = Math.random().toString(36).slice(2);",
    apres: "const jeton = crypto.randomBytes(24).toString('hex');",
    python: { avant: 'code = random.randint(100000, 999999)', apres: 'code = secrets.randbelow(900000) + 100000' },
    vrai: "la valeur produite sert de jeton, de code OTP, de mot de passe ou de clé",
    faux: "la valeur ne sert qu'à l'affichage ou à un tirage sans enjeu de sécurité",
    rate: "un usage du générateur où ni le nom de la variable ni celui de la fonction n'évoque la sécurité",
    motif: /Math\.random|random\.(?:random|randint|randrange|choice|choices|sample|uniform|getrandbits)\s*\(/i,
    danger: [[/token|jeton|otp|secret|password|mot_?de_?passe|session|cookie|auth|reset|csrf|nonce|activation/i, 'la valeur sert de jeton ou de code de sécurité']],
    sur: [[/crypto\.random|secrets\./i, 'un générateur cryptographique est utilisé']]
  },
  {
    id: 'ssti', cwe: [1336], regles: ['ssti', 'render_template_string', 'template'], nom: 'Injection de gabarit côté serveur (SSTI)',
    mots: ['ssti', 'injection de gabarit', 'injection de modele', 'render template string', 'jinja'],
    quoi: "`render_template_string()` compile et exécute le texte reçu comme un gabarit Jinja. Si ce texte dépend d'une entrée utilisateur, l'attaquant peut y placer des expressions Jinja.",
    risque: "Une expression Jinja peut lire des fichiers, des variables de configuration ou exécuter du code sur le serveur.",
    attaque: "L'attaquant envoie une expression Jinja qui lit un fichier du serveur ; la réponse affiche le contenu.",
    corriger: "Gardez un gabarit fixe dans un fichier et passez les valeurs en variables avec `render_template()`.",
    avant: "return render_template_string(f'<h1>Bonjour {nom}</h1>')",
    apres: "return render_template('bonjour.html', nom=nom)",
    vrai: "le texte du gabarit dépend d'une entrée utilisateur ou d'une variable",
    faux: "le gabarit est une chaîne constante écrite dans le code",
    rate: "un gabarit construit dans une autre fonction puis passé à `render_template_string()`",
    motif: /render_template_string\s*\(/i,
    danger: [[/\bf["']|\.format\s*\(|%\s*[\(A-Za-z_]|\+\s*[A-Za-z_]|render_template_string\s*\(\s*[A-Za-z_]/i, 'le gabarit est construit dynamiquement (f-string, concaténation ou variable)']],
    sur: [[/render_template_string\s*\(\s*["'][^"'{}]*["']\s*\)/, 'le gabarit est une chaîne constante, sans variable interpolée']]
  },
  {
    id: 'sensfile', cwe: [538, 527, 530, 540, 552], regles: ['sensitivefile', 'file', 'dotenv', 'env'], nom: 'Fichier sensible exposé',
    mots: ['fichier sensible', 'fichier env', 'cle privee'],
    quoi: "Le nom du fichier indique un contenu confidentiel, comme `.env` ou une clé privée.",
    risque: "Ajouté au dépôt ou servi par le site, il révèle des mots de passe et des clés.",
    attaque: "Un visiteur essaie simplement l'adresse `/.env`. Si le serveur renvoie le fichier, tous les secrets sont connus.",
    corriger: "Ajoutez le fichier à `.gitignore`, retirez-le du dépôt et remplacez les secrets qu'il contient.",
    avant: "git add .env", apres: "echo .env >> .gitignore\ngit rm --cached .env",
    vrai: "le fichier contient de vraies valeurs et se trouve dans le dépôt",
    faux: "c'est un modèle sans vraie valeur, comme `.env.example`", rate: "un fichier sensible qui porte un nom ordinaire"
  }
];

export const AUTRES_FAILLES = [
  {
    id: 'csrf', cwe: [352], nom: 'Requête intersite forgée (CSRF)', mots: ['csrf', 'requete forgee'],
    quoi: "Une action sensible peut être déclenchée sans vérifier qu'elle vient bien de votre site.",
    risque: "La victime connectée exécute une action sans le vouloir.",
    corriger: "Ajoutez un jeton CSRF vérifié par le serveur et l'option `sameSite` sur les cookies."
  },
  {
    id: 'xxe', cwe: [611, 776], nom: 'Entités XML externes (XXE)', mots: ['xxe', 'xml'],
    quoi: "L'analyseur XML accepte des entités externes définies dans le document reçu.",
    risque: "Un document piégé peut lire des fichiers du serveur ou contacter des adresses internes.",
    corriger: "Désactivez les entités externes ou utilisez une bibliothèque sûre, comme `defusedxml` en Python."
  },
  {
    id: 'auth', cwe: [287, 306, 307, 521, 347, 345, 384, 613], nom: "Authentification insuffisante", mots: ['authentification', 'jwt', 'connexion'],
    quoi: "La vérification de l'identité est absente, incomplète ou contournable.",
    risque: "Une personne peut accéder à un compte ou à une fonction protégée.",
    corriger: "Vérifiez la signature des jetons et protégez chaque route sensible."
  },
  {
    id: 'dep', cwe: [1104, 1035, 1395, 937], nom: 'Composant vulnérable ou obsolète', mots: ['dependance', 'composant', 'bibliotheque', 'obsolete', 'version'],
    quoi: "Le code utilise un composant ancien ou connu pour ses failles.",
    risque: "Une faille publique de ce composant devient une faille de votre application.",
    corriger: "Mettez le composant à jour, puis contrôlez vos dépendances avec `npm audit`."
  }
];


/* Définitions générales : [motif dans la question sans accents, réponse] */
export const GLOSSAIRE = [
  [/faux positif.*faux negatif|faux negatif.*faux positif/, "**Faux positif** : VibeCheck signale une ligne qui n'est pas dangereuse.\n**Faux négatif** : une vraie faille existe, mais VibeCheck ne la signale pas.\n\nLe premier fait perdre du temps. Le second est plus risqué, car il donne une fausse impression de sécurité."],
  [/gravite.*confiance|confiance.*gravite/, "La **gravité** mesure le dommage possible si la faille est réelle. La **confiance** mesure la fiabilité de la détection.\n\nUne alerte critique de confiance moyenne est donc à vérifier en priorité : le dommage serait grand, mais la détection est moins sûre."],
  [/faux positif/, "Un **faux positif** est une alerte sur un code qui n'est pas dangereux. Exemple : une requête SQL construite avec une variable dont la valeur est fixée dans le code. Le motif ressemble à une faille, mais personne ne peut l'exploiter."],
  [/faux negatif/, "Un **faux négatif** est une vraie faille que l'outil ne signale pas. Exemple : une requête SQL dangereuse assemblée dans un autre fichier. Zéro alerte ne prouve donc pas que le code est sûr."],
  [/\bowasp\b/, "L'**OWASP Top 10** classe les dix grandes familles de risques des applications web. Dans VibeCheck, l'identifiant d'une règle l'indique : `owasp.a03.sqli` appartient à la famille A03, les injections."],
  [/\bcwe\b(?! ?\d)/, "Une **CWE** est un numéro qui désigne un type de faiblesse logicielle, dans un catalogue tenu par le MITRE. Par exemple, `CWE-89` est l'injection SQL."],
  [/\bsast\b|analyse statique/, "L'**analyse statique** (SAST) lit le code source sans l'exécuter. Elle agit tôt et indique la ligne concernée, mais elle ne voit pas le comportement réel du programme. D'où les faux positifs et les faux négatifs."],
  [/analyse de teinte|\bteinte\b|\bpuits\b|\bsource\b/, "Une **source** est l'endroit où entre une donnée non fiable, comme `req.query`. Un **puits** est une fonction sensible, comme une requête SQL. L'**analyse de teinte** cherche si une donnée va de la source au puits sans être nettoyée."],
  [/confiance/, "La **confiance** mesure la fiabilité de la détection, pas le danger. `HAUTE` : le motif est très caractéristique. `MOYENNE` : l'alerte demande davantage de vérification."],
  [/gravite|severite/, "La **gravité** mesure l'impact possible si la faille est réelle : `CRITIQUE`, `ÉLEVÉ`, `MOYEN` ou `FAIBLE`. Elle ne dit pas si la détection est certaine : c'est le rôle de la confiance."],
  [/vulnerabilite|\bfaille\b/, "Une **vulnérabilité** est un défaut du programme qu'une personne malveillante peut exploiter pour lire des données, les modifier ou agir à la place d'un autre utilisateur."]
];
