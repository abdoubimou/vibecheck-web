/**
 * Moteur de l'assistant VibeCheck : assistant conversationnel à base de règles.
 * Module pur : ni réseau, ni clé, ni accès à la page. Testable avec Node.js.
 *
 * Une question passe par quatre étapes :
 *   1. normaliser()        minuscules, sans accents, petites fautes corrigées
 *   2. trouverAlertes()    alerte visée (ligne, CWE, nom de la faille, alerte en cours)
 *   3. trouverIntentions() type de question (pourquoi, correction, faux positif...)
 *   4. repondre()          texte construit avec la fiche de la faille et la ligne de code
 */
import { FICHES, AUTRES_FAILLES, GLOSSAIRE } from './assistant-connaissances.js';
import { computeSecurityScore, SEVERITY_WEIGHTS as POIDS } from './quality.js';

/**
 * Seul endroit qui connaît le format des alertes de engine.js et quality.js.
 * Si ce format change, seule cette fonction est à modifier.
 */
export function depuisVibeCheck(f) {
  return {
    regle: f.ruleId || '', cwe: f.cwe || '', gravite: f.severity || '', confiance: f.confidence || '',
    titre: f.title || '', conseil: f.fix || '', extrait: f.snippet || '', ligne: Number(f.line) || null,
    fichier: f.file || '', statut: f.status || 'open', raison: f.statusReason || '',
    empreinte: f.fingerprint || `${f.ruleId}:${f.line}`
  };
}

const RANG = { CRITIQUE: 0, 'ÉLEVÉ': 1, MOYEN: 2, FAIBLE: 3 };

/* ── 1. Compréhension du texte ─────────────────────────────────────────── */

const sansAccents = (t) => String(t).normalize('NFD').replace(/[\u0300-\u036f]/g, '');

const MOTS_CONNUS = ('pourquoi explique expliquer comprendre signifie corriger correction corrige reparer resoudre solution securiser ' +
  'gravite grave critique dangereux dangereuse danger risque impact consequence severite confiance score seuil points faux fausse ' +
  'positif positifs negatif negatifs alerte alertes ligne erreur erreurs faille failles vulnerabilite premiere deuxieme troisieme ' +
  'attaque attaquant pirate exploiter exemple resume resumer synthese priorite commencer urgent rigueur rapide standard approfondi ' +
  'injection commande cookie debug hachage signale signalee detecte detectee manque oublie bonjour merci').split(' ');

const ABREVIATIONS = { prq: 'pourquoi', pq: 'pourquoi', pk: 'pourquoi', pkoi: 'pourquoi', pourkoi: 'pourquoi', cmt: 'comment', slt: 'salut', bjr: 'bonjour', fp: 'faux positif', fn: 'faux negatif', l: 'l' };

function distance(a, b) {
  let prec = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const ligne = [i];
    for (let j = 1; j <= b.length; j++) {
      ligne[j] = Math.min(prec[j] + 1, ligne[j - 1] + 1, prec[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prec = ligne;
  }
  return prec[b.length];
}

function corrigerMot(mot) {
  if (Object.hasOwn(ABREVIATIONS, mot)) return ABREVIATIONS[mot];
  if (mot.length < 6 || /\d/.test(mot) || MOTS_CONNUS.includes(mot)) return mot;
  const tolerance = mot.length >= 8 ? 2 : 1;
  return MOTS_CONNUS.find((m) => m.length >= 6 && m[0] === mot[0] && Math.abs(m.length - mot.length) <= tolerance && distance(mot, m) <= tolerance) || mot;
}

export function normaliser(question) {
  return sansAccents(question).toLowerCase().replace(/[^a-z0-9.]+/g, ' ').replace(/\.(?!\w)/g, ' ')
    .trim().split(/\s+/).map(corrigerMot).join(' ')
    .replace(/\bfau\w* (positif|negatif)/g, 'faux $1');
}

/* L'ordre compte : la première intention trouvée est la principale. */
const INTENTIONS = [
  ['fauxNegatif', /faux negatif|(pas|non|jamais) (ete )?(detect|signal|trouv)|\brate|manque|oubli|autres? (faille|erreur|vulnerab|probleme)|echapp/],
  ['fauxPositif', /faux positif|fausse alerte|vraie? (alerte|faille|erreur|probleme|positif)|(se|vous|t es|es) tromp|vraiment (une?|dangereu|vulnerab)|\bfiable|reelle?ment|\bsur que\b/],
  ['score', /\bscore|\bseuil|\bma note|combien de points|\d+ (sur )?100\b/],
  ['priorite', /priorit|commencer|urgent|quel ordre|(en|corriger) premier(?! alerte)|d abord/],
  ['rigueur', /rigueur|\bmode (rapide|standard|approfondi)|approfondi/],
  ['correction', /corrig|correction|reparer|resoudre|solution|\bfix|securiser|remedi|comment (eviter|proteger|regler|faire)/],
  ['attaque', /attaqu|exploit|pirat|hacke|scenario/],
  ['confiance', /confiance/],
  ['resume', /resum|synthese|bilan|combien|(liste|toutes|affiche|montre|quelles sont).*(alerte|erreur|faille)/],
  ['gravite', /grav|critique|\beleve|danger|risque|impact|consequence|severite/],
  ['pourquoi', /pourquoi|expli|c est quoi|qu est ce|signifi|veut dire|compren|compris|detail|cause|parle moi/]
];

const trouverIntentions = (n) => INTENTIONS.filter(([, motif]) => motif.test(n)).map(([nom]) => nom);

/* Mots sans importance pour décider si une question est hors sujet */
const MOTS_VIDES = new Set(('le la les l un une des de du d a au aux en et ou ce cet cette ces c est sont etait ai as il elle ils on je tu vous nous me moi toi te se s ' +
  'que qu quoi quel quelle quels quelles qui dont pourquoi comment combien quand si ne n pas plus moins tres bien trop aussi alors donc mais car ' +
  'pour par sur dans avec sans ici la ca cela mon ma mes votre vos ton ta tes son sa ses notre y t j m faire fait faut dois doit peut peux veux voudrais ' +
  'explique expliquer comprendre compris comprends corriger corrige correction reparer resoudre solution signifie dire veut etre avoir vraiment reellement ' +
  'grave gravite critique dangereux dangereuse danger risque impact consequence resume resumer synthese priorite commencer premier urgent abord oui non ok ' +
  'exemple donne donner montre montrer plus detail details savoir question svp stp s il plait eviter regler proteger securiser celle celui ci').split(' '));
const DOMAINE = /alerte|ligne|faille|erreur|vulnerab|code|securite|cwe|owasp|vibecheck|sast|statique|regle|fichier|probleme|variable|fonction|moteur|score|seuil|rigueur|positif|negatif|confiance|projet|analyse|attaqu|pirat|hacke/;

/* ── 2. Alertes ────────────────────────────────────────────────────────── */

const echapper = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const contientMot = (n, mot) => new RegExp(`(^| )${echapper(mot)}( |$)`).test(n);

export function ficheDe(alerte) {
  const cwe = Number((String(alerte.cwe || '').match(/\d+/) || [])[0]);
  const fin = String(alerte.regle || '').toLowerCase().split('.').pop().replace(/[^a-z]/g, '');
  return FICHES.find((f) => f.regles.includes(fin)) || FICHES.find((f) => f.cwe.includes(cwe)) || null;
}

const TOUTES = [...FICHES, ...AUTRES_FAILLES];

function ficheNommee(n) {
  const cwe = n.match(/cwe ?(\d+)/);
  if (cwe) return TOUTES.find((f) => f.cwe.includes(Number(cwe[1]))) || null;
  let choix = null;
  let taille = 0;
  for (const f of TOUTES) for (const mot of f.mots) if (mot.length > taille && contientMot(n, mot)) { choix = f; taille = mot.length; }
  return choix;
}

const ligneCitee = (n) => { const m = n.match(/\b(?:lignes?|l|line) ?(\d+)\b|\.\w+ (\d+)\b/); return m ? Number(m[1] || m[2]) : null; };

const ORDINAUX = [/premiere? (alerte|erreur|faille)|\b1 ?(ere|er) (alerte|erreur|faille)/, /deuxieme|seconde (alerte|erreur|faille)/, /troisieme/, /quatrieme/, /cinquieme/, /sixieme/];

/* Renvoie { liste, explicite } ; explicite = la question désigne elle-même l'alerte */
function trouverAlertes(n, ctx) {
  const { alertes } = ctx;
  let liste = null;
  const ligne = ligneCitee(n);
  if (ligne !== null) liste = alertes.filter((a) => a.ligne === ligne);
  const fichier = alertes.find((a) => a.fichier && n.includes(normaliser(a.fichier.split(/[\\/]/).pop())));
  if (fichier) liste = (liste || alertes).filter((a) => a.fichier === fichier.fichier);
  const cwe = n.match(/cwe ?(\d+)/);
  const fiche = ficheNommee(n);
  if (cwe) liste = (liste || alertes).filter((a) => String(a.cwe).match(/\d+/)?.[0] === cwe[1]);
  else if (fiche) {
    const memes = (liste || alertes).filter((a) => ficheDe(a) === fiche);
    if (memes.length || !liste) liste = memes;
  }
  if (!liste) {
    const rang = ORDINAUX.findIndex((m) => m.test(n));
    if (rang >= 0 && alertes[rang]) liste = [alertes[rang]];
  }
  /* À question égale, une alerte ouverte passe avant une alerte déjà traitée */
  if (liste && liste.some((a) => a.statut === 'open')) liste = liste.filter((a) => a.statut === 'open');
  return liste ? { liste, explicite: true, ligne, fiche } : { liste: ctx.courante ? [ctx.courante] : [], explicite: false, ligne, fiche };
}

/* ── 3. Examen de la ligne : vrai ou faux positif ? ────────────────────── */

const SOURCE = /\breq(uest)?\.(query|params|body|headers|cookies|args|form|values|json|files|GET|POST)\b|\bprocess\.argv|\bsys\.argv|\binput\s*\(|location\.(search|hash|href)|URLSearchParams|\bprompt\s*\(/;
const NUMERIQUE = /^\s*(parseInt|parseFloat|Number|int|float)\s*\(/;
const MOTS_CODE = new Set(('const let var return function async await new if else for while true false null undefined None True False def class import from in of not and or ' +
  'this self require typeof console window document res req request response db cursor conn connection pool query execute send write end json').split(' '));

/* Retire le texte des chaînes, mais garde le contenu des interpolations ${...} et des f-strings */
function sansChaines(code) {
  const gardes = [];
  const garder = (_, x) => { gardes.push(x); return ' '; };
  return code
    .replace(/`(?:\\.|[^`\\])*`/g, (s) => { s.replace(/\$\{([^}]*)\}/g, garder); return '""'; })
    .replace(/\bf(["'])(?:\\.|(?!\1).)*\1/g, (s) => { s.replace(/\{([^}]*)\}/g, garder); return '""'; })
    .replace(/(["'])(?:\\.|(?!\1).)*\1/g, '""') + ' ' + gardes.join(' ');
}

function variables(code) {
  const noms = new Set();
  for (const m of sansChaines(code).matchAll(/(^|[^.\w$])([A-Za-z_$][\w$]*)(?![\w$])(?!\s*\()(?!\s*=(?!=))/g)) if (!MOTS_CODE.has(m[2])) noms.add(m[2]);
  return [...noms];
}

/* Garde ce qui est transmis : retire l'affectation, l'appel principal et les fonctions de rappel */
const valeurUtile = (code) => code
  .replace(/^.*?\.(innerHTML|outerHTML)\s*\+?=\s*/, '')
  .replace(/^\s*(const|let|var)?\s*[\w$]+\s*=(?!=)\s*/, '')
  .replace(/^\s*(return\s+|await\s+)*[\w$.]+\s*\(/, '')
  .replace(/,?\s*(async\s*)?(\([^()]*\)|[\w$]+)\s*=>.*$/, '')
  .replace(/,?\s*function\s*\w*\s*\([^()]*\).*$/, '');

/* D'où vient une variable ? Cherche ses affectations avant la ligne. */
function origine(nom, lignes, avant, profondeur = 0) {
  const e = echapper(nom);
  const simple = new RegExp(`(?:^|[\\s;(])(?:const|let|var)?\\s*${e}\\s*(?::[^=]+)?(\\+?=)(?![=>])\\s*(.+?);?\\s*$`);
  const extraite = new RegExp(`\\{[^}]*\\b${e}\\b[^}]*\\}\\s*=\\s*(.+)`);
  const parametre = new RegExp(`(?:\\bfunction\\b[^(]*|\\bdef\\s+\\w+\\s*)\\([^)]*\\b${e}\\b[^)]*\\)|\\([^()]*\\b${e}\\b[^()]*\\)\\s*=>|(?:^|[^.\\w$])${e}\\s*=>`);
  const nouvelle = new RegExp(`\\b(?:const|let|var)\\s+(?:${e}\\b|\\{[^}]*\\b${e}\\b)`);
  let vues = [];
  for (let i = 0; i < Math.min(avant, lignes.length); i++) {
    const texte = lignes[i];
    if (/^\s*(\/\/|#|\*)/.test(texte)) continue;
    const nu = sansChaines(texte);
    /* Une nouvelle déclaration ou un paramètre de même nom remplace ce qui précède */
    if (/^\s*def\s/.test(texte)) vues = vues.filter((v) => !v.locale);
    if (nouvelle.test(nu)) vues = [];
    else if (parametre.test(nu)) { vues = [{ type: 'inconnue', ligne: i + 1, locale: true }]; continue; }
    const m = simple.test(nu) ? texte.match(simple) : null;
    const d = m ? null : texte.match(extraite);
    const valeur = m ? m[2] : d && d[1];
    if (!valeur) continue;
    const avantAjout = vues.length;
    if (NUMERIQUE.test(valeur)) vues.push({ type: 'nombre', ligne: i + 1 });
    else if (SOURCE.test(valeur) || /\breq(uest)?\.(query|params|body)/.test(valeur)) vues.push({ type: 'utilisateur', ligne: i + 1 });
    else {
      const internes = variables(valeur).filter((v) => v !== nom);
      const appel = /[\w$\])]\s*\(/.test(sansChaines(valeur));
      if (!internes.length && !appel) vues.push({ type: 'constante', ligne: i + 1 });
      else if (profondeur < 3) {
        const o = internes.map((v) => origine(v, lignes, i, profondeur + 1));
        const u = o.find((x) => x.type === 'utilisateur');
        if (u) vues.push({ type: 'utilisateur', ligne: u.ligne });
        else vues.push({ type: !appel && o.length && o.every((x) => x.type === 'constante' || x.type === 'nombre') ? 'constante' : 'inconnue', ligne: i + 1 });
      } else vues.push({ type: 'inconnue', ligne: i + 1 });
    }
    if (/^\s/.test(texte)) vues.slice(avantAjout).forEach((v) => { v.locale = true; });
  }
  for (const type of ['utilisateur', 'inconnue']) { const v = vues.find((x) => x.type === type); if (v) return v; }
  return vues[vues.length - 1] || { type: 'inconnue', ligne: null };
}

/*
 * Avis sur une alerte : { avis: 'vrai' | 'faux' | 'verifier', raisons: [] }
 * C'est une aide à la décision : l'assistant ne prétend jamais être certain.
 */
export function examiner(fiche, ligneBrute, code, ligne) {
  /* Un commentaire en fin de ligne ne doit pas influencer l'avis */
  const extrait = String(ligneBrute || '').replace(/(^|\s)(\/\/|#)\s.*$/, '').trim();
  if (!extrait || !fiche) return { avis: 'verifier', raisons: [], sansCode: !extrait };
  const raisons = [];
  const danger = (fiche.danger || []).find(([m]) => m.test(extrait));
  const sur = (fiche.sur || []).find(([m]) => m.test(extrait));

  if (fiche.flux) {
    if (sur && !/\$\{|\+\s*\w|["'`]\s*%|\bf["']/.test(extrait)) return { avis: 'faux', raisons: [sur[1]] };
    if (danger) raisons.push(danger[1]);
    if (SOURCE.test(extrait)) {
      raisons.unshift("une donnée de l'utilisateur (`" + extrait.match(SOURCE)[0] + '`) est utilisée directement sur la ligne');
      if (sur) { raisons.push(sur[1]); return { avis: 'verifier', raisons }; }
      return { avis: 'vrai', raisons };
    }
    const lignes = code ? code.split(/\r?\n/) : [];
    const suivies = variables(valeurUtile(extrait));
    const origines = suivies.map((v) => ({ nom: v, ...origine(v, lignes, (ligne || lignes.length) - 1) }));
    const u = origines.find((o) => o.type === 'utilisateur');
    if (u) {
      raisons.unshift(`la variable \`${u.nom}\` reçoit une donnée de l'utilisateur à la ligne ${u.ligne}`);
      if (sur) { raisons.push(sur[1]); return { avis: 'verifier', raisons }; }
      return { avis: 'vrai', raisons };
    }
    if (sur) return { avis: 'verifier', raisons: [sur[1], ...raisons] };
    const appels = /[\w$]\s*\(/.test(sansChaines(valeurUtile(extrait)));
    if (!suivies.length && !appels) return { avis: 'faux', raisons: ['aucune variable n\'est visible sur la ligne : tout semble écrit dans le code'] };
    const sures = origines.filter((o) => o.type === 'constante' || o.type === 'nombre');
    if (origines.length && sures.length === origines.length && !appels) {
      return { avis: 'faux', raisons: sures.map((o) => o.type === 'nombre' ? `\`${o.nom}\` est convertie en nombre à la ligne ${o.ligne}` : `\`${o.nom}\` a une valeur fixée dans le code à la ligne ${o.ligne}`) };
    }
    const inconnues = origines.filter((o) => o.type === 'inconnue').map((o) => '`' + o.nom + '`');
    if (inconnues.length) raisons.push(`je ne peux pas établir avec certitude d'où vient ${inconnues.slice(0, 3).join(', ')}`);
    return { avis: 'verifier', raisons };
  }

  if (fiche.id === 'debug' && !sur && code) {
    const nom = (extrait.match(/\b(debug)\s*=/i) || [])[1];
    const sansCommentaires = code.split('\n').map((l) => l.replace(/(^|\s)(\/\/|#)\s.*$/, '')).join('\n');
    if (nom && (sansCommentaires.match(new RegExp(`\\b${nom}\\b`, 'g')) || []).length === 1) {
      raisons.push(`\`${nom}\` ne semble utilisée nulle part ailleurs dans ce fichier : seule, elle n'active rien`);
    }
  }
  if (danger && !sur) return { avis: 'vrai', raisons: [danger[1]] };
  if (sur && !danger) return { avis: 'faux', raisons: [sur[1]] };
  if (sur && danger) return { avis: 'verifier', raisons: [danger[1], sur[1]] };
  return { avis: 'verifier', raisons };
}

/* ── 4. Rédaction des réponses ─────────────────────────────────────────── */

const majuscule = (t) => t.charAt(0).toUpperCase() + t.slice(1);
const pluriel = (n, mot) => `${n} ${mot}${n > 1 ? 's' : ''}`;
const lieu = (a) => (a.ligne ? `ligne ${a.ligne}` : a.fichier || 'fichier');
const nomDe = (a) => ficheDe(a)?.nom || a.titre || a.cwe || a.regle || 'Alerte';
export const etiquette = (a) => `${nomDe(a)}, ${lieu(a)}`;
const bloc = (code) => '```\n' + code + '\n```';
const ouvertes = (ctx) => ctx.alertes.filter((a) => a.statut === 'open');
const parGravite = (l) => [...l].sort((a, b) => (RANG[a.gravite] ?? 9) - (RANG[b.gravite] ?? 9) || (a.confiance === 'HAUTE' ? 0 : 1) - (b.confiance === 'HAUTE' ? 0 : 1));

const codeDe = (a, ctx) => (ctx.code && (!ctx.fichier || !a.fichier || ctx.fichier === a.fichier) ? ctx.code : '');

function extraitDe(a, ctx) {
  if (a.extrait) return a.extrait.trim();
  const code = codeDe(a, ctx);
  const texte = code && a.ligne ? (code.split(/\r?\n/)[a.ligne - 1] || '').trim() : '';
  const motif = ficheDe(a)?.motif;
  /* On vérifie que la ligne lue correspond bien à la faille avant de s'en servir */
  return texte && motif && motif.test(texte) ? texte : '';
}

/* L'exemple suit le langage du fichier et la forme de la ligne signalée */
const exemple = (f, a) => (/\.py$/i.test(a.fichier) && f.python) || (f.variante && f.variante.si.test(a.extrait) && f.variante) || f;

const REPONSES = {
  pourquoi(a, f, ctx) {
    const extrait = extraitDe(a, ctx);
    const r = [`**${etiquette(a)}**`];
    if (extrait) r.push(bloc(extrait));
    if (f) r.push(f.quoi, `**Conséquence :** ${f.risque}`);
    else r.push(a.titre || 'Cette règle signale un motif de code risqué.', SANS_FICHE);
    if (a.confiance) r.push(a.confiance === 'HAUTE' ? 'La confiance est haute : le motif trouvé est très caractéristique. Cela ne remplace pas une vérification.' : "La confiance est moyenne : vérifiez d'abord que l'alerte est réelle.");
    return r.join('\n\n');
  },

  gravite(a, f) {
    const r = [a.gravite ? `**Gravité : ${a.gravite}** (${etiquette(a)})` : `**${etiquette(a)}**`];
    if (f) r.push(f.risque);
    if (POIDS[a.gravite]) r.push(`Tant que cette alerte est ouverte, elle retire ${POIDS[a.gravite]} points au score.` + (a.gravite === 'CRITIQUE' ? " Une alerte critique ouverte bloque aussi le seuil qualité." : ''));
    r.push('La gravité décrit le dommage possible **si** la faille est réelle.');
    return r.join('\n\n');
  },

  correction(a, f, ctx) {
    if (a.statut === 'false_positive') return `**${etiquette(a)}**\n\nIl n'y a rien à corriger.`;
    const r = [`**Corriger : ${etiquette(a)}**`];
    if (f) {
      const ex = exemple(f, a);
      r.push(f.corriger, 'Exemple avant :\n' + bloc(ex.avant), 'Exemple après :\n' + bloc(ex.apres));
    }
    if (a.conseil && !f) r.push(`**Conseil de la règle :** ${a.conseil}`);
    if (!f && !a.conseil) r.push("Je n'ai pas de conseil précis pour cette règle.");
    if (a.statut === 'open' && ctx.correctifs.includes(`${a.regle}:${a.ligne}`)) r.push('VibeCheck propose aussi un correctif pour cette ligne : comparez-le à votre code dans « Plan de remédiation », sous les alertes, avant de l\'appliquer.');
    r.push("Adaptez l'exemple à votre code, puis relancez l'analyse pour vérifier.");
    return r.join('\n\n');
  },

  attaque(a, f) {
    return f ? `**Scénario : ${etiquette(a)}**\n\n${f.attaque}\n\n**Pour l'éviter :** ${f.corriger}` : SANS_FICHE;
  },

  confiance(a) {
    const texte = a.confiance === 'HAUTE' ? "le motif est très caractéristique de cette faille" : a.confiance ? "l'alerte demande davantage de vérification, par exemple parce qu'elle vient de la seconde passe" : "l'alerte ne précise pas sa confiance";
    return `**Confiance${a.confiance ? ' ' + a.confiance : ''}** (${etiquette(a)}) : ${texte}.\n\nLa confiance porte sur la détection, la gravité porte sur le dommage. Une alerte peut donc être critique et rester à vérifier.`;
  },

  fauxPositif(a, f, ctx) {
    const extrait = extraitDe(a, ctx);
    const { avis, raisons, sansCode } = examiner(f, extrait, codeDe(a, ctx), a.ligne);
    return redigerAvis(avis, raisons, f, extrait, sansCode, etiquette(a));
  },

  fauxNegatif(a, f) {
    return f ? `${f.rate ? `**${f.nom}**\n\nLa règle peut manquer ${f.rate}.` : `**${f.nom}**\n\n${SANS_REGLE}`}\n\n${limites()}` : limites();
  }
};

const SANS_FICHE = "Cette règle n'a pas encore de fiche dans ma base de connaissances.";

function redigerAvis(avis, raisons, f, extrait, sansCode, titre) {
  const VERDICT = { vrai: 'Probablement une vraie faille, pas un faux positif.', faux: 'Probablement un faux positif.', verifier: 'À vérifier : je ne peux pas trancher seul.' };
  const r = [`**${VERDICT[avis]}**` + (titre ? `\n${titre}` : '')];
  if (extrait) r.push(bloc(extrait));
  if (raisons.length) r.push(raisons.map((x) => '- ' + majuscule(x) + '.').join('\n'));
  if (f && avis === 'verifier') r.push(`C'est une **vraie faille** si ${f.vrai}.\n\nC'est un **faux positif** si ${f.faux}.`);
  if (sansCode) r.push("Je n'ai pas le texte de cette ligne. Collez-la ici et je l'examinerai.");
  if (avis === 'vrai' && f) r.push(`Ce serait un faux positif seulement si ${f.faux}.`);
  if (avis === 'faux') r.push(`Si vous confirmez, classez l'alerte en faux positif avec une justification (10 caractères au minimum), par exemple :\n« ${majuscule(raisons[0].replace(/`/g, ''))}. »`);
  return r.join('\n\n');
}

const SANS_REGLE = "VibeCheck n'a pas de règle pour cette faille : il ne la signalera pas. Vérifiez-la vous-même.";

const limites = () => "Le moteur est hybride : il analyse le JavaScript/TypeScript par arbre syntaxique (AST) et applique aussi des motifs ligne par ligne ; les autres langages (Python, etc.) restent analysés par motifs, avec une seconde passe de flux en mode **approfondi**. Il peut donc manquer une faille répartie sur plusieurs fichiers ou une erreur de logique.\n\nZéro alerte ne prouve pas que le code est sûr.";

function reponseScore(ctx) {
  const l = ctx.alertes;
  if (!l.length) return "Le score part de 100 et retire les pénalités : alerte ouverte = poids plein (CRITIQUE 25, ÉLEVÉ 15, MOYEN 10, FAIBLE 5) ; alerte corrigée = 25 % de ce poids (risque résiduel) ; faux positif justifié = 0. Si aucune alerte n'est ouverte, le score ne descend pas sous 25. Lancez une analyse pour que j'explique le vôtre.";
  const o = ouvertes(ctx);
  const corrigees = l.filter((a) => a.statut === 'fixed');
  const score = calculerScore(l);
  const arrondi = (x) => Math.round(x * 100) / 100;
  const lignes = Object.keys(POIDS).flatMap((g) => {
    const n = o.filter((a) => a.gravite === g).length;
    const c = corrigees.filter((a) => a.gravite === g).length;
    return [
      n && `- ${n} × ${g} ouverte${n > 1 ? 's' : ''} : -${arrondi(n * POIDS[g])} points`,
      c && `- ${c} × ${g} corrigée${c > 1 ? 's' : ''} : -${arrondi(c * POIDS[g] * 0.25)} points (25 % du poids)`
    ].filter(Boolean);
  });
  const critiques = o.filter((a) => a.gravite === 'CRITIQUE').length;
  const r = [`**Score de sécurité : ${score} / 100**`, `Score = 100 − pénalités :\n${lignes.join('\n') || '- aucune alerte ouverte : 0 point de pénalité'}`];
  r.push(critiques ? `**Seuil qualité non atteint :** ${pluriel(critiques, 'alerte')} critique${critiques > 1 ? 's' : ''} encore ouverte${critiques > 1 ? 's' : ''}.` : '**Seuil qualité atteint :** aucune alerte critique ouverte.');
  r.push("Une alerte corrigée compte encore pour 25 % de son poids (risque résiduel) ; un faux positif justifié ne compte plus (0). Si aucune alerte n'est ouverte, le score ne descend pas sous 25.");
  return r.join('\n\n');
}

/* Le calcul reste celui de quality.js : l'assistant ne fait que l'expliquer */
const calculerScore = (alertes) => computeSecurityScore(alertes.map((a) => ({ severity: a.gravite, status: a.statut })));

function reponseResume(ctx) {
  const o = parGravite(ouvertes(ctx));
  if (!o.length) return ctx.alertes.length ? 'Il ne reste aucune alerte ouverte.' : AUCUNE;
  return `**${pluriel(o.length, 'alerte')} ouverte${o.length > 1 ? 's' : ''}**\n\n${o.slice(0, 12).map((a) => `- **${a.gravite || '?'}** : ${etiquette(a)}`).join('\n')}${o.length > 12 ? `\n- et ${o.length - 12} autres` : ''}`;
}

function reponsePriorite(ctx) {
  const o = parGravite(ouvertes(ctx)).slice(0, 3);
  if (!o.length) return ctx.alertes.length ? 'Il ne reste aucune alerte ouverte.' : AUCUNE;
  return `Commencez par les alertes les plus graves :\n\n${o.map((a, i) => `${i + 1}. **${etiquette(a)}** (${a.gravite || 'gravité inconnue'})`).join('\n')}` + (o[0].gravite === 'CRITIQUE' ? '\n\nLa première bloque le seuil qualité tant qu\'elle est ouverte.' : '');
}

const RIGUEUR = "VibeCheck propose trois niveaux de rigueur :\n\n- **Rapide** : seulement les règles de confiance haute.\n- **Standard** : les 20 règles (AST pour JavaScript/TypeScript, motifs pour les autres langages).\n- **Approfondi** : les 20 règles, puis une seconde passe sur les motifs multi-lignes et le suivi des données.\n\nPlus la rigueur est forte, moins on manque de failles, mais plus il y a d'alertes à vérifier.";
const AUCUNE = "Je ne vois aucune alerte pour le moment. Lancez d'abord une analyse.";
const HORS_SUJET = "Je réponds seulement aux questions sur l'analyse statique et les alertes de VibeCheck. Voici ce que vous pouvez me demander :";
const AIDE = "Je suis l'assistant de VibeCheck. Je peux expliquer une alerte, dire si elle ressemble à un faux positif, proposer une correction ou détailler le score.\n\nCitez une ligne (« ligne 23 »), une faille (« XSS ») ou un numéro (« CWE-89 »). Je fonctionne avec des règles, pas avec une IA : mes réponses sont calculées dans votre navigateur, sans rien envoyer.";

/* ── Suggestions affichées sous la réponse ─────────────────────────────── */

const propositionsAlerte = (sauf) => [
  ['pourquoi', 'Pourquoi cette alerte ?'], ['fauxPositif', 'Est-ce un faux positif ?'],
  ['correction', 'Comment la corriger ?'], ['attaque', "Montre-moi une attaque possible"], ['gravite', 'Est-ce grave ?']
].filter(([i]) => !sauf.includes(i)).slice(0, 3).map(([, q]) => ({ texte: q, question: q }));

const propositionsGenerales = (ctx) => (ctx.alertes.length
  ? ['Résume les alertes', 'Par quoi commencer ?', 'Pourquoi ce score ?', 'As-tu manqué des failles ?']
  : ["C'est quoi un faux positif ?", "C'est quoi l'injection SQL ?", 'Quels sont les niveaux de rigueur ?']).map((q) => ({ texte: q, question: q }));

const QUESTION = { pourquoi: 'Pourquoi', gravite: 'Est-ce grave', correction: 'Comment corriger', attaque: 'Quelle attaque', confiance: 'Quelle confiance', fauxPositif: 'Est-ce un faux positif', fauxNegatif: 'Quel faux négatif' };

const choixAlertes = (liste, intention) => parGravite(liste).slice(0, 6).map((a) => ({
  texte: etiquette(a), question: `${QUESTION[intention] || 'Pourquoi'} : ${etiquette(a)} ?`, alerte: a, intention: QUESTION[intention] ? intention : 'pourquoi'
}));

/* ── Point d'entrée ────────────────────────────────────────────────────── */

const sortie = (texte, suggestions = [], alerte = null, intention = null) => ({ texte, suggestions, alerte, intention });

const nonReconnue = (reponse) => ({ ...reponse, nonReconnue: true });

const ressembleACode = (q) => /```/.test(q) || (/[;{}=]|\)\s*$|=>/.test(q) && /[\w$\])]\s*[(=]|["'`]/.test(q) && !/\?\s*$/.test(q) && !/^\s*(pourquoi|comment|est-ce|c'est|quel)/i.test(q));

function repondreAlerte(intentions, a, ctx) {
  const f = ficheDe(a);
  const texte = intentions.map((i) => REPONSES[i](a, f, ctx)).join('\n\n');
  const statut = a.statut === 'fixed' ? '\n\nCette alerte est déjà marquée comme corrigée.' : a.statut === 'false_positive' ? '\n\nCette alerte est déjà classée en faux positif.' : '';
  return sortie(texte + statut, propositionsAlerte(intentions), a, intentions[0]);
}

function repondreCode(question, ctx) {
  const extrait = question.replace(/```\w*/g, '').trim();
  /* Le moteur de VibeCheck analyse l'extrait ; à défaut, on compare aux motifs de la base */
  const trouvee = ctx.analyser ? ctx.analyser(extrait).map(depuisVibeCheck)[0] : null;
  const f = trouvee ? ficheDe(trouvee) : FICHES.find((x) => x.flux && x.motif && x.motif.test(extrait) && examiner(x, extrait, extrait, 1).avis === 'vrai');
  if (!f) return sortie("Je ne trouve aucun motif risqué dans cet extrait. Cela ne prouve pas qu'il est sûr, surtout si une variable vient d'une autre partie du programme.", propositionsGenerales(ctx));
  const lignes = extrait.split('\n');
  const position = trouvee?.ligne || 1;
  /* Un extrait d'une ligne est replacé dans le fichier ouvert pour retrouver ses variables */
  const contexte = lignes.length > 1 ? extrait : `${ctx.code}\n${extrait}`;
  const rang = lignes.length > 1 ? position : contexte.split('\n').length;
  const { avis, raisons } = examiner(f, lignes[position - 1], contexte, rang);
  const entete = trouvee ? `VibeCheck signalerait cet extrait : **${f.nom}**.` : `VibeCheck ne signalerait pas cet extrait en mode approfondi, mais il ressemble à **${f.nom}**. Ce serait un faux négatif.`;
  return sortie(`${entete}\n\n` + redigerAvis(avis, raisons, f, '', false, ''), [{ texte: 'En savoir plus sur cette faille', question: `C'est quoi ${f.mots[0]} ?` }]);
}

/*
 * ctx = {
 *   alertes    alertes converties par depuisVibeCheck()
 *   code       code du fichier ouvert, fichier = son nom
 *   courante   dernière alerte évoquée
 *   correctifs alertes corrigeables automatiquement, sous la forme « règle:ligne »
 *   analyser   fonction (code) => alertes de engine.js
 * }
 * choix (facultatif) = { alerte, intention } quand l'utilisateur clique sur une proposition
 */
export function repondre(question, contexte = {}, choix = null) {
  const ctx = { alertes: [], code: '', fichier: '', courante: null, correctifs: [], analyser: null, ...contexte };
  if (choix && choix.alerte) return repondreAlerte([choix.intention || 'pourquoi'], choix.alerte, ctx);
  const brute = String(question || '').trim().slice(0, 2000);
  if (!brute) return sortie(AIDE, propositionsGenerales(ctx));
  if (ressembleACode(brute)) return repondreCode(brute, ctx);

  const n = normaliser(brute);
  const intentions = trouverIntentions(n);
  const cible = trouverAlertes(n, ctx);
  const principale = intentions[0];

  if (!principale && !cible.explicite) {
    if (/^(bonjour|salut|salam|hello|bonsoir|coucou|hi)\b/.test(n)) return sortie('Bonjour. ' + AIDE, propositionsGenerales(ctx));
    if (/merci|parfait|super|d accord|^ok\b/.test(n)) return sortie('Avec plaisir. Une autre alerte à examiner ?', propositionsGenerales(ctx));
    if (/aide|que (peux|sais)|(es tu|tu es)|fonctionne|chatgpt|gemini|\bia\b|\bllm\b/.test(n)) return sortie(AIDE, propositionsGenerales(ctx));
  }

  /* Définitions : « c'est quoi un faux positif ? », « c'est quoi le XSS ? » */
  const definition = /c est quoi|qu est ce qu|defini|que signifi|que veut dire|difference|ca veut dire quoi/.test(n);
  const terme = GLOSSAIRE.find(([m]) => m.test(n));
  if (definition && terme && !cible.explicite) return sortie(terme[1], propositionsGenerales(ctx));
  if (definition && cible.fiche && !cible.liste.length) return sortie(definir(cible.fiche), propositionsGenerales(ctx));

  /* Une ligne citée qui n'a pas d'alerte */
  if (cible.ligne !== null && !cible.liste.length) return ligneSansAlerte(cible.ligne, principale, ctx);

  if (principale === 'fauxNegatif' && !(cible.explicite && cible.liste.length)) {
    return sortie(REPONSES.fauxNegatif(null, cible.fiche), propositionsGenerales(ctx));
  }
  if (principale === 'score') return sortie(reponseScore(ctx), propositionsGenerales(ctx).filter((p) => !/score/.test(p.question)));
  if (principale === 'rigueur') return sortie(RIGUEUR, propositionsGenerales(ctx));

  /* Hors sujet : des mots inconnus et rien qui touche à l'analyse statique */
  if (!cible.explicite && !DOMAINE.test(n)) {
    const inconnus = n.split(' ').filter((m) => m.length > 2 && !MOTS_VIDES.has(m));
    if (!principale || inconnus.length) return terme ? sortie(terme[1], propositionsGenerales(ctx)) : nonReconnue(sortie(HORS_SUJET, propositionsGenerales(ctx)));
  }
  if (principale === 'priorite') return sortie(reponsePriorite(ctx), choixAlertes(ouvertes(ctx), 'correction').slice(0, 3));
  if (principale === 'resume') return sortie(reponseResume(ctx), choixAlertes(ouvertes(ctx), 'pourquoi').slice(0, 4));

  /* Questions sur une alerte ; deux demandes au plus dans une même phrase */
  let demandees = intentions.filter((i) => REPONSES[i]);
  if (demandees.length > 1 && !/ (et|puis) /.test(n)) demandees = demandees.slice(0, 1);
  demandees = demandees.length ? demandees.slice(0, 2).sort((a, b) => (a === 'correction') - (b === 'correction')) : ['pourquoi'];

  if (cible.liste.length === 1) {
    const reponse = repondreAlerte(demandees, cible.liste[0], ctx);
    /* Aucune intention comprise ni alerte citée : l'explication donnée est un choix par défaut */
    return principale || cible.explicite ? reponse : nonReconnue(reponse);
  }
  if (cible.liste.length > 1) return sortie(`Plusieurs alertes correspondent (${cible.liste.length}). Laquelle voulez-vous examiner ?`, choixAlertes(cible.liste, demandees[0]));
  if (cible.fiche) return sortie(`Votre analyse ne contient pas d'alerte de ce type. Voici l'explication générale.\n\n${definir(cible.fiche)}`, propositionsGenerales(ctx));
  if (cible.explicite) return sortie("Je ne trouve pas d'alerte qui corresponde. Voici celles que je vois :", choixAlertes(ouvertes(ctx), demandees[0]));
  if (terme && !ctx.alertes.length) return sortie(terme[1], propositionsGenerales(ctx));
  if (!ctx.alertes.length) return sortie(AUCUNE, propositionsGenerales(ctx));
  if (ctx.alertes.length === 1) return repondreAlerte(demandees, ctx.alertes[0], ctx);
  return sortie('De quelle alerte parlez-vous ? Choisissez-la ici ou citez sa ligne.', choixAlertes(ouvertes(ctx).length ? ouvertes(ctx) : ctx.alertes, demandees[0]));
}

/** Au plus `nombre` lignes de code autour d'une ligne (numérotée à partir de 1). */
export function lignesAutour(code, ligne, nombre = 20) {
  const lignes = String(code).split(/\r?\n/);
  const debut = Math.max(0, Math.min(ligne - 1 - nombre / 2, lignes.length - nombre));
  return { debut: debut + 1, extrait: lignes.slice(debut, debut + nombre).join('\n') };
}

/**
 * Demande à préparer pour l'IA, ou null si la réponse des règles suffit :
 * question reconnue, ou aucune alerte choisie.
 */
export function demandePourIA(question, reponse, ctx) {
  const alerte = ctx.courante;
  if (!reponse.nonReconnue || !alerte?.ligne || !ctx.code) return null;
  return {
    question,
    alerte: { regle: alerte.regle, titre: alerte.titre, ligne: alerte.ligne },
    ...lignesAutour(ctx.code, alerte.ligne),
    filename: ctx.fichier
  };
}

const definir = (f) => `**${f.nom}**\n\n${f.quoi}\n\n**Conséquence :** ${f.risque}\n\n**Pour l'éviter :** ${f.corriger}` + (f.rate ? '' : `\n\n${SANS_REGLE}`);

function ligneSansAlerte(ligne, intention, ctx) {
  const connues = [...new Set(ctx.alertes.map((a) => a.ligne).filter(Boolean))].sort((a, b) => a - b);
  const r = [`Il n'y a pas d'alerte à la ligne ${ligne}.`];
  const texte = ctx.code ? (ctx.code.split(/\r?\n/)[ligne - 1] || '').trim() : '';
  if (texte) {
    r.push(bloc(texte));
    if (/^(\/\/|#|\*|\/\*)/.test(texte)) r.push('Cette ligne est un commentaire : le moteur l\'ignore.');
    else {
      const f = FICHES.find((x) => x.flux && x.motif.test(texte) && examiner(x, texte, ctx.code, ligne).avis === 'vrai');
      if (f) r.push(`Elle ressemble pourtant au motif **${f.nom}**. C'est peut-être un **faux négatif** : relancez l'analyse en mode approfondi et vérifiez ce point : ${examiner(f, texte, ctx.code, ligne).raisons[0]}.`);
      else r.push("Aucun motif de ma base n'y apparaît non plus. Cela ne garantit pas que la ligne est sûre.");
    }
  } else if (intention === 'fauxNegatif') r.push(limites());
  if (connues.length) r.push(`Lignes signalées : ${connues.join(', ')}.`);
  return sortie(r.join('\n\n'), choixAlertes(ouvertes(ctx), 'pourquoi').slice(0, 3));
}

export const accueil = (contexte) => {
  const ctx = { alertes: [], ...contexte };
  const n = ouvertes(ctx).length;
  return sortie(n ? `Je vois **${pluriel(n, 'alerte')} ouverte${n > 1 ? 's' : ''}**. Demandez-moi pourquoi une ligne est signalée, si c'est un faux positif ou comment la corriger.` : AIDE, propositionsGenerales(ctx));
};
