/**
 * Bulle de discussion de l'assistant VibeCheck (interface seulement).
 * Les réponses viennent de assistant-moteur.js ; app.js fournit les alertes.
 *
 * Tout le texte est inséré avec textContent : le code analysé, qui peut contenir
 * du HTML dangereux, n'est jamais interprété par la page.
 */
import { repondre, demandePourIA, accueil, depuisVibeCheck, etiquette } from './assistant-moteur.js';

const el = (balise, classe, texte) => {
  const e = document.createElement(balise);
  if (classe) e.className = classe;
  if (texte !== undefined) e.textContent = texte;
  return e;
};

/* Mise en forme limitée : **gras**, `code`, listes et blocs de code */
function ajouterTexte(parent, texte) {
  for (const partie of texte.split(/(``.+?``|`[^`]+`|\*\*.+?\*\*)/)) {
    if (/^\*\*.+\*\*$/.test(partie)) ajouterTexte(parent.appendChild(el('strong')), partie.slice(2, -2));
    else if (/^`.+`$/.test(partie)) parent.appendChild(el('code', '', partie.replace(/^`+|`+$/g, '')));
    else if (partie) parent.appendChild(document.createTextNode(partie));
  }
}

function mettreEnForme(texte) {
  const fragment = document.createDocumentFragment();
  for (const partie of texte.split(/(```\n[\s\S]*?\n```)/)) {
    if (partie.startsWith('```\n')) { fragment.appendChild(el('pre', '', partie.slice(4, -4))); continue; }
    for (const paragraphe of partie.split(/\n{2,}/)) {
      let liste = null;
      let p = null;
      for (const ligne of paragraphe.split('\n')) {
        const puce = ligne.match(/^(?:-|(\d+)\.) (.+)/);
        if (puce) {
          if (!liste) liste = fragment.appendChild(el(puce[1] ? 'ol' : 'ul'));
          ajouterTexte(liste.appendChild(el('li')), puce[2]);
          p = null;
        } else if (ligne.trim()) {
          if (p) p.appendChild(el('br'));
          else p = fragment.appendChild(el('p'));
          ajouterTexte(p, ligne);
          liste = null;
        }
      }
    }
  }
  return fragment;
}

/**
 * options = {
 *   parent         élément qui reçoit la bulle
 *   lireContexte   () => { findings, code, fichier, correctifs, analyser, demanderIA }
 *                  demanderIA : (demande) => Promise<texte>, ou null si l'option IA est inactive
 *   allerALaLigne  (ligne) => ouvre l'éditeur
 * }
 */
export function creerAssistant({ parent, lireContexte, allerALaLigne }) {
  let courante = null;
  let discussion = 0; // change à chaque effacement : une réponse IA en retard est ignorée

  const bulle = el('button', 'assistant-bulle');
  bulle.type = 'button';
  bulle.setAttribute('aria-label', "Ouvrir l'assistant d'analyse");
  bulle.setAttribute('aria-expanded', 'false');
  bulle.setAttribute('aria-controls', 'assistantPanneau');
  bulle.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11.5a7.5 7.5 0 0 1-11 6.6L4 19.5l1.4-4.6A7.5 7.5 0 1 1 20 11.5Z"/><path d="M9 10.2h7M9 13.2h4.5"/></svg>';

  const badge = el('span', 'assistant-badge', '1');
  badge.setAttribute('aria-label', '1 message non lu');
  bulle.appendChild(badge);

  const nudge = el('div', 'assistant-nudge hidden');
  nudge.setAttribute('role', 'status');
  nudge.setAttribute('aria-live', 'polite');
  const nudgeText = el('span', '', "Besoin d'aide pour comprendre une alerte ?");
  const nudgeClose = el('button', 'assistant-nudge-close', '×');
  nudgeClose.type = 'button';
  nudgeClose.setAttribute('aria-label', "Fermer le message d'aide");
  nudge.append(nudgeText, nudgeClose);

  let nudgeShown = false;
  let nudgeShowTimer = null;
  let nudgeHideTimer = null;

  function cacherNudge() {
    if (nudgeShowTimer) { clearTimeout(nudgeShowTimer); nudgeShowTimer = null; }
    if (nudgeHideTimer) { clearTimeout(nudgeHideTimer); nudgeHideTimer = null; }
    nudge.classList.add('hidden');
  }

  function afficherBadge(compte, label) {
    const n = Math.max(0, Number(compte) || 0);
    if (n <= 0) {
      badge.classList.add('hidden');
      badge.textContent = '';
      badge.removeAttribute('aria-label');
      return;
    }
    badge.textContent = String(n);
    badge.setAttribute('aria-label', label || `${n} alerte${n > 1 ? 's' : ''} critique${n > 1 ? 's' : ''} ouverte${n > 1 ? 's' : ''}`);
    badge.classList.remove('hidden');
  }

  nudgeClose.addEventListener('click', (e) => { e.stopPropagation(); cacherNudge(); });
  nudgeShowTimer = setTimeout(() => {
    if (nudgeShown || !panneau.classList.contains('hidden')) return;
    nudgeShown = true;
    nudge.classList.remove('hidden');
    nudgeHideTimer = setTimeout(cacherNudge, 6000);
  }, 3000);

  bulle.addEventListener('animationend', () => bulle.classList.remove('is-bouncing'));

  const panneau = el('section', 'assistant-panneau hidden');
  panneau.id = 'assistantPanneau';
  panneau.setAttribute('role', 'dialog');
  panneau.setAttribute('aria-label', "Assistant d'analyse");

  const entete = el('header', 'assistant-entete');
  const titres = el('div', 'assistant-titres');
  titres.append(el('strong', '', "Assistant d'analyse"), el('span', '', "Réponses à base de règles ; IA si l'option est active"));
  const effacer = el('button', 'assistant-action', 'Effacer');
  effacer.type = 'button';
  const fermer = el('button', 'assistant-action', 'Fermer');
  fermer.type = 'button';
  entete.append(titres, effacer, fermer);

  const fil = el('div', 'assistant-fil');
  fil.setAttribute('role', 'log');
  fil.setAttribute('aria-live', 'polite');
  fil.tabIndex = 0;

  const formulaire = el('form', 'assistant-saisie');
  const champ = el('textarea');
  champ.id = 'assistantQuestion';
  champ.rows = 1;
  champ.maxLength = 2000;
  champ.placeholder = 'Votre question sur une alerte';
  champ.setAttribute('aria-label', 'Votre question sur une alerte');
  const envoyer = el('button', 'assistant-envoyer', 'Envoyer');
  envoyer.type = 'submit';
  formulaire.append(champ, envoyer);

  panneau.append(entete, fil, formulaire);
  parent.append(nudge, panneau, bulle);

  function contexte() {
    const c = lireContexte();
    const alertes = (c.findings || []).map(depuisVibeCheck);
    /* L'alerte évoquée peut avoir disparu ou changé de statut depuis la dernière question */
    courante = courante && (alertes.find((a) => a.empreinte === courante.empreinte && a.ligne === courante.ligne) || null);
    return { alertes, code: c.code || '', fichier: c.fichier || '', correctifs: c.correctifs || [], analyser: c.analyser, demanderIA: c.demanderIA, courante };
  }

  function afficherReponse(reponse) {
    fil.querySelectorAll('.assistant-choix').forEach((c) => c.remove());
    const message = el('div', 'assistant-message est-assistant');
    message.appendChild(mettreEnForme(reponse.texte));
    if (reponse.alerte) {
      courante = reponse.alerte;
      if (reponse.alerte.ligne && allerALaLigne) {
        const lien = el('button', 'assistant-lien', `Voir la ligne ${reponse.alerte.ligne} dans l'éditeur`);
        lien.type = 'button';
        const { ligne } = reponse.alerte;
        lien.addEventListener('click', () => allerALaLigne(ligne));
        message.appendChild(lien);
      }
    }
    fil.appendChild(message);
    if (reponse.suggestions.length) {
      const choix = el('div', 'assistant-choix');
      reponse.suggestions.forEach((s) => {
        const b = el('button', '', s.texte);
        b.type = 'button';
        b.addEventListener('click', () => { demander(s.question, s.alerte ? s : null); champ.focus({ preventScroll: true }); });
        choix.appendChild(b);
      });
      fil.appendChild(choix);
    }
    return message;
  }

  async function demander(question, choix = null) {
    const texte = String(question || '').trim();
    if (!texte) return;
    const posee = el('div', 'assistant-message est-utilisateur', texte);
    fil.appendChild(posee);
    let reponse;
    let ctx = null;
    try {
      ctx = contexte();
      reponse = repondre(texte, ctx, choix);
    } catch (err) {
      console.error('[Assistant]', err);
      reponse = { texte: "Je n'ai pas réussi à traiter cette question. Essayez de citer une ligne, par exemple « ligne 23 ».", suggestions: [] };
    }
    /* Les règles d'abord ; l'IA seulement si la question n'est pas reconnue et l'option active */
    const demande = ctx?.demanderIA ? demandePourIA(texte, reponse, ctx) : null;
    if (demande) {
      const enCours = discussion;
      const attente = fil.appendChild(el('div', 'assistant-message est-assistant', "Question transmise à l'IA…"));
      fil.scrollTop = posee.offsetTop - 8;
      try {
        const texteIA = await ctx.demanderIA(demande);
        reponse = { ...reponse, texte: `**Réponse IA, à vérifier**\n\n${texteIA}`, alerte: null };
      } catch (err) {
        console.warn('[Assistant IA]', err.message);
      }
      attente.remove();
      if (enCours !== discussion) return;
    }
    const message = afficherReponse(reponse);
    if (demande) posee.after(message);
    /* La question reste en haut : la réponse se lit depuis le début */
    fil.scrollTop = posee.offsetTop - 8;
  }

  function ouvrir() {
    cacherNudge();
    afficherBadge(0);
    panneau.classList.remove('hidden');
    bulle.classList.add('hidden');
    bulle.setAttribute('aria-expanded', 'true');
    if (!fil.childElementCount) afficherReponse(accueil(contexte()));
    champ.focus({ preventScroll: true });
  }

  function fermerPanneau() {
    panneau.classList.add('hidden');
    bulle.classList.remove('hidden');
    bulle.setAttribute('aria-expanded', 'false');
    bulle.focus({ preventScroll: true });
  }

  /* Vide la discussion : nouvelle analyse, autre fichier ou déconnexion */
  function reinitialiser() {
    discussion++;
    courante = null;
    fil.textContent = '';
    if (!panneau.classList.contains('hidden')) afficherReponse(accueil(contexte()));
  }

  bulle.addEventListener('click', ouvrir);
  fermer.addEventListener('click', fermerPanneau);
  effacer.addEventListener('click', () => { reinitialiser(); champ.focus(); });
  panneau.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.stopPropagation(); fermerPanneau(); } });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !panneau.classList.contains('hidden')) {
      fermerPanneau();
    }
  });
  champ.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); formulaire.requestSubmit(); }
  });
  champ.addEventListener('input', () => { champ.style.height = 'auto'; champ.style.height = `${Math.min(champ.scrollHeight, 110)}px`; });
  formulaire.addEventListener('submit', (e) => {
    e.preventDefault();
    const question = champ.value;
    champ.value = '';
    champ.style.height = 'auto';
    demander(question);
  });

  return {
    ouvrir,
    reinitialiser,
    fermer: fermerPanneau,
    /* Met à jour le badge après une analyse (nombre d'alertes critiques ouvertes) */
    mettreAJourAlertes(findings) {
      const critiques = (findings || []).filter(f =>
        String(f?.severity || '').toUpperCase() === 'CRITIQUE' &&
        (f?.status || 'open') === 'open'
      ).length;
      if (critiques > 0 && panneau.classList.contains('hidden')) {
        afficherBadge(critiques, `${critiques} alerte${critiques > 1 ? 's' : ''} critique${critiques > 1 ? 's' : ''} ouverte${critiques > 1 ? 's' : ''}`);
        bulle.classList.remove('is-bouncing');
        void bulle.offsetWidth;
        bulle.classList.add('is-bouncing');
      } else {
        afficherBadge(0);
      }
    },
    /* Bouton « Expliquer » d'une alerte */
    expliquer(finding) {
      const alerte = depuisVibeCheck(finding);
      ouvrir();
      demander(`Pourquoi cette alerte : ${etiquette(alerte)} ?`, { alerte, intention: 'pourquoi' });
    }
  };
}
