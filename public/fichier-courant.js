/**
 * VibeCheck — Contenu du fichier ouvert et comparaison de ses scores (module pur).
 * Une seule règle : l'explorateur, l'éditeur, le téléchargement et le score
 * portent sur le même contenu.
 */

const normaliser = code => String(code ?? '').replace(/\r\n/g, '\n');

/** Enregistre le contenu dans l'entrée de l'explorateur, en gardant l'original importé. */
export function enregistrerContenu(fichiers, nom, code) {
  const fichier = (fichiers || []).find(f => f.name === nom);
  if (!fichier) return false;
  if (fichier.original === undefined) fichier.original = fichier.code;
  fichier.code = code;
  return true;
}

/** Contenu à télécharger, et s'il diffère du fichier importé. */
export function contenuATelecharger(fichiers, nom, contenuEditeur) {
  const fichier = (fichiers || []).find(f => f.name === nom);
  const original = fichier?.original ?? fichier?.code;
  return {
    contenu: contenuEditeur,
    modifie: original !== undefined && normaliser(original) !== normaliser(contenuEditeur)
  };
}

/**
 * Compare une analyse à la précédente : { fichier, code, securite, performance }.
 * Deux fichiers différents ne sont jamais comparés.
 */
export function comparerAnalyses(precedente, courante) {
  const seule = `Sécurité : ${courante.securite}/100 · Performance : ${courante.performance}/100`;
  if (!precedente || precedente.fichier !== courante.fichier) {
    return { comparable: false, modifie: false, texte: seule };
  }
  const evolution = (nom, a, b) => (a === b ? `${nom} : ${b}/100` : `${nom} : ${a} → ${b}`);
  const texte = `${evolution('Sécurité', precedente.securite, courante.securite)} · ${evolution('Performance', precedente.performance, courante.performance)}`;
  const modifie = normaliser(precedente.code) !== normaliser(courante.code);
  return { comparable: true, modifie, texte: modifie ? texte : `Aucune modification · ${texte}` };
}
