/**
 * VibeCheck SAST — Statuts des alertes et seuil qualité « 0 critique ouverte ».
 *
 * Module pur, sans dépendance : utilisé par le tableau de bord (navigateur)
 * et par les tests Node. Il ne modifie jamais le moteur de détection.
 */

export const FINDING_STATUS = Object.freeze({
  OPEN: 'open',
  FIXED: 'fixed',
  FALSE_POSITIVE: 'false_positive'
});

export const STATUS_LABELS = Object.freeze({
  open: 'Ouverte',
  fixed: 'Corrigée',
  false_positive: 'Faux positif'
});

export const SEVERITY_WEIGHTS = Object.freeze({
  'CRITIQUE': 25,
  'ÉLEVÉ': 15,
  'MOYEN': 10,
  'FAIBLE': 5
});

export const MIN_FALSE_POSITIVE_REASON = 10;
export const FIXED_RESIDUAL_FACTOR = 0.25;
export const RESOLVED_SCORE_FLOOR = 25;

const VALID_STATUSES = new Set(Object.values(FINDING_STATUS));

function hashString(value) {
  let hash = 2166136261;
  const text = String(value ?? '');
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

/**
 * Empreinte stable d'une alerte : fichier + règle + contenu normalisé de la ligne.
 * Une empreinte déjà calculée est conservée (utile pour les alertes corrigées
 * qui ne figurent plus dans le scan courant).
 */
export function findingFingerprint(finding, filename, code = '') {
  if (finding?.fingerprint) return String(finding.fingerprint);

  const file = String(filename || finding?.file || finding?.filename || 'source.code');
  const rule = String(finding?.ruleId || finding?.cwe || finding?.title || 'unknown');
  const line = Number(finding?.line);
  let lineContent = '';

  if (code && Number.isInteger(line) && line > 0) {
    lineContent = String(code).split('\n')[line - 1] ?? '';
  }
  if (!lineContent) lineContent = finding?.snippet || '';

  const normalized = String(lineContent).replace(/\s+/g, ' ').trim().slice(0, 400);
  return `${file}::${rule}::${hashString(normalized)}`;
}

export function validateFalsePositiveReason(reason) {
  const trimmed = String(reason ?? '').trim();
  if (trimmed.length < MIN_FALSE_POSITIVE_REASON) {
    return {
      ok: false,
      message: `Raison obligatoire : ${MIN_FALSE_POSITIVE_REASON} caractères minimum.`
    };
  }
  return { ok: true, reason: trimmed };
}

export function isValidStatus(status) {
  return VALID_STATUSES.has(status);
}

/**
 * Ajoute ou retire un statut dans un magasin d'empreintes.
 * Retourne un nouvel objet, sans muter le magasin d'origine.
 */
export function updateStatusStore(store, finding, filename, code, status, reason = '', source = 'manual') {
  const fingerprint = findingFingerprint(finding, filename, code);
  const next = { ...(store || {}) };

  if (!isValidStatus(status)) {
    return { ok: false, message: 'Statut inconnu.', store: next, fingerprint };
  }

  if (status === FINDING_STATUS.OPEN) {
    delete next[fingerprint];
    return { ok: true, store: next, fingerprint };
  }

  let cleanReason = '';
  if (status === FINDING_STATUS.FALSE_POSITIVE) {
    const validation = validateFalsePositiveReason(reason);
    if (!validation.ok) {
      return { ok: false, message: validation.message, store: next, fingerprint };
    }
    cleanReason = validation.reason;
  }

  next[fingerprint] = {
    status,
    reason: cleanReason,
    source: source === 'auto' ? 'auto' : 'manual',
    updatedAt: new Date().toISOString(),
    file: String(filename || finding?.file || finding?.filename || 'source.code'),
    ruleId: String(finding?.ruleId || finding?.cwe || finding?.title || 'unknown')
  };

  return { ok: true, store: next, fingerprint, entry: next[fingerprint] };
}

export function decorateFinding(finding, filename, code, store) {
  const fingerprint = findingFingerprint(finding, filename, code);
  const entry = store?.[fingerprint];
  const status = entry?.status || FINDING_STATUS.OPEN;

  return {
    ...finding,
    fingerprint,
    file: finding?.file || filename || 'source.code',
    status,
    statusReason: entry?.reason || '',
    statusSource: entry?.source || '',
    open: status === FINDING_STATUS.OPEN,
    fixed: status === FINDING_STATUS.FIXED,
    falsePositive: status === FINDING_STATUS.FALSE_POSITIVE,
    isFalsePositive: status === FINDING_STATUS.FALSE_POSITIVE
  };
}

export function applyStatuses(findings, filename, code, store) {
  return (Array.isArray(findings) ? findings : [])
    .map(finding => decorateFinding(finding, filename, code, store));
}

export function countByStatus(findings) {
  const counts = { open: 0, fixed: 0, false_positive: 0, total: 0 };
  (Array.isArray(findings) ? findings : []).forEach(finding => {
    counts.total++;
    if (finding?.status === FINDING_STATUS.FIXED) counts.fixed++;
    else if (finding?.status === FINDING_STATUS.FALSE_POSITIVE) counts.false_positive++;
    else counts.open++;
  });
  return counts;
}

function plural(value, singular, pluralForm) {
  return `${value} ${value > 1 ? pluralForm : singular}`;
}

/**
 * Seuil qualité : aucune alerte critique au statut « ouverte ».
 */
export function computeThreshold(findings) {
  const critical = (Array.isArray(findings) ? findings : [])
    .filter(finding => finding?.severity === 'CRITIQUE');

  const criticalOpen = critical.filter(f => f.status === FINDING_STATUS.OPEN).length;
  const criticalFixed = critical.filter(f => f.status === FINDING_STATUS.FIXED).length;
  const criticalJustified = critical.filter(f => f.status === FINDING_STATUS.FALSE_POSITIVE).length;
  const thresholdMet = criticalOpen === 0;

  const message = thresholdMet
    ? `Seuil atteint : 0 critique ouverte (${plural(criticalFixed, 'corrigée', 'corrigées')}, ${plural(criticalJustified, 'justifiée', 'justifiées')})`
    : `${plural(criticalOpen, 'critique ouverte', 'critiques ouvertes')} - seuil non atteint`;

  return {
    thresholdMet,
    criticalOpen,
    criticalFixed,
    criticalJustified,
    message,
    tone: thresholdMet ? 'ok' : 'fail'
  };
}

/**
 * Score de sécurité 0-100 :
 * - alerte ouverte : poids plein (Critique 25, Élevé 15, Moyen 10, Faible 5) ;
 * - alerte corrigée : 25 % du poids (risque résiduel) ;
 * - faux positif justifié : 0.
 * Si aucune alerte n'est ouverte, le score ne descend pas sous 25 : des
 * critiques corrigées ne peuvent donc pas le faire tomber à 0.
 */
export function computeSecurityScore(findings) {
  const list = Array.isArray(findings) ? findings : [];
  let openPenalty = 0;
  let fixedPenalty = 0;

  list.forEach(finding => {
    const weight = SEVERITY_WEIGHTS[finding?.severity] ?? 5;
    if (finding?.status === FINDING_STATUS.FALSE_POSITIVE) return;
    if (finding?.status === FINDING_STATUS.FIXED) {
      fixedPenalty += weight * FIXED_RESIDUAL_FACTOR;
      return;
    }
    openPenalty += weight;
  });

  if (openPenalty === 0 && fixedPenalty > 0) {
    return Math.max(RESOLVED_SCORE_FLOOR, Math.round(100 - fixedPenalty));
  }
  return Math.max(0, Math.round(100 - openPenalty - fixedPenalty));
}

export function describeScoreFormula() {
  return 'Score = 100 − pénalités. Alerte ouverte : Critique 25, Élevé 15, Moyen 10, Faible 5. Alerte corrigée : 25 % de ce poids (risque résiduel). Faux positif justifié : 0. Si aucune alerte n’est ouverte, plancher de 25.';
}

export function statusLabel(status) {
  return STATUS_LABELS[status] || STATUS_LABELS.open;
}

export function statusesForFile(store, filename) {
  const file = String(filename || 'source.code');
  const prefix = `${file}::`;
  const out = {};
  Object.entries(store || {}).forEach(([fingerprint, entry]) => {
    if (entry?.file === file || fingerprint.startsWith(prefix)) out[fingerprint] = entry;
  });
  return out;
}

export function mergeStatusStores(target, source) {
  return { ...(target || {}), ...(source || {}) };
}
