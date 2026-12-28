/**
 * VibeCheck — Optimisation du code (module pur, indépendant de la sécurité).
 *
 * Deux familles :
 *  1. Corrections sûres, jamais appliquées sans clic (aperçu + Annuler) :
 *       - espaces en fin de ligne ;
 *       - lignes vides en excès (plus de 2 lignes vides consécutives).
 *  2. Conseils sans aucune modification du code :
 *       - lignes répétées consécutives ;
 *       - variables / imports inutilisés ;
 *       - fonctions trop longues ;
 *       - boucles imbriquées ;
 *       - requête SQL dans une boucle.
 *
 * Aucun doublon n'est supprimé automatiquement. Aucune dépendance externe.
 */

const SEUIL_FONCTION_LONGUE = 40;

function detecterLangage(fichier = '', code = '') {
  const nom = String(fichier || '').toLowerCase();
  if (/\.pyw?$/.test(nom)) return 'python';
  if (/\.(?:[cm]?js|jsx|ts|tsx)$/.test(nom)) return 'javascript';
  const src = String(code || '');
  const py = (src.match(/^\s*(?:def |class |import |from \S+ import |elif |except\b|print\()/gm) || []).length;
  const js = (src.match(/\b(?:const|let|var|function|require\s*\(|module\.exports|=>|console\.)/g) || []).length;
  return py > js ? 'python' : 'javascript';
}

// ── Corrections sûres ────────────────────────────────────────────────────────

function calculerCorrectionsSurees(source) {
  const lines = source.split('\n');
  const starts = [];
  let pos = 0;
  for (const line of lines) {
    starts.push(pos);
    pos += line.length + 1;
  }

  const fixes = [];
  const removedIndices = new Set();

  // Lignes vides en excès : on conserve au plus 2 lignes vides consécutives.
  let i = 0;
  while (i < lines.length) {
    if (lines[i].trim() !== '') { i++; continue; }
    let j = i;
    while (j < lines.length && lines[j].trim() === '') j++;
    const runLength = j - i;
    if (runLength > 2) {
      const firstRemove = i + 2;
      const lastRemove = j - 1;
      const start = starts[firstRemove];
      const end = j < lines.length ? starts[j] : source.length;
      const removed = lines.slice(firstRemove, j).map(l => l.replace(/\r$/, ''));
      fixes.push({
        type: 'lignes_vides',
        label: 'Lignes vides en excès',
        line: firstRemove + 1,
        count: runLength - 2,
        avant: removed.join('\n'),
        apres: '',
        start,
        end
      });
      for (let k = firstRemove; k < j; k++) removedIndices.add(k);
    }
    i = j;
  }

  // Espaces et tabulations en fin de ligne (sans toucher au \r éventuel).
  lines.forEach((line, idx) => {
    if (removedIndices.has(idx)) return;
    const m = /^(.*?)[ \t]+(\r?)$/.exec(line);
    if (!m) return;
    const trimmed = m[1] + m[2];
    if (trimmed === line) return;
    const start = starts[idx] + m[1].length;
    const end = starts[idx] + line.length - m[2].length;
    fixes.push({
      type: 'espaces_fin',
      label: 'Espaces en fin de ligne',
      line: idx + 1,
      count: 1,
      avant: line.replace(/\r$/, ''),
      apres: trimmed.replace(/\r$/, ''),
      start,
      end
    });
  });

  fixes.sort((a, b) => a.start - b.start);
  return { fixes, lines, starts };
}

// ── Masquage pour l'analyse structurelle (sans modifier les numéros de ligne) ─

function masquerJs(code) {
  let out = '';
  let i = 0;
  while (i < code.length) {
    const ch = code[i];
    const nx = code[i + 1];
    if (ch === '/' && nx === '/') {
      while (i < code.length && code[i] !== '\n') { out += ' '; i++; }
      continue;
    }
    if (ch === '/' && nx === '*') {
      out += '  ';
      i += 2;
      while (i < code.length && !(code[i] === '*' && code[i + 1] === '/')) {
        out += code[i] === '\n' ? '\n' : ' ';
        i++;
      }
      if (i < code.length) { out += '  '; i += 2; }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      out += ' ';
      i++;
      while (i < code.length) {
        const c = code[i];
        if (c === '\\') {
          out += ' ';
          if (code[i + 1] === '\n') { out += '\n'; i += 2; } else { out += ' '; i += 2; }
          continue;
        }
        if (c === quote) { out += ' '; i++; break; }
        out += c === '\n' ? '\n' : ' ';
        i++;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function masquerPython(code) {
  let out = '';
  let i = 0;
  while (i < code.length) {
    const ch = code[i];
    if (ch === '#') {
      while (i < code.length && code[i] !== '\n') { out += ' '; i++; }
      continue;
    }
    if (ch === "'" || ch === '"') {
      const triple = code.slice(i, i + 3) === ch.repeat(3);
      const quote = triple ? ch.repeat(3) : ch;
      out += ' '.repeat(quote.length);
      i += quote.length;
      while (i < code.length) {
        if (code[i] === '\\') {
          out += code[i + 1] === '\n' ? ' \n' : '  ';
          i += 2;
          continue;
        }
        if (code.slice(i, i + quote.length) === quote) {
          out += ' '.repeat(quote.length);
          i += quote.length;
          break;
        }
        out += code[i] === '\n' ? '\n' : ' ';
        i++;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function indentWidth(line) {
  let width = 0;
  for (const ch of line) {
    if (ch === ' ') width++;
    else if (ch === '\t') width += 4;
    else break;
  }
  return width;
}

function tronquer(text, max = 70) {
  const clean = String(text || '').trim().replace(/\s+/g, ' ');
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

function echapperRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function compterOccurrences(code, name) {
  const re = new RegExp(`\\b${echapperRegex(name)}\\b`, 'g');
  return (code.match(re) || []).length;
}

function estSqlLine(line) {
  return /(?:\b(?:select\b[\s\S]*\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b|\.(?:query|execute|exec|raw)\s*\()/i.test(line);
}

// ── Conseils : lignes répétées ───────────────────────────────────────────────

function conseilsLignesRepetees(lines) {
  const out = [];
  for (let i = 1; i < lines.length; i++) {
    const cur = lines[i].trim();
    if (cur.length <= 3) continue;
    if (cur === lines[i - 1].trim()) {
      out.push({
        type: 'lignes_repetees',
        title: 'Lignes répétées',
        line: i + 1,
        desc: `L.${i + 1} : doublon consécutif de « ${tronquer(cur, 60)} ». À factoriser manuellement si nécessaire.`
      });
    }
  }
  return out;
}

// ── Conseils : variables et imports inutilisés ──────────────────────────────

function conseilsInutilisesJs(code, codeMasque) {
  const out = [];
  const vus = new Set();
  const maskedLines = codeMasque.split('\n');
  const lines = code.split('\n');

  const ajouter = (name, line, label) => {
    if (!name || name.startsWith('_') || vus.has(name)) return;
    if (compterOccurrences(code, name) <= 1) {
      vus.add(name);
      out.push({
        type: 'inutilise',
        title: `${label} : ${name}`,
        line,
        desc: `L.${line} : ${label.toLowerCase()} « ${name} » n’est jamais réutilisé${label === 'Import inutilisé' ? 'e' : 'e'} ailleurs dans le fichier.`
      });
    }
  };

  lines.forEach((line, idx) => {
    const masked = maskedLines[idx] || '';
    const isImport = /^\s*import\b/.test(masked);
    if (isImport) {
      const def = /^\s*import\s+([A-Za-z_$][\w$]*)\s*(?:,|from)/.exec(masked);
      if (def) ajouter(def[1], idx + 1, 'Import inutilisé');
      const named = /^\s*import\s*\{([^}]+)\}\s*from/.exec(masked);
      if (named) {
        named[1].split(',').forEach(part => {
          const m = /^\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/.exec(part);
          if (m) ajouter(m[2] || m[1], idx + 1, 'Import inutilisé');
        });
      }
      const star = /^\s*import\s*\*\s*as\s+([A-Za-z_$][\w$]*)/.exec(masked);
      if (star) ajouter(star[1], idx + 1, 'Import inutilisé');
    }

    const decl = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/g;
    let m;
    while ((m = decl.exec(masked)) !== null) {
      const name = m[1];
      const estRequire = /\brequire\s*\(/.test(masked.slice(m.index + m[0].length)) || /\brequire\s*\(/.test(line);
      ajouter(name, idx + 1, estRequire ? 'Import inutilisé' : 'Variable inutilisée');
    }
  });
  return out;
}

function conseilsInutilisesPython(code, codeMasque) {
  const out = [];
  const vus = new Set();
  const lines = code.split('\n');
  const maskedLines = codeMasque.split('\n');

  const ajouter = (name, line, label) => {
    if (!name || name.startsWith('_') || vus.has(name)) return;
    if (compterOccurrences(code, name) <= 1) {
      vus.add(name);
      out.push({
        type: 'inutilise',
        title: `${label} : ${name}`,
        line,
        desc: `L.${line} : ${label.toLowerCase()} « ${name} » n’est jamais réutilisé${label === 'Import inutilisé' ? 'e' : 'e'} ailleurs dans le fichier.`
      });
    }
  };

  lines.forEach((line, idx) => {
    const masked = maskedLines[idx] || '';
    const imp = /^\s*import\s+(.+)$/.exec(masked);
    if (imp) {
      imp[1].split(',').forEach(part => {
        const m = /^\s*([A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)*)(?:\s+as\s+([A-Za-z_][\w]*))?\s*$/.exec(part);
        if (!m) return;
        const bound = m[2] || m[1].split('.')[0];
        ajouter(bound, idx + 1, 'Import inutilisé');
      });
      return;
    }
    const from = /^\s*from\s+\S+\s+import\s+(.+)$/.exec(masked);
    if (from) {
      from[1].split(',').forEach(part => {
        const m = /^\s*([A-Za-z_][\w]*)(?:\s+as\s+([A-Za-z_][\w]*))?\s*$/.exec(part);
        if (m) ajouter(m[2] || m[1], idx + 1, 'Import inutilisé');
      });
      return;
    }
    const assign = /^(\s*)([A-Za-z_][\w]*)\s*(?::[^=\n]+)?=(?!=)/.exec(masked);
    if (assign && !/^\s*(?:if|elif|while|for|with|def|class|return|yield|assert)\b/.test(masked)) {
      ajouter(assign[2], idx + 1, 'Variable inutilisée');
    }
  });
  return out;
}

// ── Conseils : fonctions trop longues ────────────────────────────────────────

function conseilsFonctionsLonguesJs(codeMasque) {
  const out = [];
  const lines = codeMasque.split('\n');
  const lineStarts = [];
  let pos = 0;
  for (const l of lines) { lineStarts.push(pos); pos += l.length + 1; }

  const signatures = [];
  lines.forEach((line, idx) => {
    let m = /^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/.exec(line);
    if (m) { signatures.push({ name: m[1], line: idx + 1, index: lineStarts[idx] }); return; }
    m = /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/.exec(line);
    if (m) signatures.push({ name: m[1], line: idx + 1, index: lineStarts[idx] });
  });

  signatures.forEach(sig => {
    const open = codeMasque.indexOf('{', sig.index);
    if (open === -1) return;
    let depth = 0;
    let end = -1;
    for (let i = open; i < codeMasque.length; i++) {
      if (codeMasque[i] === '{') depth++;
      else if (codeMasque[i] === '}') {
        depth--;
        if (depth === 0) { end = i; break; }
      }
    }
    if (end === -1) return;
    const endLine = codeMasque.slice(0, end).split('\n').length;
    const length = endLine - sig.line + 1;
    if (length > SEUIL_FONCTION_LONGUE) {
      out.push({
        type: 'fonction_longue',
        title: 'Fonction trop longue',
        line: sig.line,
        desc: `L.${sig.line} : « ${sig.name} » fait ${length} lignes (seuil ${SEUIL_FONCTION_LONGUE}). Envisagez de la découper.`
      });
    }
  });
  return out;
}

function conseilsFonctionsLonguesPython(codeMasque) {
  const out = [];
  const lines = codeMasque.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)def\s+([A-Za-z_][\w]*)\s*\(/.exec(lines[i]);
    if (!m) continue;
    const baseIndent = indentWidth(m[1]);
    let lastContent = i;
    for (let j = i + 1; j < lines.length; j++) {
      const l = lines[j];
      if (l.trim() === '') continue;
      const ind = indentWidth(l);
      if (ind <= baseIndent) break;
      lastContent = j;
    }
    const length = lastContent - i + 1;
    if (length > SEUIL_FONCTION_LONGUE) {
      out.push({
        type: 'fonction_longue',
        title: 'Fonction trop longue',
        line: i + 1,
        desc: `L.${i + 1} : « ${m[2]} » fait ${length} lignes (seuil ${SEUIL_FONCTION_LONGUE}). Envisagez de la découper.`
      });
    }
  }
  return out;
}

// ── Conseils : boucles imbriquées et SQL dans une boucle ────────────────────

function conseilsBouclesJs(source, codeMasque) {
  const outBoucles = [];
  const outSql = [];
  const frameStack = [];
  let pendingLoopLine = null;
  let pendingLoopIsLoop = false;
  let line = 1;
  let lineStart = 0;
  let sqlReported = new Set();

  const compterBoucles = () => frameStack.reduce((n, f) => n + (f.isLoop ? 1 : 0), 0);

  for (let i = 0; i < codeMasque.length; i++) {
    const ch = codeMasque[i];
    if (ch === '\n') {
      // Requête SQL sur une ligne exécutée dans une boucle (y compris boucle et requête sur la même ligne)
      const lineText = source.slice(lineStart, i);
      if (compterBoucles() > 0 && estSqlLine(lineText) && !sqlReported.has(line)) {
        sqlReported.add(line);
        outSql.push({
          type: 'sql_boucle',
          title: 'Requête SQL dans une boucle',
          line,
          desc: `L.${line} : requête SQL exécutée dans une boucle. Regroupez ou déplacez la requête hors de la boucle.`
        });
      }
      if (pendingLoopLine !== null) { pendingLoopLine = null; pendingLoopIsLoop = false; }
      line++;
      lineStart = i + 1;
      continue;
    }

    if (ch === '{') {
      const isLoop = pendingLoopIsLoop;
      const loopLine = pendingLoopLine ?? line;
      if (isLoop && compterBoucles() > 0) {
        outBoucles.push({
          type: 'boucles_imbriquees',
          title: 'Boucles imbriquées',
          line: loopLine,
          desc: `L.${loopLine} : boucle imbriquée dans une autre boucle. Vérifiez si une seule boucle suffit.`
        });
      }
      frameStack.push({ isLoop, line: loopLine });
      pendingLoopLine = null;
      pendingLoopIsLoop = false;
      continue;
    }
    if (ch === '}') {
      frameStack.pop();
      continue;
    }

    const rest = codeMasque.slice(i, i + 8);
    if (/^(?:for|while)\b/.test(rest) && (i === 0 || !/[\w$]/.test(codeMasque[i - 1]))) {
      const after = codeMasque.slice(i).match(/^(?:for|while)\b/);
      if (after) {
        pendingLoopLine = line;
        pendingLoopIsLoop = true;
      }
    }
  }

  // Dernière ligne sans \n final
  if (line <= source.split('\n').length) {
    const lastText = source.slice(lineStart);
    if (compterBoucles() > 0 && estSqlLine(lastText) && !sqlReported.has(line)) {
      outSql.push({
        type: 'sql_boucle',
        title: 'Requête SQL dans une boucle',
        line,
        desc: `L.${line} : requête SQL exécutée dans une boucle. Regroupez ou déplacez la requête hors de la boucle.`
      });
    }
  }

  // Dédoublonnage éventuel
  const uniqueParLigne = arr => {
    const seen = new Set();
    return arr.filter(a => {
      if (seen.has(a.line)) return false;
      seen.add(a.line);
      return true;
    });
  };
  return [...uniqueParLigne(outBoucles), ...uniqueParLigne(outSql)];
}

function conseilsBouclesPython(source, codeMasque) {
  const outBoucles = [];
  const outSql = [];
  const lines = codeMasque.split('\n');
  const srcLines = source.split('\n');
  const stack = []; // { indent, line }

  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (trimmed === '') return;
    const ind = indentWidth(line);
    while (stack.length && ind <= stack[stack.length - 1].indent) stack.pop();

    const srcLine = srcLines[idx] || '';
    const isLoopHeader = /^(?:for|while)\b/.test(trimmed) && /:\s*$/.test(trimmed.replace(/\s+$/, ''));
    const isOneLineLoop = /^(?:for|while)\b.*:/.test(trimmed) && !/:\s*$/.test(trimmed.replace(/\s+$/, ''));

    if (isLoopHeader) {
      if (stack.length > 0) {
        outBoucles.push({
          type: 'boucles_imbriquees',
          title: 'Boucles imbriquées',
          line: idx + 1,
          desc: `L.${idx + 1} : boucle imbriquée dans une autre boucle. Vérifiez si une seule boucle suffit.`
        });
      }
      if (estSqlLine(srcLine)) {
        outSql.push({
          type: 'sql_boucle',
          title: 'Requête SQL dans une boucle',
          line: idx + 1,
          desc: `L.${idx + 1} : requête SQL exécutée dans une boucle. Regroupez ou déplacez la requête hors de la boucle.`
        });
      }
      stack.push({ indent: ind, line: idx + 1 });
      return;
    }

    if (isOneLineLoop && estSqlLine(srcLine)) {
      outSql.push({
        type: 'sql_boucle',
        title: 'Requête SQL dans une boucle',
        line: idx + 1,
        desc: `L.${idx + 1} : requête SQL exécutée dans une boucle. Regroupez ou déplacez la requête hors de la boucle.`
      });
      return;
    }

    if (stack.length > 0 && estSqlLine(srcLine)) {
      outSql.push({
        type: 'sql_boucle',
        title: 'Requête SQL dans une boucle',
        line: idx + 1,
        desc: `L.${idx + 1} : requête SQL exécutée dans une boucle. Regroupez ou déplacez la requête hors de la boucle.`
      });
    }
  });

  return [...outBoucles, ...outSql];
}

// ── API publique ─────────────────────────────────────────────────────────────

export function analyserOptimisation(code, fichier = 'source.code') {
  const source = String(code ?? '');
  const langue = detecterLangage(fichier, source);

  if (!source) {
    return {
      code: source,
      fichier,
      langue,
      perfScore: 0,
      fixes: [],
      conseils: [],
      issues: [],
      counts: { fixes: 0, conseils: 0 }
    };
  }

  const { fixes, lines } = calculerCorrectionsSurees(source);
  const codeMasque = langue === 'python' ? masquerPython(source) : masquerJs(source);

  const conseils = [];
  conseils.push(...conseilsLignesRepetees(lines));
  if (langue === 'python') {
    conseils.push(...conseilsInutilisesPython(source, codeMasque));
    conseils.push(...conseilsFonctionsLonguesPython(codeMasque));
    conseils.push(...conseilsBouclesPython(source, codeMasque));
  } else {
    conseils.push(...conseilsInutilisesJs(source, codeMasque));
    conseils.push(...conseilsFonctionsLonguesJs(codeMasque));
    conseils.push(...conseilsBouclesJs(source, codeMasque));
  }

  // Pénalité indicative d'optimisation (0-100). Les conseils ne modifient jamais le code.
  let deductions = 0;
  fixes.forEach(f => {
    deductions += f.type === 'lignes_vides' ? 3 : 1;
  });
  conseils.forEach(c => {
    if (c.type === 'lignes_repetees') deductions += 4;
    else if (c.type === 'inutilise') deductions += 3;
    else if (c.type === 'fonction_longue') deductions += 5;
    else if (c.type === 'boucles_imbriquees') deductions += 5;
    else if (c.type === 'sql_boucle') deductions += 8;
    else deductions += 2;
  });
  const perfScore = Math.max(0, 100 - Math.min(100, deductions));

  const issues = [
    ...fixes.map(f => ({
      kind: 'fix',
      type: f.type,
      title: f.label,
      line: f.line,
      desc: `L.${f.line}${f.type === 'lignes_vides' ? ` (${f.count} ligne${f.count > 1 ? 's' : ''})` : ''}`
    })),
    ...conseils.map(c => ({
      kind: 'conseil',
      type: c.type,
      title: c.title,
      line: c.line,
      desc: c.desc
    }))
  ];

  return {
    code: source,
    fichier,
    langue,
    perfScore,
    fixes,
    conseils,
    issues,
    counts: { fixes: fixes.length, conseils: conseils.length }
  };
}

/**
 * Applique uniquement les corrections sûres (jamais les conseils), de la fin
 * du fichier vers le début. Retourne le nouveau code.
 */
export function appliquerOptimisationsSurees(code, fichier = 'source.code') {
  const source = String(code ?? '');
  const analyse = analyserOptimisation(source, fichier);
  const edits = [...analyse.fixes].sort((a, b) => b.start - a.start || b.end - a.end);
  let out = source;
  let boundary = Infinity;
  for (const edit of edits) {
    if (edit.end > boundary) continue;
    out = out.slice(0, edit.start) + out.slice(edit.end);
    boundary = edit.start;
  }
  return out;
}

export default analyserOptimisation;
