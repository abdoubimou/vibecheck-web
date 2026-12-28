/**
 * VibeCheck — Moteur de correction automatique (fonction pure).
 *
 * corriger(code, fichier) part des alertes de scanCode en rigueur « approfondi »,
 * tente des corrections sûres selon la règle et le langage, puis relance
 * scanCode après chaque correctif. Un correctif n'est conservé que si :
 *  - la syntaxe reste valide ;
 *  - l'alerte visée disparaît ;
 *  - aucune nouvelle alerte n'apparaît.
 *
 * Sinon le correctif est annulé et l'alerte reste dans `restantes`
 * (« À corriger manuellement », avec raison et exemple).
 *
 * Le moteur de détection (engine.js) n'est jamais modifié. Aucune alerte n'est
 * masquée, commentée ou marquée comme faux positif automatiquement.
 */

import { scanCode } from './engine-hybrid.js';
import { parse } from './babel-parser.js';

const MAX_PASSES = 5;
const MAX_FIXES = 80;
const MAX_TENTATIVES = 240;

const LANGAGES = { JS: 'javascript', PY: 'python' };

// ── Utilitaires de base ─────────────────────────────────────────────────────

function normaliserSnippet(value) {
  return String(value ?? '').replace(/\s+/g, ' ').trim();
}

function signatureAlerte(finding) {
  return `${finding?.ruleId || 'unknown'}|${normaliserSnippet(finding?.snippet)}`;
}

function compterSignatures(findings) {
  const map = new Map();
  (findings || []).forEach(f => {
    const key = signatureAlerte(f);
    map.set(key, (map.get(key) || 0) + 1);
  });
  return map;
}

export function detecterLangue(fichier = '', code = '') {
  const name = String(fichier || '').toLowerCase();
  if (/\.pyw?$/.test(name)) return LANGAGES.PY;
  if (/\.(?:[cm]?js|jsx|ts|tsx)$/.test(name)) return LANGAGES.JS;
  if (name === 'vuln' || name === '') {
    const src = String(code || '');
    const pyScore = (src.match(/^\s*(?:def |class |import |from \S+ import |elif |except\b|print\()/gm) || []).length;
    const jsScore = (src.match(/\b(?:const|let|var|function|require\s*\(|module\.exports|=>|console\.)/g) || []).length;
    if (pyScore > jsScore) return LANGAGES.PY;
    if (jsScore > 0) return LANGAGES.JS;
  }
  const src = String(code || '');
  if (/^\s*(?:def |class .*:|import \w+|from \S+ import )/m.test(src) && !/\b(?:const|let|var|function|require\s*\()\b/.test(src)) {
    return LANGAGES.PY;
  }
  return LANGAGES.JS;
}

function bornesLigne(source, lineNumber) {
  const lines = source.split('\n');
  const idx = Math.max(0, Math.min(lines.length - 1, (Number(lineNumber) || 1) - 1));
  let start = 0;
  for (let i = 0; i < idx; i++) start += lines[i].length + 1;
  const text = lines[idx] ?? '';
  return { start, end: start + text.length, text, index: idx };
}

function remplacerPlage(source, start, end, replacement) {
  return source.slice(0, start) + replacement + source.slice(end);
}

function appliquerEditions(source, edits) {
  const sorted = [...edits].sort((a, b) => b.start - a.start || b.end - a.end);
  let out = source;
  let boundary = Infinity;
  for (const edit of sorted) {
    if (edit.end > boundary) continue;
    out = out.slice(0, edit.start) + edit.text + out.slice(edit.end);
    boundary = edit.start;
  }
  return out;
}

function indentLigne(source, index) {
  const lineStart = source.lastIndexOf('\n', Math.max(0, index - 1)) + 1;
  return (source.slice(lineStart, index).match(/^[ \t]*/) || [''])[0];
}

function echapperRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function normaliserNomEnv(nom) {
  return String(nom || 'SECRET')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9_]/g, '_')
    .replace(/_+/g, '_')
    .toUpperCase();
}

// ── Lecture de chaînes, templates et appels ──────────────────────────────────

function decoderChaineJs(raw) {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch !== '\\') { out += ch; continue; }
    const nxt = raw[++i];
    if (nxt === undefined) break;
    switch (nxt) {
      case 'n': out += '\n'; break;
      case 'r': out += '\r'; break;
      case 't': out += '\t'; break;
      case 'b': out += '\b'; break;
      case 'f': out += '\f'; break;
      case 'v': out += '\v'; break;
      case '0': out += '\0'; break;
      case '\n': break;
      case 'x': {
        const hex = raw.slice(i + 1, i + 3);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) { out += String.fromCharCode(parseInt(hex, 16)); i += 2; }
        else out += 'x';
        break;
      }
      case 'u': {
        if (raw[i + 1] === '{') {
          const close = raw.indexOf('}', i + 2);
          if (close > 0) {
            const hex = raw.slice(i + 2, close);
            if (/^[0-9a-fA-F]+$/.test(hex)) { out += String.fromCodePoint(parseInt(hex, 16)); i = close; break; }
          }
        }
        const hex = raw.slice(i + 1, i + 5);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) { out += String.fromCharCode(parseInt(hex, 16)); i += 4; }
        else out += 'u';
        break;
      }
      default: out += nxt; break;
    }
  }
  return out;
}

function decoderChainePython(raw) {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch !== '\\') { out += ch; continue; }
    const nxt = raw[++i];
    if (nxt === undefined) break;
    switch (nxt) {
      case 'n': out += '\n'; break;
      case 'r': out += '\r'; break;
      case 't': out += '\t'; break;
      case 'b': out += '\b'; break;
      case 'f': out += '\f'; break;
      case 'v': out += '\v'; break;
      case '0': out += '\0'; break;
      case '\n': break;
      case 'x': {
        const hex = raw.slice(i + 1, i + 3);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) { out += String.fromCharCode(parseInt(hex, 16)); i += 2; }
        else out += 'x';
        break;
      }
      case 'u': {
        const hex = raw.slice(i + 1, i + 5);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) { out += String.fromCharCode(parseInt(hex, 16)); i += 4; }
        else out += 'u';
        break;
      }
      default: out += nxt; break;
    }
  }
  return out;
}

/** Lit une chaîne simple ('...' ou "...") et retourne { content, end } (end après le guillemet fermant). */
function lireChaineSimple(source, start, langue) {
  const quote = source[start];
  let i = start + 1;
  let raw = '';
  while (i < source.length) {
    const ch = source[i];
    if (ch === '\\') { raw += ch + (source[i + 1] ?? ''); i += 2; continue; }
    if (ch === quote) {
      const content = langue === LANGAGES.PY ? decoderChainePython(raw) : decoderChaineJs(raw);
      return { content, raw, end: i + 1, quote };
    }
    if (ch === '\n' && quote !== '`') return null;
    raw += ch;
    i++;
  }
  return null;
}

/** Ignore un template literal JS (avec ${...}) et retourne l'index après le backtick fermant. */
function ignorerTemplateJs(source, start) {
  let i = start + 1;
  while (i < source.length) {
    const ch = source[i];
    if (ch === '\\') { i += 2; continue; }
    if (ch === '`') return i + 1;
    if (ch === '$' && source[i + 1] === '{') {
      i = trouverFermetureAccolade(source, i + 1) + 1;
      continue;
    }
    i++;
  }
  return source.length;
}

function trouverFermetureAccolade(source, openIndex) {
  let depth = 0;
  let i = openIndex;
  while (i < source.length) {
    const ch = source[i];
    if (ch === "'" || ch === '"') { const s = lireChaineSimple(source, i, LANGAGES.JS); i = s ? s.end : i + 1; continue; }
    if (ch === '`') { i = ignorerTemplateJs(source, i); continue; }
    if (ch === '/' && source[i + 1] === '/') { const nl = source.indexOf('\n', i); i = nl === -1 ? source.length : nl + 1; continue; }
    if (ch === '/' && source[i + 1] === '*') { const end = source.indexOf('*/', i + 2); i = end === -1 ? source.length : end + 2; continue; }
    if (ch === '{') depth++;
    else if (ch === '}') { depth--; if (depth === 0) return i; }
    i++;
  }
  return source.length - 1;
}

/** Découpe un template JS `...${expr}...` en segments { type: 'lit', value } / { type: 'expr', value }. */
function lireTemplateJs(source, start) {
  let i = start + 1;
  const segments = [];
  let lit = '';
  const pushLit = () => { if (lit) { segments.push({ type: 'lit', value: lit }); lit = ''; } };
  while (i < source.length) {
    const ch = source[i];
    if (ch === '\\') {
      const nxt = source[i + 1] ?? '';
      // On décode les séquences usuelles ; \` et \$ restent littéraux.
      if (nxt === '`' || nxt === '$') { lit += nxt; }
      else {
        const decoded = decoderChaineJs(ch + nxt);
        lit += decoded;
      }
      i += 2;
      continue;
    }
    if (ch === '`') {
      pushLit();
      return { segments, end: i + 1 };
    }
    if (ch === '$' && source[i + 1] === '{') {
      pushLit();
      const close = trouverFermetureAccolade(source, i + 1);
      segments.push({ type: 'expr', value: source.slice(i + 2, close).trim() });
      i = close + 1;
      continue;
    }
    lit += ch;
    i++;
  }
  return { segments, end: source.length };
}

/** Découpe un f-string Python f"..." en segments. Retourne null si non supporté. */
function lireFStringPython(source, start) {
  const quote = source[start];
  if (quote !== '"' && quote !== "'") return null;
  let i = start + 1;
  const segments = [];
  let lit = '';
  const pushLit = () => { if (lit) { segments.push({ type: 'lit', value: lit }); lit = ''; } };
  while (i < source.length) {
    const ch = source[i];
    if (ch === '\\') {
      const nxt = source[i + 1] ?? '';
      lit += decoderChainePython(ch + nxt);
      i += 2;
      continue;
    }
    if (ch === quote) {
      pushLit();
      return { segments, end: i + 1 };
    }
    if (ch === '{') {
      if (source[i + 1] === '{') { lit += '{'; i += 2; continue; }
      pushLit();
      let depth = 1;
      let j = i + 1;
      while (j < source.length && depth > 0) {
        const c = source[j];
        if (c === "'" || c === '"') { const s = lireChaineSimple(source, j, LANGAGES.PY); j = s ? s.end : j + 1; continue; }
        if (c === '{') depth++;
        else if (c === '}') depth--;
        if (depth === 0) break;
        j++;
      }
      if (depth !== 0) return null;
      const rawExpr = source.slice(i + 1, j).trim();
      if (!rawExpr || /[!:](?![=])/.test(rawExpr.replace(/(['"])(?:\\.|(?!\1).)*\1/g, ''))) {
        return null; // format spec / conversion : non supporté
      }
      segments.push({ type: 'expr', value: rawExpr });
      i = j + 1;
      continue;
    }
    if (ch === '}' && source[i + 1] === '}') { lit += '}'; i += 2; continue; }
    lit += ch;
    i++;
  }
  return null;
}

/**
 * Trouve la fin d'une expression à partir de start.
 * mode 'statement' : s'arrête à ; ou fin de ligne (ou + en fin de ligne) ;
 * mode 'argument'  : s'arrête à , ou ) au niveau 0.
 */
function trouverFinExpression(source, start, mode = 'statement', langue = LANGAGES.JS) {
  let i = start;
  const stack = [];
  let lastNonSpace = '';
  while (i < source.length) {
    const ch = source[i];
    if (ch === "'" || ch === '"') {
      if (langue === LANGAGES.JS && ch === '"' && source.slice(i, i + 3) === '"""') {
        const end = source.indexOf('"""', i + 3);
        i = end === -1 ? source.length : end + 3;
        continue;
      }
      const s = lireChaineSimple(source, i, langue);
      if (!s) return i;
      i = s.end;
      lastNonSpace = ch;
      continue;
    }
    if (ch === '`' && langue === LANGAGES.JS) {
      i = ignorerTemplateJs(source, i);
      lastNonSpace = '`';
      continue;
    }
    if (langue === LANGAGES.JS && ch === '/' && source[i + 1] === '/') {
      const nl = source.indexOf('\n', i);
      i = nl === -1 ? source.length : nl;
      continue;
    }
    if (langue === LANGAGES.JS && ch === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i + 2);
      i = end === -1 ? source.length : end + 2;
      continue;
    }
    if (langue === LANGAGES.PY && ch === '#') {
      const nl = source.indexOf('\n', i);
      i = nl === -1 ? source.length : nl;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') { stack.push(ch); i++; lastNonSpace = ch; continue; }
    if (ch === ')' || ch === ']' || ch === '}') {
      if (stack.length === 0) return i;
      stack.pop();
      i++;
      lastNonSpace = ch;
      continue;
    }
    if (stack.length === 0) {
      if (ch === ';') return i;
      if (mode === 'argument' && (ch === ',' || ch === ')')) return i;
      if (ch === '\n') {
        if (lastNonSpace === '+' || lastNonSpace === '\\' || (langue === LANGAGES.JS && lastNonSpace === ',')) {
          i++;
          continue;
        }
        // Une expression concaténée peut continuer à la ligne suivante avec un + en tête.
        let j = i + 1;
        while (j < source.length && (source[j] === ' ' || source[j] === '\t' || source[j] === '\r')) j++;
        if (source[j] === '+') { i = j + 1; continue; }
        return i;
      }
    }
    if (ch !== ' ' && ch !== '\t' && ch !== '\r' && ch !== '\n') lastNonSpace = ch;
    i++;
  }
  return i;
}

function decouperPlus(source, start, end) {
  const terms = [];
  let i = start;
  let termStart = start;
  const stack = [];
  while (i < end) {
    const ch = source[i];
    if (ch === "'" || ch === '"') { const s = lireChaineSimple(source, i, LANGAGES.JS); i = s ? s.end : i + 1; continue; }
    if (ch === '`') { i = ignorerTemplateJs(source, i); continue; }
    if (ch === '(' || ch === '[' || ch === '{') { stack.push(ch); i++; continue; }
    if (ch === ')' || ch === ']' || ch === '}') { stack.pop(); i++; continue; }
    if (ch === '+' && stack.length === 0) {
      if (source[i + 1] === '+' || source[i - 1] === '+') { i++; continue; }
      terms.push({ start: termStart, end: i });
      i++;
      termStart = i;
      continue;
    }
    i++;
  }
  terms.push({ start: termStart, end });
  return terms;
}

function decouperPlusPython(source, start, end) {
  const terms = [];
  let i = start;
  let termStart = start;
  const stack = [];
  while (i < end) {
    const ch = source[i];
    if (ch === "'" || ch === '"') {
      const prefixed = i > start && /[fFrRbBuU]/.test(source[i - 1]) && !/[A-Za-z0-9_]/.test(source[i - 2] || '');
      if (prefixed || /[fFrRbBuU]/.test(ch)) { /* géré par l'appelant */ }
      const q = source[i];
      let j = i + 1;
      while (j < end) {
        if (source[j] === '\\') { j += 2; continue; }
        if (source[j] === q) { j++; break; }
        j++;
      }
      i = j;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') { stack.push(ch); i++; continue; }
    if (ch === ')' || ch === ']' || ch === '}') { stack.pop(); i++; continue; }
    if (ch === '+' && stack.length === 0) {
      if (source[i + 1] === '+' || source[i - 1] === '+') { i++; continue; }
      terms.push({ start: termStart, end: i });
      i++;
      termStart = i;
      continue;
    }
    i++;
  }
  terms.push({ start: termStart, end });
  return terms;
}

function fusionnerLitteraux(segments) {
  const out = [];
  for (const seg of segments) {
    if (seg.type === 'lit') {
      if (out.length && out[out.length - 1].type === 'lit') out[out.length - 1].value += seg.value;
      else out.push({ type: 'lit', value: seg.value });
    } else if (seg.value) {
      out.push({ type: 'expr', value: seg.value });
    }
  }
  return out;
}

/** Transforme des segments (littéraux + expressions) en SQL paramétré (?, valeurs). */
function segmentsVersSql(segmentsBruts) {
  const segs = fusionnerLitteraux(segmentsBruts.map(s => ({ ...s })));
  if (!segs.some(s => s.type === 'expr')) return null;

  // Retire les guillemets SQL qui encadrent une valeur interpolée : '${v}' → ?
  for (let i = 1; i < segs.length - 1; i++) {
    if (segs[i].type !== 'expr') continue;
    const prev = segs[i - 1];
    const next = segs[i + 1];
    if (prev?.type === 'lit' && next?.type === 'lit') {
      const q = prev.value.slice(-1);
      if ((q === "'" || q === '"') && next.value.startsWith(q)) {
        prev.value = prev.value.slice(0, -1);
        next.value = next.value.slice(1);
      }
    }
  }

  let sql = '';
  const values = [];
  let identifiantDynamique = false;
  for (const seg of segs) {
    if (seg.type === 'lit') { sql += seg.value; continue; }
    const before = sql;
    if (/\b(?:FROM|JOIN|INTO|UPDATE|TABLE|ORDER\s+BY|GROUP\s+BY|SELECT|SET)\s*$/i.test(before)) {
      identifiantDynamique = true;
    }
    sql += '?';
    values.push(seg.value.trim());
  }
  if (identifiantDynamique || values.length === 0) return null;
  if (!/\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b/i.test(sql)) return null;
  return { sql, values };
}

function segmentsDepuisExpression(source, start, end, langue) {
  const segments = [];
  const expr = source.slice(start, end).trim();
  const absStart = source.indexOf(expr, start);
  if (!expr) return null;

  if (langue === LANGAGES.JS) {
    if (expr.startsWith('`')) {
      const tpl = lireTemplateJs(source, absStart);
      if (!tpl || tpl.end > end + 1) return null;
      return tpl.segments;
    }
    const terms = decouperPlus(source, absStart, absStart + expr.length);
    for (const term of terms) {
      const raw = source.slice(term.start, term.end).trim();
      if (!raw) continue;
      if (raw.startsWith('`') && raw.endsWith('`')) {
        const tpl = lireTemplateJs(`x=${raw}`.slice(2), 0);
        if (!tpl) return null;
        segments.push(...tpl.segments);
      } else if (raw.startsWith("'") || raw.startsWith('"')) {
        const lit = lireChaineSimple(raw, 0, langue);
        if (!lit || lit.end !== raw.length) return null;
        segments.push({ type: 'lit', value: lit.content });
      } else {
        segments.push({ type: 'expr', value: raw });
      }
    }
    return segments;
  }

  // Python : f-string ou concaténation de chaînes / expressions
  if (/^[fF][rRbBuU]?["']/.test(expr) || /^[rRbBuU]?[fF]["']/.test(expr)) {
    const quoteIdx = expr.search(/["']/);
    const tpl = lireFStringPython(expr, quoteIdx);
    if (!tpl || tpl.end !== expr.length) return null;
    return tpl.segments;
  }
  if (/^["']/.test(expr)) {
    const lit = lireChaineSimple(expr, 0, langue);
    if (lit && lit.end === expr.length) return [{ type: 'lit', value: lit.content }];
  }
  const terms = decouperPlusPython(source, absStart, absStart + expr.length);
  for (const term of terms) {
    const raw = source.slice(term.start, term.end).trim();
    if (!raw) continue;
    if (/^[fF][rRbBuU]?["']/.test(raw) || /^[rRbBuU]?[fF]["']/.test(raw)) {
      const q = raw.search(/["']/);
      const tpl = lireFStringPython(raw, q);
      if (!tpl || tpl.end !== raw.length) return null;
      segments.push(...tpl.segments);
    } else if (/^[rRbBuU]?["']/.test(raw)) {
      const q = raw.search(/["']/);
      const lit = lireChaineSimple(raw.slice(q), 0, langue);
      if (!lit || q + lit.end !== raw.length) return null;
      segments.push({ type: 'lit', value: lit.content });
    } else {
      segments.push({ type: 'expr', value: raw });
    }
  }
  return segments;
}

/** Découpe les arguments d'un appel dont la parenthèse ouvrante est à openIndex. */
function argumentsAppel(source, openIndex) {
  const args = [];
  let i = openIndex + 1;
  let start = i;
  const stack = [];
  while (i < source.length) {
    const ch = source[i];
    if (ch === "'" || ch === '"') { const s = lireChaineSimple(source, i, LANGAGES.JS); i = s ? s.end : i + 1; continue; }
    if (ch === '`') { i = ignorerTemplateJs(source, i); continue; }
    if (ch === '(' || ch === '[' || ch === '{') { stack.push(ch); i++; continue; }
    if (ch === ')' || ch === ']' || ch === '}') {
      if (ch === ')' && stack.length === 0) {
        const text = source.slice(start, i).trim();
        if (text) args.push({ start: start + source.slice(start, i).indexOf(text), end: start + source.slice(start, i).lastIndexOf(text) + text.length, text });
        return { args, closeIndex: i };
      }
      stack.pop();
      i++;
      continue;
    }
    if (ch === ',' && stack.length === 0) {
      const text = source.slice(start, i).trim();
      if (text) args.push({ start: start + source.slice(start, i).indexOf(text), end: start + source.slice(start, i).lastIndexOf(text) + text.length, text });
      start = i + 1;
      i++;
      continue;
    }
    i++;
  }
  return { args, closeIndex: source.length };
}

// ── Validation de syntaxe (sans dépendance externe) ──────────────────────────

function validerSyntaxeJs(code) {
  const essayer = src => {
    try { new Function(src); return true; } catch (_) { return false; }
  };
  if (essayer(code)) return true;
  // Fallback modules ES : neutralise import/export pour pouvoir parser le reste.
  const stripped = code
    .replace(/^\s*import\s+[\s\S]*?(?:;|$)(?=\s*(?:\/\/|\/\*|$))/gm, '')
    .replace(/^\s*import\s+['"][^'"]+['"]\s*;?/gm, '')
    .replace(/^\s*export\s+(?=(?:default\s+)?(?:async\s+)?(?:function|class|const|let|var)\b)/gm, '')
    .replace(/^\s*export\s*\{[^}]*\}\s*(?:from\s+['"][^'"]+['"])?\s*;?/gm, '')
    .replace(/^\s*export\s+default\s+/gm, 'const __vibecheck_default = ');
  return essayer(stripped);
}

function validerSyntaxePython(code) {
  let i = 0;
  const stack = [];
  let expectIndent = true;
  while (i < code.length) {
    const ch = code[i];
    if (ch === '#') {
      const nl = code.indexOf('\n', i);
      i = nl === -1 ? code.length : nl + 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const triple = code.slice(i, i + 3) === ch + ch + ch;
      const quote = triple ? ch + ch + ch : ch;
      i += quote.length;
      let closed = false;
      while (i < code.length) {
        if (code[i] === '\\') { i += 2; continue; }
        if (code.slice(i, i + quote.length) === quote) { i += quote.length; closed = true; break; }
        if (!triple && code[i] === '\n') return false;
        i++;
      }
      if (!closed) return false;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') { stack.push(ch); i++; continue; }
    if (ch === ')' || ch === ']' || ch === '}') {
      const open = stack.pop();
      if (!open || (open === '(' && ch !== ')') || (open === '[' && ch !== ']') || (open === '{' && ch !== '}')) return false;
      i++;
      continue;
    }
    if (ch === '\\') { i += 2; continue; }
    i++;
  }
  return stack.length === 0;
}

export function syntaxeValide(code, langue) {
  return langue === LANGAGES.PY ? validerSyntaxePython(code) : validerSyntaxeJs(code);
}

// ── Ajout d'imports sans doublon ─────────────────────────────────────────────

function ajouterImportJs(code, symbole, module) {
  if (new RegExp(`\\b${symbole}\\b`).test(code)) return code;
  const shebang = code.startsWith('#!') ? code.indexOf('\n') + 1 : 0;
  const estModule = /^\s*(?:import|export)\s/m.test(code);
  const ligne = estModule
    ? `import { ${symbole} } from '${module}';`
    : `const { ${symbole} } = require('${module}');`;
  const avant = code.slice(0, shebang);
  const apres = code.slice(shebang);
  return `${avant}${ligne}\n${apres}`;
}

function pythonImporte(code, module) {
  const escaped = echapperRegex(module);
  return new RegExp(`^\\s*(?:import\\s+[^\\n]*\\b${escaped}\\b|from\\s+${escaped}\\b)`, 'm').test(code);
}

function ajouterImportPython(code, module, ligneImport) {
  if (pythonImporte(code, module)) return code;
  const lines = code.split('\n');
  let idx = 0;
  // shebang / encoding
  while (idx < lines.length && /^#.*(?:coding|encoding)/i.test(lines[idx])) idx++;
  if (idx === 0 && lines[0]?.startsWith('#!')) idx = 1;
  // docstring de module
  if (idx < lines.length && /^\s*(?:[rRuUbBfF]{0,2})("""|''')/.test(lines[idx])) {
    const quote = lines[idx].match(/("""|''')/)[1];
    if (lines[idx].includes(quote, lines[idx].indexOf(quote) + 3)) {
      idx++;
    } else {
      idx++;
      while (idx < lines.length && !lines[idx].includes(quote)) idx++;
      if (idx < lines.length) idx++;
    }
  }
  // imports existants en tête
  while (idx < lines.length) {
    const l = lines[idx].trim();
    if (!l || l.startsWith('#')) { idx++; continue; }
    if (/^(?:import\s|from\s+\S+\s+import\s)/.test(lines[idx])) { idx++; continue; }
    break;
  }
  lines.splice(idx, 0, ligneImport);
  return lines.join('\n');
}

// ── Modules, imports et accès utilisateur (JavaScript) ───────────────────────

const RE_ACCES_REQUETE = String.raw`(?:req|request)\s*(?:\.|\?\.)\s*(?:body|query|params)\s*(?:(?:\.|\?\.)\s*[A-Za-z_$][\w$]*|\[[^\]]+\])+`;

function analyserImportsJs(code, module) {
  const mod = echapperRegex(module);
  const info = { namespace: [], nommes: new Map(), requiresNommes: [], importsNommes: [] };
  let m;
  const reNsRequire = new RegExp(`\\b(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*require\\s*\\(\\s*['"](?:node:)?${mod}['"]\\s*\\)`, 'g');
  while ((m = reNsRequire.exec(code))) {
    if (!info.namespace.some(x => x.nom === m[1])) info.namespace.push({ nom: m[1], genre: 'require' });
  }
  const reNamedRequire = new RegExp(`\\b(?:const|let|var)\\s*\\{([^}]*)\\}\\s*=\\s*require\\s*\\(\\s*['"](?:node:)?${mod}['"]\\s*\\)`, 'g');
  while ((m = reNamedRequire.exec(code))) {
    info.requiresNommes.push({
      braceStart: m.index + m[0].indexOf('{'),
      braceEnd: m.index + m[0].indexOf('}')
    });
    for (const part of m[1].split(',')) {
      const mm = part.trim().match(/^([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?$/);
      if (mm) info.nommes.set(mm[1], mm[2] || mm[1]);
    }
  }
  const ajouterNommes = (list, contenu, mapping) => {
    for (const part of contenu.split(',')) {
      const mm = part.trim().match(mapping);
      if (mm) info.nommes.set(mm[1], mm[2] || mm[1]);
    }
  };
  const reImportMixte = new RegExp(`\\bimport\\s+([A-Za-z_$][\\w$]*)\\s*,\\s*\\{([^}]*)\\}\\s*from\\s+['"](?:node:)?${mod}['"]`, 'g');
  while ((m = reImportMixte.exec(code))) {
    if (!info.namespace.some(x => x.nom === m[1])) info.namespace.push({ nom: m[1], genre: 'import' });
    info.importsNommes.push({
      braceStart: m.index + m[0].indexOf('{'),
      braceEnd: m.index + m[0].indexOf('}')
    });
    ajouterNommes(info.importsNommes, m[2], /^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/);
  }
  const reNsImport = new RegExp(`\\bimport\\s+(?:\\*\\s+as\\s+)?([A-Za-z_$][\\w$]*)\\s+from\\s+['"](?:node:)?${mod}['"]`, 'g');
  while ((m = reNsImport.exec(code))) {
    if (!info.namespace.some(x => x.nom === m[1])) info.namespace.push({ nom: m[1], genre: 'import' });
  }
  const reNamedImport = new RegExp(`\\bimport\\s*\\{([^}]*)\\}\\s*from\\s+['"](?:node:)?${mod}['"]`, 'g');
  while ((m = reNamedImport.exec(code))) {
    info.importsNommes.push({
      braceStart: m.index + m[0].indexOf('{'),
      braceEnd: m.index + m[0].indexOf('}')
    });
    ajouterNommes(info.importsNommes, m[1], /^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/);
  }
  return info;
}

function ajouterNamespaceJs(code, module, ident) {
  const shebang = code.startsWith('#!') ? code.indexOf('\n') + 1 : 0;
  const estModule = /^\s*(?:import|export)\s/m.test(code);
  const ligne = estModule ? `import ${ident} from '${module}';` : `const ${ident} = require('${module}');`;
  return code.slice(0, shebang) + ligne + '\n' + code.slice(shebang);
}

function assurerImportNommeJs(code, module, symbole) {
  const info = analyserImportsJs(code, module);
  if (info.nommes.has(symbole)) return { code, ident: info.nommes.get(symbole) };
  const ajouterDans = (list) => {
    if (!list.length) return null;
    const e = list[0];
    const inner = code.slice(e.braceStart + 1, e.braceEnd).trim();
    const newInner = inner ? ` ${inner}, ${symbole} ` : ` ${symbole} `;
    return code.slice(0, e.braceStart + 1) + newInner + code.slice(e.braceEnd);
  };
  const avecRequire = ajouterDans(info.requiresNommes);
  if (avecRequire !== null) return { code: avecRequire, ident: symbole };
  const avecImport = ajouterDans(info.importsNommes);
  if (avecImport !== null) return { code: avecImport, ident: symbole };
  const shebang = code.startsWith('#!') ? code.indexOf('\n') + 1 : 0;
  const estModule = /^\s*(?:import|export)\s/m.test(code);
  const ligne = estModule ? `import { ${symbole} } from '${module}';` : `const { ${symbole} } = require('${module}');`;
  return { code: code.slice(0, shebang) + ligne + '\n' + code.slice(shebang), ident: symbole };
}

function trouverFermetureParenthese(source, openIndex) {
  let depth = 0;
  let i = openIndex;
  while (i < source.length) {
    const ch = source[i];
    if (ch === "'" || ch === '"') { const s = lireChaineSimple(source, i, LANGAGES.JS); i = s ? s.end : i + 1; continue; }
    if (ch === '`') { i = ignorerTemplateJs(source, i); continue; }
    if (ch === '/' && source[i + 1] === '/') { const nl = source.indexOf('\n', i); i = nl === -1 ? source.length : nl + 1; continue; }
    if (ch === '/' && source[i + 1] === '*') { const end = source.indexOf('*/', i + 2); i = end === -1 ? source.length : end + 2; continue; }
    if (ch === '(') depth++;
    else if (ch === ')') { depth--; if (depth === 0) return i; }
    i++;
  }
  return source.length - 1;
}

// ── Correctif SQL ────────────────────────────────────────────────────────────

function placerParamsJs(source, openIndex, paramsTexte) {
  const { args, closeIndex } = argumentsAppel(source, openIndex);
  if (!args.length) return null;
  const edits = [];
  if (args.length === 1) {
    edits.push({ start: args[0].end, end: args[0].end, text: `, ${paramsTexte}` });
  } else {
    const second = args[1];
    const texte = second.text;
    const callback = /^(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/.test(texte)
      || (args.length === 2 && /^[A-Za-z_$][\w$]*$/.test(texte) && !/^\[/.test(texte));
    const tableau = texte.startsWith('[');
    if (tableau) {
      edits.push({ start: second.start, end: second.end, text: paramsTexte });
    } else if (callback) {
      edits.push({ start: second.start, end: second.start, text: `${paramsTexte}, ` });
    } else {
      edits.push({ start: second.start, end: second.end, text: paramsTexte });
    }
  }
  return { edits, closeIndex };
}

function placerParamsPython(source, openIndex, paramsTexte) {
  const { args, closeIndex } = argumentsAppel(source, openIndex);
  if (!args.length) return null;
  const edits = [];
  if (args.length === 1) {
    edits.push({ start: args[0].end, end: args[0].end, text: `, ${paramsTexte}` });
  } else {
    edits.push({ start: args[1].start, end: args[1].end, text: paramsTexte });
  }
  return { edits, closeIndex };
}

function corrigerSql(code, langue, finding) {
  const ligne = bornesLigne(code, finding.line);
  const lineText = ligne.text;
  if (!lineText.trim()) return null;
  const estPy = langue === LANGAGES.PY;

  // 1) Affectation : `query = <expression SQL>`
  let assignMatch = null;
  if (estPy) {
    assignMatch = lineText.match(/^([ \t]*[A-Za-z_]\w*[ \t]*=[ \t]*)/);
    if (assignMatch) {
      const rhsStartAbs = ligne.start + assignMatch[0].length;
      const rhsEndAbs = trouverFinExpression(code, rhsStartAbs, 'statement', langue);
      const segments = segmentsDepuisExpression(code, rhsStartAbs, rhsEndAbs, langue);
      const result = segments ? segmentsVersSql(segments) : null;
      if (result) {
        const varName = assignMatch[0].split('=')[0].trim();
        const exprCode = JSON.stringify(result.sql);
        const exprEnd = rhsEndAbs;
        let candidate = code.slice(0, rhsStartAbs) + exprCode + code.slice(exprEnd);
        const delta = exprCode.length - (exprEnd - rhsStartAbs);
        // Chercher l'appel d'exécution après l'affectation (candidat décalé).
        const callRe = new RegExp(`\\b(?:execute|executemany)\\s*\\(\\s*${echapperRegex(varName)}\\b`, 'g');
        callRe.lastIndex = exprEnd + delta;
        const callMatch = callRe.exec(candidate);
        if (callMatch) {
          const openIndex = candidate.indexOf('(', callMatch.index);
          const placed = placerParamsPython(candidate, openIndex, `(${result.values.join(', ')},)`);
          if (placed) {
            const final = appliquerEditions(candidate, placed.edits);
            return {
              code: final,
              label: 'Requête SQL paramétrée (valeurs transmises à l’appel)',
              avant: lineText.trim(),
              apres: final.slice(ligne.start, ligne.start + 240).split('\n')[0].trim()
            };
          }
        }
        return null;
      }
    }
  } else {
    assignMatch = lineText.match(/^([ \t]*(?:(?:const|let|var)[ \t]+)?[A-Za-z_$][\w$]*[ \t]*=[ \t]*)/);
    if (assignMatch) {
      const rhsStartAbs = ligne.start + assignMatch[0].length;
      const rhsEndAbs = trouverFinExpression(code, rhsStartAbs, 'statement', langue);
      const segments = segmentsDepuisExpression(code, rhsStartAbs, rhsEndAbs, langue);
      const result = segments ? segmentsVersSql(segments) : null;
      if (result) {
        const varName = (assignMatch[0].match(/([A-Za-z_$][\w$]*)[ \t]*=[ \t]*$/) || [])[1];
        const exprCode = JSON.stringify(result.sql);
        let candidate = code.slice(0, rhsStartAbs) + exprCode + code.slice(rhsEndAbs);
        const delta = exprCode.length - (rhsEndAbs - rhsStartAbs);
        if (!varName) return null;
        const callRe = new RegExp(`\\.(?:all|get|run|each|exec|execute|query|prepare)\\s*\\(\\s*${echapperRegex(varName)}\\b`, 'g');
        callRe.lastIndex = rhsEndAbs + delta;
        const callMatch = callRe.exec(candidate);
        if (callMatch) {
          const openIndex = candidate.indexOf('(', callMatch.index);
          const placed = placerParamsJs(candidate, openIndex, `[${result.values.join(', ')}]`);
          if (placed) {
            const final = appliquerEditions(candidate, placed.edits);
            return {
              code: final,
              label: 'Requête SQL paramétrée (valeurs transmises à l’appel)',
              avant: lineText.trim(),
              apres: final.slice(ligne.start, ligne.start + 260).split('\n')[0].trim()
            };
          }
        }
        return null;
      }
    }
  }

  // 2) Appel direct : db.query(`... ${x}`) / cursor.execute(f"...") etc.
  const callPattern = estPy
    ? /\b(?:execute|executemany)\s*\(/
    : /\.(?:query|all|get|run|each|execute|exec|prepare)\s*\(/;
  const callMatch = callPattern.exec(lineText);
  if (callMatch) {
    const openIndex = ligne.start + callMatch.index + callMatch[0].length - 1;
    const { args } = argumentsAppel(code, openIndex);
    if (args.length) {
      const first = args[0];
      const segments = segmentsDepuisExpression(code, first.start, first.end, langue);
      const result = segments ? segmentsVersSql(segments) : null;
      if (result) {
        const firstEdit = { start: first.start, end: first.end, text: JSON.stringify(result.sql) };
        const candidate = appliquerEditions(code, [firstEdit]);
        const paramsTexte = estPy ? `(${result.values.join(', ')},)` : `[${result.values.join(', ')}]`;
        const placed = estPy
          ? placerParamsPython(candidate, openIndex, paramsTexte)
          : placerParamsJs(candidate, openIndex, paramsTexte);
        if (placed) {
          const final = appliquerEditions(candidate, placed.edits);
          return {
            code: final,
            label: 'Requête SQL paramétrée (valeurs transmises à l’appel)',
            avant: lineText.trim(),
            apres: final.slice(ligne.start, ligne.start + 260).split('\n')[0].trim()
          };
        }
      }
    }
  }
  return null;
}

// ── Correctif commandes système (sans shell, tableau d'arguments) ────────────

function tokensDepuisSegments(segments, langue) {
  const segs = fusionnerLitteraux(segments.map(s => ({ ...s })));
  if (!segs.length) return null;
  const tokens = [];
  let current = [];
  const pousserPiece = (type, value) => { current.push({ type, value }); };
  const finaliser = () => {
    if (!current.length) return;
    tokens.push(current);
    current = [];
  };
  for (const seg of segs) {
    if (seg.type === 'expr') {
      pousserPiece('expr', seg.value);
      continue;
    }
    let buf = '';
    for (const ch of seg.value) {
      if (/\s/.test(ch)) {
        if (buf) { pousserPiece('lit', buf); buf = ''; }
        finaliser();
      } else {
        buf += ch;
      }
    }
    if (buf) pousserPiece('lit', buf);
  }
  finaliser();
  if (!tokens.length) return null;

  const exprVersTexte = (piece, dansTokenMixte) => {
    const v = piece.value;
    if (langue === LANGAGES.PY) {
      if (/^str\s*\(/.test(v)) return v;
      return dansTokenMixte ? `str(${v})` : v;
    }
    return v;
  };

  const rendus = tokens.map(pieces => {
    const litteraux = pieces.filter(p => p.type === 'lit');
    const expr = pieces.filter(p => p.type === 'expr');
    if (!expr.length) {
      return JSON.stringify(litteraux.map(p => p.value).join(''));
    }
    const mixte = litteraux.length > 0;
    const morceaux = [];
    let lit = '';
    for (const p of pieces) {
      if (p.type === 'lit') { lit += p.value; continue; }
      if (lit) { morceaux.push(JSON.stringify(lit)); lit = ''; }
      morceaux.push(exprVersTexte(p, mixte));
    }
    if (lit) morceaux.push(JSON.stringify(lit));
    return morceaux.join(' + ');
  });
  return rendus;
}

// ── NoSQL : typage String() des champs utilisateur dans un filtre ────────────

function corrigerNosql(code, langue, finding) {
  if (langue !== LANGAGES.JS) return null;
  const ligne = bornesLigne(code, finding.line);
  const noms = 'findOneAndUpdate|findOneAndDelete|findOneAndReplace|findOneAndRemove|findOne|findMany|findByIdAndUpdate|updateOne|updateMany|replaceOne|deleteOne|deleteMany|countDocuments|find|update|remove|count|exists|aggregate|where';
  const call = new RegExp(`\\.\\s*(?:${noms})\\s*\\(`).exec(ligne.text);
  if (!call) return null;
  const openIndex = ligne.start + call.index + call[0].length - 1;
  const { closeIndex } = argumentsAppel(code, openIndex);
  if (closeIndex >= code.length) return null;
  const span = code.slice(openIndex, closeIndex + 1);
  const reProp = new RegExp(`(^|[{,])(\\s*)([A-Za-z_$][\\w$]*|['"][^'"]+['"])(\\s*:\\s*)(${RE_ACCES_REQUETE})(?=\\s*[,}])`, 'g');
  const span2 = span.replace(reProp, '$1$2$3$4String($5)');
  if (span2 === span) return null;
  const final = code.slice(0, openIndex) + span2 + code.slice(closeIndex + 1);
  const finLigne = final.indexOf('\n', ligne.start);
  const apres = !span.includes('\n')
    ? final.slice(ligne.start, finLigne === -1 ? final.length : finLigne).trim()
    : span2.trim();
  return {
    code: final,
    label: 'Filtre NoSQL : champs utilisateur convertis avec String()',
    avant: ligne.text.trim(),
    apres
  };
}

// ── Jeton aléatoire : Math.random().toString(36) → crypto.randomBytes ────────

function corrigerRandom(code, langue, finding) {
  if (langue !== LANGAGES.JS) return null;
  const ligne = bornesLigne(code, finding.line);
  const m = /Math\s*\.\s*random\s*\(\s*\)\s*\.\s*toString\s*\(\s*36\s*\)/.exec(ligne.text);
  if (!m) return null;
  let end = ligne.start + m.index + m[0].length;
  // Consomme la suite de la chaîne (slice, substring, ...) pour la remplacer entièrement.
  while (true) {
    let i = end;
    while (i < code.length && /[ \t]/.test(code[i])) i++;
    if (code[i] !== '.') break;
    i++;
    while (i < code.length && /[ \t]/.test(code[i])) i++;
    const id = /^[A-Za-z_$][\w$]*/.exec(code.slice(i));
    if (!id) break;
    i += id[0].length;
    while (i < code.length && /[ \t]/.test(code[i])) i++;
    if (code[i] !== '(') break;
    const close = trouverFermetureParenthese(code, i);
    if (close <= i) break;
    end = close + 1;
  }
  const imports = analyserImportsJs(code, 'crypto');
  let remplacement;
  let ajoutImport = false;
  if (imports.namespace.length) {
    remplacement = `${imports.namespace[0].nom}.randomBytes(32).toString('hex')`;
  } else if (imports.nommes.has('randomBytes')) {
    remplacement = `${imports.nommes.get('randomBytes')}(32).toString('hex')`;
  } else {
    remplacement = "crypto.randomBytes(32).toString('hex')";
    ajoutImport = true;
  }
  const start = ligne.start + m.index;
  let final = code.slice(0, start) + remplacement + code.slice(end);
  const finLigne = final.indexOf('\n', ligne.start);
  const apres = final.slice(ligne.start, finLigne === -1 ? final.length : finLigne).trim();
  if (ajoutImport) final = ajouterNamespaceJs(final, 'crypto', 'crypto');
  return {
    code: final,
    label: 'Jeton aléatoire cryptographique (crypto.randomBytes)',
    avant: ligne.text.trim(),
    apres
  };
}

// ── Chemin : path.join(..., req.query.x) → path.basename(String(...)) ───────

function corrigerPath(code, langue, finding) {
  if (langue !== LANGAGES.JS) return null;
  const imports = analyserImportsJs(code, 'path');
  const namespaces = imports.namespace.map(x => x.nom);
  const joinLocal = imports.nommes.get('join');
  const basenameLocal = imports.nommes.get('basename');
  let namespaceUtilise = namespaces[0] || null;
  let ajoutImportPath = false;
  const patterns = [];
  for (const ns of namespaces) {
    patterns.push({ re: new RegExp(`(?<![\\w$.])${echapperRegex(ns)}\\s*\\.\\s*join\\s*\\(`, 'g'), type: 'ns' });
  }
  if (joinLocal) {
    patterns.push({ re: new RegExp(`(?<![\\w$.])${echapperRegex(joinLocal)}\\s*\\(`, 'g'), type: 'named' });
  }
  if (!namespaces.length) {
    patterns.push({ re: /(?<![\w$.])path\s*\.\s*join\s*\(/g, type: 'ns' });
  }
  const edits = [];
  const seen = new Set();
  const reAccesExact = new RegExp(`^${RE_ACCES_REQUETE}$`);
  for (const pat of patterns) {
    let m;
    while ((m = pat.re.exec(code))) {
      const openIndex = m.index + m[0].length - 1;
      if (seen.has(openIndex)) continue;
      seen.add(openIndex);
      const { args } = argumentsAppel(code, openIndex);
      for (const arg of args) {
        let expr = arg.text.trim();
        if (/^String\s*\(/.test(expr) && expr.endsWith(')')) {
          const inner = expr.replace(/^String\s*\(/, '').slice(0, -1).trim();
          if (reAccesExact.test(inner)) expr = inner;
        }
        if (!reAccesExact.test(expr)) continue;
        let prefixe;
        if (pat.type === 'named' && basenameLocal && !namespaceUtilise) {
          prefixe = basenameLocal;
        } else {
          if (!namespaceUtilise) { namespaceUtilise = 'path'; ajoutImportPath = true; }
          prefixe = `${namespaceUtilise}.basename`;
        }
        const newArg = `${prefixe}(String(${expr}))`;
        edits.push({ start: arg.start, end: arg.end, text: newArg, avant: arg.text.trim(), apres: newArg });
      }
    }
  }
  if (!edits.length) return null;
  let final = appliquerEditions(code, edits);
  if (ajoutImportPath) final = ajouterNamespaceJs(final, 'path', 'path');
  return {
    code: final,
    label: 'Chemin restreint via path.basename(String(...))',
    avant: edits[0].avant,
    apres: edits[0].apres
  };
}

// ── RCE JavaScript : exec(`cmd args ${x}`, cb) validé puis execFile ──────────

function echapperChaineJsSimple(valeur) {
  return String(valeur).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function corrigerRceJs(code, finding) {
  const ligne = bornesLigne(code, finding.line);
  const lineText = ligne.text;
  const callMatch = /^([ \t]*)(?:([A-Za-z_$][\w$]*)\s*\.\s*)?exec\s*\(/.exec(lineText);
  if (!callMatch) return null;
  const receiver = callMatch[2] || null;
  const openIndex = ligne.start + callMatch[0].length - 1;
  const { args, closeIndex } = argumentsAppel(code, openIndex);
  if (!args.length || closeIndex >= code.length) return null;
  if (code[args[0].start] !== '`') return null;
  const tpl = lireTemplateJs(code, args[0].start);
  if (!tpl || tpl.end !== args[0].end) return null;
  const segments = tpl.segments;
  const exprs = segments.filter(s => s.type === 'expr');
  if (exprs.length !== 1) return null;
  const expr = exprs[0].value.trim();
  if (!/^[A-Za-z_$][\w$]*(?:\s*(?:\.|\?\.)\s*[A-Za-z_$][\w$]*|\[[^\]]+\])*$/.test(expr)) return null;
  // Une seule variable, sans métacaractère shell dans les parties fixes.
  if (segments.some(s => s.type === 'lit' && /[|&;><$()\r\n]/.test(s.value))) return null;
  const tokens = [];
  let current = '';
  let exprEnCours = false;
  let exprCount = 0;
  for (const seg of segments) {
    if (seg.type === 'lit') {
      for (const ch of seg.value) {
        if (/\s/.test(ch)) {
          if (current) { tokens.push({ type: 'lit', value: current }); current = ''; }
          exprEnCours = false;
        } else {
          if (exprEnCours) return null; // littéral collé à l'expression : cas non simple
          current += ch;
        }
      }
    } else {
      if (current || exprEnCours || !tokens.length) return null;
      tokens.push({ type: 'expr', value: seg.value.trim() });
      exprCount++;
      exprEnCours = true;
    }
  }
  if (current) tokens.push({ type: 'lit', value: current });
  if (exprCount !== 1 || tokens[0]?.type !== 'lit') return null;
  if (!/\bres\b/.test(code)) return null;

  const importsCp = analyserImportsJs(code, 'child_process');
  const nsReceiver = receiver && importsCp.namespace.some(x => x.nom === receiver);
  let fonctionExecFile;
  let identExecFile = null;
  if (nsReceiver) {
    fonctionExecFile = `${receiver}.execFile`;
  } else {
    identExecFile = importsCp.nommes.get('execFile') || 'execFile';
    fonctionExecFile = identExecFile;
  }
  let varName = 'valeur';
  let suffixe = 2;
  while (new RegExp(`\\b${varName}\\b`).test(code)) varName = `valeur${suffixe++}`;
  const commande = `'${echapperChaineJsSimple(tokens[0].value)}'`;
  const argsRendus = tokens.slice(1).map(t => t.type === 'lit' ? `'${echapperChaineJsSimple(t.value)}'` : varName);
  const queue = code.slice(args[0].end, closeIndex);
  const appel = `${fonctionExecFile}(${commande}, [${argsRendus.join(', ')}]${queue})`;
  const indent = callMatch[1];
  const remplacement = `${indent}const ${varName} = String(${expr});\n`
    + `${indent}if (!/^[a-z0-9][a-z0-9.-]*$/i.test(${varName})) return res.status(400).end();\n`
    + `${indent}${appel}`;
  let final = code.slice(0, ligne.start) + remplacement + code.slice(closeIndex + 1);
  if (identExecFile) {
    final = assurerImportNommeJs(final, 'child_process', 'execFile').code;
  }
  return {
    code: final,
    label: 'Commande validée (liste blanche) puis exécutée avec execFile',
    avant: lineText.trim(),
    apres: remplacement.trimStart()
  };
}

function corrigerRce(code, langue, finding) {
  const ligne = bornesLigne(code, finding.line);
  const lineText = ligne.text;
  if (!lineText.trim()) return null;
  const estPy = langue === LANGAGES.PY;

  if (estPy) {
    // os.system(...)
    const osMatch = /\bos\.system\s*\(/.exec(lineText);
    if (osMatch) {
      const openIndex = ligne.start + osMatch.index + osMatch[0].length - 1;
      const { args, closeIndex } = argumentsAppel(code, openIndex);
      if (args.length >= 1) {
        const segments = segmentsDepuisExpression(code, args[0].start, args[0].end, langue);
        const tokens = segments ? tokensDepuisSegments(segments, langue) : null;
        if (tokens) {
          const replacement = `subprocess.run([${tokens.join(', ')}], check=True, capture_output=True)`;
          let final = remplacerPlage(code, ligne.start + osMatch.index, closeIndex + 1, replacement);
          final = ajouterImportPython(final, 'subprocess', 'import subprocess');
          return {
            code: final,
            label: 'Commande système sans shell (tableau d’arguments)',
            avant: lineText.trim(),
            apres: replacement
          };
        }
      }
    }
    // subprocess.run("...", shell=True) / call / Popen
    const subMatch = /\bsubprocess\.(run|call|Popen|check_call|check_output)\s*\(/.exec(lineText);
    if (subMatch) {
      const openIndex = ligne.start + subMatch.index + subMatch[0].length - 1;
      const { args, closeIndex } = argumentsAppel(code, openIndex);
      if (args.length >= 1) {
        const segments = segmentsDepuisExpression(code, args[0].start, args[0].end, langue);
        const tokens = segments ? tokensDepuisSegments(segments, langue) : null;
        if (tokens) {
          const methode = subMatch[1];
          const extras = args.slice(1)
            .map(a => a.text.trim())
            .filter(t => !/^shell\s*=\s*True$/i.test(t));
          const argsKw = methode === 'run'
            ? (extras.length ? extras : ['check=True', 'capture_output=True'])
            : extras;
          const replacement = `subprocess.${methode}([${tokens.join(', ')}]${argsKw.length ? ', ' + argsKw.join(', ') : ''})`;
          let final = remplacerPlage(code, ligne.start + subMatch.index, closeIndex + 1, replacement);
          final = ajouterImportPython(final, 'subprocess', 'import subprocess');
          return {
            code: final,
            label: 'Commande système sans shell (tableau d’arguments)',
            avant: lineText.trim(),
            apres: replacement
          };
        }
      }
    }
    return null;
  }

  // JavaScript : exec(`cmd ${x}`, cb) avec une seule variable → validation puis execFile
  const rceJs = corrigerRceJs(code, finding);
  if (rceJs) return rceJs;

  // JavaScript : exec("cmd " + x, ...) → execFile("cmd", [args], ...)
  const reExec = /(?:child_process\s*\.\s*)?\bexec\s*\(/g;
  let execMatch = null;
  let m;
  while ((m = reExec.exec(lineText)) !== null) {
    const avant = m.index > 0 ? lineText[m.index - 1] : '';
    if (avant === '.' && !/child_process\s*\.\s*$/.test(lineText.slice(0, m.index + 1))) continue;
    if (/[A-Za-z0-9_$]/.test(avant) && !/child_process\s*\.\s*$/.test(lineText.slice(0, m.index))) continue;
    execMatch = m;
    break;
  }
  if (!execMatch) return null;
  const openIndex = ligne.start + execMatch.index + execMatch[0].length - 1;
  const { args, closeIndex } = argumentsAppel(code, openIndex);
  if (!args.length) return null;
  const segments = segmentsDepuisExpression(code, args[0].start, args[0].end, langue);
  const tokens = segments ? tokensDepuisSegments(segments, langue) : null;
  if (!tokens || !tokens.length) return null;
  const commande = tokens[0];
  const argv = tokens.slice(1);
  const tail = code.slice(args[0].end, closeIndex).replace(/^\s*/, '');
  const queue = tail.startsWith(',') ? tail : '';
  const replacement = `execFile(${commande}, [${argv.join(', ')}]${queue})`;
  let final = remplacerPlage(code, ligne.start + execMatch.index, closeIndex + 1, replacement);
  final = ajouterImportJs(final, 'execFile', 'child_process');
  return {
    code: final,
    label: 'Commande système sans shell avec execFile (tableau d’arguments)',
    avant: lineText.trim(),
    apres: replacement
  };
}

// ── Secrets ──────────────────────────────────────────────────────────────────

function trouverRegle(ruleId) {
  try {
    const rules = typeof window !== 'undefined' && Array.isArray(window.OWASP_RULES) ? window.OWASP_RULES : null;
    return rules ? rules.find(r => r.id === ruleId) : null;
  } catch (_) { return null; }
}

function corrigerSecret(code, langue, finding) {
  const ligne = bornesLigne(code, finding.line);
  let lineText = ligne.text;
  if (!lineText.trim()) return null;
  const estPy = langue === LANGAGES.PY;
  let changed = false;
  let ajoutOs = false;
  let guard = 0;

  // Motif d'affectation ou de jeton en dur (proche de la règle engine sans la modifier).
  const secretRe = /(?:API_KEY|SECRET|TOKEN|PASSWORD|JWT_SECRET|PRIVATE_KEY|AWS_ACCESS_KEY_ID|ACCESS_KEY|SECRET_KEY|DATABASE_PASSWORD)\s*=\s*["'][a-zA-Z0-9_\-.!@#$%^&*]{8,}["']|["'](ghp_[a-zA-Z0-9]{36}|AKIA[0-9A-Z]{16}|eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})["']/i;

  while (guard++ < 10) {
    const match = secretRe.exec(lineText);
    if (!match) break;
    const texte = match[0];
    const assign = texte.match(/^([A-Za-z_$][\w$]*)(\s*=\s*)(["'])[\s\S]*\3$/);
    let remplacement;
    if (assign) {
      const envName = normaliserNomEnv(assign[1]);
      remplacement = `${assign[1]}${assign[2]}${estPy ? `os.environ.get("${envName}")` : `process.env.${envName}`}`;
      if (estPy) ajoutOs = true;
    } else {
      const quote = texte[0];
      const jeton = texte.slice(1, -1);
      const prefix = lineText.slice(0, match.index);
      const varAssign = prefix.match(/([A-Za-z_$][\w$]*)\s*=\s*$/);
      let envName;
      if (varAssign) envName = normaliserNomEnv(varAssign[1]);
      else if (jeton.startsWith('ghp_')) envName = 'GITHUB_TOKEN';
      else if (jeton.startsWith('AKIA')) envName = 'AWS_ACCESS_KEY_ID';
      else envName = 'JWT_SECRET';
      remplacement = estPy ? `os.environ.get("${envName}")` : `process.env.${envName}`;
      if (estPy) ajoutOs = true;
    }
    lineText = lineText.slice(0, match.index) + remplacement + lineText.slice(match.index + texte.length);
    changed = true;
    if (!secretRe.test(lineText)) break;
    secretRe.lastIndex = 0;
  }
  if (!changed) return null;
  let final = code.slice(0, ligne.start) + lineText + code.slice(ligne.end);
  if (estPy && ajoutOs) final = ajouterImportPython(final, 'os', 'import os');
  return {
    code: final,
    label: estPy ? 'Secret déplacé vers os.environ' : 'Secret déplacé vers process.env',
    avant: ligne.text.trim(),
    apres: lineText.trim()
  };
}

// ── Hachage faible ───────────────────────────────────────────────────────────

const NOM_MOT_DE_PASSE = /passw(?:or)?d|passwd|passphrase|\bpwd|_pwd|pwd\b|mdp|mot_?de_?passe/i;

/** Vrai si la valeur hachée à la ligne de l'alerte est un mot de passe. */
function hacheUnMotDePasse(code, langue, finding) {
  const ligne = bornesLigne(code, finding.line);
  const suite = code.slice(ligne.start, ligne.start + 600);
  const valeurs = [];
  const lireArgument = (texte, motif) => {
    const appel = motif.exec(texte);
    const arg = appel && argumentsAppel(texte, appel.index + appel[0].length - 1).args[0];
    if (arg) valeurs.push(arg.text);
  };
  const instruction = suite.split(';')[0];
  if (langue === LANGAGES.PY) lireArgument(suite, /\bhashlib\.(?:md5|sha1)\s*\(/i);
  else lireArgument(instruction, /\.\s*update\s*\(/);
  const cible = ligne.text.match(/([A-Za-z_$][\w$]*)\s*=(?!=)/)?.[1];
  if (cible) {
    valeurs.push(cible);
    // const h = crypto.createHash('md5'); h.update(valeur)
    lireArgument(suite, new RegExp(`(?<![\\w$])${echapperRegex(cible)}\\.update\\s*\\(`));
  }
  // Variable intermédiaire : const v = req.body.password
  const nom = valeurs[0]?.match(/^[A-Za-z_$][\w$]*/)?.[0];
  if (nom) {
    const origines = [...code.slice(0, ligne.start).matchAll(new RegExp(`(?<![\\w$.])${echapperRegex(nom)}\\s*=(?!=)([^\\n;]*)`, 'g'))];
    if (origines.length) valeurs.push(origines.at(-1)[1]);
  }
  const zone = fonctionConcernee(code, langue === LANGAGES.PY ? 'a.py' : 'a.js', finding.line);
  const entete = zone && code.split('\n')[zone.debut - 1].match(/\b(?:function|def|const|let|var)\s+([\w$]+)/)?.[1];
  if (entete) valeurs.push(entete);
  return valeurs.some(v => NOM_MOT_DE_PASSE.test(v));
}

function corrigerWeakCrypto(code, langue, finding) {
  if (hacheUnMotDePasse(code, langue, finding)) return null; // SHA-256 est trop rapide : correction guidée
  const ligne = bornesLigne(code, finding.line);
  const lineText = ligne.text;
  let newLine = lineText;
  if (langue === LANGAGES.PY) {
    newLine = newLine.replace(/\bhashlib\.(?:md5|sha1)\s*\(/gi, 'hashlib.sha256(');
  } else {
    newLine = newLine.replace(/createHash\s*\(\s*(['"])(?:md5|sha1)\1\s*\)/gi, (m, q) => `createHash(${q}sha256${q})`);
  }
  if (newLine === lineText) return null;
  return {
    code: code.slice(0, ligne.start) + newLine + code.slice(ligne.end),
    label: 'MD5/SHA-1 remplacé par SHA-256',
    avant: lineText.trim(),
    apres: newLine.trim(),
    recommandation: 'Pour un mot de passe haché, préférez bcrypt ou argon2 ; SHA-256 reste adapté aux empreintes d’intégrité.'
  };
}

// ── XSS : échappement HTML de res.send / res.write ───────────────────────────

const HELPER_ESCAPE_HTML = `function _vibecheckEchapperHtml(valeur) {
  return String(valeur)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}`;

const DEJA_SUR = /^(?:_vibecheckEchapperHtml|escapeHtml|encodeURIComponent|Number|parseInt|parseFloat)\s*\([^()]*\)$|^\d+(?:\.\d+)?$/;
// Échapper < > & " ' n'y suffit pas : code JavaScript, attribut sans guillemets, adresse de lien
const CONTEXTE_HTML_RISQUE = /<(?:script|style)\b[^>]*>(?:(?!<\/)[\s\S])*$|<[^>]*\s(?:on\w+\s*=[^>]*|[\w-]+\s*=\s*|(?:href|src|action|formaction)\s*=\s*["'])$/i;

/** Vrai si le terme contient, hors parenthèses, un opérateur moins prioritaire que + ou un commentaire. */
function termeAmbigu(terme) {
  let nu = terme.replace(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`/g, '0');
  if (/\/\/|\/\*/.test(nu)) return true;
  for (let avant = ''; avant !== nu;) {
    avant = nu;
    nu = nu.replace(/\([^()[\]{}]*\)|\[[^()[\]{}]*\]|\{[^()[\]{}]*\}/g, '');
  }
  return /[?|&<>=,;]/.test(nu.replace(/\?\./g, ''));
}

function corrigerXss(code, langue, finding) {
  if (langue !== LANGAGES.JS) return null;
  const ligne = bornesLigne(code, finding.line);
  const lineText = ligne.text;
  const callMatch = /\b(?:res|response|reply)\s*(?:\.\s*status\s*\([^()]*\)\s*)?\.\s*(?:send|write|end)\s*\(/.exec(lineText);
  if (!callMatch) return null;
  const arg = argumentsAppel(code, ligne.start + callMatch.index + callMatch[0].length - 1).args[0];
  if (!arg) return null;

  const termes = decouperPlus(code, arg.start, arg.end).map(t => code.slice(t.start, t.end).trim());
  const estTexte = t => /^["'`]/.test(t);
  // Sans chaîne parmi les deux premiers termes, + pourrait être une addition
  if (!termes.slice(0, 2).some(estTexte)) return null;

  const pieces = [];
  let html = ''; // HTML fixe qui précède la valeur
  let echappees = 0;
  const ajouterValeur = expr => {
    if (CONTEXTE_HTML_RISQUE.test(html)) return false;
    if (DEJA_SUR.test(expr)) pieces.push(expr);
    else { pieces.push(`_vibecheckEchapperHtml(${expr})`); echappees++; }
    html += 'x';
    return true;
  };
  for (const terme of termes) {
    if (terme.startsWith('`')) {
      const tpl = lireTemplateJs(terme, 0);
      if (!tpl || tpl.end !== terme.length) return null;
      for (const seg of tpl.segments) {
        if (seg.type === 'expr') { if (!ajouterValeur(seg.value)) return null; continue; }
        if (seg.value) pieces.push(JSON.stringify(seg.value));
        html += seg.value;
      }
    } else if (estTexte(terme)) {
      const lit = lireChaineSimple(terme, 0, langue);
      if (!lit || lit.end !== terme.length) return null;
      pieces.push(terme);
      html += lit.content;
    } else if (!terme || termeAmbigu(terme) || !ajouterValeur(terme)) return null;
  }
  if (!echappees) return null;

  const remplacement = pieces.join(' + ');
  let final = code.slice(0, arg.start) + remplacement + code.slice(arg.end);
  if (!/\b(?:function|const)\s+_vibecheckEchapperHtml\b/.test(final)) {
    final = `${final}${final.endsWith('\n') ? '' : '\n'}\n${HELPER_ESCAPE_HTML}\n`;
  }
  return {
    code: final,
    label: 'Échappement HTML des valeurs affichées',
    avant: lineText.trim(),
    apres: remplacement
  };
}

// ── Debug ────────────────────────────────────────────────────────────────────

function corrigerDebug(code, langue, finding) {
  const ligne = bornesLigne(code, finding.line);
  const lineText = ligne.text;
  let changed = false;
  const newLine = lineText.replace(
    /\b(?:(const|let|var)(\s+))?(debug)(\s*[:=]\s*)(true)\b/gi,
    (m, decl, sepDecl, ident, sep, val) => {
      changed = true;
      const bool = /^T/.test(val) ? 'False' : 'false';
      return `${decl || ''}${sepDecl || ''}${ident}${sep}${bool}`;
    }
  );
  if (!changed || newLine === lineText) return null;
  return {
    code: code.slice(0, ligne.start) + newLine + code.slice(ligne.end),
    label: 'Mode debug désactivé',
    avant: lineText.trim(),
    apres: newLine.trim()
  };
}

// ── Cookies ──────────────────────────────────────────────────────────────────

function corrigerCookie(code, langue, finding) {
  if (langue !== LANGAGES.JS) return null;
  const ligne = bornesLigne(code, finding.line);
  const lineText = ligne.text;
  const callMatch = /res\.cookie\s*\(/.exec(lineText);
  if (!callMatch) return null;
  const openIndex = ligne.start + callMatch.index + callMatch[0].length - 1;
  const { args, closeIndex } = argumentsAppel(code, openIndex);
  if (args.length < 2) return null;
  const flags = [];
  if (args.length >= 3) {
    const third = args[2].text.trim();
    if (!third.startsWith('{') || !third.endsWith('}')) return null;
    let inner = third.slice(1, -1).trim();
    // Retire les attributs que l'on réécrit, conserve les autres options.
    inner = inner
      .replace(/(^|,)\s*(?:httpOnly|secure|sameSite)\s*:\s*(?:true|false|['"][^'"]*['"])\s*/gi, '$1')
      .replace(/^\s*,+/, '')
      .replace(/,+\s*$/, '')
      .trim();
    if (inner) flags.push(...inner.split(',').map(s => s.trim()).filter(Boolean));
  }
  flags.push('httpOnly: true', 'secure: true', "sameSite: 'strict'");
  const replacement = `res.cookie(${args[0].text}, ${args[1].text}, { ${flags.join(', ')} })`;
  const final = remplacerPlage(code, ligne.start + callMatch.index, closeIndex + 1, replacement);
  return {
    code: final,
    label: 'Cookie sécurisé (HttpOnly, Secure, SameSite)',
    avant: lineText.trim(),
    apres: replacement
  };
}

// ── CORS ─────────────────────────────────────────────────────────────────────

function corrigerCors(code, langue, finding) {
  if (langue !== LANGAGES.JS) return null;
  const ligne = bornesLigne(code, finding.line);
  const lineText = ligne.text;
  let newLine = lineText.replace(
    /\borigin\s*:\s*(['"])\*\1/gi,
    (m) => "origin: ['https://mon-domaine.com']"
  );
  newLine = newLine.replace(
    /(['"]Access-Control-Allow-Origin['"]\s*,\s*)(['"])\*\2/gi,
    (m, p1, q) => `${p1}${q}https://mon-domaine.com${q}`
  );
  if (newLine === lineText) return null;
  return {
    code: code.slice(0, ligne.start) + newLine + code.slice(ligne.end),
    label: 'Origine CORS restreinte à une liste blanche',
    avant: lineText.trim(),
    apres: newLine.trim()
  };
}

// ── Journalisation des erreurs (catch silencieux) ─────────────────────────────

function corrigerYaml(code, langue, finding) {
  if (langue !== LANGAGES.PY) return null;
  const ligne = bornesLigne(code, finding.line);
  const lineText = ligne.text;
  const callMatch = /\byaml\.(?:unsafe_load|load)\s*\(/.exec(lineText);
  if (!callMatch) return null;
  const openIndex = ligne.start + callMatch.index + callMatch[0].length - 1;
  const { args, closeIndex } = argumentsAppel(code, openIndex);
  if (!args.length) return null;
  const premier = args[0].text.trim();
  // Retire Loader=... non sûr tout en conservant le premier argument
  const autres = args.slice(1).map(a => a.text.trim()).filter(t => !/^Loader\s*=/i.test(t));
  if (autres.length > 0) return null;
  const replacement = `yaml.safe_load(${premier})`;
  const final = remplacerPlage(code, ligne.start + callMatch.index, closeIndex + 1, replacement);
  return {
    code: final,
    label: 'Désérialisation YAML sécurisée (yaml.safe_load)',
    avant: lineText.trim(),
    apres: replacement
  };
}

function corrigerTls(code, langue, finding) {
  const ligne = bornesLigne(code, finding.line);
  const lineText = ligne.text;
  let newLine = lineText;
  if (langue === LANGAGES.PY) {
    newLine = newLine.replace(/\b(verify\s*=\s*)False\b/g, '$1True');
  } else {
    newLine = newLine.replace(/\b(rejectUnauthorized\s*:\s*)false\b/g, '$1true');
  }
  if (newLine === lineText) return null;
  return {
    code: code.slice(0, ligne.start) + newLine + code.slice(ligne.end),
    label: 'Vérification du certificat TLS réactivée',
    avant: lineText.trim(),
    apres: newLine.trim()
  };
}

function corrigerLogging(code, langue, finding) {
  const ligne = bornesLigne(code, finding.line);
  const lineText = ligne.text;
  if (langue === LANGAGES.PY) {
    const reInline = /(\bexcept\b[^:\n]*:)([ \t]*)(return|pass)\b/i;
    const mInline = reInline.exec(lineText);
    if (mInline) {
      const varMatch = mInline[1].match(/\bas\s+([A-Za-z_]\w*)/);
      const call = varMatch ? `logging.exception(${varMatch[1]})` : 'logging.exception("Erreur")';
      const newLine = lineText.slice(0, mInline.index) + mInline[1] + ' ' + call + '; ' + mInline[3] + lineText.slice(mInline.index + mInline[0].length);
      let final = code.slice(0, ligne.start) + newLine + code.slice(ligne.end);
      final = ajouterImportPython(final, 'logging', 'import logging');
      return {
        code: final,
        label: 'Journalisation de l’erreur ajoutée',
        avant: lineText.trim(),
        apres: newLine.trim()
      };
    }
    // Forme multi-lignes : except ...:\n    pass / return
    const mHeader = /^([ \t]*)(except\b[^:\n]*:)[ \t]*$/.exec(lineText);
    if (mHeader) {
      const lines = code.split('\n');
      const nextLine = lines[ligne.index + 1];
      if (nextLine && /^([ \t]+)(pass|return\b)/.test(nextLine)) {
        const bodyIndent = nextLine.match(/^([ \t]+)/)[1];
        const varMatch = mHeader[2].match(/\bas\s+([A-Za-z_]\w*)/);
        const call = varMatch ? `logging.exception(${varMatch[1]})` : 'logging.exception("Erreur")';
        if (!/\b(?:logging|logger)\./.test(nextLine)) {
          const insertPos = ligne.end + 1;
          let final = code.slice(0, insertPos) + `${bodyIndent}${call}\n` + code.slice(insertPos);
          final = ajouterImportPython(final, 'logging', 'import logging');
          return {
            code: final,
            label: 'Journalisation de l’erreur ajoutée (multi-lignes)',
            avant: `${lineText.trim()} ${nextLine.trim()}`,
            apres: `${lineText.trim()}\n${bodyIndent}${call}`
          };
        }
      }
    }
    return null;
  }
  const re = /\bcatch\s*\(\s*([A-Za-z_$][\w$]*)?\s*\)\s*(\{)([ \t]*)(return\b|res\.|next\()/;
  const m = re.exec(lineText);
  if (m) {
    const arg = m[1] ? m[1] : '"Erreur interceptée"';
    const newLine = lineText.slice(0, m.index) + m[0].replace(/(\{)([ \t]*)(return\b|res\.|next\()/, (x, brace, ws, kw) =>
      `${brace} console.error("[Audit Log]", ${arg});${ws}${kw}`
    ) + lineText.slice(m.index + m[0].length);
    return {
      code: code.slice(0, ligne.start) + newLine + code.slice(ligne.end),
      label: 'Journalisation de l’erreur ajoutée',
      avant: lineText.trim(),
      apres: newLine.trim()
    };
  }
  // Forme multi-lignes JS : catch (err) {\n    return ...
  const mCatch = /\bcatch\s*\(\s*([A-Za-z_$][\w$]*)?\s*\)\s*\{[ \t]*$/.exec(lineText);
  if (mCatch) {
    const lines = code.split('\n');
    const nextLine = lines[ligne.index + 1];
    if (nextLine && !/\b(?:console\.(?:error|warn)|logger\.|log\.)\b/.test(nextLine)) {
      const bodyIndent = (nextLine.match(/^([ \t]+)/) || [null, '    '])[1];
      const arg = mCatch[1] ? mCatch[1] : '"Erreur interceptée"';
      const insertPos = ligne.end + 1;
      const final = code.slice(0, insertPos) + `${bodyIndent}console.error("[Audit Log]", ${arg});\n` + code.slice(insertPos);
      return {
        code: final,
        label: 'Journalisation de l’erreur ajoutée (multi-lignes)',
        avant: lineText.trim(),
        apres: `${lineText.trim()}\n${bodyIndent}console.error("[Audit Log]", ${arg});`
      };
    }
  }
  return null;
}

// ── Aiguillage des correctifs ────────────────────────────────────────────────

function proposerCorrection(code, langue, finding) {
  switch (finding.ruleId) {
    case 'owasp.a03.sqli': return corrigerSql(code, langue, finding);
    case 'owasp.a03.nosql': return corrigerNosql(code, langue, finding);
    case 'owasp.a02.random': return corrigerRandom(code, langue, finding);
    case 'owasp.a01.path': return corrigerPath(code, langue, finding);
    case 'owasp.a03.rce': return corrigerRce(code, langue, finding);
    case 'owasp.a02.secrets': return corrigerSecret(code, langue, finding);
    case 'owasp.a02.weakcrypto': return corrigerWeakCrypto(code, langue, finding);
    case 'owasp.a03.xss': return corrigerXss(code, langue, finding);
    case 'owasp.a05.debug': return corrigerDebug(code, langue, finding);
    case 'owasp.a07.cookie': return corrigerCookie(code, langue, finding);
    case 'owasp.a05.cors': return corrigerCors(code, langue, finding);
    case 'owasp.a08.yaml': return corrigerYaml(code, langue, finding);
    case 'owasp.a02.tls': return corrigerTls(code, langue, finding);
    case 'owasp.a09.logging': return corrigerLogging(code, langue, finding);
    default: return null;
  }
}

function correctionAcceptee(avant, apres, cible) {
  const comptesAvant = compterSignatures(avant);
  const comptesApres = compterSignatures(apres);
  for (const [sig, count] of comptesApres) {
    if (count > (comptesAvant.get(sig) || 0)) return false; // nouvelle alerte (ou alerte réapparue)
  }
  const sigCible = signatureAlerte(cible);
  return (comptesApres.get(sigCible) || 0) < (comptesAvant.get(sigCible) || 0);
}

// ── Raisons et exemples pour les alertes restantes (manuelles) ───────────────

const AIDE_MANUELLE = {
  'owasp.a03.sqli': {
    raison: 'Construction SQL dynamique non reconnue ou identifiant dynamique : un paramétrage aveugle changerait la requête.',
    exemple: 'db.query("SELECT * FROM users WHERE id = ?", [id]);'
  },
  'owasp.a03.rce': {
    raison: 'Commande trop dynamique pour être convertie en tableau d’arguments sans changer le comportement.',
    exemple: 'subprocess.run(["ping", "-c", "1", host], check=True)'
  },
  'owasp.a02.secrets': {
    raison: 'Contexte du secret ambigu : déplacer la valeur manuellement vers une variable d’environnement.',
    exemple: 'process.env.API_KEY  //  ou  os.environ.get("API_KEY")'
  },
  'owasp.a02.weakcrypto': {
    raison: 'Remplacer manuellement l’algorithme faible par SHA-256, ou bcrypt/argon2 pour un mot de passe.',
    exemple: "crypto.createHash('sha256')"
  },
  'owasp.a03.xss': {
    raison: 'Échappement HTML automatique impossible sans changer le rendu (ex. innerHTML avec balises).',
    exemple: 'element.textContent = valeur;  //  ou échapper les caractères < > & " \''
  },
  'owasp.a01.idor': {
    aAdapter: true,
    raison: 'À adapter : contrôle d’accès métier — filtrer la requête par l’identifiant de session du client (WHERE id = ? AND client_id = ?).',
    exemple: "db.query('SELECT * FROM factures WHERE id = ? AND client_id = ?', [req.params.id, req.session.clientId]);"
  },
  'owasp.a01.path': {
    raison: 'Valider le chemin canonique et le restreindre à un dossier autorisé.',
    exemple: "const nom = path.basename(req.query.f); const cible = path.join(DOSSIER, nom);"
  },
  'owasp.a10.ssrf': {
    aAdapter: true,
    raison: 'À adapter : analyser l’URL avec new URL(), imposer https et une liste d’hôtes autorisés, et bloquer les redirections (maxRedirects: 0).',
    exemple: "const cible = new URL(req.query.url);\nconst HOTES_AUTORISES = new Set(['api.exemple.com']);\nif (cible.protocol !== 'https:' || !HOTES_AUTORISES.has(cible.hostname)) return res.status(400).end();\nconst reponse = await axios.get(cible.href, { maxRedirects: 0 });"
  },
  'owasp.a06.eval': {
    aAdapter: true,
    raison: 'À adapter : si la valeur attendue est un nombre, la convertir avec Number() et vérifier Number.isFinite ; sinon utiliser un traitement dédié (jamais eval).',
    exemple: 'const valeur = Number(req.query.expr);\nif (!Number.isFinite(valeur)) return res.status(400).end();\nres.json({ resultat: valeur }); // autre cas : traitement dédié, sans eval()'
  },
  'owasp.a03.nosql': {
    raison: 'Valider et caster les champs, puis retirer les opérateurs ($) des entrées utilisateur.',
    exemple: 'const filtre = { email: String(req.body.email) };'
  },
  'owasp.a05.debug': {
    raison: 'Désactiver debug manuellement (le motif n’a pas pu être réécrit sans risque).',
    exemple: 'DEBUG = False'
  },
  'owasp.a07.cookie': {
    raison: 'Ajouter manuellement les attributs httpOnly, secure et sameSite au cookie.',
    exemple: "res.cookie('auth_token', token, { httpOnly: true, secure: true, sameSite: 'strict' });"
  },
  'owasp.a05.cors': {
    raison: 'Restreindre Access-Control-Allow-Origin à une liste blanche de domaines de confiance.',
    exemple: "cors({ origin: ['https://mon-domaine.com'] })"
  },
  'owasp.a08.proto': {
    aAdapter: true,
    raison: 'À adapter : ne recopier que les clés autorisées dans une liste blanche (jamais __proto__, constructor, prototype).',
    exemple: "const CLES_AUTORISEES = ['nom', 'email'];\nconst donnees = Object.fromEntries(CLES_AUTORISEES.filter(k => k in req.body).map(k => [k, req.body[k]]));"
  },
  'owasp.a09.logging': {
    raison: 'Journaliser l’erreur dans le bloc catch/except pour conserver une trace d’audit.',
    exemple: 'console.error("[Audit Log]", err);  //  ou logging.exception(e)'
  },
  'owasp.a05.sensitivefile': {
    raison: 'Retirer le fichier sensible du dépôt et le stocker dans un gestionnaire de secrets.',
    exemple: 'Ajouter .env à .gitignore et charger les valeurs via variables d’environnement.'
  },
  'owasp.a08.yaml': {
    raison: 'Remplacer yaml.load() par yaml.safe_load() ou préciser un chargeur sûr (il n’y a pas de correction automatique sûre sans connaître le format attendu).',
    exemple: 'flux = yaml.safe_load(contenu)'
  },
  'owasp.a02.tls': {
    raison: 'Réactiver la vérification des certificats TLS : retirer verify=False / rejectUnauthorized: false / CERT_NONE, ou déclarer l’autorité de certification.',
    exemple: 'requests.get(url)  # verify=True par défaut ; new https.Agent({ rejectUnauthorized: true })'
  },
  'owasp.a01.redirect': {
    aAdapter: true,
    raison: 'À adapter : n’accepter que des chemins présents dans une liste blanche avant de rediriger.',
    exemple: "const CHEMINS_AUTORISES = new Set(['/accueil', '/profil', '/parametres']);\nconst destination = req.query.next;\nif (!CHEMINS_AUTORISES.has(destination)) return res.status(400).end();\nres.redirect(destination);"
  },
  'owasp.a02.random': {
    raison: 'Remplacer le générateur non cryptographique par un générateur sûr (crypto.randomBytes / secrets) pour les jetons et codes OTP.',
    exemple: "const jeton = crypto.randomBytes(24).toString('hex');  //  ou secrets.token_urlsafe(32) en Python"
  },
  'owasp.a03.ssti': {
    raison: 'Ne pas construire de gabarit Jinja depuis une entrée utilisateur : utiliser render_template() avec un fichier fixe et passer les valeurs en variables.',
    exemple: "return render_template('bonjour.html', nom=nom)"
  }
};

const RAISON_MOT_DE_PASSE = 'À adapter : un mot de passe demande un hachage lent avec un sel aléatoire, pas SHA-256. Adaptez aussi la connexion : relire le sel enregistré, recalculer, puis comparer. Les empreintes MD5/SHA-1 déjà enregistrées ne seront plus valables : prévoyez une réinitialisation des mots de passe.';
const AIDE_MOT_DE_PASSE = {
  [LANGAGES.JS]: {
    aAdapter: true,
    raison: RAISON_MOT_DE_PASSE,
    exemple: `// Inscription : enregistrer « sel:empreinte »
const sel = crypto.randomBytes(16).toString('hex');
const enregistre = sel + ':' + crypto.scryptSync(motDePasse, sel, 64).toString('hex');

// Connexion : retrouver l'utilisateur par son nom, puis comparer
const [selLu, empreinteLue] = utilisateur.motDePasse.split(':');
const calculee = crypto.scryptSync(motDePasse, selLu, 64);
const valide = crypto.timingSafeEqual(Buffer.from(empreinteLue, 'hex'), calculee);`
  },
  [LANGAGES.PY]: {
    aAdapter: true,
    raison: RAISON_MOT_DE_PASSE,
    exemple: `# Inscription : enregistrer le sel et l'empreinte
sel = os.urandom(16)
empreinte = hashlib.scrypt(mot_de_passe.encode(), salt=sel, n=2**14, r=8, p=1)

# Connexion : retrouver l'utilisateur par son nom, puis comparer
calculee = hashlib.scrypt(mot_de_passe.encode(), salt=sel_lu, n=2**14, r=8, p=1)
valide = hmac.compare_digest(calculee, empreinte_lue)`
  }
};

function choisirAide(finding, code, langue) {
  if (finding.ruleId === 'owasp.a02.weakcrypto' && code && hacheUnMotDePasse(code, langue, finding)) return AIDE_MOT_DE_PASSE[langue];
  return AIDE_MANUELLE[finding.ruleId];
}

function decrireManuelle(finding, code, langue) {
  const aide = choisirAide(finding, code, langue) || {
    raison: 'À corriger manuellement : correction automatique sûre indisponible, appliquer la correction recommandée manuellement.',
    exemple: finding.fix || 'Corriger manuellement selon la règle OWASP associée.'
  };
  return {
    ruleId: finding.ruleId,
    title: finding.title || finding.ruleId,
    severity: finding.severity || '',
    cwe: finding.cwe || '',
    line: finding.line,
    snippet: finding.snippet || '',
    statut: 'a_corriger_manuellement',
    aAdapter: Boolean(aide.aAdapter),
    raison: aide.raison,
    exemple: aide.exemple,
    fix: finding.fix || ''
  };
}

/**
 * Aide guidée « À adapter » pour une règle (null si aucun exemple guidé).
 * contexte facultatif { code, fichier, line } : aide propre à la ligne signalée.
 */
export function aideManuelle(ruleId, contexte = {}) {
  const { code = '', fichier = '', line } = contexte;
  const aide = choisirAide({ ruleId, line }, line ? code : '', detecterLangue(fichier, code));
  if (!aide) return null;
  return {
    ruleId,
    aAdapter: Boolean(aide.aAdapter),
    raison: aide.raison,
    exemple: aide.exemple
  };
}

function detecterFauxPositifsPossibles(findings, langue) {
  const out = [];
  for (const f of findings || []) {
    const snippet = String(f.snippet || '');
    let raison = '';
    if (f.ruleId === 'owasp.a03.sqli') {
      if (/\b(?:Number|parseInt|parseFloat)\s*\(|\bint\s*\(/.test(snippet)) {
        raison = 'La valeur interpolée semble convertie en nombre : injection SQL peu probable, à vérifier.';
      }
    } else if (f.ruleId === 'owasp.a06.eval') {
      if (/\beval\s*\(\s*['"]/.test(snippet)) {
        raison = 'eval() porte sur une chaîne littérale : risque faible mais pratique à éviter, à vérifier.';
      }
    } else if (f.ruleId === 'owasp.a01.idor') {
      // Ne minimise pas un IDOR par défaut : ne le signale comme faux positif possible
      // que si un indice réel de contrôle d'accès apparaît dans le code.
      if (/\b(?:req\.user|req\.session|current_user|session\[|get_jwt_identity|@login_required|exigerSession)\b/.test(snippet)) {
        raison = 'Un indice de contrôle d’accès apparaît à proximité : vérifier que le propriétaire de la ressource est bien contrôlé.';
      }
    } else if (f.ruleId === 'owasp.a09.logging') {
      if (langue === LANGAGES.PY ? /\b(?:logging|logger)\./.test(snippet) : /\bconsole\.(?:error|warn|log)\b/.test(snippet)) {
        raison = 'Le bloc semble déjà journaliser l’erreur : faux positif possible.';
      }
    }
    if (raison) out.push({ ruleId: f.ruleId, line: f.line, snippet, raison });
  }
  return out;
}

function analyserRisquesLogiques(code, langue) {
  const src = String(code ?? '');
  const conseils = [];
  if (langue === LANGAGES.JS) {
    if (/\bres\s*\.\s*status\s*\(\s*(?:4\d\d|5\d\d)\s*\)\s*\.\s*(?:send|json)\s*\([^)\n]*\berr\.(?:message|stack)\b/.test(src)) {
      conseils.push('Fuite d’erreur détectée : ne renvoyez pas err.message/err.stack au client. Journalisez l’erreur côté serveur (console.error) et retournez un message générique.');
    }
    if (/createHash\s*\([^)]+\)\s*\.update\s*\(\s*(['"])[^'"]+\1\s*\)/.test(src)) {
      conseils.push('Jeton prévisible détecté : hacher une chaîne fixe produit toujours le même jeton. Utilisez crypto.randomBytes(32).toString("hex").');
    }
    if (/app\.post\s*\(\s*['"][^'"]*login[^'"]*['"]/i.test(src) && !/\b(?:bcrypt|argon2|scryptSync|timingSafeEqual)\b/.test(src)) {
      conseils.push('Route de connexion sans vérification de mot de passe sûre détectée : vérifiez les identifiants avec un hachage salé (scrypt/bcrypt/argon2) et crypto.timingSafeEqual.');
    }
    if (/app\.(?:get|post|put|delete)\s*\(\s*['"][^'"]*(?:search-user|user-data|admin|profile)/i.test(src) && !/\b(?:req\.user|req\.session|exigerSession|isAuthenticated|verifyToken|jwt\.verify)\b/.test(src)) {
      conseils.push('Contrôle d’accès logique absent : protégez les routes sensibles par un middleware de session et vérifiez le rôle/propriétaire (anti-IDOR).');
    }
    if (/\bcatch\s*\([^)]*\)\s*\{[^}]*\}/.test(src)) {
      const hasSilentCatch = [...src.matchAll(/\bcatch\s*\([^)]*\)\s*\{([^}]*)\}/g)]
        .some(m => !/\b(?:console\.(?:error|warn)|logger\.|log\.)\b/.test(m[1]));
      if (hasSilentCatch) {
        conseils.push('Bloc catch sans journalisation détecté : ajoutez console.error(err) pour conserver une trace d’audit.');
      }
    }
    if (/\bexpress\s*\(\s*\)/.test(src)) {
      const manques = [];
      if (!/disable\s*\(\s*['"]x-powered-by['"]\s*\)/.test(src)) manques.push("app.disable('x-powered-by')");
      if (!/\bhelmet\b/.test(src)) manques.push('helmet');
      if (!/\brateLimit|express-rate-limit\b/.test(src)) manques.push('express-rate-limit');
      if (manques.length) {
        conseils.push(`Durcissement production recommandé : ajoutez ${manques.join(', ')}, HTTPS et NODE_ENV=production.`);
      }
    }
  } else if (langue === LANGAGES.PY) {
    if (/\bexcept\b[^:\n]*:\s*(?:\n[ \t]+(?:return\b|pass\b)|[ \t]*(?:return\b|pass\b))/.test(src)) {
      conseils.push('Bloc except silencieux détecté : journalisez l’exception avec logging.exception(...) pour conserver une trace d’audit.');
    }
    if (/@app\.route\s*\(\s*['"][^'"]*(?:login|admin|user|search)/i.test(src) && !/\b(?:login_required|current_user|session\.get|jwt_required)\b/.test(src)) {
      conseils.push('Contrôle d’accès logique à vérifier : protégez les routes sensibles par une vérification de session et d’autorisation (anti-IDOR).');
    }
  }
  return conseils;
}

// ── Point d'entrée public ────────────────────────────────────────────────────

/**
 * Corrige automatiquement et sûrement un code source.
 *
 * @param {string} code    Code source
 * @param {string} fichier Nom du fichier (extension utilisée pour le langage)
 * @returns {{
 *   code: string,
 *   fichier: string,
 *   langue: string,
 *   appliquees: Array<Object>,
 *   restantes: Array<Object>,
 *   recommandations: string[],
 *   fauxPositifsPossibles: Array<Object>,
 *   bilan: { alertesAvant: number, corrigees: number, manuelles: number, fauxPositifsPossibles: number, passages: number }
 * }}
 */
export function corriger(code, fichier = 'source.code') {
  const original = String(code ?? '');
  const nomFichier = String(fichier || 'source.code');
  const langue = detecterLangue(nomFichier, original);
  const findingsInitial = scanCode(original, nomFichier, null, { rigor: 'approfondi' });
  const alertesAvant = findingsInitial.length;

  let courant = original;
  let findings = findingsInitial;
  const appliquees = [];
  const recommandations = [];
  let tentatives = 0;
  let passages = 0;

  for (let pass = 0; pass < MAX_PASSES; pass++) {
    passages = pass + 1;
    // Les échecs d'un passage sont retentés au passage suivant si le code a
    // changé entre-temps (ex. une alerte multi-ligne voisine a disparu).
    const echecs = new Set();
    let modifieDansPasse = false;

    while (tentatives < MAX_TENTATIVES && appliquees.length < MAX_FIXES) {
      let applique = false;
      for (const finding of findings) {
        if (tentatives >= MAX_TENTATIVES) break;
        const cle = `${finding.ruleId}|${normaliserSnippet(finding.snippet)}`;
        if (echecs.has(cle)) continue;
        tentatives++;
        const fix = proposerCorrection(courant, langue, finding);
        if (!fix || typeof fix.code !== 'string' || fix.code === courant) { echecs.add(cle); continue; }
        if (!syntaxeValide(fix.code, langue)) { echecs.add(cle); continue; }
        const apresFindings = scanCode(fix.code, nomFichier, null, { rigor: 'approfondi' });
        if (!correctionAcceptee(findings, apresFindings, finding)) { echecs.add(cle); continue; }

        appliquees.push({
          ruleId: finding.ruleId,
          ruleIds: [finding.ruleId],
          label: fix.label,
          ligne: finding.line,
          line: finding.line,
          avant: fix.avant ?? finding.snippet ?? '',
          apres: fix.apres ?? '',
          ...(fix.recommandation ? { recommandation: fix.recommandation } : {})
        });
        if (fix.recommandation && !recommandations.includes(fix.recommandation)) {
          recommandations.push(fix.recommandation);
        }
        courant = fix.code;
        findings = apresFindings;
        applique = true;
        modifieDansPasse = true;
        break;
      }
      if (!applique) break;
    }

    if (!modifieDansPasse) break;
  }

  const restantes = findings.map(f => decrireManuelle(f, courant, langue));
  const fauxPositifsPossibles = detecterFauxPositifsPossibles(findings, langue);
  analyserRisquesLogiques(courant, langue).forEach(msg => {
    if (!recommandations.includes(msg)) recommandations.push(msg);
  });
  const corrigees = alertesAvant - findings.length;
  const statutGlobal = corrigees > 0
    ? (restantes.length === 0 ? 'complet' : 'partiel')
    : 'non_corrige';
  return {
    code: courant,
    fichier: nomFichier,
    langue,
    appliquees,
    restantes,
    recommandations,
    fauxPositifsPossibles,
    bilan: {
      alertesAvant,
      corrigees: Math.max(0, corrigees),
      manuelles: restantes.length,
      fauxPositifsPossibles: fauxPositifsPossibles.length,
      passages,
      statutGlobal
    }
  };
}

// ── Correctif proposé de l'extérieur (IA) : même validation que corriger() ───

const indentation = ligne => ligne.match(/^[ \t]*/)[0];

function zoneJs(code, ligne) {
  let ast;
  try {
    ast = parse(code, { sourceType: 'unambiguous', allowReturnOutsideFunction: true, errorRecovery: true, plugins: ['jsx'] });
  } catch (_) {
    return null;
  }
  const contient = n => n?.loc && n.loc.start.line <= ligne && n.loc.end.line >= ligne;
  const taille = n => n.loc.end.line - n.loc.start.line;
  const fonctions = [];
  const pile = [ast.program];
  while (pile.length) {
    const noeud = pile.pop();
    if (!contient(noeud)) continue;
    if (/Function|Method$/.test(noeud.type)) fonctions.push(noeud);
    for (const valeur of Object.values(noeud)) {
      if (Array.isArray(valeur)) pile.push(...valeur.filter(v => v?.type));
      else if (valeur?.type) pile.push(valeur);
    }
  }
  fonctions.sort((a, b) => taille(a) - taille(b));
  // Une petite fonction fléchée d'une ligne dit peu de chose : préférer celle qui l'entoure.
  const noeud = fonctions.find(n => taille(n) > 0) || fonctions[0] || ast.program.body.find(contient);
  return noeud ? { debut: noeud.loc.start.line, fin: noeud.loc.end.line } : null;
}

function zonePython(code, ligne) {
  const lignes = code.split('\n');
  const estDef = l => /^\s*(?:async\s+)?def\s/.test(l);
  const utile = l => l.trim() && !l.trim().startsWith('#');
  let debut = ligne - 1;
  if (!estDef(lignes[debut])) {
    let min = indentation(lignes[debut]).length;
    let i = debut - 1;
    for (; i >= 0; i--) {
      if (!utile(lignes[i]) || /^\s*[)\]}]/.test(lignes[i])) continue; // « ): » ferme une signature
      const retrait = indentation(lignes[i]).length;
      if (estDef(lignes[i]) && retrait < min) break;
      min = Math.min(min, retrait);
    }
    if (i >= 0) debut = i;
    else while (debut > 0 && /^\s/.test(lignes[debut])) debut--;
  }
  const base = indentation(lignes[debut]).length;
  const fonction = estDef(lignes[debut]);
  let fin = debut;
  for (let i = debut + 1; i < lignes.length; i++) {
    const complet = validerSyntaxePython(lignes.slice(debut, fin + 1).join('\n'));
    if (complet && utile(lignes[i]) && indentation(lignes[i]).length <= base) break;
    if (complet && !fonction && fin >= ligne - 1 && !/^\s/.test(lignes[i])) break;
    if (!complet || utile(lignes[i])) fin = i;
  }
  while (fonction && debut > 0 && /^\s*@/.test(lignes[debut - 1])) debut--;
  return fin >= ligne - 1 ? { debut: debut + 1, fin: fin + 1 } : null;
}

/** Lignes (à partir de 1) de la fonction qui contient la ligne ; null si le code ne peut pas être validé. */
export function fonctionConcernee(code, fichier, ligne) {
  const source = String(code ?? '');
  if (!Number.isInteger(ligne) || ligne < 1 || ligne > source.split('\n').length) return null;
  const langue = detecterLangue(fichier, source);
  if (!syntaxeValide(source, langue)) return null;
  return langue === LANGAGES.PY ? zonePython(source, ligne) : zoneJs(source, ligne);
}

/** Vrai si l'alerte fait partie de celles que corriger() laisse à la main. */
export function resteACorriger(plan, finding) {
  return (plan?.restantes || []).some(r => signatureAlerte(r) === signatureAlerte(finding));
}

/**
 * Remplace la zone et n'accepte le résultat que si la syntaxe est valide, si
 * l'alerte visée disparaît et si aucune nouvelle alerte n'apparaît.
 * finding null : suggestion de l'IA, inconnue du moteur ; sa disparition ne peut pas être vérifiée.
 */
export function validerCorrectif(code, fichier, finding, zone, remplacement) {
  const refus = raison => ({ ok: false, raison });
  const source = String(code ?? '');
  const langue = detecterLangue(fichier, source);
  const lignes = source.split('\n');
  const avant = lignes.slice(zone.debut - 1, zone.fin).join('\n');

  const nouvelles = String(remplacement ?? '').replace(/\r\n/g, '\n').split('\n');
  const base = indentation(lignes[zone.debut - 1]);
  const recue = indentation(nouvelles[0]);
  if (base !== recue && base.endsWith(recue)) {
    const manque = base.slice(0, base.length - recue.length);
    nouvelles.forEach((l, i) => { if (l.trim()) nouvelles[i] = manque + l; });
  }
  const apres = nouvelles.join('\n');
  if (!apres.trim() || apres === avant) return refus('l\'IA n\'a proposé aucun changement.');

  const resultat = [...lignes.slice(0, zone.debut - 1), apres, ...lignes.slice(zone.fin)].join('\n');
  if (!syntaxeValide(resultat, langue)) return refus('la syntaxe obtenue n\'est pas valide.');
  const alertesAvant = scanCode(source, fichier, null, { rigor: 'approfondi' });
  const alertesApres = scanCode(resultat, fichier, null, { rigor: 'approfondi' });
  if (!finding) {
    const compter = (liste, id) => liste.filter(f => f.ruleId === id).length;
    if (alertesApres.some(f => compter(alertesApres, f.ruleId) > compter(alertesAvant, f.ruleId))) {
      return refus('une nouvelle alerte apparaît.');
    }
  } else if (!correctionAcceptee(alertesAvant, alertesApres, finding)) {
    return refus('l\'alerte est toujours présente ou une nouvelle alerte apparaît.');
  }
  return { ok: true, code: resultat, avant, apres };
}

export default corriger;
