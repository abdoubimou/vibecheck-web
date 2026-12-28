/* VibeCheck — interactions de la landing publique.
   Aucune dépendance, aucun appel réseau pour le playground. */

(function () {
  'use strict';

  var THEME_KEY = 'vibecheck_theme';
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // ── Thème clair / sombre ──────────────────────────────────────────────────
  function currentTheme() {
    return document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
  }

  function syncThemeButtons() {
    var theme = currentTheme();
    var isLight = theme === 'light';
    document.querySelectorAll('[data-theme-toggle]').forEach(function (btn) {
      btn.setAttribute('aria-pressed', isLight ? 'true' : 'false');
      btn.setAttribute('aria-label', isLight ? 'Passer au thème sombre' : 'Passer au thème clair');
      btn.setAttribute('title', isLight ? 'Passer au thème sombre' : 'Passer au thème clair');
    });
  }

  function setTheme(theme, persist) {
    document.documentElement.dataset.theme = theme === 'light' ? 'light' : 'dark';
    if (persist) {
      try { localStorage.setItem(THEME_KEY, theme); } catch (_) {}
    }
    syncThemeButtons();
  }

  function initTheme() {
    var stored = null;
    try { stored = localStorage.getItem(THEME_KEY); } catch (_) {}
    setTheme(stored === 'light' ? 'light' : 'dark', false);
    document.querySelectorAll('[data-theme-toggle]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        setTheme(currentTheme() === 'light' ? 'dark' : 'light', true);
      });
    });
  }

  // ── Apparition au défilement ──────────────────────────────────────────────
  function initReveal() {
    var nodes = Array.prototype.slice.call(document.querySelectorAll('.reveal'));
    if (!nodes.length) return;
    if (reduceMotion || !('IntersectionObserver' in window)) {
      nodes.forEach(function (node) { node.classList.add('is-visible'); });
      return;
    }
    var scrollRoot = document.getElementById('authScreen') || null;
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        entry.target.classList.add('is-visible');
        observer.unobserve(entry.target);
      });
    }, { root: scrollRoot, threshold: 0.08, rootMargin: '0px' });
    nodes.forEach(function (node) { observer.observe(node); });
  }

  // ── Hero : faille détectée puis correctif ─────────────────────────────────
  var HERO_VULN = [
    "app.get('/search-user', (req, res) => {",
    "  const username = req.query.username;",
    "  const query = `SELECT id FROM users WHERE username = '${username}'`;",
    "  db.all(query, [], (err, rows) => res.json(rows));",
    "});"
  ];

  var HERO_FIX = [
    "app.get('/search-user', (req, res) => {",
    "  const username = req.query.username;",
    '  const query = "SELECT id FROM users WHERE username = ?";',
    "  db.all(query, [username], (err, rows) => res.json(rows));",
    "});"
  ];

  function heroFinding() {
    try {
      if (typeof window.scanCode !== 'function') return null;
      var list = window.scanCode(HERO_VULN.join('\n'), 'vuln.js');
      return Array.isArray(list) && list.length ? list[0] : null;
    } catch (_) {
      return null;
    }
  }

  var TOKEN_RE = /(\/\/.*$)|('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`)|(\b(?:const|let|var|function|return|if|else|new)\b)|(\b\d+(?:\.\d+)?\b)|([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+|[A-Za-z_$][\w$]*(?=\s*\())/g;

  function appendHighlighted(parent, text) {
    TOKEN_RE.lastIndex = 0;
    var last = 0;
    var match;
    while ((match = TOKEN_RE.exec(text)) !== null) {
      if (match.index > last) {
        parent.appendChild(document.createTextNode(text.slice(last, match.index)));
      }
      var cls = match[1] ? 'tok-com'
        : match[2] ? 'tok-str'
        : match[3] ? 'tok-key'
        : match[4] ? 'tok-num'
        : 'tok-fn';
      var span = document.createElement('span');
      span.className = cls;
      span.textContent = match[0];
      parent.appendChild(span);
      last = TOKEN_RE.lastIndex;
    }
    if (last < text.length) {
      parent.appendChild(document.createTextNode(text.slice(last)));
    }
  }

  function makeLine(text, number, className) {
    var line = document.createElement('span');
    line.className = 'demo-line' + (className ? ' ' + className : '');
    var ln = document.createElement('span');
    ln.className = 'ln';
    ln.setAttribute('aria-hidden', 'true');
    ln.textContent = String(number);
    var code = document.createElement('span');
    appendHighlighted(code, text);
    line.appendChild(ln);
    line.appendChild(code);
    return line;
  }

  function initHeroDemo() {
    var codeEl = document.getElementById('heroCode');
    var stateEl = document.getElementById('heroDemoState');
    var findingEl = document.getElementById('heroFinding');
    var replay = document.getElementById('btnReplayHero');
    if (!codeEl || !stateEl || !findingEl) return;

    var finding = heroFinding();
    var timer = null;

    function renderVulnerable() {
      codeEl.textContent = '';
      HERO_VULN.forEach(function (line, i) {
        codeEl.appendChild(makeLine(line, i + 1, i === 2 ? 'is-vuln' : ''));
      });
      stateEl.textContent = 'analyse…';
      findingEl.textContent = '';
      var sev = document.createElement('span');
      sev.className = 'sev';
      sev.textContent = finding ? finding.severity : 'À vérifier';
      findingEl.appendChild(sev);
      var detail = document.createElement('span');
      detail.textContent = finding
        ? finding.title + ' · L.' + finding.line + ' · ' + finding.ruleId
        : 'Moteur local indisponible';
      findingEl.appendChild(detail);
      findingEl.classList.remove('is-fixed');
    }

    function renderFixed() {
      codeEl.textContent = '';
      HERO_FIX.forEach(function (line, i) {
        codeEl.appendChild(makeLine(line, i + 1, (i === 2 || i === 3) ? 'is-fixed' : ''));
      });
      stateEl.textContent = 'corrigé';
      findingEl.textContent = '';
      var sev = document.createElement('span');
      sev.className = 'sev';
      sev.textContent = 'Corrigé';
      findingEl.appendChild(sev);
      var detail = document.createElement('span');
      detail.textContent = 'requête préparée · paramètres liés';
      findingEl.appendChild(detail);
      findingEl.classList.add('is-fixed');
    }

    function play() {
      if (timer) clearTimeout(timer);
      renderVulnerable();
      if (reduceMotion) {
        renderFixed();
        return;
      }
      timer = setTimeout(function () {
        renderFixed();
        timer = null;
      }, 1900);
    }

    replay?.addEventListener('click', play);
    play();
  }

  // ── Playground ────────────────────────────────────────────────────────────
  var EXAMPLES = {
    sqli: {
      language: 'app.js',
      code: "const username = req.query.username;\nconst query = `SELECT id, username FROM users WHERE username = '${username}'`;\ndb.all(query, [], (err, rows) => res.json(rows));"
    },
    xss: {
      language: 'app.js',
      code: "app.get('/hello', (req, res) => {\n  const name = req.query.name;\n  res.send(`<h1>Bonjour ${name}</h1>`);\n});"
    },
    rce: {
      language: 'app.py',
      code: "import subprocess\n\ndef run(cmd):\n    subprocess.run(cmd, shell=True)"
    },
    secret: {
      language: 'config.js',
      code: 'const API_KEY = "AIzaSySecretApiKey123456789Hardcoded";\nconsole.log(API_KEY);'
    }
  };

  var SEVERITY_CLASS = {
    'CRITIQUE': 'sev-critical',
    'ÉLEVÉ': 'sev-high',
    'MOYEN': 'sev-medium',
    'FAIBLE': 'sev-low'
  };

  function initPlayground() {
    var codeEl = document.getElementById('playgroundCode');
    var languageEl = document.getElementById('playgroundLanguage');
    var resultsEl = document.getElementById('playgroundResults');
    var countEl = document.getElementById('playgroundCount');
    var statusEl = document.getElementById('playgroundStatus');
    if (!codeEl || !resultsEl) return;

    var debounceTimer = null;

    function setStatus(text) {
      if (statusEl) statusEl.textContent = text;
    }

    function renderEmpty(text) {
      resultsEl.textContent = '';
      var empty = document.createElement('div');
      empty.className = 'result-empty';
      empty.textContent = text;
      resultsEl.appendChild(empty);
      if (countEl) countEl.textContent = '0';
    }

    function renderFindings(findings) {
      resultsEl.textContent = '';
      if (countEl) countEl.textContent = String(findings.length);

      if (!findings.length) {
        renderEmpty('Aucune alerte détectée par le moteur heuristique.');
        setStatus('0 alerte');
        return;
      }

      findings.forEach(function (finding) {
        var item = document.createElement('article');
        item.className = 'alert-item ' + (SEVERITY_CLASS[finding.severity] || 'sev-low');

        var sev = document.createElement('span');
        sev.className = 'alert-sev';
        sev.textContent = finding.severity || 'INFO';

        var body = document.createElement('div');
        body.className = 'alert-body';

        var title = document.createElement('span');
        title.className = 'alert-title';
        title.textContent = finding.title || 'Alerte';

        var meta = document.createElement('span');
        meta.className = 'alert-meta';
        meta.textContent = [
          'L.' + (finding.line || '?'),
          finding.ruleId || '',
          finding.cwe || ''
        ].filter(Boolean).join(' · ');

        var snippet = document.createElement('code');
        snippet.className = 'alert-snippet';
        snippet.textContent = finding.snippet || '';

        body.appendChild(title);
        body.appendChild(meta);
        if (finding.snippet) body.appendChild(snippet);
        item.appendChild(sev);
        item.appendChild(body);
        resultsEl.appendChild(item);
      });

      setStatus(findings.length + ' alerte' + (findings.length > 1 ? 's' : ''));
    }

    function scan() {
      var code = codeEl.value;
      if (!code.trim()) {
        renderEmpty('Saisis du code ou choisis un exemple.');
        setStatus('Prêt');
        return;
      }
      if (typeof window.scanCode !== 'function') {
        renderEmpty('Moteur local indisponible.');
        setStatus('Erreur moteur');
        return;
      }
      try {
        var filename = languageEl ? languageEl.value : 'app.js';
        var findings = window.scanCode(code, filename) || [];
        renderFindings(findings);
      } catch (err) {
        renderEmpty('Erreur pendant l’analyse locale.');
        setStatus('Erreur');
      }
    }

    function scheduleScan() {
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(scan, 220);
    }

    codeEl.addEventListener('input', scheduleScan);
    languageEl?.addEventListener('change', scan);

    document.querySelectorAll('.example-chip').forEach(function (chip) {
      chip.addEventListener('click', function () {
        var example = EXAMPLES[chip.dataset.example];
        if (!example) return;
        codeEl.value = example.code;
        if (languageEl) languageEl.value = example.language;
        scan();
        codeEl.focus();
      });
    });

    // Premier exemple chargé pour que le playground soit immédiatement utile.
    codeEl.value = EXAMPLES.sqli.code;
    scan();
  }

  // ── Statistiques réelles (bench.js) ───────────────────────────────────────
  function formatNumber(value) {
    if (!Number.isFinite(Number(value))) return '—';
    return new Intl.NumberFormat('fr-FR').format(Math.round(Number(value)));
  }

  function animateNumber(el, target, formatter) {
    if (!el || !Number.isFinite(Number(target))) return;
    if (reduceMotion) {
      el.textContent = formatter(target);
      return;
    }
    var start = 0;
    var duration = 700;
    var startedAt = null;
    function frame(now) {
      if (startedAt === null) startedAt = now;
      var progress = Math.min(1, (now - startedAt) / duration);
      var eased = 1 - Math.pow(1 - progress, 3);
      el.textContent = formatter(start + (target - start) * eased);
      if (progress < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  function initBench() {
    var bench = window.VIBECHECK_BENCH;
    var fallback = document.getElementById('benchFallback');
    var stamp = document.getElementById('benchStamp');

    if (!bench) {
      if (fallback) fallback.classList.remove('hidden');
      if (stamp) stamp.textContent = 'bench.js · non généré';
      return;
    }

    if (fallback) fallback.classList.add('hidden');

    var missingEl = document.getElementById('benchMissing');
    if (missingEl) {
      var missing = Array.isArray(bench.owaspMissing) ? bench.owaspMissing : [];
      if (missing.length) {
        missingEl.textContent = 'Aucune règle automatique ne couvre : ' + missing.join(', ') + ' du Top 10 OWASP.';
        missingEl.classList.remove('hidden');
      } else {
        missingEl.classList.add('hidden');
      }
    }

    var linesEl = document.querySelector('[data-bench="linesPerSecond"]');
    var rulesEl = document.querySelector('[data-bench="rulesCount"]');
    var coverageEl = document.querySelector('[data-bench="owaspCoverage"]');
    var percentEl = document.querySelector('[data-bench="owaspPercent"]');
    var filesEl = document.querySelector('[data-bench="benchFiles"]');

    function renderStats() {
      animateNumber(linesEl, bench.linesPerSecond, function (v) { return formatNumber(v); });
      animateNumber(rulesEl, bench.rulesCount, function (v) { return formatNumber(v); });
      if (coverageEl) {
        coverageEl.textContent = formatNumber(bench.owaspCovered) + ' / ' + formatNumber(bench.owaspTotal);
      }
      if (percentEl) {
        percentEl.textContent = formatNumber(bench.owaspPercent) + ' % du Top 10';
      }
      if (filesEl) {
        filesEl.textContent = formatNumber(bench.fileCount) + ' fichier' + (bench.fileCount > 1 ? 's' : '') + ' · ' + formatNumber(bench.iterations) + ' itérations';
      }
      if (stamp) {
        var date = bench.generatedAt ? new Date(bench.generatedAt) : null;
        var dateText = date && !isNaN(date.getTime())
          ? date.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit', year: 'numeric' })
          : 'date inconnue';
        stamp.textContent = 'bench.js · ' + dateText;
      }
    }

    var section = document.getElementById('statistiques');
    if (reduceMotion || !('IntersectionObserver' in window) || !section) {
      renderStats();
      return;
    }

    var revealed = false;
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting || revealed) return;
        revealed = true;
        renderStats();
        observer.disconnect();
      });
    }, { threshold: 0.35 });
    observer.observe(section);
  }

  // ── Initialisation ────────────────────────────────────────────────────────
  function init() {
    initTheme();
    initReveal();
    initHeroDemo();
    initPlayground();
    initBench();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
