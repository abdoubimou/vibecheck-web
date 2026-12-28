// Fichier généré par scripts/bench.js — ne pas modifier à la main.
window.VIBECHECK_BENCH = Object.freeze({
  "generatedAt": "2026-12-28T21:54:01.003Z",
  "source": "scripts/bench.js",
  "files": [
    "vuln.js",
    "vuln2.py",
    "demo_vulnerable_app.py",
    "tests/engine.test.js"
  ],
  "fileCount": 4,
  "totalLines": 479,
  "iterations": 30,
  "warmupIterations": 5,
  "durationMs": 965,
  "linesPerSecond": 14889,
  "rulesCount": 20,
  "owaspCovered": 8,
  "owaspTotal": 10,
  "owaspPercent": 80,
  "owaspCategories": [
    "A03:2021 Injection",
    "A02:2021 Cryptographic Failures",
    "A01:2021 Broken Access Control",
    "A10:2021 Server-Side Request Forgery",
    "A05:2021 Security Misconfiguration",
    "A07:2021 Identification Failures",
    "A08:2021 Software and Data Integrity Failures",
    "A09:2021 Security Logging Failures"
  ],
  "owaspMissing": [
    "A04",
    "A06"
  ],
  "method": "scanCode sur les fixtures du dépôt, après échauffement, débit moyen sur 30 itérations."
});
