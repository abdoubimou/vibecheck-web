# 🛡️ VibeCheck — Guide du Projet PFA (Zéro Installation)

Bienvenue dans le projet **VibeCheck** !
Ce projet a été conçu pour être **simple, direct et sans aucun outil complexe à installer** (aucun Node.js, aucun npm).

---

## 🚀 Comment lancer le site ?

C'est immédiat :
1. Va dans le dossier :
   `C:\Users\abdel\.gemini\antigravity\scratch\vibecheck-web\`
2. Fais un **double-clic sur le fichier `index.html`**.
3. Il s'ouvre directement dans **Google Chrome** ou votre navigateur favori ! C'est tout ! 🎉

---

## 🎯 Ce que fait l'application (Démonstration pour le PFA)

1. **Importation d'un fichier de code en 1 clic** :
   * Glissez-déposez n'importe quel fichier de code (`.py`, `.js`, `.php`, `.java`...) ou cliquez sur le bouton *"Tester avec un exemple"*.
2. **Test de Performance & Qualité du code** :
   * Détecte les lignes dupliquées consécutives (fréquentes dans le code généré par IA).
   * Identifie les espacements excessifs et les conflits d'indentation.
   * Propose le bouton **"✨ Nettoyer le code"** pour réajuster automatiquement.
3. **Audit de Sécurité OWASP Top 10** :
   * Détecte les failles :
     * **A01 : Broken Access Control** (failles d'autorisation, élévation de privilèges).
     * **A02 : Cryptographic Failures** (secrets, clés API et mots de passe codés en dur).
     * **A03 : Injections** (injections SQL, injections de commandes système OS, XSS, eval).
     * **A05 : Security Misconfiguration** (mode DEBUG laissé activé).
4. **Calcul des Scores** :
   * Score Global /100 (avec notation A / B / C).
   * Score Performance /100.
   * Score Sécurité OWASP /100.
5. **Auto-Correction & Téléchargement** :
   * L'onglet **"🔧 Code Sécurisé & Corrigé"** affiche côte-à-côte l'ancien code vulnérable et le nouveau code sécurisé.
   * Bouton **"💾 Télécharger le fichier corrigé"** (`fixed_nomdufichier.py`).
6. **Exportation du Rapport** :
   * Bouton **"📥 Exporter le Rapport"** pour imprimer ou enregistrer en PDF propre.
7. **Intelligence Artificielle Gemini (Optionnel)** :
   * Un bouton permet de renseigner une clé API Gemini gratuite pour obtenir des synthèses d'experts générées par IA.

---

## 📁 Architecture des fichiers

* `index.html` : L'interface utilisateur complète avec Tailwind CSS.
* `style.css` : Les styles modernes et les règles d'impression du rapport PDF.
* `app.js` : Le moteur d'analyse (détection OWASP, calculs de performances, nettoyage et correction).
* `demo_vulnerable_app.py` : Fichier de test Python prêt à l'emploi.
