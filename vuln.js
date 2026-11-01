const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const app = express();

const db = new sqlite3.Database(':memory:');

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// Initialisation d'une table utilisateur pour l'exemple
db.serialize(() => {
    db.run("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT, secret_data TEXT)");
    db.run("INSERT INTO users VALUES (1, 'alice', 'user', 'Données confidentielles Alice')");
    db.run("INSERT INTO users VALUES (2, 'admin', 'admin', 'Clé d API Secrète Admin')");
});

// -------------------------------------------------------------
// VULNÉRABILITÉ 1 : Injection SQL (Concaténation directe d'entrées utilisateur)
// -------------------------------------------------------------
app.get('/search-user', (req, res) => {
    const username = req.query.username;

    // Problème : L'entrée n'est pas paramétrée, permettant de modifier la logique SQL.
    const query = `SELECT id, username, role FROM users WHERE username = '${username}'`;

    db.all(query, [], (err, rows) => {
        if (err) {
            return res.status(500).send("Erreur de base de données : " + err.message);
        }
        res.json(rows);
    });
});

// -------------------------------------------------------------
// VULNÉRABILITÉ 2 : Cross-Site Scripting (Reflected XSS)
// -------------------------------------------------------------
app.get('/welcome', (req, res) => {
    const name = req.query.name || 'Visiteur';

    // Problème : L'entrée est renvoyée directement dans le HTML sans échappement ni sanitisation.
    res.send(`<h1>Bienvenue, ${name} !</h1><p>Merci de visiter notre plateforme.</p>`);
});

// -------------------------------------------------------------
// VULNÉRABILITÉ 3 : Référence directe non sécurisée à un objet (IDOR / Broken Access Control)
// -------------------------------------------------------------
app.get('/api/user-data/:id', (req, res) => {
    const userId = req.params.id;

    // Problème : Aucune vérification des droits/sessions pour savoir si l'utilisateur demandeur
    // a le droit de lire ces données confidentielles.
    db.get("SELECT secret_data FROM users WHERE id = ?", [userId], (err, row) => {
        if (err || !row) {
            return res.status(404).json({ error: "Utilisateur non trouvé" });
        }
        res.json({ secret_data: row.secret_data });
    });
});

app.listen(3000, () => {
    console.log('Serveur de test démarré sur http://localhost:3000');
});