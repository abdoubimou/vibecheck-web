/**
 * db.js — Base de données SQLite (better-sqlite3)
 * Gère les utilisateurs GitHub et leurs tokens d'accès.
 */

import Database from 'better-sqlite3';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DB_PATH = path.join(__dirname, 'vibecheck.db');

// Ouvrir / créer la base de données
export const db = new Database(DB_PATH);

// Activer WAL pour de meilleures performances en lecture concurrente
db.pragma('journal_mode = WAL');

// ─── Création des tables ──────────────────────────────────────────────────────
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    github_id   TEXT    UNIQUE NOT NULL,
    username    TEXT    NOT NULL,
    display_name TEXT,
    email       TEXT,
    avatar_url  TEXT,
    created_at  TEXT    DEFAULT (datetime('now')),
    last_login  TEXT    DEFAULT (datetime('now'))
  );
`);

// Migration : supprimer le token GitHub en clair des anciennes bases
const userColumns = db.prepare('PRAGMA table_info(users)').all();
if (userColumns.some(c => c.name === 'access_token')) {
  db.exec('ALTER TABLE users DROP COLUMN access_token');
  try { db.exec('DELETE FROM sessions'); } catch (_) {}
}

// ─── Requêtes préparées ───────────────────────────────────────────────────────

/**
 * Insère ou met à jour un utilisateur après connexion GitHub OAuth.
 * Retourne l'utilisateur en base avec son id interne.
 */
export function upsertUser({ githubId, username, displayName, email, avatarUrl }) {
  const stmt = db.prepare(`
    INSERT INTO users (github_id, username, display_name, email, avatar_url, last_login)
    VALUES (@githubId, @username, @displayName, @email, @avatarUrl, datetime('now'))
    ON CONFLICT(github_id) DO UPDATE SET
      username     = @username,
      display_name = @displayName,
      email        = @email,
      avatar_url   = @avatarUrl,
      last_login   = datetime('now')
  `);
  stmt.run({ githubId, username, displayName, email, avatarUrl });
  return db.prepare('SELECT * FROM users WHERE github_id = ?').get(githubId);
}

/**
 * Récupère un utilisateur par son github_id.
 */
export function getUserByGithubId(githubId) {
  return db.prepare('SELECT * FROM users WHERE github_id = ?').get(githubId);
}

/**
 * Récupère un utilisateur par son id interne (pour deserializeUser).
 */
export function getUserById(id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
}

export default db;
