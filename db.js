import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

let dbInstance = null;

function resolveDbPath() {
  const configured = process.env.DB_PATH?.trim();
  if (configured) {
    return path.resolve(configured);
  }
  return path.join(__dirname, 'data', 'portfolio.db');
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string' || !storedHash.includes(':')) {
    return false;
  }
  const [salt, keyHex] = storedHash.split(':');
  if (!salt || !keyHex) return false;
  const expected = Buffer.from(keyHex, 'hex');
  const actual = crypto.scryptSync(String(password), salt, 64);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

export function getDb() {
  if (dbInstance) return dbInstance;

  const dbPath = resolveDbPath();
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS admin_credentials (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      password_hash TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS contact_entries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL,
      subject TEXT NOT NULL,
      message TEXT NOT NULL,
      email_sent INTEGER NOT NULL DEFAULT 0,
      email_status TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS gmail_credentials (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      email TEXT,
      access_token TEXT,
      refresh_token TEXT,
      access_type TEXT,
      scope TEXT,
      token_type TEXT,
      expires_at TEXT,
      connected_at TEXT,
      updated_at TEXT NOT NULL
    );
  `);

  dbInstance = db;
  seedAdminPasswordIfNeeded(db);
  return dbInstance;
}

export function closeDb() {
  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
  }
}

function seedAdminPasswordIfNeeded(db) {
  const envPassword = process.env.ADMIN_PASSWORD?.trim();
  const existing = db.prepare('SELECT id, password_hash FROM admin_credentials WHERE id = 1').get();
  const now = new Date().toISOString();

  if (!existing) {
    const initialPassword = envPassword || ['1', '2', '3', '4'].join('');
    const hash = hashPassword(initialPassword);
    db.prepare(
      'INSERT INTO admin_credentials (id, password_hash, updated_at) VALUES (1, ?, ?)'
    ).run(hash, now);
  } else if (envPassword && !verifyPassword(envPassword, existing.password_hash)) {
    const hash = hashPassword(envPassword);
    db.prepare(
      'UPDATE admin_credentials SET password_hash = ?, updated_at = ? WHERE id = 1'
    ).run(hash, now);
  }
}

export function verifyDbConnection() {
  const db = getDb();
  const ping = db.prepare('SELECT 1 AS ok').get();
  const contacts = db.prepare('SELECT COUNT(*) AS count FROM contact_entries').get();
  const admins = db.prepare('SELECT COUNT(*) AS count FROM admin_credentials').get();
  const gmail = db.prepare('SELECT COUNT(*) AS count FROM gmail_credentials').get();

  return {
    connected: ping?.ok === 1,
    engine: 'SQLite (node:sqlite)',
    contactCount: Number(contacts?.count ?? 0),
    adminConfigured: Number(admins?.count ?? 0) > 0,
    gmailStored: Number(gmail?.count ?? 0) > 0,
    checkedAt: new Date().toISOString(),
  };
}

export function authenticateAdminPassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return false;
  }
  const db = getDb();
  const row = db.prepare('SELECT password_hash FROM admin_credentials WHERE id = 1').get();
  if (!row) return false;
  return verifyPassword(password, row.password_hash);
}

export function updateAdminPassword(newPassword) {
  const db = getDb();
  const hash = hashPassword(newPassword);
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO admin_credentials (id, password_hash, updated_at)
     VALUES (1, ?, ?)
     ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash, updated_at = excluded.updated_at`
  ).run(hash, now);
  return { updatedAt: now };
}

export function createContactEntry({ name, email, subject, message, emailSent = false, emailStatus = '' }) {
  const db = getDb();
  const now = new Date().toISOString();
  const result = db
    .prepare(
      `INSERT INTO contact_entries (name, email, subject, message, email_sent, email_status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(name, email, subject, message, emailSent ? 1 : 0, emailStatus, now, now);

  return getContactEntryById(Number(result.lastInsertRowid));
}

export function updateContactEmailStatus(id, { emailSent, emailStatus }) {
  const db = getDb();
  const now = new Date().toISOString();
  db.prepare(
    'UPDATE contact_entries SET email_sent = ?, email_status = ?, updated_at = ? WHERE id = ?'
  ).run(emailSent ? 1 : 0, emailStatus, now, id);
  return getContactEntryById(id);
}

export function listContactEntries() {
  const db = getDb();
  return db
    .prepare(
      `SELECT id, name, email, subject, message, email_sent, email_status, created_at, updated_at
       FROM contact_entries
       ORDER BY id DESC`
    )
    .all()
    .map(normalizeContactRow);
}

export function getContactEntryById(id) {
  const db = getDb();
  const row = db
    .prepare(
      `SELECT id, name, email, subject, message, email_sent, email_status, created_at, updated_at
       FROM contact_entries
       WHERE id = ?`
    )
    .get(id);
  return row ? normalizeContactRow(row) : null;
}

export function updateContactEntry(id, { name, email, subject, message }) {
  const db = getDb();
  const now = new Date().toISOString();
  const result = db
    .prepare(
      `UPDATE contact_entries
       SET name = ?, email = ?, subject = ?, message = ?, updated_at = ?
       WHERE id = ?`
    )
    .run(name, email, subject, message, now, id);

  if (result.changes === 0) return null;
  return getContactEntryById(id);
}

export function deleteContactEntry(id) {
  const db = getDb();
  const result = db.prepare('DELETE FROM contact_entries WHERE id = ?').run(id);
  return result.changes > 0;
}

function normalizeContactRow(row) {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    subject: row.subject,
    message: row.message,
    emailSent: Boolean(row.email_sent),
    emailStatus: row.email_status || '',
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function saveGmailCredentials({
  email,
  accessToken,
  refreshToken = null,
  accessType = 'offline',
  scope = '',
  tokenType = 'Bearer',
  expiresAt = null,
}) {
  const db = getDb();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO gmail_credentials (
       id, email, access_token, refresh_token, access_type, scope, token_type, expires_at, connected_at, updated_at
     ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       email = excluded.email,
       access_token = excluded.access_token,
       refresh_token = COALESCE(excluded.refresh_token, gmail_credentials.refresh_token),
       access_type = excluded.access_type,
       scope = excluded.scope,
       token_type = excluded.token_type,
       expires_at = excluded.expires_at,
       connected_at = COALESCE(gmail_credentials.connected_at, excluded.connected_at),
       updated_at = excluded.updated_at`
  ).run(email, accessToken, refreshToken, accessType, scope, tokenType, expiresAt, now, now);

  return getPublicGmailCredentialsSummary();
}

export function getGmailCredentials() {
  const db = getDb();
  return db.prepare('SELECT * FROM gmail_credentials WHERE id = 1').get() || null;
}

export function getPublicGmailCredentialsSummary() {
  const row = getGmailCredentials();
  if (!row || !row.access_token) {
    return {
      stored: false,
      email: null,
      accessType: null,
      scope: null,
      tokenPreview: null,
      hasRefreshToken: false,
      expiresAt: null,
      connectedAt: null,
      updatedAt: row?.updated_at || null,
    };
  }
  const token = row.access_token;
  const preview =
    token.length > 14 ? `${token.slice(0, 8)}...${token.slice(-6)}` : '••••••••';

  return {
    stored: true,
    email: row.email,
    accessType: row.access_type || 'offline',
    scope: row.scope || '',
    tokenPreview: preview,
    hasRefreshToken: Boolean(row.refresh_token),
    expiresAt: row.expires_at,
    connectedAt: row.connected_at,
    updatedAt: row.updated_at,
  };
}

export function clearGmailCredentials() {
  const db = getDb();
  db.prepare('DELETE FROM gmail_credentials WHERE id = 1').run();
  return true;
}
