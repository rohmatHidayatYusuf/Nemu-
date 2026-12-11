import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import initSqlJs from 'sql.js';

const BUNDLED_DATA_DIR = path.resolve(process.cwd(), 'server', 'data');
const DATA_DIR = process.env.VERCEL ? path.join('/tmp', 'nemu-data') : BUNDLED_DATA_DIR;
const DB_PATH = path.join(DATA_DIR, 'nemu.sqlite');
const BUNDLED_DB_PATH = path.join(BUNDLED_DATA_DIR, 'nemu.sqlite');

let dbInstance = null;

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password, storedHash) {
  const [salt, key] = storedHash.split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

export function saveDb() {
  if (!dbInstance) return;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const data = dbInstance.export();
  fs.writeFileSync(DB_PATH, Buffer.from(data));
}

export async function getDb() {
  if (dbInstance) return dbInstance;

  const SQL = await initSqlJs();
  fs.mkdirSync(DATA_DIR, { recursive: true });

  if (fs.existsSync(DB_PATH)) {
    const fileBuffer = fs.readFileSync(DB_PATH);
    dbInstance = new SQL.Database(fileBuffer);
  } else if (process.env.VERCEL && fs.existsSync(BUNDLED_DB_PATH)) {
    const fileBuffer = fs.readFileSync(BUNDLED_DB_PATH);
    dbInstance = new SQL.Database(fileBuffer);
  } else {
    dbInstance = new SQL.Database();
  }

  // Additive schema creation (safe to run repeatedly)
  dbInstance.run(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('USER', 'OWNER', 'ADMIN')) DEFAULT 'USER',
      status TEXT NOT NULL CHECK(status IN ('active', 'inactive')) DEFAULT 'active',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS businesses (
      id TEXT PRIMARY KEY,
      owner_id TEXT,
      name TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      category TEXT NOT NULL,
      district TEXT NOT NULL,
      address TEXT NOT NULL,
      landmark TEXT,
      description TEXT NOT NULL,
      price_min INTEGER NOT NULL DEFAULT 0,
      price_max INTEGER NOT NULL DEFAULT 0,
      price_level TEXT NOT NULL DEFAULT 'medium',
      phone TEXT,
      whatsapp TEXT,
      instagram TEXT,
      maps_url TEXT,
      is_verified INTEGER NOT NULL DEFAULT 0,
      is_sponsored INTEGER NOT NULL DEFAULT 0,
      publication_status TEXT NOT NULL DEFAULT 'Published',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (owner_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS business_applications (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      business_name TEXT NOT NULL,
      category TEXT NOT NULL,
      district TEXT NOT NULL,
      address TEXT NOT NULL,
      description TEXT NOT NULL,
      phone TEXT NOT NULL,
      whatsapp TEXT,
      price_min INTEGER NOT NULL DEFAULT 0,
      price_max INTEGER NOT NULL DEFAULT 0,
      proof_url TEXT,
      status TEXT NOT NULL CHECK(status IN ('Draft', 'Pending', 'Needs Revision', 'Approved', 'Rejected', 'Suspended')) DEFAULT 'Pending',
      admin_note TEXT,
      rejection_reason TEXT,
      reviewed_by TEXT,
      reviewed_at TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (owner_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS favorites (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      business_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      UNIQUE(user_id, business_id),
      FOREIGN KEY (user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS reviews (
      id TEXT PRIMARY KEY,
      business_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      rating INTEGER NOT NULL CHECK(rating >= 1 AND rating <= 5),
      comment TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('visible', 'hidden')) DEFAULT 'visible',
      owner_reply TEXT,
      replied_at TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS reports (
      id TEXT PRIMARY KEY,
      reporter_id TEXT,
      target_type TEXT NOT NULL CHECK(target_type IN ('business', 'review')),
      target_id TEXT NOT NULL,
      issue_type TEXT NOT NULL,
      notes TEXT,
      status TEXT NOT NULL CHECK(status IN ('New', 'Reviewing', 'Actioned', 'Closed')) DEFAULT 'New',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS analytics_events (
      id TEXT PRIMARY KEY,
      business_id TEXT NOT NULL,
      event_type TEXT NOT NULL,
      user_id TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      admin_id TEXT NOT NULL,
      action TEXT NOT NULL,
      entity_type TEXT NOT NULL,
      entity_id TEXT NOT NULL,
      summary TEXT NOT NULL,
      reason TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (admin_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS events (
      id TEXT PRIMARY KEY,
      business_id TEXT NOT NULL,
      owner_id TEXT NOT NULL,
      title TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      category TEXT NOT NULL,
      description TEXT NOT NULL,
      poster TEXT,
      start_datetime TEXT NOT NULL,
      end_datetime TEXT NOT NULL,
      location TEXT NOT NULL,
      ticket_type TEXT NOT NULL CHECK(ticket_type IN ('gratis', 'berbayar')) DEFAULT 'gratis',
      ticket_price INTEGER NOT NULL DEFAULT 0,
      registration_url TEXT,
      contact_information TEXT,
      additional_information TEXT,
      status TEXT NOT NULL CHECK(status IN ('draft', 'pending', 'published', 'rejected', 'completed', 'cancelled')) DEFAULT 'draft',
      rejection_reason TEXT,
      moderated_by TEXT,
      moderated_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (business_id) REFERENCES businesses(id),
      FOREIGN KEY (owner_id) REFERENCES users(id),
      FOREIGN KEY (moderated_by) REFERENCES users(id)
    );

    CREATE INDEX IF NOT EXISTS idx_events_business_id ON events(business_id);
    CREATE INDEX IF NOT EXISTS idx_events_status ON events(status);
    CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);
    CREATE INDEX IF NOT EXISTS idx_events_start_datetime ON events(start_datetime);
    CREATE INDEX IF NOT EXISTS idx_events_end_datetime ON events(end_datetime);
  `);

  // Seed default accounts if users table is empty
  const countRes = dbInstance.exec('SELECT COUNT(*) as cnt FROM users');
  const userCount = countRes[0]?.values[0]?.[0] ?? 0;

  if (userCount === 0) {
    const now = new Date().toISOString();
    const stmt = dbInstance.prepare(
      'INSERT INTO users (id, name, email, password_hash, role, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    );
    stmt.run(['usr-admin-1', 'Admin NEMU', 'admin@nemu.id', hashPassword('AdminNemu2026!'), 'ADMIN', 'active', now]);
    stmt.run(['usr-owner-1', 'Owner Kopi Pahoman', 'owner@nemu.id', hashPassword('OwnerNemu2026!'), 'OWNER', 'active', now]);
    stmt.run(['usr-user-1', 'Pengguna NEMU', 'user@nemu.id', hashPassword('UserNemu2026!'), 'USER', 'active', now]);
    stmt.free();
  }

  // Seed initial businesses for event foreign keys if businesses table is empty
  const bizCountRes = dbInstance.exec('SELECT COUNT(*) as cnt FROM businesses');
  const bizCount = bizCountRes[0]?.values[0]?.[0] ?? 0;
  if (bizCount === 0) {
    const now = new Date().toISOString();
    const bizStmt = dbInstance.prepare(
      `INSERT INTO businesses (
        id, owner_id, name, slug, category, district, address, description,
        price_min, price_max, price_level, phone, whatsapp, maps_url,
        is_verified, is_sponsored, publication_status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    bizStmt.run([
      'place-1', 'usr-owner-1', 'Kopi Pahoman', 'kopi-pahoman', 'Cafe', 'Pahoman',
      'Jl. Way Sungkai No. 12, Pahoman, Bandar Lampung',
      'Coffee shop nyaman dengan area indoor AC dan outdoor taman yang cocok untuk WFC dan acara komunitas.',
      18000, 45000, 'medium', '081234567890', '6281234567890', 'https://maps.google.com/?q=-5.4292,105.2610',
      1, 0, 'Published', now, now
    ]);
    bizStmt.run([
      'place-2', 'usr-owner-1', 'Nemuin Space Enggal', 'nemuin-space-enggal', 'Workspace', 'Enggal',
      'Jl. Jend. Sudirman No. 45, Enggal, Bandar Lampung',
      'Creative hub dan cafe dengan ruang meeting, panggung akustik, dan koneksi internet cepat.',
      20000, 55000, 'medium', '081298765432', '6281298765432', 'https://maps.google.com/?q=-5.4200,105.2580',
      1, 0, 'Published', now, now
    ]);
    bizStmt.run([
      'place-3', 'usr-admin-1', 'Resto Kayu Manis', 'resto-kayu-manis', 'Resto', 'Teluk Betung',
      'Jl. Diponegoro No. 88, Teluk Betung, Bandar Lampung',
      'Restoran keluarga dengan sajian khas Nusantara dan area semi-outdoor.',
      30000, 95000, 'premium', '081311223344', '6281311223344', 'https://maps.google.com/?q=-5.4400,105.2650',
      1, 0, 'Published', now, now
    ]);
    bizStmt.free();
  }

  saveDb();
  return dbInstance;
}
