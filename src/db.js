import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, chmodSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { encrypt, decrypt, blindIndex } from './security.js';

export const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const publicDir = join(rootDir, 'public');
export const dataDir = resolve(process.env.DATA_DIR || join(rootDir, 'data'));
export const mediaDir = join(dataDir, 'media');
export const backupDir = join(dataDir, 'backups');
mkdirSync(mediaDir, { recursive: true, mode: 0o700 });
mkdirSync(backupDir, { recursive: true, mode: 0o700 });
try { chmodSync(dataDir, 0o700); chmodSync(mediaDir, 0o700); chmodSync(backupDir, 0o700); } catch { throw new Error('Unable to secure the private data directories.'); }

export const dbPath = join(dataDir, 'akenmed.sqlite');
export const db = new DatabaseSync(dbPath);
db.exec(`
  PRAGMA journal_mode=WAL;
  PRAGMA synchronous=FULL;
  PRAGMA foreign_keys=ON;
  PRAGMA busy_timeout=8000;
  PRAGMA secure_delete=ON;
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email_hash TEXT NOT NULL UNIQUE,
    email_enc TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    name_enc TEXT NOT NULL,
    phone_enc TEXT,
    account_type TEXT NOT NULL CHECK(account_type IN ('patient','medical_store')),
    company_enc TEXT,
    licence_no_enc TEXT,
    licence_no_hash TEXT,
    licence_status TEXT NOT NULL DEFAULT 'not_submitted' CHECK(licence_status IN ('not_submitted','pending','verified','rejected')),
    email_verified INTEGER NOT NULL DEFAULT 0 CHECK(email_verified IN (0,1)),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS staff (
    id TEXT PRIMARY KEY,
    email_hash TEXT NOT NULL UNIQUE,
    email_enc TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    name_enc TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin','employee')),
    permissions_json TEXT NOT NULL DEFAULT '[]',
    phone_enc TEXT,
    phone_verified INTEGER NOT NULL DEFAULT 0 CHECK(phone_verified IN (0,1)),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL,
    actor_type TEXT NOT NULL CHECK(actor_type IN ('customer','staff')),
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ip_hash TEXT NOT NULL,
    user_agent_hash TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_actor ON sessions(actor_id, actor_type);
  CREATE TABLE IF NOT EXISTS otp_challenges (
    id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    purpose TEXT NOT NULL,
    channel TEXT NOT NULL CHECK(channel IN ('email','sms','dev')),
    code_hash TEXT,
    destination_enc TEXT,
    provider_ref TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_otp_actor ON otp_challenges(actor_id, purpose, created_at);
  CREATE TABLE IF NOT EXISTS products (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    ingredient TEXT NOT NULL,
    dosage_form TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    image_path TEXT NOT NULL,
    price_paise INTEGER,
    stock INTEGER NOT NULL DEFAULT 0,
    min_order INTEGER NOT NULL DEFAULT 1,
    prescription_required INTEGER NOT NULL DEFAULT 1 CHECK(prescription_required IN (0,1)),
    licence_required INTEGER NOT NULL DEFAULT 1 CHECK(licence_required IN (0,1)),
    content_verified INTEGER NOT NULL DEFAULT 0 CHECK(content_verified IN (0,1)),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS inquiries (
    id TEXT PRIMARY KEY,
    reference TEXT NOT NULL UNIQUE,
    user_id TEXT,
    type TEXT NOT NULL CHECK(type IN ('general','buyer','product')),
    name_enc TEXT NOT NULL,
    email_enc TEXT NOT NULL,
    email_hash TEXT NOT NULL,
    company_enc TEXT,
    phone_enc TEXT,
    subject_enc TEXT NOT NULL,
    message_enc TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','in_progress','resolved','archived')),
    consent_version TEXT NOT NULL,
    notification_status TEXT NOT NULL DEFAULT 'not_configured',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
  );
  CREATE INDEX IF NOT EXISTS idx_inquiries_created ON inquiries(created_at DESC);
  
  CREATE TABLE IF NOT EXISTS order_requests (
    id TEXT PRIMARY KEY,
    reference TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'submitted' CHECK(status IN ('submitted','under_review','awaiting_documents','approved_for_offline_fulfilment','rejected','cancelled','completed')),
    items_enc TEXT NOT NULL,
    delivery_address_enc TEXT,
    notes_enc TEXT,
    items_count INTEGER NOT NULL,
    is_trade INTEGER NOT NULL DEFAULT 0,
    licence_status_snapshot TEXT NOT NULL DEFAULT 'not_submitted',
    total_estimate_paise INTEGER,
    payment_status TEXT NOT NULL DEFAULT 'not_applicable' CHECK(payment_status IN ('not_applicable','not_enabled','paid','refunded')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE RESTRICT
  );
  CREATE INDEX IF NOT EXISTS idx_orders_user ON order_requests(user_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_orders_status ON order_requests(status, created_at DESC);
  CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    actor_id TEXT,
    actor_role TEXT NOT NULL,
    event TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}',
    ip_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at DESC);
  CREATE TABLE IF NOT EXISTS notification_outbox (
    id TEXT PRIMARY KEY, reference TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('inquiry','purchase_request')),
    status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','sending','sent','failed','not_configured')),
    attempts INTEGER NOT NULL DEFAULT 0, last_error_enc TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_notifications_created ON notification_outbox(created_at DESC);
  CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value_enc TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
`);

try { db.exec('ALTER TABLE inquiries ADD COLUMN licence_no_enc TEXT'); }
catch (error) { if (!String(error.message).toLowerCase().includes('duplicate column name')) throw error; }

export const nowIso = () => new Date().toISOString();
export const newId = () => randomUUID();

// Initial company portfolio seeded from the four supplied artwork files.
// A one-time migration repairs existing databases whose launch products were
// previously split across categories or left inactive. The migration marker
// prevents later administrator edits from being overwritten on future starts.
// Promotional/treatment claims from the supplied artwork are not copied into text.
const productSeeds = [
  ['asure-d3','A-sure D3','Cholecalciferol 60,000 IU','Chewable tablet / sachet','Medicines','Product information supplied by Akenmed. Verify all final specifications against the approved pack and product documentation.','/assets/products/asure-d3.png'],
  ['hemeken-xt','Hemeken-XT','Ferrous ascorbate 100 mg + folic acid 1.5 mg + zinc sulphate monohydrate 22.5 mg','Tablet','Medicines','Product information supplied by Akenmed. Verify all final specifications against the approved pack and product documentation.','/assets/products/hemeken-xt.png'],
  ['esoken-40','Esoken-40','Esomeprazole 40 mg','Injection','Medicines','Product information supplied by Akenmed. Verify all final specifications against the approved pack and product documentation.','/assets/products/esoken-40.png'],
  ['esoken-d','Esoken-D','Esomeprazole 40 mg + domperidone SR 30 mg','Capsule','Medicines','Product information supplied by Akenmed. Verify all final specifications against the approved pack and product documentation.','/assets/products/esoken-d.png'],
];
const insertProduct = db.prepare(`INSERT OR IGNORE INTO products
  (id,slug,name,ingredient,dosage_form,category,description,image_path,price_paise,stock,min_order,prescription_required,licence_required,content_verified,active,created_at,updated_at)
  VALUES (?,?,?,?,?,?,?,?,NULL,0,1,1,1,0,1,?,?)`);
const initialCatalogueMigration = db.prepare('SELECT value_enc FROM app_settings WHERE key=?').get('initial_medicines_catalog_v1');
if (!initialCatalogueMigration) {
  db.exec('BEGIN IMMEDIATE');
  try {
    for (const [slug,name,ingredient,form,category,description,image] of productSeeds) {
      const timestamp = nowIso();
      const existing = db.prepare('SELECT id FROM products WHERE slug=?').get(slug);
      if (existing) {
        db.prepare(`UPDATE products SET category=?,image_path=?,active=1,updated_at=? WHERE id=?`)
          .run(category,image,timestamp,existing.id);
      } else {
        insertProduct.run(newId(),slug,name,ingredient,form,category,description,image,timestamp,timestamp);
      }
    }
    db.prepare('INSERT INTO app_settings(key,value_enc,updated_at) VALUES(?,?,?)')
      .run('initial_medicines_catalog_v1',encrypt('complete'),nowIso());
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

// Bootstrap exactly one initial administrator from environment secrets.
const adminEmail = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const adminHash = process.env.ADMIN_PASSWORD_HASH || '';
if (adminEmail && adminHash && !db.prepare('SELECT id FROM staff LIMIT 1').get()) {
  const emailHash = blindIndex(adminEmail);
  const time = nowIso();
  db.prepare(`INSERT INTO staff (id,email_hash,email_enc,password_hash,name_enc,role,permissions_json,phone_enc,phone_verified,active,created_at,updated_at)
    VALUES (?,?,?,?,?,'admin','["*"]',?,0,1,?,?)`).run(newId(),emailHash,encrypt(adminEmail),adminHash,encrypt('Akenmed Administrator'),process.env.ADMIN_PHONE ? encrypt(process.env.ADMIN_PHONE) : null,time,time);
}

try { chmodSync(dbPath, 0o600); } catch { throw new Error('Unable to secure the SQLite database file.'); }

export function settingGet(key) {
  const row = db.prepare('SELECT value_enc FROM app_settings WHERE key=?').get(key);
  if (row) {
    return decrypt(row.value_enc);
  }
  return null;
}
export function settingSet(key, value) {
  const time = nowIso();
  db.prepare(`INSERT INTO app_settings(key,value_enc,updated_at) VALUES(?,?,?)
    ON CONFLICT(key) DO UPDATE SET value_enc=excluded.value_enc,updated_at=excluded.updated_at`).run(key,encrypt(value),time);
}
export function addAudit({actorId=null,actorRole='system',event,entityType='system',entityId=null,detail={},ipHash='unknown'}) {
  db.prepare(`INSERT INTO audit_log(id,actor_id,actor_role,event,entity_type,entity_id,detail_json,ip_hash,created_at)
    VALUES(?,?,?,?,?,?,?,?,?)`).run(newId(),actorId,actorRole,event,entityType,entityId,JSON.stringify(detail),ipHash,nowIso());
}
