import { Database } from "bun:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { CONFIG } from "../config";
import { sha256Hex } from "../security/crypto";

function ensureColumn(db: Database, table: string, column: string, definition: string): void {
  const cols = db.query(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

export function initDatabase(dbPath = CONFIG.DB_PATH, uploadsDir = CONFIG.UPLOADS_DIR): Database {
  mkdirSync(dirname(dbPath), { recursive: true });
  mkdirSync(uploadsDir, { recursive: true });

  const db = new Database(dbPath, { create: true, strict: true });

  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;
  `);

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      nickname TEXT NOT NULL,
      nickname_lower TEXT NOT NULL UNIQUE,
      token_id TEXT NOT NULL UNIQUE,
      auth_hash TEXT NOT NULL,
      ecdh_pub_jwk TEXT NOT NULL,
      ecdsa_pub_jwk TEXT NOT NULL,
      key_fingerprint TEXT NOT NULL,
      encrypted_vault TEXT NOT NULL,
      hide_from_online INTEGER NOT NULL DEFAULT 0,
      appear_offline INTEGER NOT NULL DEFAULT 0,
      allow_dms INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,
      last_seen_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

    CREATE TABLE IF NOT EXISTS rooms (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      is_global INTEGER NOT NULL DEFAULT 0,
      is_public INTEGER NOT NULL DEFAULT 1,
      password_hash TEXT,
      max_users INTEGER NOT NULL DEFAULT 50,
      rotate_on_join INTEGER NOT NULL DEFAULT 1,
      room_fp TEXT,
      owner_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      current_epoch INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS room_members (
      room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL DEFAULT 'member',
      joined_at INTEGER NOT NULL,
      PRIMARY KEY (room_id, user_id)
    );
    CREATE INDEX IF NOT EXISTS idx_room_members_user ON room_members(user_id);

    CREATE TABLE IF NOT EXISTS room_bans (
      room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      banned_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      created_at INTEGER NOT NULL,
      PRIMARY KEY (room_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS room_key_envelopes (
      id TEXT PRIMARY KEY,
      room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      epoch INTEGER NOT NULL,
      target_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      sender_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      wrapped_key_b64 TEXT NOT NULL,
      iv_b64 TEXT NOT NULL,
      signature_b64 TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      UNIQUE(room_id, epoch, target_user_id)
    );
    CREATE INDEX IF NOT EXISTS idx_envelopes_room_target ON room_key_envelopes(room_id, target_user_id, epoch);

    CREATE TABLE IF NOT EXISTS dm_threads (
      id TEXT PRIMARY KEY,
      user_a_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      user_b_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL,
      last_message_at INTEGER NOT NULL,
      UNIQUE(user_a_id, user_b_id)
    );
    CREATE INDEX IF NOT EXISTS idx_dm_user_a ON dm_threads(user_a_id);
    CREATE INDEX IF NOT EXISTS idx_dm_user_b ON dm_threads(user_b_id);

    CREATE TABLE IF NOT EXISTS messages (
      id TEXT PRIMARY KEY,
      scope_type TEXT NOT NULL CHECK(scope_type IN ('room', 'dm')),
      scope_id TEXT NOT NULL,
      sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      epoch INTEGER NOT NULL DEFAULT 0,
      msg_type TEXT NOT NULL DEFAULT 'text',
      ciphertext_b64 TEXT NOT NULL,
      iv_b64 TEXT NOT NULL,
      salt_b64 TEXT NOT NULL,
      signature_b64 TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_messages_scope_time ON messages(scope_type, scope_id, created_at);

    CREATE TABLE IF NOT EXISTS encrypted_files (
      id TEXT PRIMARY KEY,
      uploader_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      scope_type TEXT NOT NULL CHECK(scope_type IN ('room', 'dm')),
      scope_id TEXT NOT NULL,
      byte_size INTEGER NOT NULL,
      storage_name TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS room_audit_logs (
      id TEXT PRIMARY KEY,
      room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      actor_nickname TEXT NOT NULL,
      event_type TEXT NOT NULL,
      detail TEXT NOT NULL,
      epoch INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_audit_room_time ON room_audit_logs(room_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS user_blocks (
      blocker_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      blocked_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL,
      PRIMARY KEY (blocker_id, blocked_id)
    );

    CREATE TABLE IF NOT EXISTS user_muted_scopes (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      scope_type TEXT NOT NULL CHECK(scope_type IN ('room', 'dm')),
      scope_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, scope_type, scope_id)
    );

    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS push_subscriptions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      endpoint TEXT NOT NULL UNIQUE,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_push_user ON push_subscriptions(user_id);
  `);

  // Safe migrations for existing databases
  ensureColumn(db, "users", "hide_from_online", "INTEGER NOT NULL DEFAULT 0");
  ensureColumn(db, "users", "appear_offline", "INTEGER NOT NULL DEFAULT 0");
  ensureColumn(db, "users", "allow_dms", "INTEGER NOT NULL DEFAULT 1");
  ensureColumn(db, "rooms", "rotate_on_join", "INTEGER NOT NULL DEFAULT 1");
  ensureColumn(db, "rooms", "room_fp", "TEXT");

  // Backfill room_fp for any existing rooms without one
  const missingFp = db.query("SELECT id FROM rooms WHERE room_fp IS NULL OR room_fp = ''").all() as Array<{ id: string }>;
  for (const r of missingFp) {
    const fp = sha256Hex(`room-fp:${r.id}`).slice(0, 16);
    db.query("UPDATE rooms SET room_fp = ? WHERE id = ?").run(fp, r.id);
  }
  db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_rooms_fp ON rooms(room_fp)");

  // Ensure built-in #global room exists
  const globalRoom = db.query("SELECT id FROM rooms WHERE id = ?").get(CONFIG.GLOBAL_ROOM_ID);
  if (!globalRoom) {
    db.query(
      `INSERT INTO rooms (id, name, description, is_global, is_public, password_hash, max_users, rotate_on_join, room_fp, owner_id, current_epoch, created_at)
       VALUES (?, ?, ?, 1, 1, NULL, ?, 1, ?, NULL, 0, ?)`
    ).run(
      CONFIG.GLOBAL_ROOM_ID,
      "Global Lobby",
      "End-to-end encrypted global public channel with automatic per-join key rotation.",
      CONFIG.GLOBAL_ROOM_MAX_USERS,
      sha256Hex(`room-fp:${CONFIG.GLOBAL_ROOM_ID}`).slice(0, 16),
      Date.now()
    );
  }

  return db;
}
