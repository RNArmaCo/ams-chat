import type { Database } from "bun:sqlite";

export interface UserRow {
  id: string;
  nickname: string;
  nickname_lower: string;
  token_id: string;
  auth_hash: string;
  ecdh_pub_jwk: string;
  ecdsa_pub_jwk: string;
  key_fingerprint: string;
  encrypted_vault: string;
  hide_from_online: number;
  appear_offline: number;
  allow_dms: number;
  created_at: number;
  last_seen_at: number;
}

export interface PublicUser {
  id: string;
  nickname: string;
  ecdhPubJwk: Record<string, unknown>;
  ecdsaPubJwk: Record<string, unknown>;
  keyFingerprint: string;
  allowDms: boolean;
  createdAt: number;
  lastSeenAt: number;
}

export interface SelfUser extends PublicUser {
  hideFromOnline: boolean;
  appearOffline: boolean;
}

export interface RoomRow {
  id: string;
  name: string;
  description: string;
  is_global: number;
  is_public: number;
  password_hash: string | null;
  max_users: number;
  rotate_on_join: number;
  room_fp: string;
  owner_id: string | null;
  current_epoch: number;
  created_at: number;
}

export interface RoomMemberRow {
  room_id: string;
  user_id: string;
  role: string;
  joined_at: number;
  nickname: string;
  ecdh_pub_jwk: string;
  ecdsa_pub_jwk: string;
  key_fingerprint: string;
  last_seen_at: number;
  hide_from_online: number;
  appear_offline: number;
  allow_dms: number;
}

export interface MessageRow {
  id: string;
  scope_type: "room" | "dm";
  scope_id: string;
  sender_id: string;
  epoch: number;
  msg_type: string;
  ciphertext_b64: string;
  iv_b64: string;
  salt_b64: string;
  signature_b64: string;
  created_at: number;
  sender_nickname: string;
  sender_ecdsa_pub_jwk: string;
  sender_ecdh_pub_jwk: string;
  sender_fingerprint: string;
}

export interface KeyEnvelopeRow {
  id: string;
  room_id: string;
  epoch: number;
  target_user_id: string;
  sender_user_id: string;
  wrapped_key_b64: string;
  iv_b64: string;
  signature_b64: string;
  created_at: number;
  sender_nickname: string;
  sender_ecdh_pub_jwk: string;
  sender_ecdsa_pub_jwk: string;
}

export function toPublicUser(row: UserRow): PublicUser {
  return {
    id: row.id,
    nickname: row.nickname,
    ecdhPubJwk: JSON.parse(row.ecdh_pub_jwk),
    ecdsaPubJwk: JSON.parse(row.ecdsa_pub_jwk),
    keyFingerprint: row.key_fingerprint,
    allowDms: row.allow_dms !== 0,
    createdAt: row.created_at,
    lastSeenAt: row.last_seen_at,
  };
}

export function toSelfUser(row: UserRow): SelfUser {
  return {
    ...toPublicUser(row),
    hideFromOnline: row.hide_from_online === 1,
    appearOffline: row.appear_offline === 1,
  };
}

export class Repo {
  constructor(public db: Database) {}

  // Users & Sessions
  getUserById(id: string): UserRow | null {
    return (this.db.query("SELECT * FROM users WHERE id = ?").get(id) as UserRow | null) ?? null;
  }

  getUserByNicknameLower(nickLower: string): UserRow | null {
    return (this.db.query("SELECT * FROM users WHERE nickname_lower = ?").get(nickLower) as UserRow | null) ?? null;
  }

  getUserByTokenId(tokenId: string): UserRow | null {
    return (this.db.query("SELECT * FROM users WHERE token_id = ?").get(tokenId) as UserRow | null) ?? null;
  }

  listAllUsers(): UserRow[] {
    return this.db.query("SELECT * FROM users ORDER BY last_seen_at DESC").all() as UserRow[];
  }

  createUser(user: {
    id: string;
    nickname: string;
    tokenId: string;
    authHash: string;
    ecdhPubJwk: string;
    ecdsaPubJwk: string;
    keyFingerprint: string;
    encryptedVault: string;
    now: number;
  }): void {
    this.db
      .query(
        `INSERT INTO users (id, nickname, nickname_lower, token_id, auth_hash, ecdh_pub_jwk, ecdsa_pub_jwk, key_fingerprint, encrypted_vault, hide_from_online, appear_offline, allow_dms, created_at, last_seen_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 1, ?, ?)`
      )
      .run(
        user.id,
        user.nickname,
        user.nickname.toLowerCase(),
        user.tokenId,
        user.authHash,
        user.ecdhPubJwk,
        user.ecdsaPubJwk,
        user.keyFingerprint,
        user.encryptedVault,
        user.now,
        user.now
      );
  }

  updateUserPrivacySettings(
    userId: string,
    updates: { hideFromOnline?: boolean; appearOffline?: boolean; allowDms?: boolean }
  ): void {
    const sets: string[] = [];
    const params: Array<number | string> = [];
    if (updates.hideFromOnline !== undefined) {
      sets.push("hide_from_online = ?");
      params.push(updates.hideFromOnline ? 1 : 0);
    }
    if (updates.appearOffline !== undefined) {
      sets.push("appear_offline = ?");
      params.push(updates.appearOffline ? 1 : 0);
    }
    if (updates.allowDms !== undefined) {
      sets.push("allow_dms = ?");
      params.push(updates.allowDms ? 1 : 0);
    }
    if (sets.length === 0) return;
    params.push(userId);
    this.db.query(`UPDATE users SET ${sets.join(", ")} WHERE id = ?`).run(...params);
  }

  touchUserLastSeen(userId: string, now = Date.now()): void {
    this.db.query("UPDATE users SET last_seen_at = ? WHERE id = ?").run(now, userId);
  }

  createSession(id: string, userId: string, tokenHash: string, expiresAt: number, now = Date.now()): void {
    this.db
      .query("INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)")
      .run(id, userId, tokenHash, expiresAt, now);
  }

  getSessionByTokenHash(tokenHash: string): { id: string; user_id: string; expires_at: number } | null {
    return (
      (this.db
        .query("SELECT id, user_id, expires_at FROM sessions WHERE token_hash = ?")
        .get(tokenHash) as { id: string; user_id: string; expires_at: number } | null) ?? null
    );
  }

  deleteSessionByTokenHash(tokenHash: string): void {
    this.db.query("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash);
  }

  pruneExpiredSessions(now = Date.now()): void {
    this.db.query("DELETE FROM sessions WHERE expires_at <= ?").run(now);
  }

  // Blocks & Muted scopes
  blockUser(blockerId: string, blockedId: string, now = Date.now()): void {
    this.db
      .query("INSERT OR IGNORE INTO user_blocks (blocker_id, blocked_id, created_at) VALUES (?, ?, ?)")
      .run(blockerId, blockedId, now);
  }

  unblockUser(blockerId: string, blockedId: string): void {
    this.db.query("DELETE FROM user_blocks WHERE blocker_id = ? AND blocked_id = ?").run(blockerId, blockedId);
  }

  getBlockedUserIds(blockerId: string): string[] {
    const rows = this.db
      .query("SELECT blocked_id FROM user_blocks WHERE blocker_id = ?")
      .all(blockerId) as Array<{ blocked_id: string }>;
    return rows.map((r) => r.blocked_id);
  }

  listBlockedUsers(blockerId: string): Array<{ id: string; nickname: string; keyFingerprint: string; createdAt: number }> {
    return this.db
      .query(
        `SELECT u.id, u.nickname, u.key_fingerprint AS keyFingerprint, b.created_at AS createdAt
         FROM user_blocks b
         JOIN users u ON u.id = b.blocked_id
         WHERE b.blocker_id = ?
         ORDER BY b.created_at DESC`
      )
      .all(blockerId) as Array<{ id: string; nickname: string; keyFingerprint: string; createdAt: number }>;
  }

  isBlockedBetween(userA: string, userB: string): boolean {
    const row = this.db
      .query(
        `SELECT 1 FROM user_blocks
         WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)
         LIMIT 1`
      )
      .get(userA, userB, userB, userA);
    return Boolean(row);
  }

  setScopeMuted(userId: string, scopeType: "room" | "dm", scopeId: string, muted: boolean, now = Date.now()): void {
    if (muted) {
      this.db
        .query("INSERT OR IGNORE INTO user_muted_scopes (user_id, scope_type, scope_id, created_at) VALUES (?, ?, ?, ?)")
        .run(userId, scopeType, scopeId, now);
    } else {
      this.db
        .query("DELETE FROM user_muted_scopes WHERE user_id = ? AND scope_type = ? AND scope_id = ?")
        .run(userId, scopeType, scopeId);
    }
  }

  listMutedScopes(userId: string): Array<{ scopeType: "room" | "dm"; scopeId: string }> {
    return this.db
      .query("SELECT scope_type AS scopeType, scope_id AS scopeId FROM user_muted_scopes WHERE user_id = ?")
      .all(userId) as Array<{ scopeType: "room" | "dm"; scopeId: string }>;
  }

  isScopeMuted(userId: string, scopeType: "room" | "dm", scopeId: string): boolean {
    return Boolean(
      this.db
        .query("SELECT 1 FROM user_muted_scopes WHERE user_id = ? AND scope_type = ? AND scope_id = ?")
        .get(userId, scopeType, scopeId)
    );
  }

  // Rooms & Membership
  getRoomById(roomId: string): RoomRow | null {
    return (this.db.query("SELECT * FROM rooms WHERE id = ?").get(roomId) as RoomRow | null) ?? null;
  }

  getRoomByFp(roomFp: string): RoomRow | null {
    return (
      (this.db.query("SELECT * FROM rooms WHERE lower(room_fp) = lower(?)").get(roomFp) as RoomRow | null) ?? null
    );
  }

  listRoomsForUser(userId: string): Array<RoomRow & { member_count: number; is_member: number; my_role: string | null }> {
    return this.db
      .query(
        `SELECT r.*,
                (SELECT COUNT(*) FROM room_members rm2 WHERE rm2.room_id = r.id) AS member_count,
                CASE WHEN rm.user_id IS NOT NULL THEN 1 ELSE 0 END AS is_member,
                rm.role AS my_role
         FROM rooms r
         LEFT JOIN room_members rm ON rm.room_id = r.id AND rm.user_id = ?
         WHERE r.is_public = 1 OR rm.user_id IS NOT NULL
         ORDER BY r.is_global DESC, is_member DESC, r.created_at DESC`
      )
      .all(userId) as Array<RoomRow & { member_count: number; is_member: number; my_role: string | null }>;
  }

  createRoom(room: {
    id: string;
    name: string;
    description: string;
    isPublic: boolean;
    passwordHash: string | null;
    maxUsers: number;
    rotateOnJoin: boolean;
    roomFp: string;
    ownerId: string;
    now: number;
  }): void {
    const tx = this.db.transaction(() => {
      this.db
        .query(
          `INSERT INTO rooms (id, name, description, is_global, is_public, password_hash, max_users, rotate_on_join, room_fp, owner_id, current_epoch, created_at)
           VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 0, ?)`
        )
        .run(
          room.id,
          room.name,
          room.description,
          room.isPublic ? 1 : 0,
          room.passwordHash,
          room.maxUsers,
          room.rotateOnJoin ? 1 : 0,
          room.roomFp,
          room.ownerId,
          room.now
        );
      this.db
        .query("INSERT INTO room_members (room_id, user_id, role, joined_at) VALUES (?, ?, 'owner', ?)")
        .run(room.id, room.ownerId, room.now);
    });
    tx();
  }

  isMember(roomId: string, userId: string): boolean {
    const row = this.db
      .query("SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ?")
      .get(roomId, userId);
    return Boolean(row);
  }

  getMemberRole(roomId: string, userId: string): string | null {
    const row = this.db
      .query("SELECT role FROM room_members WHERE room_id = ? AND user_id = ?")
      .get(roomId, userId) as { role: string } | null;
    return row?.role ?? null;
  }

  getRoomMemberCount(roomId: string): number {
    const row = this.db
      .query("SELECT COUNT(*) AS cnt FROM room_members WHERE room_id = ?")
      .get(roomId) as { cnt: number };
    return row.cnt;
  }

  listRoomMembers(roomId: string): RoomMemberRow[] {
    return this.db
      .query(
        `SELECT rm.room_id, rm.user_id, rm.role, rm.joined_at,
                u.nickname, u.ecdh_pub_jwk, u.ecdsa_pub_jwk, u.key_fingerprint, u.last_seen_at,
                u.hide_from_online, u.appear_offline, u.allow_dms
         FROM room_members rm
         JOIN users u ON u.id = rm.user_id
         WHERE rm.room_id = ?
         ORDER BY CASE rm.role WHEN 'owner' THEN 0 ELSE 1 END, rm.joined_at ASC`
      )
      .all(roomId) as RoomMemberRow[];
  }

  getUserRoomIds(userId: string): string[] {
    const rows = this.db
      .query("SELECT room_id FROM room_members WHERE user_id = ?")
      .all(userId) as Array<{ room_id: string }>;
    return rows.map((r) => r.room_id);
  }

  addRoomMember(roomId: string, userId: string, role = "member", now = Date.now()): boolean {
    const res = this.db
      .query("INSERT OR IGNORE INTO room_members (room_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)")
      .run(roomId, userId, role, now);
    return res.changes > 0;
  }

  removeRoomMember(roomId: string, userId: string): boolean {
    const res = this.db.query("DELETE FROM room_members WHERE room_id = ? AND user_id = ?").run(roomId, userId);
    return res.changes > 0;
  }

  isBanned(roomId: string, userId: string): boolean {
    return Boolean(this.db.query("SELECT 1 FROM room_bans WHERE room_id = ? AND user_id = ?").get(roomId, userId));
  }

  banUser(roomId: string, userId: string, bannedBy: string, now = Date.now()): void {
    this.db
      .query("INSERT OR REPLACE INTO room_bans (room_id, user_id, banned_by, created_at) VALUES (?, ?, ?, ?)")
      .run(roomId, userId, bannedBy, now);
  }

  unbanUser(roomId: string, userId: string): boolean {
    const res = this.db.query("DELETE FROM room_bans WHERE room_id = ? AND user_id = ?").run(roomId, userId);
    return res.changes > 0;
  }

  listRoomBans(roomId: string): Array<{ user_id: string; nickname: string; created_at: number }> {
    return this.db
      .query(
        `SELECT rb.user_id, u.nickname, rb.created_at
         FROM room_bans rb
         JOIN users u ON u.id = rb.user_id
         WHERE rb.room_id = ?
         ORDER BY rb.created_at DESC`
      )
      .all(roomId) as Array<{ user_id: string; nickname: string; created_at: number }>;
  }

  updateRoomSettings(
    roomId: string,
    updates: {
      name?: string;
      description?: string;
      isPublic?: boolean;
      maxUsers?: number;
      rotateOnJoin?: boolean;
      passwordHash?: string | null;
      updatePassword?: boolean;
    }
  ): void {
    const sets: string[] = [];
    const params: Array<string | number | null> = [];
    if (updates.name !== undefined) {
      sets.push("name = ?");
      params.push(updates.name);
    }
    if (updates.description !== undefined) {
      sets.push("description = ?");
      params.push(updates.description);
    }
    if (updates.isPublic !== undefined) {
      sets.push("is_public = ?");
      params.push(updates.isPublic ? 1 : 0);
    }
    if (updates.maxUsers !== undefined) {
      sets.push("max_users = ?");
      params.push(updates.maxUsers);
    }
    if (updates.rotateOnJoin !== undefined) {
      sets.push("rotate_on_join = ?");
      params.push(updates.rotateOnJoin ? 1 : 0);
    }
    if (updates.updatePassword) {
      sets.push("password_hash = ?");
      params.push(updates.passwordHash ?? null);
    }
    if (sets.length === 0) return;
    params.push(roomId);
    this.db.query(`UPDATE rooms SET ${sets.join(", ")} WHERE id = ?`).run(...params);
  }

  // Room Key Envelopes & Atomic Epoch Rotation
  rotateRoomKeyAtomic(params: {
    roomId: string;
    expectedEpoch: number;
    newEpoch: number;
    senderUserId: string;
    senderNickname: string;
    reason: string;
    envelopes: Array<{
      id: string;
      targetUserId: string;
      wrappedKeyB64: string;
      ivB64: string;
      signatureB64: string;
    }>;
    auditId: string;
    now: number;
  }): boolean {
    const tx = this.db.transaction(() => {
      const res = this.db
        .query("UPDATE rooms SET current_epoch = ? WHERE id = ? AND current_epoch = ?")
        .run(params.newEpoch, params.roomId, params.expectedEpoch);
      if (res.changes !== 1) {
        return false;
      }

      const insertEnv = this.db.query(
        `INSERT INTO room_key_envelopes (id, room_id, epoch, target_user_id, sender_user_id, wrapped_key_b64, iv_b64, signature_b64, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      for (const env of params.envelopes) {
        insertEnv.run(
          env.id,
          params.roomId,
          params.newEpoch,
          env.targetUserId,
          params.senderUserId,
          env.wrappedKeyB64,
          env.ivB64,
          env.signatureB64,
          params.now
        );
      }

      this.db
        .query(
          `INSERT INTO room_audit_logs (id, room_id, actor_user_id, actor_nickname, event_type, detail, epoch, created_at)
           VALUES (?, ?, ?, ?, 'key_rotated', ?, ?, ?)`
        )
        .run(
          params.auditId,
          params.roomId,
          params.senderUserId,
          params.senderNickname,
          params.reason,
          params.newEpoch,
          params.now
        );
      return true;
    });
    return tx();
  }

  insertSingleEnvelopeIfMissing(params: {
    id: string;
    roomId: string;
    epoch: number;
    targetUserId: string;
    senderUserId: string;
    wrappedKeyB64: string;
    ivB64: string;
    signatureB64: string;
    now: number;
  }): boolean {
    const res = this.db
      .query(
        `INSERT OR IGNORE INTO room_key_envelopes (id, room_id, epoch, target_user_id, sender_user_id, wrapped_key_b64, iv_b64, signature_b64, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        params.id,
        params.roomId,
        params.epoch,
        params.targetUserId,
        params.senderUserId,
        params.wrappedKeyB64,
        params.ivB64,
        params.signatureB64,
        params.now
      );
    return res.changes > 0;
  }

  getRoomEnvelopesForUser(roomId: string, userId: string): KeyEnvelopeRow[] {
    return this.db
      .query(
        `SELECT e.*, u.nickname AS sender_nickname, u.ecdh_pub_jwk AS sender_ecdh_pub_jwk, u.ecdsa_pub_jwk AS sender_ecdsa_pub_jwk
         FROM room_key_envelopes e
         JOIN users u ON u.id = e.sender_user_id
         WHERE e.room_id = ? AND e.target_user_id = ?
         ORDER BY e.epoch ASC`
      )
      .all(roomId, userId) as KeyEnvelopeRow[];
  }

  addAuditLog(entry: {
    id: string;
    roomId: string;
    actorUserId: string | null;
    actorNickname: string;
    eventType: string;
    detail: string;
    epoch: number;
    now: number;
  }): void {
    this.db
      .query(
        `INSERT INTO room_audit_logs (id, room_id, actor_user_id, actor_nickname, event_type, detail, epoch, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        entry.id,
        entry.roomId,
        entry.actorUserId,
        entry.actorNickname,
        entry.eventType,
        entry.detail,
        entry.epoch,
        entry.now
      );
  }

  listRoomAuditLogs(roomId: string, limit = 40): Array<{
    id: string;
    room_id: string;
    actor_user_id: string | null;
    actor_nickname: string;
    event_type: string;
    detail: string;
    epoch: number;
    created_at: number;
  }> {
    return this.db
      .query("SELECT * FROM room_audit_logs WHERE room_id = ? ORDER BY created_at DESC LIMIT ?")
      .all(roomId, limit) as Array<{
      id: string;
      room_id: string;
      actor_user_id: string | null;
      actor_nickname: string;
      event_type: string;
      detail: string;
      epoch: number;
      created_at: number;
    }>;
  }

  // DM Threads
  getOrCreateDmThread(idIfNew: string, user1: string, user2: string, now = Date.now()): {
    id: string;
    user_a_id: string;
    user_b_id: string;
    created_at: number;
    last_message_at: number;
  } {
    const [a, b] = user1 < user2 ? [user1, user2] : [user2, user1];
    const existing = this.db
      .query("SELECT * FROM dm_threads WHERE user_a_id = ? AND user_b_id = ?")
      .get(a, b) as {
      id: string;
      user_a_id: string;
      user_b_id: string;
      created_at: number;
      last_message_at: number;
    } | null;
    if (existing) return existing;

    this.db
      .query("INSERT INTO dm_threads (id, user_a_id, user_b_id, created_at, last_message_at) VALUES (?, ?, ?, ?, ?)")
      .run(idIfNew, a, b, now, now);
    return { id: idIfNew, user_a_id: a, user_b_id: b, created_at: now, last_message_at: now };
  }

  getDmThreadById(dmId: string): {
    id: string;
    user_a_id: string;
    user_b_id: string;
    created_at: number;
    last_message_at: number;
  } | null {
    return (
      (this.db.query("SELECT * FROM dm_threads WHERE id = ?").get(dmId) as {
        id: string;
        user_a_id: string;
        user_b_id: string;
        created_at: number;
        last_message_at: number;
      } | null) ?? null
    );
  }

  listDmThreadsForUser(userId: string): Array<{
    id: string;
    user_a_id: string;
    user_b_id: string;
    created_at: number;
    last_message_at: number;
    peer_id: string;
    peer_nickname: string;
    peer_ecdh_pub_jwk: string;
    peer_ecdsa_pub_jwk: string;
    peer_fingerprint: string;
    peer_last_seen_at: number;
    peer_appear_offline: number;
    peer_allow_dms: number;
  }> {
    return this.db
      .query(
        `SELECT t.*,
                u.id AS peer_id, u.nickname AS peer_nickname,
                u.ecdh_pub_jwk AS peer_ecdh_pub_jwk, u.ecdsa_pub_jwk AS peer_ecdsa_pub_jwk,
                u.key_fingerprint AS peer_fingerprint, u.last_seen_at AS peer_last_seen_at,
                u.appear_offline AS peer_appear_offline, u.allow_dms AS peer_allow_dms
         FROM dm_threads t
         JOIN users u ON u.id = CASE WHEN t.user_a_id = ? THEN t.user_b_id ELSE t.user_a_id END
         WHERE t.user_a_id = ? OR t.user_b_id = ?
         ORDER BY t.last_message_at DESC`
      )
      .all(userId, userId, userId) as Array<{
      id: string;
      user_a_id: string;
      user_b_id: string;
      created_at: number;
      last_message_at: number;
      peer_id: string;
      peer_nickname: string;
      peer_ecdh_pub_jwk: string;
      peer_ecdsa_pub_jwk: string;
      peer_fingerprint: string;
      peer_last_seen_at: number;
      peer_appear_offline: number;
      peer_allow_dms: number;
    }>;
  }

  // Messages
  createMessage(msg: {
    id: string;
    scopeType: "room" | "dm";
    scopeId: string;
    senderId: string;
    epoch: number;
    msgType: string;
    ciphertextB64: string;
    ivB64: string;
    saltB64: string;
    signatureB64: string;
    createdAt: number;
  }): void {
    const tx = this.db.transaction(() => {
      this.db
        .query(
          `INSERT INTO messages (id, scope_type, scope_id, sender_id, epoch, msg_type, ciphertext_b64, iv_b64, salt_b64, signature_b64, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          msg.id,
          msg.scopeType,
          msg.scopeId,
          msg.senderId,
          msg.epoch,
          msg.msgType,
          msg.ciphertextB64,
          msg.ivB64,
          msg.saltB64,
          msg.signatureB64,
          msg.createdAt
        );
      if (msg.scopeType === "dm") {
        this.db.query("UPDATE dm_threads SET last_message_at = ? WHERE id = ?").run(msg.createdAt, msg.scopeId);
      }
    });
    tx();
  }

  listMessages(scopeType: "room" | "dm", scopeId: string, limit = 100): MessageRow[] {
    const rows = this.db
      .query(
        `SELECT m.*,
                u.nickname AS sender_nickname,
                u.ecdsa_pub_jwk AS sender_ecdsa_pub_jwk,
                u.ecdh_pub_jwk AS sender_ecdh_pub_jwk,
                u.key_fingerprint AS sender_fingerprint
         FROM messages m
         JOIN users u ON u.id = m.sender_id
         WHERE m.scope_type = ? AND m.scope_id = ?
         ORDER BY m.created_at DESC
         LIMIT ?`
      )
      .all(scopeType, scopeId, limit) as MessageRow[];
    return rows.reverse();
  }

  getRoomMessageCount(roomId: string): number {
    const row = this.db
      .query("SELECT COUNT(*) AS cnt FROM messages WHERE scope_type = 'room' AND scope_id = ?")
      .get(roomId) as { cnt: number };
    return row.cnt;
  }

  // Files
  createFileRecord(file: {
    id: string;
    uploaderId: string;
    scopeType: "room" | "dm";
    scopeId: string;
    byteSize: number;
    storageName: string;
    createdAt: number;
  }): void {
    this.db
      .query(
        `INSERT INTO encrypted_files (id, uploader_id, scope_type, scope_id, byte_size, storage_name, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        file.id,
        file.uploaderId,
        file.scopeType,
        file.scopeId,
        file.byteSize,
        file.storageName,
        file.createdAt
      );
  }

  getFileRecord(fileId: string): {
    id: string;
    uploader_id: string;
    scope_type: "room" | "dm";
    scope_id: string;
    byte_size: number;
    storage_name: string;
    created_at: number;
  } | null {
    return (
      (this.db.query("SELECT * FROM encrypted_files WHERE id = ?").get(fileId) as {
        id: string;
        uploader_id: string;
        scope_type: "room" | "dm";
        scope_id: string;
        byte_size: number;
        storage_name: string;
        created_at: number;
      } | null) ?? null
    );
  }

  // App Settings & Web Push Subscriptions
  getAppSetting(key: string): string | null {
    const row = this.db.query("SELECT value FROM app_settings WHERE key = ?").get(key) as { value: string } | null;
    return row?.value ?? null;
  }

  setAppSetting(key: string, value: string): void {
    this.db.query("INSERT OR REPLACE INTO app_settings (key, value) VALUES (?, ?)").run(key, value);
  }

  upsertPushSubscription(sub: {
    id: string;
    userId: string;
    endpoint: string;
    p256dh: string;
    auth: string;
    now?: number;
  }): void {
    this.db
      .query(
        `INSERT INTO push_subscriptions (id, user_id, endpoint, p256dh, auth, created_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, p256dh = excluded.p256dh, auth = excluded.auth`
      )
      .run(sub.id, sub.userId, sub.endpoint, sub.p256dh, sub.auth, sub.now ?? Date.now());
  }

  deletePushSubscription(userId: string, endpoint: string): boolean {
    const res = this.db
      .query("DELETE FROM push_subscriptions WHERE user_id = ? AND endpoint = ?")
      .run(userId, endpoint);
    return res.changes > 0;
  }

  deletePushSubscriptionByEndpoint(endpoint: string): void {
    this.db.query("DELETE FROM push_subscriptions WHERE endpoint = ?").run(endpoint);
  }

  listPushSubscriptionsForUsers(userIds: string[]): Array<{
    id: string;
    user_id: string;
    endpoint: string;
    p256dh: string;
    auth: string;
  }> {
    if (userIds.length === 0) return [];
    const placeholders = userIds.map(() => "?").join(",");
    return this.db
      .query(`SELECT id, user_id, endpoint, p256dh, auth FROM push_subscriptions WHERE user_id IN (${placeholders})`)
      .all(...userIds) as Array<{
      id: string;
      user_id: string;
      endpoint: string;
      p256dh: string;
      auth: string;
    }>;
  }

  deleteUserAccount(
    userId: string,
    nickname: string
  ): { affectedRotatingRoomIds: string[]; fileStorageNames: string[] } {
    const affectedRotatingRoomIds: string[] = [];
    const fileStorageNames: string[] = [];

    const tx = this.db.transaction(() => {
      // Collect files uploaded by user so we can clean them from disk
      const uploaded = this.db
        .query("SELECT storage_name FROM encrypted_files WHERE uploader_id = ?")
        .all(userId) as Array<{ storage_name: string }>;
      for (const f of uploaded) fileStorageNames.push(f.storage_name);

      // Handle rooms user is a member of or owns
      const memberships = this.db
        .query(
          `SELECT rm.room_id, r.is_global, r.owner_id, r.rotate_on_join, r.current_epoch
           FROM room_members rm
           JOIN rooms r ON r.id = rm.room_id
           WHERE rm.user_id = ?`
        )
        .all(userId) as Array<{
        room_id: string;
        is_global: number;
        owner_id: string | null;
        rotate_on_join: number;
        current_epoch: number;
      }>;

      const now = Date.now();
      for (const m of memberships) {
        this.db.query("DELETE FROM room_members WHERE room_id = ? AND user_id = ?").run(m.room_id, userId);

        const remaining = this.db
          .query("SELECT user_id FROM room_members WHERE room_id = ? ORDER BY joined_at ASC")
          .all(m.room_id) as Array<{ user_id: string }>;

        if (m.is_global === 0 && remaining.length === 0) {
          // Delete empty custom room and its messages/files
          const roomFiles = this.db
            .query("SELECT storage_name FROM encrypted_files WHERE scope_type = 'room' AND scope_id = ?")
            .all(m.room_id) as Array<{ storage_name: string }>;
          for (const rf of roomFiles) fileStorageNames.push(rf.storage_name);
          this.db.query("DELETE FROM encrypted_files WHERE scope_type = 'room' AND scope_id = ?").run(m.room_id);
          this.db.query("DELETE FROM messages WHERE scope_type = 'room' AND scope_id = ?").run(m.room_id);
          this.db.query("DELETE FROM rooms WHERE id = ?").run(m.room_id);
        } else {
          if (m.owner_id === userId && remaining.length > 0) {
            const nextOwnerId = remaining[0].user_id;
            this.db.query("UPDATE rooms SET owner_id = ? WHERE id = ?").run(nextOwnerId, m.room_id);
            this.db
              .query("UPDATE room_members SET role = 'owner' WHERE room_id = ? AND user_id = ?")
              .run(m.room_id, nextOwnerId);
          }
          if (remaining.length > 0 && m.rotate_on_join === 1) {
            affectedRotatingRoomIds.push(m.room_id);
          }
          this.db
            .query(
              `INSERT INTO room_audit_logs (id, room_id, actor_user_id, actor_nickname, event_type, detail, epoch, created_at)
               VALUES (?, ?, NULL, ?, 'account_deleted', ?, ?, ?)`
            )
            .run(
              crypto.randomUUID(),
              m.room_id,
              nickname,
              `${nickname} deleted their account`,
              m.current_epoch,
              now
            );
        }
      }

      // Clean DM files/messages belonging to DM threads the user is part of
      const dmThreads = this.db
        .query("SELECT id FROM dm_threads WHERE user_a_id = ? OR user_b_id = ?")
        .all(userId, userId) as Array<{ id: string }>;
      for (const dt of dmThreads) {
        const dmFiles = this.db
          .query("SELECT storage_name FROM encrypted_files WHERE scope_type = 'dm' AND scope_id = ?")
          .all(dt.id) as Array<{ storage_name: string }>;
        for (const df of dmFiles) fileStorageNames.push(df.storage_name);
        this.db.query("DELETE FROM encrypted_files WHERE scope_type = 'dm' AND scope_id = ?").run(dt.id);
        this.db.query("DELETE FROM messages WHERE scope_type = 'dm' AND scope_id = ?").run(dt.id);
      }

      // Delete user (cascades sessions, blocks, muted scopes, push subscriptions, dm_threads, etc.)
      this.db.query("DELETE FROM users WHERE id = ?").run(userId);
    });
    tx();

    return {
      affectedRotatingRoomIds,
      fileStorageNames: Array.from(new Set(fileStorageNames)),
    };
  }
}
