import type { Repo, RoomRow, UserRow } from "../db/queries";
import { hashSecret, randomHex, sha256Hex, verifySecret } from "../security/crypto";
import { rateLimiter } from "../security/rateLimit";
import { dispatchWebPush } from "../security/webPush";
import {
  parseJsonBody,
  validateBase64Field,
  validateDescription,
  validateMaxUsers,
  validateRoomName,
  validateRoomPassword,
  validateSafeId,
  validateUuid,
  ValidationError,
} from "../security/validation";
import type { WsHub } from "../ws/hub";
import { authenticateRequest, errorResponse, handleRouteError, jsonResponse } from "./helpers";

function serializeMembers(repo: Repo, hub: WsHub, roomId: string) {
  return repo.listRoomMembers(roomId).map((m) => {
    const conn = hub.getUserConnectionInfo(m.user_id);
    return {
      userId: m.user_id,
      nickname: m.nickname,
      role: m.role,
      joinedAt: m.joined_at,
      lastSeenAt: m.last_seen_at,
      online: conn.online,
      hideFromOnline: m.hide_from_online === 1,
      allowDms: m.allow_dms !== 0,
      connectedAt: conn.connectedAt,
      ecdhPubJwk: JSON.parse(m.ecdh_pub_jwk),
      ecdsaPubJwk: JSON.parse(m.ecdsa_pub_jwk),
      keyFingerprint: m.key_fingerprint,
    };
  });
}

function parseRoomFpInput(raw: unknown): string {
  if (typeof raw !== "string") throw new ValidationError("Room fingerprint is required");
  let s = raw.trim();
  // Support pasting full invite URL (?joinRoom=...)
  const urlMatch = s.match(/[?&]joinRoom=([a-f0-9-]+)/i);
  if (urlMatch) s = urlMatch[1];
  s = s.replace(/[^a-f0-9]/gi, "").toLowerCase();
  if (!/^[a-f0-9]{12,32}$/.test(s)) {
    throw new ValidationError("Invalid Room Fingerprint format");
  }
  return s;
}

async function executeJoinRoom(
  room: RoomRow,
  user: UserRow,
  password: string,
  repo: Repo,
  hub: WsHub
): Promise<Response> {
  const roomId = room.id;
  if (repo.isBanned(roomId, user.id)) {
    return errorResponse("You are banned from this room", 403);
  }

  if (repo.isMember(roomId, user.id)) {
    const members = serializeMembers(repo, hub, roomId);
    return jsonResponse({
      alreadyMember: true,
      roomId,
      roomFp: room.room_fp,
      rotateOnJoin: room.rotate_on_join === 1,
      currentEpoch: room.current_epoch,
      members,
      onlineExistingCount: members.filter((m) => m.userId !== user.id && hub.isUserConnected(m.userId)).length,
      leaderUserId: hub.selectRotationLeader(roomId),
    });
  }

  const memberCount = repo.getRoomMemberCount(roomId);
  if (memberCount >= room.max_users) {
    return errorResponse(`Room is full (${memberCount}/${room.max_users})`, 409);
  }

  if (room.password_hash) {
    const rl = rateLimiter.check(`room_pw:${roomId}:${user.id}`, 8, 5 * 60_000, 120_000);
    if (!rl.allowed) {
      return errorResponse("Too many wrong password attempts", 429, {
        "Retry-After": String(rl.retryAfterSec),
      });
    }
    if (!password) {
      return errorResponse("Room password required", 401);
    }
    const ok = await verifySecret(password, room.password_hash);
    if (!ok) {
      return errorResponse("Incorrect room password", 401);
    }
    rateLimiter.reset(`room_pw:${roomId}:${user.id}`);
  }

  const now = Date.now();
  repo.addRoomMember(roomId, user.id, "member", now);
  repo.addAuditLog({
    id: crypto.randomUUID(),
    roomId,
    actorUserId: user.id,
    actorNickname: user.nickname,
    eventType: "member_joined",
    detail: `${user.nickname} joined the room`,
    epoch: room.current_epoch,
    now,
  });

  const members = serializeMembers(repo, hub, roomId);
  const onlineExistingCount = members.filter((m) => m.userId !== user.id && hub.isUserConnected(m.userId)).length;
  const leaderUserId = hub.selectRotationLeader(roomId, onlineExistingCount > 0 ? user.id : undefined);

  if (room.rotate_on_join === 1 || room.current_epoch === 0) {
    hub.broadcastRoom(
      roomId,
      {
        type: "room:rotation_needed",
        roomId,
        trigger: "member_joined",
        actorUserId: user.id,
        actorNickname: user.nickname,
        currentEpoch: room.current_epoch,
        leaderUserId,
        members,
      },
      user.id
    );
  } else {
    // Fixed-key mode: ask leader to wrap current epoch key for the new member without advancing epoch
    const joiner = members.find((m) => m.userId === user.id);
    hub.broadcastRoom(
      roomId,
      {
        type: "room:share_key_needed",
        roomId,
        epoch: room.current_epoch,
        leaderUserId,
        targetUser: joiner,
      },
      user.id
    );
  }

  return jsonResponse({
    alreadyMember: false,
    roomId,
    roomFp: room.room_fp,
    rotateOnJoin: room.rotate_on_join === 1,
    currentEpoch: room.current_epoch,
    members,
    onlineExistingCount,
    leaderUserId,
  });
}

export async function handleRoomRoutes(
  req: Request,
  path: string,
  repo: Repo,
  hub: WsHub
): Promise<Response | null> {
  if (!path.startsWith("/api/rooms")) return null;

  try {
    const auth = authenticateRequest(req, repo);
    if (!auth) return errorResponse("Unauthorized", 401);
    const { user } = auth;

    // GET /api/rooms
    if (path === "/api/rooms" && req.method === "GET") {
      const rows = repo.listRoomsForUser(user.id);
      const rooms = rows.map((r) => {
        const members = repo.listRoomMembers(r.id);
        const onlineCount = members.filter((m) => hub.isUserOnline(m.user_id)).length;
        return {
          id: r.id,
          name: r.name,
          description: r.description,
          isGlobal: r.is_global === 1,
          isPublic: r.is_public === 1,
          hasPassword: Boolean(r.password_hash),
          maxUsers: r.max_users,
          rotateOnJoin: r.rotate_on_join === 1,
          roomFp: r.room_fp,
          ownerId: r.owner_id,
          currentEpoch: r.current_epoch,
          createdAt: r.created_at,
          memberCount: r.member_count,
          onlineCount,
          isMember: r.is_member === 1,
          myRole: r.my_role,
        };
      });
      return jsonResponse({ rooms });
    }

    // POST /api/rooms
    if (path === "/api/rooms" && req.method === "POST") {
      const rl = rateLimiter.check(`create_room:${user.id}`, 10, 10 * 60_000);
      if (!rl.allowed) {
        return errorResponse("Too many rooms created recently", 429, {
          "Retry-After": String(rl.retryAfterSec),
        });
      }

      const body = await parseJsonBody(req);
      const name = validateRoomName(body.name);
      const description = validateDescription(body.description);
      const isPublic = body.isPublic !== false;
      const rotateOnJoin = body.rotateOnJoin !== false;
      const maxUsers = validateMaxUsers(body.maxUsers ?? 50);
      const password = validateRoomPassword(body.password);
      const passwordHash = password ? await hashSecret(password) : null;

      const roomId = crypto.randomUUID();
      const roomFp = sha256Hex(`room-fp:${roomId}:${randomHex(8)}`).slice(0, 16);
      const now = Date.now();
      repo.createRoom({
        id: roomId,
        name,
        description,
        isPublic,
        passwordHash,
        maxUsers,
        rotateOnJoin,
        roomFp,
        ownerId: user.id,
        now,
      });

      repo.addAuditLog({
        id: crypto.randomUUID(),
        roomId,
        actorUserId: user.id,
        actorNickname: user.nickname,
        eventType: "room_created",
        detail: `${user.nickname} created room "${name}"`,
        epoch: 0,
        now,
      });

      const created = repo.getRoomById(roomId)!;
      return jsonResponse(
        {
          room: {
            id: created.id,
            name: created.name,
            description: created.description,
            isGlobal: false,
            isPublic: created.is_public === 1,
            hasPassword: Boolean(created.password_hash),
            maxUsers: created.max_users,
            rotateOnJoin: created.rotate_on_join === 1,
            roomFp: created.room_fp,
            ownerId: created.owner_id,
            currentEpoch: created.current_epoch,
            createdAt: created.created_at,
            memberCount: 1,
            onlineCount: hub.isUserOnline(user.id) ? 1 : 0,
            isMember: true,
            myRole: "owner",
          },
          members: serializeMembers(repo, hub, roomId),
        },
        201
      );
    }

    // POST /api/rooms/join-by-fp (works for BOTH public and private rooms)
    if (path === "/api/rooms/join-by-fp" && req.method === "POST") {
      const body = await parseJsonBody(req);
      const roomFp = parseRoomFpInput(body.roomFp);
      const password = typeof body.password === "string" ? body.password : "";
      const targetRoom = repo.getRoomByFp(roomFp);
      if (!targetRoom) {
        return errorResponse("No room found matching that Fingerprint", 404);
      }
      return await executeJoinRoom(targetRoom, user, password, repo, hub);
    }

    // Match /api/rooms/:id and subpaths
    const match = path.match(/^\/api\/rooms\/([^/]+)(?:\/([^/]+))?$/);
    if (!match) return null;

    const roomId = validateSafeId(match[1], "roomId");
    const action = match[2] ?? "";

    const room = repo.getRoomById(roomId);
    if (!room) return errorResponse("Room not found", 404);

    // GET /api/rooms/:id
    if (!action && req.method === "GET") {
      if (!repo.isMember(roomId, user.id)) {
        return errorResponse("You are not a member of this room", 403);
      }
      const members = serializeMembers(repo, hub, roomId);
      const auditLogs = repo.listRoomAuditLogs(roomId, 50);
      const messageCount = repo.getRoomMessageCount(roomId);
      const bans = room.owner_id === user.id ? repo.listRoomBans(roomId) : [];

      return jsonResponse({
        room: {
          id: room.id,
          name: room.name,
          description: room.description,
          isGlobal: room.is_global === 1,
          isPublic: room.is_public === 1,
          hasPassword: Boolean(room.password_hash),
          maxUsers: room.max_users,
          rotateOnJoin: room.rotate_on_join === 1,
          roomFp: room.room_fp,
          ownerId: room.owner_id,
          currentEpoch: room.current_epoch,
          createdAt: room.created_at,
          memberCount: members.length,
          onlineCount: members.filter((m) => m.online).length,
          messageCount,
          myRole: repo.getMemberRole(roomId, user.id),
        },
        members,
        auditLogs,
        bans,
      });
    }

    // POST /api/rooms/:id/join
    if (action === "join" && req.method === "POST") {
      const body = await parseJsonBody(req).catch(() => ({} as Record<string, unknown>));
      const password = typeof body.password === "string" ? body.password : "";
      return await executeJoinRoom(room, user, password, repo, hub);
    }

    // POST /api/rooms/:id/leave
    if (action === "leave" && req.method === "POST") {
      if (room.is_global === 1) {
        return errorResponse("Cannot leave the Global Lobby", 400);
      }
      if (!repo.isMember(roomId, user.id)) {
        return errorResponse("Not a member", 404);
      }
      repo.removeRoomMember(roomId, user.id);
      const now = Date.now();
      repo.addAuditLog({
        id: crypto.randomUUID(),
        roomId,
        actorUserId: user.id,
        actorNickname: user.nickname,
        eventType: "member_left",
        detail: `${user.nickname} left the room`,
        epoch: room.current_epoch,
        now,
      });

      // Transfer ownership if owner left and others remain
      const remaining = serializeMembers(repo, hub, roomId);
      if (room.owner_id === user.id && remaining.length > 0) {
        const nextOwner = remaining[0];
        repo.db.query("UPDATE rooms SET owner_id = ? WHERE id = ?").run(nextOwner.userId, roomId);
        repo.db.query("UPDATE room_members SET role = 'owner' WHERE room_id = ? AND user_id = ?").run(roomId, nextOwner.userId);
        nextOwner.role = "owner";
      }

      if (remaining.length > 0 && room.rotate_on_join === 1) {
        const leaderUserId = hub.selectRotationLeader(roomId);
        hub.broadcastRoom(roomId, {
          type: "room:rotation_needed",
          roomId,
          trigger: "member_left",
          actorUserId: user.id,
          actorNickname: user.nickname,
          currentEpoch: room.current_epoch,
          leaderUserId,
          members: remaining,
        });
      }

      return jsonResponse({ ok: true });
    }

    // PATCH /api/rooms/:id/settings
    if (action === "settings" && req.method === "PATCH") {
      if (room.is_global === 1) {
        return errorResponse("Global Lobby settings cannot be modified", 403);
      }
      if (room.owner_id !== user.id) {
        return errorResponse("Only the room owner can update settings", 403);
      }

      const body = await parseJsonBody(req);
      const updates: {
        name?: string;
        description?: string;
        isPublic?: boolean;
        maxUsers?: number;
        rotateOnJoin?: boolean;
        passwordHash?: string | null;
        updatePassword?: boolean;
      } = {};

      if (body.name !== undefined) updates.name = validateRoomName(body.name);
      if (body.description !== undefined) updates.description = validateDescription(body.description);
      if (body.isPublic !== undefined) updates.isPublic = Boolean(body.isPublic);
      if (body.rotateOnJoin !== undefined) updates.rotateOnJoin = Boolean(body.rotateOnJoin);
      if (body.maxUsers !== undefined) {
        const maxUsers = validateMaxUsers(body.maxUsers);
        const count = repo.getRoomMemberCount(roomId);
        if (maxUsers < count) {
          throw new ValidationError(`Max users (${maxUsers}) cannot be lower than current member count (${count})`);
        }
        updates.maxUsers = maxUsers;
      }
      if (body.clearPassword === true) {
        updates.updatePassword = true;
        updates.passwordHash = null;
      } else if (typeof body.password === "string" && body.password.length > 0) {
        const pwd = validateRoomPassword(body.password);
        updates.updatePassword = true;
        updates.passwordHash = pwd ? await hashSecret(pwd) : null;
      }

      repo.updateRoomSettings(roomId, updates);
      const updated = repo.getRoomById(roomId)!;
      const now = Date.now();
      repo.addAuditLog({
        id: crypto.randomUUID(),
        roomId,
        actorUserId: user.id,
        actorNickname: user.nickname,
        eventType: "settings_updated",
        detail: `${user.nickname} updated room settings`,
        epoch: updated.current_epoch,
        now,
      });

      const payload = {
        id: updated.id,
        name: updated.name,
        description: updated.description,
        isGlobal: false,
        isPublic: updated.is_public === 1,
        hasPassword: Boolean(updated.password_hash),
        maxUsers: updated.max_users,
        rotateOnJoin: updated.rotate_on_join === 1,
        roomFp: updated.room_fp,
        ownerId: updated.owner_id,
        currentEpoch: updated.current_epoch,
      };
      hub.broadcastRoom(roomId, { type: "room:updated", room: payload });

      return jsonResponse({ room: payload });
    }

    // POST /api/rooms/:id/share-key (used when rotateOnJoin is disabled to share current epoch key with a newly joined member)
    if (action === "share-key" && req.method === "POST") {
      if (!repo.isMember(roomId, user.id)) {
        return errorResponse("You are not a member of this room", 403);
      }
      if (room.rotate_on_join !== 0) {
        return errorResponse("Room uses automatic key rotation; use rotate-key", 400);
      }
      const body = await parseJsonBody(req);
      const epoch = Number(body.epoch);
      const targetUserId = validateUuid(body.targetUserId, "targetUserId");
      if (!Number.isInteger(epoch) || epoch < 1 || epoch !== room.current_epoch) {
        return errorResponse("Epoch mismatch", 409);
      }
      if (!repo.isMember(roomId, targetUserId)) {
        return errorResponse("Target user is not a member", 400);
      }
      const wrappedKeyB64 = validateBase64Field(body.wrappedKeyB64, "wrappedKeyB64", 16, 512);
      const ivB64 = validateBase64Field(body.ivB64, "ivB64", 12, 64);
      const signatureB64 = validateBase64Field(body.signatureB64, "signatureB64", 32, 512);

      const now = Date.now();
      repo.insertSingleEnvelopeIfMissing({
        id: crypto.randomUUID(),
        roomId,
        epoch,
        targetUserId,
        senderUserId: user.id,
        wrappedKeyB64,
        ivB64,
        signatureB64,
        now,
      });

      hub.sendToUser(targetUserId, {
        type: "room:key_rotated",
        roomId,
        epoch,
        reason: `Shared current key (Epoch #${epoch})`,
        senderUserId: user.id,
        senderNickname: user.nickname,
        envelope: {
          epoch,
          targetUserId,
          senderUserId: user.id,
          senderNickname: user.nickname,
          senderEcdhPubJwk: JSON.parse(user.ecdh_pub_jwk),
          senderEcdsaPubJwk: JSON.parse(user.ecdsa_pub_jwk),
          wrappedKeyB64,
          ivB64,
          signatureB64,
          createdAt: now,
        },
      });

      return jsonResponse({ ok: true });
    }

    // POST /api/rooms/:id/kick
    if (action === "kick" && req.method === "POST") {
      if (room.is_global === 1) {
        return errorResponse("Cannot kick users from Global Lobby", 403);
      }
      if (room.owner_id !== user.id) {
        return errorResponse("Only the room owner can kick users", 403);
      }

      const body = await parseJsonBody(req);
      const targetUserId = validateUuid(body.userId, "userId");
      const ban = body.ban === true;

      if (targetUserId === user.id) {
        return errorResponse("You cannot kick yourself", 400);
      }
      if (!repo.isMember(roomId, targetUserId)) {
        return errorResponse("Target user is not a member of this room", 404);
      }

      const targetUser = repo.getUserById(targetUserId);
      repo.removeRoomMember(roomId, targetUserId);
      if (ban) {
        repo.banUser(roomId, targetUserId, user.id, Date.now());
      }

      const now = Date.now();
      repo.addAuditLog({
        id: crypto.randomUUID(),
        roomId,
        actorUserId: user.id,
        actorNickname: user.nickname,
        eventType: "member_kicked",
        detail: `${user.nickname} ${ban ? "kicked & banned" : "kicked"} ${targetUser?.nickname ?? targetUserId}`,
        epoch: room.current_epoch,
        now,
      });

      hub.sendToUser(targetUserId, {
        type: "room:kicked",
        roomId,
        roomName: room.name,
        byNickname: user.nickname,
        banned: ban,
      });

      const remaining = serializeMembers(repo, hub, roomId);
      const leaderUserId = hub.selectRotationLeader(roomId);
      hub.broadcastRoom(roomId, {
        type: "room:rotation_needed",
        roomId,
        trigger: "member_kicked",
        actorUserId: targetUserId,
        actorNickname: targetUser?.nickname ?? "user",
        currentEpoch: room.current_epoch,
        leaderUserId,
        members: remaining,
      });

      return jsonResponse({ ok: true, members: remaining });
    }

    // POST /api/rooms/:id/unban
    if (action === "unban" && req.method === "POST") {
      if (room.owner_id !== user.id) {
        return errorResponse("Only the room owner can unban users", 403);
      }
      const body = await parseJsonBody(req);
      const targetUserId = validateUuid(body.userId, "userId");
      repo.unbanUser(roomId, targetUserId);
      return jsonResponse({ ok: true, bans: repo.listRoomBans(roomId) });
    }

    // POST /api/rooms/:id/rotate-key
    if (action === "rotate-key" && req.method === "POST") {
      if (!repo.isMember(roomId, user.id)) {
        return errorResponse("You are not a member of this room", 403);
      }
      const rl = rateLimiter.check(`rotate:${roomId}:${user.id}`, 20, 60_000);
      if (!rl.allowed) {
        return errorResponse("Too many key rotations", 429);
      }

      const body = await parseJsonBody(req);
      const expectedEpoch = Number(body.expectedEpoch);
      const newEpoch = Number(body.newEpoch);
      const reason = typeof body.reason === "string" && body.reason.trim()
        ? body.reason.trim().slice(0, 120)
        : `Epoch #${newEpoch} rotated by ${user.nickname}`;

      if (!Number.isInteger(expectedEpoch) || expectedEpoch < 0 || newEpoch !== expectedEpoch + 1) {
        throw new ValidationError("Invalid epoch transition");
      }
      if (!Array.isArray(body.envelopes) || body.envelopes.length === 0) {
        throw new ValidationError("Missing key envelopes");
      }

      const currentMembers = repo.listRoomMembers(roomId);
      const memberSet = new Set(currentMembers.map((m) => m.user_id));

      const validatedEnvelopes: Array<{
        id: string;
        targetUserId: string;
        wrappedKeyB64: string;
        ivB64: string;
        signatureB64: string;
      }> = [];
      const covered = new Set<string>();

      for (const rawEnv of body.envelopes) {
        if (!rawEnv || typeof rawEnv !== "object") {
          throw new ValidationError("Invalid envelope item");
        }
        const env = rawEnv as Record<string, unknown>;
        const targetUserId = validateUuid(env.targetUserId, "targetUserId");
        if (!memberSet.has(targetUserId)) {
          throw new ValidationError("Envelope targets a non-member");
        }
        if (covered.has(targetUserId)) {
          throw new ValidationError("Duplicate envelope for target user");
        }
        covered.add(targetUserId);
        validatedEnvelopes.push({
          id: crypto.randomUUID(),
          targetUserId,
          wrappedKeyB64: validateBase64Field(env.wrappedKeyB64, "wrappedKeyB64", 16, 512),
          ivB64: validateBase64Field(env.ivB64, "ivB64", 12, 64),
          signatureB64: validateBase64Field(env.signatureB64, "signatureB64", 32, 512),
        });
      }

      if (covered.size !== memberSet.size) {
        throw new ValidationError("Envelopes must cover every current room member");
      }

      const now = Date.now();
      const ok = repo.rotateRoomKeyAtomic({
        roomId,
        expectedEpoch,
        newEpoch,
        senderUserId: user.id,
        senderNickname: user.nickname,
        reason,
        envelopes: validatedEnvelopes,
        auditId: crypto.randomUUID(),
        now,
      });

      if (!ok) {
        return errorResponse("Epoch conflict — room key was already rotated", 409);
      }

      const senderEcdhPubJwk = JSON.parse(user.ecdh_pub_jwk);
      const senderEcdsaPubJwk = JSON.parse(user.ecdsa_pub_jwk);

      for (const env of validatedEnvelopes) {
        hub.sendToUser(env.targetUserId, {
          type: "room:key_rotated",
          roomId,
          epoch: newEpoch,
          reason,
          senderUserId: user.id,
          senderNickname: user.nickname,
          envelope: {
            epoch: newEpoch,
            targetUserId: env.targetUserId,
            senderUserId: user.id,
            senderNickname: user.nickname,
            senderEcdhPubJwk,
            senderEcdsaPubJwk,
            wrappedKeyB64: env.wrappedKeyB64,
            ivB64: env.ivB64,
            signatureB64: env.signatureB64,
            createdAt: now,
          },
        });
      }

      return jsonResponse({ ok: true, epoch: newEpoch });
    }

    // GET /api/rooms/:id/keys
    if (action === "keys" && req.method === "GET") {
      if (!repo.isMember(roomId, user.id)) {
        return errorResponse("You are not a member of this room", 403);
      }
      const rows = repo.getRoomEnvelopesForUser(roomId, user.id);
      return jsonResponse({
        currentEpoch: room.current_epoch,
        envelopes: rows.map((e) => ({
          epoch: e.epoch,
          targetUserId: e.target_user_id,
          senderUserId: e.sender_user_id,
          senderNickname: e.sender_nickname,
          senderEcdhPubJwk: JSON.parse(e.sender_ecdh_pub_jwk),
          senderEcdsaPubJwk: JSON.parse(e.sender_ecdsa_pub_jwk),
          wrappedKeyB64: e.wrapped_key_b64,
          ivB64: e.iv_b64,
          signatureB64: e.signature_b64,
          createdAt: e.created_at,
        })),
      });
    }

    // GET /api/rooms/:id/messages
    if (action === "messages" && req.method === "GET") {
      if (!repo.isMember(roomId, user.id)) {
        return errorResponse("You are not a member of this room", 403);
      }
      const rows = repo.listMessages("room", roomId, 120);
      return jsonResponse({
        currentEpoch: room.current_epoch,
        messages: rows.map((m) => ({
          id: m.id,
          scopeType: m.scope_type,
          scopeId: m.scope_id,
          senderId: m.sender_id,
          senderNickname: m.sender_nickname,
          senderFingerprint: m.sender_fingerprint,
          senderEcdsaPubJwk: JSON.parse(m.sender_ecdsa_pub_jwk),
          senderEcdhPubJwk: JSON.parse(m.sender_ecdh_pub_jwk),
          epoch: m.epoch,
          msgType: m.msg_type,
          ciphertextB64: m.ciphertext_b64,
          ivB64: m.iv_b64,
          saltB64: m.salt_b64,
          signatureB64: m.signature_b64,
          createdAt: m.created_at,
        })),
      });
    }

    // POST /api/rooms/:id/messages
    if (action === "messages" && req.method === "POST") {
      if (!repo.isMember(roomId, user.id)) {
        return errorResponse("You are not a member of this room", 403);
      }
      const rl = rateLimiter.check(`msg:${user.id}`, 35, 10_000);
      if (!rl.allowed) {
        return errorResponse("Sending messages too fast", 429, {
          "Retry-After": String(rl.retryAfterSec),
        });
      }

      const body = await parseJsonBody(req);
      const epoch = Number(body.epoch);
      if (!Number.isInteger(epoch) || epoch < 1 || epoch !== room.current_epoch) {
        return errorResponse(
          `Message epoch (${epoch}) does not match active room epoch (${room.current_epoch}). Sync keys and retry.`,
          409
        );
      }

      const msgType = body.msgType === "file" ? "file" : "text";
      const ciphertextB64 = validateBase64Field(body.ciphertextB64, "ciphertextB64", 16);
      const ivB64 = validateBase64Field(body.ivB64, "ivB64", 12, 64);
      const saltB64 = validateBase64Field(body.saltB64, "saltB64", 16, 128);
      const signatureB64 = validateBase64Field(body.signatureB64, "signatureB64", 32, 512);

      const id = crypto.randomUUID();
      const now = Date.now();
      repo.createMessage({
        id,
        scopeType: "room",
        scopeId: roomId,
        senderId: user.id,
        epoch,
        msgType,
        ciphertextB64,
        ivB64,
        saltB64,
        signatureB64,
        createdAt: now,
      });

      const payload = {
        id,
        scopeType: "room" as const,
        scopeId: roomId,
        senderId: user.id,
        senderNickname: user.nickname,
        senderFingerprint: user.key_fingerprint,
        senderEcdsaPubJwk: JSON.parse(user.ecdsa_pub_jwk),
        senderEcdhPubJwk: JSON.parse(user.ecdh_pub_jwk),
        epoch,
        msgType,
        ciphertextB64,
        ivB64,
        saltB64,
        signatureB64,
        createdAt: now,
      };

      hub.broadcastRoom(roomId, { type: "room:message", message: payload });

      const pushTargets = repo
        .listRoomMembers(roomId)
        .filter(
          (m) =>
            m.user_id !== user.id &&
            !hub.isUserConnected(m.user_id) &&
            !repo.isScopeMuted(m.user_id, "room", roomId) &&
            !repo.isBlockedBetween(m.user_id, user.id)
        )
        .map((m) => m.user_id);

      if (pushTargets.length > 0) {
        void dispatchWebPush(repo, pushTargets, {
          title: `${user.nickname} · #${room.name}`,
          body: msgType === "file" ? "Sent an encrypted file" : "New end-to-end encrypted message",
          scopeType: "room",
          scopeId: roomId,
          tag: `room:${roomId}`,
        });
      }

      return jsonResponse({ message: payload }, 201);
    }

    return null;
  } catch (err) {
    return handleRouteError(err);
  }
}
