import { rmSync } from "node:fs";
import { join } from "node:path";
import { CONFIG } from "../config";
import { toPublicUser, toSelfUser, type Repo } from "../db/queries";
import { hashSecret, randomBase64Url, sha256Hex, verifySecret } from "../security/crypto";
import { getClientIp, rateLimiter } from "../security/rateLimit";
import { getOrCreateVapidKeys, isValidPushEndpoint } from "../security/webPush";
import {
  parseJsonBody,
  validateAuthProof,
  validateEncryptedVault,
  validateFingerprint,
  validateNickname,
  validateP256Jwk,
  validateSafeId,
  validateTokenId,
  validateUuid,
  ValidationError,
} from "../security/validation";
import type { WsHub } from "../ws/hub";
import { authenticateRequest, errorResponse, handleRouteError, jsonResponse } from "./helpers";

const DUMMY_HASH =
  "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHR2YWx1ZTEyMzQ$8L6wZ3vP2wL0v9r+3yE2r4v4v3uW2rP9J4M2sB8gK8E";

export async function handleAuthRoutes(
  req: Request,
  path: string,
  repo: Repo,
  hub: WsHub,
  server: { requestIP?: (r: Request) => { address: string } | null }
): Promise<Response | null> {
  try {
    const ip = getClientIp(req, server);

    if (path === "/api/auth/signup" && req.method === "POST") {
      const rl = rateLimiter.check(`signup:${ip}`, 15, 10 * 60_000, 60_000);
      if (!rl.allowed) {
        return errorResponse("Too many signup attempts. Please wait before trying again.", 429, {
          "Retry-After": String(rl.retryAfterSec),
        });
      }

      const body = await parseJsonBody(req);
      const nickname = validateNickname(body.nickname);
      const tokenId = validateTokenId(body.tokenId);
      const authProof = validateAuthProof(body.authProof);
      const ecdhPubJwk = validateP256Jwk(body.ecdhPubJwk, "ecdhPubJwk");
      const ecdsaPubJwk = validateP256Jwk(body.ecdsaPubJwk, "ecdsaPubJwk");
      const keyFingerprint = validateFingerprint(body.keyFingerprint);
      const encryptedVault = validateEncryptedVault(body.encryptedVault);

      if (repo.getUserByNicknameLower(nickname.toLowerCase())) {
        throw new ValidationError("Nickname is already taken", 409);
      }
      if (repo.getUserByTokenId(tokenId)) {
        throw new ValidationError("Token ID collision; please regenerate token", 409);
      }

      const authHash = await hashSecret(authProof);
      const now = Date.now();
      const userId = crypto.randomUUID();

      repo.createUser({
        id: userId,
        nickname,
        tokenId,
        authHash,
        ecdhPubJwk: JSON.stringify(ecdhPubJwk),
        ecdsaPubJwk: JSON.stringify(ecdsaPubJwk),
        keyFingerprint,
        encryptedVault: JSON.stringify(encryptedVault),
        now,
      });

      // Auto-join #global room
      const globalRoom = repo.getRoomById(CONFIG.GLOBAL_ROOM_ID);
      if (globalRoom) {
        repo.addRoomMember(CONFIG.GLOBAL_ROOM_ID, userId, "member", now);
        repo.addAuditLog({
          id: crypto.randomUUID(),
          roomId: CONFIG.GLOBAL_ROOM_ID,
          actorUserId: userId,
          actorNickname: nickname,
          eventType: "member_joined",
          detail: `${nickname} joined Global Lobby`,
          epoch: globalRoom.current_epoch,
          now,
        });

        const members = repo.listRoomMembers(CONFIG.GLOBAL_ROOM_ID);
        const leaderUserId = hub.selectRotationLeader(CONFIG.GLOBAL_ROOM_ID, userId);
        hub.broadcastRoom(
          CONFIG.GLOBAL_ROOM_ID,
          {
            type: "room:rotation_needed",
            roomId: CONFIG.GLOBAL_ROOM_ID,
            trigger: "member_joined",
            actorUserId: userId,
            actorNickname: nickname,
            currentEpoch: globalRoom.current_epoch,
            leaderUserId,
            members: members.map((m) => ({
              userId: m.user_id,
              nickname: m.nickname,
              role: m.role,
              ecdhPubJwk: JSON.parse(m.ecdh_pub_jwk),
              ecdsaPubJwk: JSON.parse(m.ecdsa_pub_jwk),
              keyFingerprint: m.key_fingerprint,
            })),
          },
          userId
        );
      }

      const sessionToken = `sess_${randomBase64Url(32)}`;
      const sessionId = crypto.randomUUID();
      repo.createSession(sessionId, userId, sha256Hex(sessionToken), now + CONFIG.SESSION_TTL_MS, now);

      const userRow = repo.getUserById(userId)!;
      return jsonResponse(
        {
          user: toSelfUser(userRow),
          sessionToken,
          globalRoomEpoch: globalRoom?.current_epoch ?? 0,
        },
        201
      );
    }

    if (path === "/api/auth/signin" && req.method === "POST") {
      const rlIp = rateLimiter.check(`signin:ip:${ip}`, 20, 5 * 60_000, 60_000);
      if (!rlIp.allowed) {
        return errorResponse("Too many sign-in attempts. Please wait.", 429, {
          "Retry-After": String(rlIp.retryAfterSec),
        });
      }

      const body = await parseJsonBody(req);
      const tokenId = validateTokenId(body.tokenId);
      const authProof = validateAuthProof(body.authProof);

      const rlToken = rateLimiter.check(`signin:tok:${tokenId}`, 8, 5 * 60_000, 120_000);
      if (!rlToken.allowed) {
        return errorResponse("Account temporarily locked due to failed attempts.", 429, {
          "Retry-After": String(rlToken.retryAfterSec),
        });
      }

      const user = repo.getUserByTokenId(tokenId);
      if (!user) {
        await verifySecret(authProof, DUMMY_HASH);
        return errorResponse("Invalid anonymous token", 401);
      }

      const valid = await verifySecret(authProof, user.auth_hash);
      if (!valid) {
        return errorResponse("Invalid anonymous token", 401);
      }

      rateLimiter.reset(`signin:tok:${tokenId}`);
      const now = Date.now();
      repo.touchUserLastSeen(user.id, now);
      repo.pruneExpiredSessions(now);

      const sessionToken = `sess_${randomBase64Url(32)}`;
      repo.createSession(crypto.randomUUID(), user.id, sha256Hex(sessionToken), now + CONFIG.SESSION_TTL_MS, now);

      return jsonResponse({
        user: toSelfUser(user),
        sessionToken,
        encryptedVault: JSON.parse(user.encrypted_vault),
      });
    }

    if (path === "/api/auth/signout" && req.method === "POST") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      repo.deleteSessionByTokenHash(auth.sessionTokenHash);
      return jsonResponse({ ok: true });
    }

    if (path === "/api/auth/me" && req.method === "GET") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      repo.touchUserLastSeen(auth.user.id);
      return jsonResponse({
        user: toSelfUser(auth.user),
        connection: hub.getUserConnectionInfo(auth.user.id),
        blockedUserIds: repo.getBlockedUserIds(auth.user.id),
        mutedScopes: repo.listMutedScopes(auth.user.id),
      });
    }

    if (path === "/api/auth/ws-ticket" && req.method === "POST") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      const ticket = hub.issueTicket(auth.user.id);
      return jsonResponse({ ticket, expiresInMs: CONFIG.WS_TICKET_TTL_MS });
    }

    if (path === "/api/me/settings" && req.method === "GET") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      return jsonResponse({
        settings: {
          hideFromOnline: auth.user.hide_from_online === 1,
          appearOffline: auth.user.appear_offline === 1,
          allowDms: auth.user.allow_dms !== 0,
        },
        blockedUsers: repo.listBlockedUsers(auth.user.id),
        mutedScopes: repo.listMutedScopes(auth.user.id),
      });
    }

    if (path === "/api/me/settings" && req.method === "PATCH") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      const body = await parseJsonBody(req);
      const updates: { hideFromOnline?: boolean; appearOffline?: boolean; allowDms?: boolean } = {};
      if (body.hideFromOnline !== undefined) updates.hideFromOnline = Boolean(body.hideFromOnline);
      if (body.appearOffline !== undefined) updates.appearOffline = Boolean(body.appearOffline);
      if (body.allowDms !== undefined) updates.allowDms = Boolean(body.allowDms);

      repo.updateUserPrivacySettings(auth.user.id, updates);
      const updated = repo.getUserById(auth.user.id)!;
      hub.broadcastPresence();

      return jsonResponse({
        user: toSelfUser(updated),
        settings: {
          hideFromOnline: updated.hide_from_online === 1,
          appearOffline: updated.appear_offline === 1,
          allowDms: updated.allow_dms !== 0,
        },
      });
    }

    if (path === "/api/me/blocks" && req.method === "POST") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      const body = await parseJsonBody(req);
      const targetId = validateUuid(body.userId, "userId");
      if (targetId === auth.user.id) {
        return errorResponse("Cannot block yourself", 400);
      }
      if (!repo.getUserById(targetId)) {
        return errorResponse("User not found", 404);
      }
      repo.blockUser(auth.user.id, targetId);
      return jsonResponse({
        ok: true,
        blockedUserIds: repo.getBlockedUserIds(auth.user.id),
        blockedUsers: repo.listBlockedUsers(auth.user.id),
      });
    }

    if (path === "/api/me/unblock" && req.method === "POST") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      const body = await parseJsonBody(req);
      const targetId = validateUuid(body.userId, "userId");
      repo.unblockUser(auth.user.id, targetId);
      return jsonResponse({
        ok: true,
        blockedUserIds: repo.getBlockedUserIds(auth.user.id),
        blockedUsers: repo.listBlockedUsers(auth.user.id),
      });
    }

    if (path === "/api/me/mute" && req.method === "POST") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      const body = await parseJsonBody(req);
      const scopeType = body.scopeType === "dm" ? "dm" : body.scopeType === "room" ? "room" : null;
      if (!scopeType) return errorResponse("Invalid scopeType", 400);
      const scopeId = scopeType === "dm" ? validateUuid(body.scopeId, "scopeId") : validateSafeId(body.scopeId, "scopeId");
      const muted = Boolean(body.muted);
      repo.setScopeMuted(auth.user.id, scopeType, scopeId, muted);
      return jsonResponse({
        ok: true,
        mutedScopes: repo.listMutedScopes(auth.user.id),
      });
    }

    if (path === "/api/push/vapid-key" && req.method === "GET") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      const vapid = getOrCreateVapidKeys(repo);
      return jsonResponse({ publicKey: vapid.publicKeyB64Url });
    }

    if (path === "/api/push/subscribe" && req.method === "POST") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      const body = await parseJsonBody(req);
      const endpoint = typeof body.endpoint === "string" ? body.endpoint.trim() : "";
      const keys = body.keys && typeof body.keys === "object" ? (body.keys as Record<string, unknown>) : null;
      const p256dh = typeof keys?.p256dh === "string" ? keys.p256dh.trim() : "";
      const authKey = typeof keys?.auth === "string" ? keys.auth.trim() : "";

      if (!isValidPushEndpoint(endpoint)) {
        return errorResponse("Invalid Web Push endpoint URL", 400);
      }
      if (!/^[A-Za-z0-9_-]{80,120}$/.test(p256dh) || !/^[A-Za-z0-9_-]{16,40}$/.test(authKey)) {
        return errorResponse("Invalid Web Push subscription keys", 400);
      }

      repo.upsertPushSubscription({
        id: crypto.randomUUID(),
        userId: auth.user.id,
        endpoint,
        p256dh,
        auth: authKey,
      });
      return jsonResponse({ ok: true });
    }

    if (path === "/api/push/unsubscribe" && req.method === "POST") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      const body = await parseJsonBody(req);
      const endpoint = typeof body.endpoint === "string" ? body.endpoint.trim() : "";
      if (!endpoint) return errorResponse("Endpoint is required", 400);
      repo.deletePushSubscription(auth.user.id, endpoint);
      return jsonResponse({ ok: true });
    }

    if (
      (path === "/api/auth/account" && req.method === "DELETE") ||
      (path === "/api/auth/delete-account" && req.method === "POST")
    ) {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      const body = await parseJsonBody(req);
      const confirmNickname = typeof body.confirmNickname === "string" ? body.confirmNickname.trim() : "";
      if (confirmNickname !== auth.user.nickname) {
        return errorResponse("Nickname confirmation does not match", 400);
      }

      const deletedUser = auth.user;
      const { affectedRotatingRoomIds, fileStorageNames } = repo.deleteUserAccount(
        deletedUser.id,
        deletedUser.nickname
      );

      for (const name of fileStorageNames) {
        try {
          rmSync(join(CONFIG.UPLOADS_DIR, name), { force: true });
        } catch {}
      }

      hub.disconnectUser(deletedUser.id);

      for (const roomId of affectedRotatingRoomIds) {
        const roomRow = repo.getRoomById(roomId);
        if (!roomRow) continue;
        const members = repo.listRoomMembers(roomId).map((m) => ({
          userId: m.user_id,
          nickname: m.nickname,
          role: m.role,
          ecdhPubJwk: JSON.parse(m.ecdh_pub_jwk),
          ecdsaPubJwk: JSON.parse(m.ecdsa_pub_jwk),
          keyFingerprint: m.key_fingerprint,
        }));
        const leaderUserId = hub.selectRotationLeader(roomId);
        hub.broadcastRoom(roomId, {
          type: "room:rotation_needed",
          roomId,
          trigger: "member_left",
          actorUserId: deletedUser.id,
          actorNickname: deletedUser.nickname,
          currentEpoch: roomRow.current_epoch,
          leaderUserId,
          members,
        });
      }

      return jsonResponse({ ok: true });
    }

    if (path === "/api/users" && req.method === "GET") {
      const auth = authenticateRequest(req, repo);
      if (!auth) return errorResponse("Unauthorized", 401);
      const blockedSet = new Set(repo.getBlockedUserIds(auth.user.id));
      const users = repo.listAllUsers().map((u) => {
        const conn = hub.getUserConnectionInfo(u.id);
        const isSelf = u.id === auth.user.id;
        const hiddenFromList = !isSelf && u.hide_from_online === 1;
        return {
          ...toPublicUser(u),
          online: conn.online,
          hideFromOnline: hiddenFromList,
          isBlocked: blockedSet.has(u.id),
          connectedAt: conn.connectedAt,
          lastActivity: conn.lastActivity,
        };
      });
      return jsonResponse({
        users,
        onlineCount: users.filter((u) => u.online && !u.hideFromOnline).length,
        totalCount: users.length,
      });
    }

    return null;
  } catch (err) {
    return handleRouteError(err);
  }
}
