import type { Repo } from "../db/queries";
import { rateLimiter } from "../security/rateLimit";
import { dispatchWebPush } from "../security/webPush";
import { parseJsonBody, validateBase64Field, validateUuid } from "../security/validation";
import type { WsHub } from "../ws/hub";
import { authenticateRequest, errorResponse, handleRouteError, jsonResponse } from "./helpers";

export async function handleDmRoutes(
  req: Request,
  path: string,
  repo: Repo,
  hub: WsHub
): Promise<Response | null> {
  if (!path.startsWith("/api/dms")) return null;

  try {
    const auth = authenticateRequest(req, repo);
    if (!auth) return errorResponse("Unauthorized", 401);
    const { user } = auth;

    // GET /api/dms
    if (path === "/api/dms" && req.method === "GET") {
      const blockedSet = new Set(repo.getBlockedUserIds(user.id));
      const threads = repo
        .listDmThreadsForUser(user.id)
        .filter((t) => !blockedSet.has(t.peer_id))
        .map((t) => {
          const conn = hub.getUserConnectionInfo(t.peer_id);
          return {
            id: t.id,
            createdAt: t.created_at,
            lastMessageAt: t.last_message_at,
            peer: {
              id: t.peer_id,
              nickname: t.peer_nickname,
              ecdhPubJwk: JSON.parse(t.peer_ecdh_pub_jwk),
              ecdsaPubJwk: JSON.parse(t.peer_ecdsa_pub_jwk),
              keyFingerprint: t.peer_fingerprint,
              online: conn.online,
              allowDms: t.peer_allow_dms !== 0,
              connectedAt: conn.connectedAt,
              lastSeenAt: t.peer_last_seen_at,
            },
          };
        });
      return jsonResponse({ threads });
    }

    // POST /api/dms
    if (path === "/api/dms" && req.method === "POST") {
      const body = await parseJsonBody(req);
      const peerUserId = validateUuid(body.peerUserId, "peerUserId");
      if (peerUserId === user.id) {
        return errorResponse("Cannot start a DM with yourself", 400);
      }
      const peer = repo.getUserById(peerUserId);
      if (!peer) return errorResponse("User not found", 404);
      if (repo.isBlockedBetween(user.id, peerUserId)) {
        return errorResponse("Direct messaging blocked with this user", 403);
      }
      if (peer.allow_dms === 0) {
        return errorResponse(`${peer.nickname} is not accepting direct messages`, 403);
      }

      const thread = repo.getOrCreateDmThread(crypto.randomUUID(), user.id, peerUserId, Date.now());
      const conn = hub.getUserConnectionInfo(peer.id);

      return jsonResponse({
        thread: {
          id: thread.id,
          createdAt: thread.created_at,
          lastMessageAt: thread.last_message_at,
          peer: {
            id: peer.id,
            nickname: peer.nickname,
            ecdhPubJwk: JSON.parse(peer.ecdh_pub_jwk),
            ecdsaPubJwk: JSON.parse(peer.ecdsa_pub_jwk),
            keyFingerprint: peer.key_fingerprint,
            online: conn.online,
            allowDms: peer.allow_dms !== 0,
            connectedAt: conn.connectedAt,
            lastSeenAt: peer.last_seen_at,
          },
        },
      });
    }

    const match = path.match(/^\/api\/dms\/([^/]+)\/messages$/);
    if (!match) return null;
    const dmId = validateUuid(match[1], "dmId");

    const thread = repo.getDmThreadById(dmId);
    if (!thread) return errorResponse("DM thread not found", 404);
    if (thread.user_a_id !== user.id && thread.user_b_id !== user.id) {
      return errorResponse("Access denied to this DM thread", 403);
    }

    if (req.method === "GET") {
      const rows = repo.listMessages("dm", dmId, 120);
      return jsonResponse({
        messages: rows.map((m) => ({
          id: m.id,
          scopeType: m.scope_type,
          scopeId: m.scope_id,
          senderId: m.sender_id,
          senderNickname: m.sender_nickname,
          senderFingerprint: m.sender_fingerprint,
          senderEcdsaPubJwk: JSON.parse(m.sender_ecdsa_pub_jwk),
          senderEcdhPubJwk: JSON.parse(m.sender_ecdh_pub_jwk),
          epoch: 0,
          msgType: m.msg_type,
          ciphertextB64: m.ciphertext_b64,
          ivB64: m.iv_b64,
          saltB64: m.salt_b64,
          signatureB64: m.signature_b64,
          createdAt: m.created_at,
        })),
      });
    }

    if (req.method === "POST") {
      const peerId = thread.user_a_id === user.id ? thread.user_b_id : thread.user_a_id;
      if (repo.isBlockedBetween(user.id, peerId)) {
        return errorResponse("Direct messaging blocked with this user", 403);
      }
      const peer = repo.getUserById(peerId);
      if (peer && peer.allow_dms === 0) {
        return errorResponse(`${peer.nickname} is not accepting direct messages`, 403);
      }

      const rl = rateLimiter.check(`msg:${user.id}`, 35, 10_000);
      if (!rl.allowed) {
        return errorResponse("Sending messages too fast", 429, {
          "Retry-After": String(rl.retryAfterSec),
        });
      }

      const body = await parseJsonBody(req);
      const msgType = body.msgType === "file" ? "file" : "text";
      const ciphertextB64 = validateBase64Field(body.ciphertextB64, "ciphertextB64", 16);
      const ivB64 = validateBase64Field(body.ivB64, "ivB64", 12, 64);
      const saltB64 = validateBase64Field(body.saltB64, "saltB64", 16, 128);
      const signatureB64 = validateBase64Field(body.signatureB64, "signatureB64", 32, 512);

      const id = crypto.randomUUID();
      const now = Date.now();
      repo.createMessage({
        id,
        scopeType: "dm",
        scopeId: dmId,
        senderId: user.id,
        epoch: 0,
        msgType,
        ciphertextB64,
        ivB64,
        saltB64,
        signatureB64,
        createdAt: now,
      });

      const payload = {
        id,
        scopeType: "dm" as const,
        scopeId: dmId,
        senderId: user.id,
        senderNickname: user.nickname,
        senderFingerprint: user.key_fingerprint,
        senderEcdsaPubJwk: JSON.parse(user.ecdsa_pub_jwk),
        senderEcdhPubJwk: JSON.parse(user.ecdh_pub_jwk),
        epoch: 0,
        msgType,
        ciphertextB64,
        ivB64,
        saltB64,
        signatureB64,
        createdAt: now,
      };

      hub.sendToUser(peerId, { type: "dm:message", message: payload });
      hub.sendToUser(user.id, { type: "dm:message", message: payload });

      if (!hub.isUserConnected(peerId) && !repo.isScopeMuted(peerId, "dm", dmId)) {
        void dispatchWebPush(repo, [peerId], {
          title: `${user.nickname} · Direct Message`,
          body: msgType === "file" ? "Sent an encrypted file" : "New end-to-end encrypted direct message",
          scopeType: "dm",
          scopeId: dmId,
          tag: `dm:${dmId}`,
        });
      }

      return jsonResponse({ message: payload }, 201);
    }

    return null;
  } catch (err) {
    return handleRouteError(err);
  }
}
