import type { ServerWebSocket } from "bun";
import { CONFIG } from "../config";
import type { Repo, UserRow } from "../db/queries";
import { randomHex } from "../security/crypto";
import { rateLimiter } from "../security/rateLimit";

export interface WsData {
  connectionId: string;
  userId: string;
  nickname: string;
  connectedAt: number;
}

interface WsTicket {
  userId: string;
  expiresAt: number;
}

export class WsHub {
  private tickets = new Map<string, WsTicket>();
  private userSockets = new Map<string, Set<ServerWebSocket<WsData>>>();
  private userMeta = new Map<string, { connectedAt: number; lastActivity: number }>();

  constructor(private repo: Repo) {}

  issueTicket(userId: string): string {
    const now = Date.now();
    // Prune expired tickets
    for (const [k, v] of this.tickets.entries()) {
      if (v.expiresAt <= now) this.tickets.delete(k);
    }
    const ticket = randomHex(24);
    this.tickets.set(ticket, { userId, expiresAt: now + CONFIG.WS_TICKET_TTL_MS });
    return ticket;
  }

  consumeTicket(ticket: string): UserRow | null {
    const entry = this.tickets.get(ticket);
    if (!entry) return null;
    this.tickets.delete(ticket);
    if (entry.expiresAt <= Date.now()) return null;
    return this.repo.getUserById(entry.userId);
  }

  onOpen(ws: ServerWebSocket<WsData>): void {
    const { userId } = ws.data;
    let set = this.userSockets.get(userId);
    const wasOffline = !set || set.size === 0;
    if (!set) {
      set = new Set();
      this.userSockets.set(userId, set);
    }
    set.add(ws);
    const now = Date.now();
    if (!this.userMeta.has(userId)) {
      this.userMeta.set(userId, { connectedAt: now, lastActivity: now });
    }
    this.repo.touchUserLastSeen(userId, now);

    // Send initial state to this socket
    this.send(ws, {
      type: "ws:ready",
      userId,
      onlineUserIds: this.getOnlineUserIds(),
      serverTime: now,
    });

    if (wasOffline && this.isUserVisibleOnline(userId)) {
      this.broadcastAll({
        type: "presence:update",
        onlineUserIds: this.getOnlineUserIds(),
        changedUserId: userId,
        status: "online",
      });
    }
  }

  onClose(ws: ServerWebSocket<WsData>): void {
    const { userId } = ws.data;
    const set = this.userSockets.get(userId);
    if (set) {
      set.delete(ws);
      if (set.size === 0) {
        this.userSockets.delete(userId);
        this.userMeta.delete(userId);
        this.repo.touchUserLastSeen(userId, Date.now());
        this.broadcastAll({
          type: "presence:update",
          onlineUserIds: this.getOnlineUserIds(),
          changedUserId: userId,
          status: "offline",
        });
      }
    }
  }

  onMessage(ws: ServerWebSocket<WsData>, raw: string | Buffer): void {
    const size = typeof raw === "string" ? Buffer.byteLength(raw) : raw.byteLength;
    if (size > CONFIG.MAX_WS_PAYLOAD_BYTES) {
      this.send(ws, { type: "ws:error", error: "Payload too large" });
      return;
    }

    const rl = rateLimiter.check(`ws:${ws.data.userId}`, 60, 10_000);
    if (!rl.allowed) {
      this.send(ws, { type: "ws:error", error: "Rate limit exceeded" });
      return;
    }

    let msg: Record<string, unknown>;
    try {
      const text = typeof raw === "string" ? raw : new TextDecoder().decode(raw);
      msg = JSON.parse(text);
    } catch {
      this.send(ws, { type: "ws:error", error: "Invalid JSON" });
      return;
    }

    const meta = this.userMeta.get(ws.data.userId);
    if (meta) meta.lastActivity = Date.now();

    if (msg.type === "ping") {
      this.send(ws, { type: "pong", clientTime: msg.clientTime ?? Date.now(), serverTime: Date.now() });
      return;
    }

    if (msg.type === "typing") {
      const scopeType = msg.scopeType;
      const scopeId = typeof msg.scopeId === "string" ? msg.scopeId : "";
      const isTyping = Boolean(msg.isTyping);
      if (scopeType === "room" && scopeId) {
        if (!this.repo.isMember(scopeId, ws.data.userId)) return;
        this.broadcastRoom(
          scopeId,
          {
            type: "typing",
            scopeType: "room",
            scopeId,
            userId: ws.data.userId,
            nickname: ws.data.nickname,
            isTyping,
          },
          ws.data.userId
        );
      } else if (scopeType === "dm" && scopeId) {
        const thread = this.repo.getDmThreadById(scopeId);
        if (!thread) return;
        if (thread.user_a_id !== ws.data.userId && thread.user_b_id !== ws.data.userId) return;
        const peerId = thread.user_a_id === ws.data.userId ? thread.user_b_id : thread.user_a_id;
        if (this.repo.isBlockedBetween(ws.data.userId, peerId)) return;
        this.sendToUser(peerId, {
          type: "typing",
          scopeType: "dm",
          scopeId,
          userId: ws.data.userId,
          nickname: ws.data.nickname,
          isTyping,
        });
      }
    }
  }

  isUserConnected(userId: string): boolean {
    const set = this.userSockets.get(userId);
    return Boolean(set && set.size > 0);
  }

  isUserVisibleOnline(userId: string): boolean {
    if (!this.isUserConnected(userId)) return false;
    const u = this.repo.getUserById(userId);
    return Boolean(u && u.appear_offline === 0);
  }

  isUserOnline(userId: string): boolean {
    return this.isUserVisibleOnline(userId);
  }

  getOnlineUserIds(): string[] {
    const out: string[] = [];
    for (const userId of this.userSockets.keys()) {
      const u = this.repo.getUserById(userId);
      if (u && u.appear_offline === 0) out.push(userId);
    }
    return out;
  }

  broadcastPresence(): void {
    this.broadcastAll({
      type: "presence:update",
      onlineUserIds: this.getOnlineUserIds(),
    });
  }

  disconnectUser(userId: string): void {
    const set = this.userSockets.get(userId);
    if (set) {
      for (const ws of set) {
        try {
          ws.close(1000, "Account deleted");
        } catch {}
      }
      this.userSockets.delete(userId);
      this.userMeta.delete(userId);
    }
    this.broadcastPresence();
  }

  getUserConnectionInfo(userId: string): { online: boolean; connectedAt: number | null; lastActivity: number | null; connections: number } {
    const set = this.userSockets.get(userId);
    const meta = this.userMeta.get(userId);
    const visible = this.isUserVisibleOnline(userId);
    return {
      online: visible,
      connectedAt: visible ? (meta?.connectedAt ?? null) : null,
      lastActivity: visible ? (meta?.lastActivity ?? null) : null,
      connections: set?.size ?? 0,
    };
  }

  selectRotationLeader(roomId: string, excludeUserId?: string): string | null {
    const room = this.repo.getRoomById(roomId);
    if (!room) return null;
    const members = this.repo.listRoomMembers(roomId);
    // Prefer owner if connected and not excluded
    if (room.owner_id && room.owner_id !== excludeUserId && this.isUserConnected(room.owner_id)) {
      return room.owner_id;
    }
    // Otherwise earliest-joined connected member not excluded
    for (const m of members) {
      if (m.user_id !== excludeUserId && this.isUserConnected(m.user_id)) {
        return m.user_id;
      }
    }
    // Fallback to excluded (e.g. joiner when nobody else is online)
    if (excludeUserId && this.isUserConnected(excludeUserId)) {
      return excludeUserId;
    }
    return null;
  }

  send(ws: ServerWebSocket<WsData>, payload: unknown): void {
    try {
      ws.send(JSON.stringify(payload));
    } catch {
      // ignore closed socket
    }
  }

  sendToUser(userId: string, payload: unknown): void {
    const set = this.userSockets.get(userId);
    if (!set) return;
    const json = JSON.stringify(payload);
    for (const ws of set) {
      try {
        ws.send(json);
      } catch {
        // ignore
      }
    }
  }

  broadcastRoom(roomId: string, payload: unknown, excludeUserId?: string): void {
    const members = this.repo.listRoomMembers(roomId);
    const json = JSON.stringify(payload);
    for (const m of members) {
      if (excludeUserId && m.user_id === excludeUserId) continue;
      const set = this.userSockets.get(m.user_id);
      if (!set) continue;
      for (const ws of set) {
        try {
          ws.send(json);
        } catch {
          // ignore
        }
      }
    }
  }

  broadcastAll(payload: unknown): void {
    const json = JSON.stringify(payload);
    for (const set of this.userSockets.values()) {
      for (const ws of set) {
        try {
          ws.send(json);
        } catch {
          // ignore
        }
      }
    }
  }
}
