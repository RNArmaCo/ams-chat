export class WsClient {
  constructor(api) {
    this.api = api;
    this.ws = null;
    this.handlers = new Map();
    this.shouldReconnect = false;
    this.reconnectDelay = 1000;
    this.pingTimer = null;
    this.reconnectTimer = null;
    this.latencyMs = null;
  }

  on(type, fn) {
    if (!this.handlers.has(type)) this.handlers.set(type, new Set());
    this.handlers.get(type).add(fn);
    return () => this.handlers.get(type)?.delete(fn);
  }

  emit(type, data) {
    const set = this.handlers.get(type);
    if (set) {
      for (const fn of set) {
        try {
          fn(data);
        } catch (err) {
          console.error("WS handler error:", err);
        }
      }
    }
  }

  async connect() {
    this.shouldReconnect = true;
    clearTimeout(this.reconnectTimer);

    try {
      const { ticket } = await this.api.post("/api/auth/ws-ticket");
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      const url = `${proto}//${location.host}/ws?ticket=${encodeURIComponent(ticket)}`;

      const ws = new WebSocket(url);
      this.ws = ws;

      ws.addEventListener("open", () => {
        this.reconnectDelay = 1000;
        this.emit("status", { connected: true });
        this.sendPing();
        clearInterval(this.pingTimer);
        this.pingTimer = setInterval(() => this.sendPing(), 15_000);
      });

      ws.addEventListener("message", (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "pong" && typeof msg.clientTime === "number") {
            this.latencyMs = Math.max(0, Date.now() - msg.clientTime);
            this.emit("latency", { latencyMs: this.latencyMs });
            return;
          }
          this.emit(msg.type, msg);
        } catch {
          // ignore malformed
        }
      });

      ws.addEventListener("close", () => {
        clearInterval(this.pingTimer);
        this.emit("status", { connected: false });
        if (this.shouldReconnect) {
          this.reconnectTimer = setTimeout(() => {
            this.reconnectDelay = Math.min(15_000, this.reconnectDelay * 1.6);
            this.connect();
          }, this.reconnectDelay);
        }
      });
    } catch (err) {
      this.emit("status", { connected: false });
      if (this.shouldReconnect) {
        this.reconnectTimer = setTimeout(() => {
          this.reconnectDelay = Math.min(15_000, this.reconnectDelay * 1.6);
          this.connect();
        }, this.reconnectDelay);
      }
    }
  }

  sendPing() {
    this.send({ type: "ping", clientTime: Date.now() });
  }

  sendTyping(scopeType, scopeId, isTyping) {
    this.send({ type: "typing", scopeType, scopeId, isTyping });
  }

  send(payload) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(payload));
    }
  }

  disconnect() {
    this.shouldReconnect = false;
    clearTimeout(this.reconnectTimer);
    clearInterval(this.pingTimer);
    if (this.ws) {
      try {
        this.ws.close(1000, "Sign out");
      } catch {}
      this.ws = null;
    }
  }
}
