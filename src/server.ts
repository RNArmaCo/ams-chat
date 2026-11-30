import type { Server } from "bun";
import { existsSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { CONFIG } from "./config";
import { initDatabase } from "./db/database";
import { Repo } from "./db/queries";
import { handleAuthRoutes } from "./routes/auth";
import { handleDmRoutes } from "./routes/dms";
import { handleFileRoutes } from "./routes/files";
import { errorResponse, jsonResponse } from "./routes/helpers";
import { handleRoomRoutes } from "./routes/rooms";
import { applySecurityHeaders } from "./security/crypto";
import { WsHub, type WsData } from "./ws/hub";

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".ttf": "font/ttf",
};

export interface AppOptions {
  port?: number;
  httpsPort?: number;
  host?: string;
  dbPath?: string;
  uploadsDir?: string;
  publicDir?: string;
  tls?: boolean | { certPath: string; keyPath: string };
  tlsOnly?: boolean;
}

export function createApp(options: AppOptions = {}) {
  const dbPath = options.dbPath ?? CONFIG.DB_PATH;
  const uploadsDir = options.uploadsDir ?? CONFIG.UPLOADS_DIR;
  const publicDir = resolve(options.publicDir ?? CONFIG.PUBLIC_DIR);

  const db = initDatabase(dbPath, uploadsDir);
  const repo = new Repo(db);
  const hub = new WsHub(repo);

  const certPath = typeof options.tls === "object" ? options.tls.certPath : CONFIG.TLS_CERT_PATH;
  const keyPath = typeof options.tls === "object" ? options.tls.keyPath : CONFIG.TLS_KEY_PATH;
  const certsAvailable = existsSync(certPath) && existsSync(keyPath);
  const enableTls = options.tls === false ? false : certsAvailable || typeof options.tls === "object";
  const tlsOnly = options.tlsOnly ?? CONFIG.TLS_ONLY;

  let httpsPortActual: number | null = null;

  const fetchHandler = async (req: Request, srv: Server<WsData>): Promise<Response | undefined> => {
    const url = new URL(req.url);
    const path = url.pathname;
    const isHttps = url.protocol === "https:" || req.headers.get("x-forwarded-proto") === "https";
    const sendHsts = isHttps && tlsOnly;
    const attachTlsHeaders = (headers: Headers) => {
      if (sendHsts) {
        headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
      } else if (isHttps && !tlsOnly) {
        // Clear any previously cached HSTS so dual-mode HTTP (port 3000) isn't forced to HTTPS
        headers.set("Strict-Transport-Security", "max-age=0");
      }
    };

    // WebSocket / WSS upgrade endpoint
    if (path === "/ws") {
      const ticket = url.searchParams.get("ticket") ?? "";
      const user = hub.consumeTicket(ticket);
      if (!user) {
        return errorResponse("Invalid or expired WebSocket ticket", 401);
      }
      const upgraded = srv.upgrade(req, {
        data: {
          connectionId: crypto.randomUUID(),
          userId: user.id,
          nickname: user.nickname,
          connectedAt: Date.now(),
        },
      });
      if (upgraded) return undefined;
      return errorResponse("WebSocket upgrade failed", 400);
    }

    // Health / System info endpoint
    if (path === "/api/health" && req.method === "GET") {
      const res = jsonResponse({
        status: "ok",
        app: "AMS Chat",
        cipherSuite: "ECDH-P256 + HKDF-SHA256 + AES-256-GCM + ECDSA-P256",
        tlsEnabled: enableTls,
        httpsPort: httpsPortActual,
        transport: isHttps ? "HTTPS + WSS" : "HTTP + WS",
        onlineUsers: hub.getOnlineUserIds().length,
        maxFileBytes: CONFIG.MAX_FILE_BYTES,
        serverTime: Date.now(),
      });
      attachTlsHeaders(res.headers);
      return res;
    }

    // Download public Local Root CA certificate (never private keys) so Android/Desktop can trust self-signed HTTPS for PWA installation
    if (path === "/ca.pem" && req.method === "GET") {
      const caPath = resolve(join(process.cwd(), "certs", "ca.pem"));
      const caFile = Bun.file(caPath);
      if (!(await caFile.exists())) {
        return errorResponse("CA certificate not found", 404);
      }
      const headers = new Headers({
        "Content-Type": "application/x-pem-file",
        "Content-Disposition": 'attachment; filename="ams-chat-ca.pem"',
      });
      applySecurityHeaders(headers, true, sendHsts);
      attachTlsHeaders(headers);
      return new Response(caFile, { status: 200, headers });
    }

    // API Routes
    if (path.startsWith("/api/")) {
      const res =
        (await handleAuthRoutes(req, path, repo, hub, srv)) ??
        (await handleRoomRoutes(req, path, repo, hub)) ??
        (await handleDmRoutes(req, path, repo, hub)) ??
        (await handleFileRoutes(req, path, repo, uploadsDir)) ??
        errorResponse("API endpoint not found", 404);
      attachTlsHeaders(res.headers);
      return res;
    }

    // Static frontend serving (with path traversal protection)
    if (req.method !== "GET" && req.method !== "HEAD") {
      return errorResponse("Method not allowed", 405);
    }

    const rawPath = url.pathname;
    if (rawPath.includes("..") || req.url.toLowerCase().includes("%2e%2e") || rawPath.includes("\\")) {
      return errorResponse("Forbidden", 403);
    }

    const relPath = path === "/" ? "index.html" : decodeURIComponent(path).replace(/^\/+/, "");
    if (relPath.includes("..") || relPath.includes("\0")) {
      return errorResponse("Forbidden", 403);
    }
    const safePath = resolve(join(publicDir, relPath));
    if (!safePath.startsWith(publicDir + "/") && safePath !== publicDir) {
      return errorResponse("Forbidden", 403);
    }

    const file = Bun.file(safePath);
    if (!(await file.exists())) {
      return errorResponse("Not found", 404);
    }

    const ext = extname(safePath) || ".html";
    const headers = new Headers({
      "Content-Type": MIME_TYPES[ext] ?? "application/octet-stream",
    });
    applySecurityHeaders(headers, true, sendHsts);
    attachTlsHeaders(headers);
    return new Response(file, { status: 200, headers });
  };

  const websocketHandler = {
    maxPayloadLength: CONFIG.MAX_WS_PAYLOAD_BYTES,
    idleTimeout: 120,
    open(ws: Server<WsData> extends never ? never : any) {
      hub.onOpen(ws);
    },
    message(ws: any, message: string | Buffer) {
      hub.onMessage(ws, message);
    },
    close(ws: any) {
      hub.onClose(ws);
    },
  };

  let httpServer: Server<WsData> | null = null;
  let httpsServer: Server<WsData> | null = null;

  if (enableTls) {
    const tlsPort = tlsOnly ? (options.port ?? CONFIG.PORT) : (options.httpsPort ?? CONFIG.HTTPS_PORT);
    httpsServer = Bun.serve<WsData>({
      port: tlsPort,
      hostname: options.host ?? CONFIG.HOST,
      maxRequestBodySize: CONFIG.MAX_FILE_BYTES + 1024 * 64,
      tls: {
        cert: Bun.file(certPath),
        key: Bun.file(keyPath),
      },
      fetch: fetchHandler,
      websocket: websocketHandler,
    });
    httpsPortActual = httpsServer.port ?? tlsPort;
  }

  if (!tlsOnly || !httpsServer) {
    httpServer = Bun.serve<WsData>({
      port: options.port ?? CONFIG.PORT,
      hostname: options.host ?? CONFIG.HOST,
      maxRequestBodySize: CONFIG.MAX_FILE_BYTES + 1024 * 64,
      fetch: fetchHandler,
      websocket: websocketHandler,
    });
  }

  const primaryServer = (tlsOnly && httpsServer) ? httpsServer : (httpServer ?? httpsServer)!;

  return {
    server: primaryServer,
    httpServer,
    httpsServer,
    db,
    repo,
    hub,
    close() {
      httpServer?.stop(true);
      httpsServer?.stop(true);
      db.close();
    },
  };
}

if (import.meta.main) {
  const app = createApp();
  if (app.httpServer) {
    console.log(`AMS Chat (HTTP/WS)   running at http://${app.httpServer.hostname}:${app.httpServer.port}`);
  }
  if (app.httpsServer) {
    console.log(`AMS Chat (HTTPS/WSS) running at https://${app.httpsServer.hostname}:${app.httpsServer.port}`);
  }
}
