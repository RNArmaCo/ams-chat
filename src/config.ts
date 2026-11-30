import { join } from "node:path";

export const CONFIG = {
  PORT: Number(process.env.PORT ?? 3000),
  HTTPS_PORT: Number(process.env.HTTPS_PORT ?? 3443),
  HOST: process.env.HOST ?? "0.0.0.0",
  TLS_CERT_PATH: process.env.TLS_CERT_PATH ?? join(process.cwd(), "certs", "cert.pem"),
  TLS_KEY_PATH: process.env.TLS_KEY_PATH ?? join(process.cwd(), "certs", "key.pem"),
  TLS_ONLY: process.env.TLS_ONLY === "true",

  DATA_DIR: process.env.DATA_DIR ?? join(process.cwd(), "data"),
  DB_PATH: process.env.DB_PATH ?? join(process.cwd(), "data", "aegis.db"),
  UPLOADS_DIR: process.env.UPLOADS_DIR ?? join(process.cwd(), "data", "uploads"),
  PUBLIC_DIR: join(process.cwd(), "public"),

  // Security & limits
  SESSION_TTL_MS: 1000 * 60 * 60 * 24 * 7, // 7 days
  WS_TICKET_TTL_MS: 1000 * 30, // 30 seconds single-use
  MAX_JSON_BODY_BYTES: 1024 * 512, // 512 KB max for JSON requests
  MAX_FILE_BYTES: 15 * 1024 * 1024, // 15 MB max encrypted upload
  MAX_WS_PAYLOAD_BYTES: 64 * 1024, // 64 KB max WS frame
  MAX_CIPHERTEXT_CHARS: 64_000,
  MAX_ROOM_USERS_CAP: 500,
  GLOBAL_ROOM_MAX_USERS: 1000,
  GLOBAL_ROOM_ID: "global",
} as const;
