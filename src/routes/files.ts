import { join } from "node:path";
import { CONFIG } from "../config";
import type { Repo } from "../db/queries";
import { applySecurityHeaders } from "../security/crypto";
import { rateLimiter } from "../security/rateLimit";
import { validateSafeId, validateUuid } from "../security/validation";
import { authenticateRequest, errorResponse, handleRouteError, jsonResponse } from "./helpers";

function verifyScopeAccess(repo: Repo, userId: string, scopeType: string, scopeId: string): boolean {
  if (scopeType === "room") {
    return repo.isMember(scopeId, userId);
  }
  if (scopeType === "dm") {
    const thread = repo.getDmThreadById(scopeId);
    return Boolean(thread && (thread.user_a_id === userId || thread.user_b_id === userId));
  }
  return false;
}

export async function handleFileRoutes(
  req: Request,
  path: string,
  repo: Repo,
  uploadsDir = CONFIG.UPLOADS_DIR
): Promise<Response | null> {
  if (!path.startsWith("/api/files")) return null;

  try {
    const auth = authenticateRequest(req, repo);
    if (!auth) return errorResponse("Unauthorized", 401);
    const { user } = auth;

    if (path === "/api/files" && req.method === "POST") {
      const rl = rateLimiter.check(`upload:${user.id}`, 15, 5 * 60_000);
      if (!rl.allowed) {
        return errorResponse("Too many file uploads recently", 429, {
          "Retry-After": String(rl.retryAfterSec),
        });
      }

      const scopeType = req.headers.get("x-scope-type") ?? "";
      const rawScopeId = req.headers.get("x-scope-id") ?? "";
      if (scopeType !== "room" && scopeType !== "dm") {
        return errorResponse("Invalid X-Scope-Type", 400);
      }
      const scopeId = scopeType === "dm" ? validateUuid(rawScopeId, "scopeId") : validateSafeId(rawScopeId, "scopeId");

      if (!verifyScopeAccess(repo, user.id, scopeType, scopeId)) {
        return errorResponse("Access denied to target scope", 403);
      }

      const contentLength = req.headers.get("content-length");
      if (contentLength && Number(contentLength) > CONFIG.MAX_FILE_BYTES) {
        return errorResponse(`File exceeds max size (${CONFIG.MAX_FILE_BYTES} bytes)`, 413);
      }

      const buf = await req.arrayBuffer();
      if (buf.byteLength === 0) {
        return errorResponse("Empty file payload", 400);
      }
      if (buf.byteLength > CONFIG.MAX_FILE_BYTES) {
        return errorResponse(`File exceeds max size (${CONFIG.MAX_FILE_BYTES} bytes)`, 413);
      }

      const fileId = crypto.randomUUID();
      const storageName = `${fileId}.enc`;
      const diskPath = join(uploadsDir, storageName);
      await Bun.write(diskPath, new Uint8Array(buf));

      repo.createFileRecord({
        id: fileId,
        uploaderId: user.id,
        scopeType,
        scopeId,
        byteSize: buf.byteLength,
        storageName,
        createdAt: Date.now(),
      });

      return jsonResponse({ fileId, byteSize: buf.byteLength }, 201);
    }

    const match = path.match(/^\/api\/files\/([^/]+)$/);
    if (match && req.method === "GET") {
      const fileId = validateUuid(match[1], "fileId");
      const record = repo.getFileRecord(fileId);
      if (!record) return errorResponse("File not found", 404);

      if (!verifyScopeAccess(repo, user.id, record.scope_type, record.scope_id)) {
        return errorResponse("Access denied to this encrypted file", 403);
      }

      const diskPath = join(uploadsDir, record.storage_name);
      const file = Bun.file(diskPath);
      if (!(await file.exists())) {
        return errorResponse("Encrypted blob missing from storage", 404);
      }

      const headers = new Headers({
        "Content-Type": "application/octet-stream",
        "Content-Length": String(record.byte_size),
        "Content-Disposition": `attachment; filename="${fileId}.enc"`,
      });
      applySecurityHeaders(headers, false);
      return new Response(file, { status: 200, headers });
    }

    return null;
  } catch (err) {
    return handleRouteError(err);
  }
}
