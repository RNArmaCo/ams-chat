import { applySecurityHeaders, sha256Hex } from "../security/crypto";
import type { Repo, UserRow } from "../db/queries";
import { ValidationError } from "../security/validation";

export function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
  });
  applySecurityHeaders(headers, false);
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  return new Response(JSON.stringify(data), { status, headers });
}

export function errorResponse(message: string, status = 400, extraHeaders?: Record<string, string>): Response {
  return jsonResponse({ error: message }, status, extraHeaders);
}

export function handleRouteError(err: unknown): Response {
  if (err instanceof ValidationError) {
    return errorResponse(err.message, err.status);
  }
  console.error("[API Error]", err);
  return errorResponse("Internal server error", 500);
}

export function authenticateRequest(req: Request, repo: Repo): { user: UserRow; sessionTokenHash: string } | null {
  const authHeader = req.headers.get("authorization");
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return null;
  }
  const token = authHeader.slice(7).trim();
  if (!token || token.length < 20 || token.length > 256) {
    return null;
  }
  const tokenHash = sha256Hex(token);
  const session = repo.getSessionByTokenHash(tokenHash);
  if (!session) return null;
  if (session.expires_at <= Date.now()) {
    repo.deleteSessionByTokenHash(tokenHash);
    return null;
  }
  const user = repo.getUserById(session.user_id);
  if (!user) return null;
  return { user, sessionTokenHash: tokenHash };
}
