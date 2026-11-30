import { CONFIG } from "../config";

export class ValidationError extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

export async function parseJsonBody<T = Record<string, unknown>>(
  req: Request,
  maxBytes = CONFIG.MAX_JSON_BODY_BYTES
): Promise<T> {
  const ct = req.headers.get("content-type") ?? "";
  if (!ct.toLowerCase().includes("application/json")) {
    throw new ValidationError("Content-Type must be application/json", 415);
  }

  const contentLength = req.headers.get("content-length");
  if (contentLength && Number(contentLength) > maxBytes) {
    throw new ValidationError("Request payload too large", 413);
  }

  const buf = await req.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    throw new ValidationError("Request payload too large", 413);
  }

  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new ValidationError("JSON body must be an object");
    }
    return parsed as T;
  } catch (err) {
    if (err instanceof ValidationError) throw err;
    throw new ValidationError("Invalid JSON body");
  }
}

const NICKNAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,23}$/;
const TOKEN_ID_RE = /^[a-f0-9]{16,64}$/;
const SAFE_ID_RE = /^[a-zA-Z0-9_-]{3,64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FINGERPRINT_RE = /^[a-f0-9]{16,64}$/i;
const BASE64_ANY_RE = /^[A-Za-z0-9+/_-]+={0,2}$/;

export function validateNickname(raw: unknown): string {
  if (typeof raw !== "string") throw new ValidationError("Nickname must be a string");
  const trimmed = raw.trim();
  if (!NICKNAME_RE.test(trimmed)) {
    throw new ValidationError(
      "Nickname must be 2–24 chars, start with alphanumeric, and use only letters, numbers, _, ., -"
    );
  }
  return trimmed;
}

export function validateTokenId(raw: unknown): string {
  if (typeof raw !== "string" || !TOKEN_ID_RE.test(raw)) {
    throw new ValidationError("Invalid anonymous token format");
  }
  return raw;
}

export function validateAuthProof(raw: unknown): string {
  if (typeof raw !== "string" || raw.length < 32 || raw.length > 128 || !BASE64_ANY_RE.test(raw)) {
    throw new ValidationError("Invalid authentication proof");
  }
  return raw;
}

export function validateSafeId(raw: unknown, field = "id"): string {
  if (typeof raw !== "string" || !SAFE_ID_RE.test(raw)) {
    throw new ValidationError(`Invalid ${field}`);
  }
  return raw;
}

export function validateUuid(raw: unknown, field = "id"): string {
  if (typeof raw !== "string" || !UUID_RE.test(raw)) {
    throw new ValidationError(`Invalid ${field}`);
  }
  return raw.toLowerCase();
}

export function validateFingerprint(raw: unknown): string {
  if (typeof raw !== "string" || !FINGERPRINT_RE.test(raw)) {
    throw new ValidationError("Invalid key fingerprint");
  }
  return raw.toLowerCase();
}

export function validateP256Jwk(raw: unknown, field: string): Record<string, unknown> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ValidationError(`Invalid ${field} JWK`);
  }
  const jwk = raw as Record<string, unknown>;
  if (jwk.kty !== "EC" || jwk.crv !== "P-256") {
    throw new ValidationError(`${field} must be an EC P-256 public key`);
  }
  if (typeof jwk.x !== "string" || typeof jwk.y !== "string" || jwk.x.length > 100 || jwk.y.length > 100) {
    throw new ValidationError(`${field} missing valid coordinates`);
  }
  if ("d" in jwk) {
    throw new ValidationError(`${field} must NOT contain private key material`);
  }
  return {
    kty: "EC",
    crv: "P-256",
    x: jwk.x,
    y: jwk.y,
    ext: true,
  };
}

export function validateEncryptedVault(raw: unknown): { iv: string; ct: string } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ValidationError("Invalid encrypted vault");
  }
  const obj = raw as Record<string, unknown>;
  if (
    typeof obj.iv !== "string" ||
    typeof obj.ct !== "string" ||
    obj.iv.length < 12 ||
    obj.iv.length > 64 ||
    obj.ct.length < 32 ||
    obj.ct.length > 16_000 ||
    !BASE64_ANY_RE.test(obj.iv) ||
    !BASE64_ANY_RE.test(obj.ct)
  ) {
    throw new ValidationError("Invalid encrypted vault payload");
  }
  return { iv: obj.iv, ct: obj.ct };
}

export function validateRoomName(raw: unknown): string {
  if (typeof raw !== "string") throw new ValidationError("Room name must be a string");
  const trimmed = raw.trim().replace(/\s+/g, " ");
  if (trimmed.length < 2 || trimmed.length > 40) {
    throw new ValidationError("Room name must be 2–40 characters");
  }
  // Disallow control characters
  if (/[\x00-\x1F\x7F]/.test(trimmed)) {
    throw new ValidationError("Room name contains invalid control characters");
  }
  return trimmed;
}

export function validateDescription(raw: unknown): string {
  if (raw === undefined || raw === null) return "";
  if (typeof raw !== "string") throw new ValidationError("Description must be a string");
  const trimmed = raw.trim();
  if (trimmed.length > 200) {
    throw new ValidationError("Description must be at most 200 characters");
  }
  if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(trimmed)) {
    throw new ValidationError("Description contains invalid control characters");
  }
  return trimmed;
}

export function validateMaxUsers(raw: unknown): number {
  const num = Number(raw);
  if (!Number.isInteger(num) || num < 2 || num > CONFIG.MAX_ROOM_USERS_CAP) {
    throw new ValidationError(`Max users must be an integer between 2 and ${CONFIG.MAX_ROOM_USERS_CAP}`);
  }
  return num;
}

export function validateRoomPassword(raw: unknown): string | null {
  if (raw === undefined || raw === null || raw === "") return null;
  if (typeof raw !== "string") throw new ValidationError("Password must be a string");
  if (raw.length < 4 || raw.length > 128) {
    throw new ValidationError("Room password must be 4–128 characters");
  }
  return raw;
}

export function validateBase64Field(
  raw: unknown,
  field: string,
  minLen = 8,
  maxLen: number = CONFIG.MAX_CIPHERTEXT_CHARS
): string {
  if (typeof raw !== "string" || raw.length < minLen || raw.length > maxLen || !BASE64_ANY_RE.test(raw)) {
    throw new ValidationError(`Invalid ${field}`);
  }
  return raw;
}
