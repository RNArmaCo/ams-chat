import {
  createCipheriv,
  createECDH,
  createPrivateKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
  type KeyObject,
} from "node:crypto";
import type { Repo } from "../db/queries";

export interface VapidKeyPair {
  publicKeyB64Url: string;
  privateKey: KeyObject;
  privateJwk: JsonWebKey;
  publicJwk: JsonWebKey;
}

const VAPID_STORAGE_KEY = "vapid_keys_v1";

function b64UrlToBuf(b64u: string): Buffer {
  const pad = b64u.length % 4 === 0 ? "" : "=".repeat(4 - (b64u.length % 4));
  return Buffer.from(b64u.replace(/-/g, "+").replace(/_/g, "/") + pad, "base64");
}

function bufToB64Url(buf: Uint8Array): string {
  return Buffer.from(buf).toString("base64url");
}

export function getOrCreateVapidKeys(repo: Repo): VapidKeyPair {
  const cached = repo.getAppSetting(VAPID_STORAGE_KEY);
  if (cached) {
    try {
      const parsed = JSON.parse(cached) as {
        publicKeyB64Url: string;
        privateJwk: JsonWebKey;
        publicJwk: JsonWebKey;
      };
      const privateKey = createPrivateKey({ key: parsed.privateJwk, format: "jwk" });
      return {
        publicKeyB64Url: parsed.publicKeyB64Url,
        privateKey,
        privateJwk: parsed.privateJwk,
        publicJwk: parsed.publicJwk,
      };
    } catch {
      // regenerate if corrupted
    }
  }

  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const publicJwk = publicKey.export({ format: "jwk" }) as JsonWebKey;
  const privateJwk = privateKey.export({ format: "jwk" }) as JsonWebKey;
  const rawPub = Buffer.concat([
    Buffer.from([0x04]),
    b64UrlToBuf(publicJwk.x!),
    b64UrlToBuf(publicJwk.y!),
  ]);
  const publicKeyB64Url = bufToB64Url(rawPub);

  repo.setAppSetting(
    VAPID_STORAGE_KEY,
    JSON.stringify({ publicKeyB64Url, privateJwk, publicJwk })
  );

  return { publicKeyB64Url, privateKey, privateJwk, publicJwk };
}

export function isValidPushEndpoint(endpoint: string): boolean {
  try {
    const url = new URL(endpoint);
    if (url.protocol !== "https:") return false;
    const host = url.hostname.toLowerCase();
    // Prevent SSRF against localhost / private / link-local targets
    if (
      host === "localhost" ||
      host.endsWith(".local") ||
      host === "::1" ||
      /^127\./.test(host) ||
      /^10\./.test(host) ||
      /^169\.254\./.test(host) ||
      /^192\.168\./.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host)
    ) {
      return false;
    }
    return endpoint.length >= 16 && endpoint.length <= 2048;
  } catch {
    return false;
  }
}

/**
 * Encrypts payload per RFC 8291 ("aes128gcm" Web Push encryption).
 */
export function encryptWebPushPayload(
  plaintext: string | Uint8Array,
  p256dhB64Url: string,
  authB64Url: string
): Buffer {
  const uaPublic = b64UrlToBuf(p256dhB64Url);
  const authSecret = b64UrlToBuf(authB64Url);
  if (uaPublic.length !== 65 || uaPublic[0] !== 0x04) {
    throw new Error("Invalid p256dh subscriber public key");
  }
  if (authSecret.length !== 16) {
    throw new Error("Invalid auth subscriber secret");
  }

  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  const asPublic = ecdh.getPublicKey(); // 65 bytes uncompressed
  const ecdhSecret = ecdh.computeSecret(uaPublic);

  const keyInfo = Buffer.concat([Buffer.from("WebPush: info\x00", "utf8"), uaPublic, asPublic]);
  const ikm = Buffer.from(hkdfSync("sha256", ecdhSecret, authSecret, keyInfo, 32));

  const salt = randomBytes(16);
  const cek = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\x00", "utf8"), 16));
  const nonce = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\x00", "utf8"), 12));

  const plainBuf = typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : Buffer.from(plaintext);
  const padded = Buffer.concat([plainBuf, Buffer.from([0x02])]);

  const cipher = createCipheriv("aes-128-gcm", cek, nonce);
  const encrypted = Buffer.concat([cipher.update(padded), cipher.final()]);
  const tag = cipher.getAuthTag();

  const header = Buffer.alloc(16 + 4 + 1 + 65);
  salt.copy(header, 0);
  header.writeUInt32BE(4096, 16);
  header.writeUInt8(65, 20);
  asPublic.copy(header, 21);

  return Buffer.concat([header, encrypted, tag]);
}

export function buildVapidAuthHeader(endpoint: string, vapid: VapidKeyPair, subject = "mailto:notifications@amschat.local"): string {
  const url = new URL(endpoint);
  const audience = `${url.protocol}//${url.host}`;
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;

  const headerB64 = bufToB64Url(Buffer.from(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payloadB64 = bufToB64Url(Buffer.from(JSON.stringify({ aud: audience, exp, sub: subject })));
  const unsigned = `${headerB64}.${payloadB64}`;

  const sig = sign("sha256", Buffer.from(unsigned, "utf8"), {
    key: vapid.privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return `vapid t=${unsigned}.${bufToB64Url(sig)}, k=${vapid.publicKeyB64Url}`;
}

export interface PushNotificationPayload {
  title: string;
  body: string;
  scopeType: "room" | "dm";
  scopeId: string;
  tag?: string;
}

export async function dispatchWebPush(
  repo: Repo,
  targetUserIds: string[],
  payload: PushNotificationPayload
): Promise<void> {
  if (targetUserIds.length === 0) return;
  const subs = repo.listPushSubscriptionsForUsers(targetUserIds);
  if (subs.length === 0) return;

  const vapid = getOrCreateVapidKeys(repo);
  const jsonPayload = JSON.stringify(payload);

  await Promise.allSettled(
    subs.map(async (sub) => {
      try {
        const body = encryptWebPushPayload(jsonPayload, sub.p256dh, sub.auth);
        const authHeader = buildVapidAuthHeader(sub.endpoint, vapid);
        const res = await fetch(sub.endpoint, {
          method: "POST",
          headers: {
            Authorization: authHeader,
            "Content-Encoding": "aes128gcm",
            "Content-Type": "application/octet-stream",
            TTL: "86400",
            Urgency: "high",
          },
          body: new Blob([new Uint8Array(body)]),
          signal: AbortSignal.timeout(8000),
        });
        if (res.status === 404 || res.status === 410) {
          repo.deletePushSubscriptionByEndpoint(sub.endpoint);
        }
      } catch {
        // ignore transient push delivery errors
      }
    })
  );
}
