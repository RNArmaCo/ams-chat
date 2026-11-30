import { subtleFallback } from "../vendor/subtle-fallback.js";

export const subtle = globalThis.crypto?.subtle ?? subtleFallback;
export { subtleFallback };

const te = new TextEncoder();
const td = new TextDecoder();

export function toBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < arr.length; i += chunk) {
    bin += String.fromCharCode(...arr.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function fromBase64(b64) {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    arr[i] = bin.charCodeAt(i);
  }
  return arr;
}

export function toBase64Url(bytes) {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function fromBase64Url(b64u) {
  const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
  const b64 = (b64u + pad).replace(/-/g, "+").replace(/_/g, "/");
  return fromBase64(b64);
}

export function toHex(bytes) {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256Hex(data) {
  const buf = typeof data === "string" ? te.encode(data) : data;
  const hash = await subtle.digest("SHA-256", buf);
  return toHex(hash);
}

export function randomBytes(len) {
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  return arr;
}

export function parseAnonymousToken(tokenStr) {
  if (typeof tokenStr !== "string") throw new Error("Token must be a string");
  const trimmed = tokenStr.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 3 || parts[0] !== "anon_v1") {
    throw new Error("Invalid token format. Expected anon_v1.<id>.<secret>");
  }
  const [, tokenId, secretB64u] = parts;
  if (!/^[a-f0-9]{32}$/.test(tokenId)) {
    throw new Error("Invalid token ID");
  }
  const secretBytes = fromBase64Url(secretB64u);
  if (secretBytes.length < 24) {
    throw new Error("Invalid token secret entropy");
  }
  return { fullToken: trimmed, tokenId, secretBytes };
}

export async function deriveTokenKeys(tokenId, secretBytes) {
  const baseKey = await subtle.importKey("raw", secretBytes, "HKDF", false, ["deriveBits", "deriveKey"]);
  const salt = te.encode(tokenId);

  const authBits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: te.encode("cipherchat:auth:v1") },
    baseKey,
    256
  );
  const authProof = toBase64Url(new Uint8Array(authBits));

  const vaultKey = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: te.encode("cipherchat:vault:v1") },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  return { authProof, vaultKey };
}

export async function generateAnonymousIdentity() {
  const tokenId = toHex(randomBytes(16));
  const secretBytes = randomBytes(32);
  const fullToken = `anon_v1.${tokenId}.${toBase64Url(secretBytes)}`;

  const { authProof, vaultKey } = await deriveTokenKeys(tokenId, secretBytes);

  const ecdhPair = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits", "deriveKey"]
  );
  const ecdsaPair = await subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );

  const ecdhPubJwk = await subtle.exportKey("jwk", ecdhPair.publicKey);
  const ecdhPrivJwk = await subtle.exportKey("jwk", ecdhPair.privateKey);
  const ecdsaPubJwk = await subtle.exportKey("jwk", ecdsaPair.publicKey);
  const ecdsaPrivJwk = await subtle.exportKey("jwk", ecdsaPair.privateKey);

  const keyFingerprint = (
    await sha256Hex(`${ecdhPubJwk.x}:${ecdhPubJwk.y}:${ecdsaPubJwk.x}:${ecdsaPubJwk.y}`)
  ).slice(0, 24);

  const vaultPlain = te.encode(JSON.stringify({ ecdhPubJwk, ecdhPrivJwk, ecdsaPubJwk, ecdsaPrivJwk }));
  const vaultIv = randomBytes(12);
  const vaultCt = await subtle.encrypt(
    { name: "AES-GCM", iv: vaultIv, additionalData: te.encode(tokenId) },
    vaultKey,
    vaultPlain
  );

  return {
    fullToken,
    tokenId,
    authProof,
    ecdhPubJwk,
    ecdsaPubJwk,
    keyFingerprint,
    encryptedVault: {
      iv: toBase64(vaultIv),
      ct: toBase64(vaultCt),
    },
    keys: {
      ecdhPriv: ecdhPair.privateKey,
      ecdhPub: ecdhPair.publicKey,
      ecdsaPriv: ecdsaPair.privateKey,
      ecdsaPub: ecdsaPair.publicKey,
    },
  };
}

export async function unlockVaultWithToken(tokenStr, encryptedVault) {
  const { tokenId, secretBytes } = parseAnonymousToken(tokenStr);
  const { vaultKey } = await deriveTokenKeys(tokenId, secretBytes);

  const plainBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64(encryptedVault.iv),
      additionalData: te.encode(tokenId),
    },
    vaultKey,
    fromBase64(encryptedVault.ct)
  );
  const parsed = JSON.parse(td.decode(plainBuf));

  const ecdhPriv = await subtle.importKey(
    "jwk",
    parsed.ecdhPrivJwk,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits", "deriveKey"]
  );
  const ecdhPub = await subtle.importKey(
    "jwk",
    parsed.ecdhPubJwk,
    { name: "ECDH", namedCurve: "P-256" },
    true,
    []
  );
  const ecdsaPriv = await subtle.importKey(
    "jwk",
    parsed.ecdsaPrivJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const ecdsaPub = await subtle.importKey(
    "jwk",
    parsed.ecdsaPubJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );

  return { ecdhPriv, ecdhPub, ecdsaPriv, ecdsaPub };
}

export class E2EEEngine {
  constructor(userId, keys) {
    this.userId = userId;
    this.keys = keys; // { ecdhPriv, ecdhPub, ecdsaPriv, ecdsaPub }
    this.roomKeys = new Map(); // roomId -> Map<epoch, { rawBytes, hkdfKey, fingerprint }>
    this.pubKeyCache = new Map();
  }

  async importEcdhPub(jwk) {
    const k = `ecdh:${jwk.x}:${jwk.y}`;
    if (this.pubKeyCache.has(k)) return this.pubKeyCache.get(k);
    const key = await subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, []);
    this.pubKeyCache.set(k, key);
    return key;
  }

  async importEcdsaPub(jwk) {
    const k = `ecdsa:${jwk.x}:${jwk.y}`;
    if (this.pubKeyCache.has(k)) return this.pubKeyCache.get(k);
    const key = await subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
    this.pubKeyCache.set(k, key);
    return key;
  }

  async derivePairwiseWrapKey(peerEcdhPubJwk, roomId, epoch) {
    const peerPub = await this.importEcdhPub(peerEcdhPubJwk);
    const sharedBits = await subtle.deriveBits(
      { name: "ECDH", public: peerPub },
      this.keys.ecdhPriv,
      256
    );
    const hkdf = await subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
    return await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: te.encode(`room:${roomId}:epoch:${epoch}`),
        info: te.encode("cipherchat:room-key-wrap:v1"),
      },
      hkdf,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async cacheRoomEpochKey(roomId, epoch, rawKeyBytes) {
    let map = this.roomKeys.get(roomId);
    if (!map) {
      map = new Map();
      this.roomKeys.set(roomId, map);
    }
    const hkdfKey = await subtle.importKey("raw", rawKeyBytes, "HKDF", false, ["deriveKey"]);
    const fingerprint = (await sha256Hex(rawKeyBytes)).slice(0, 16);
    map.set(epoch, { rawBytes: rawKeyBytes, hkdfKey, fingerprint });
    return fingerprint;
  }

  hasRoomEpochKey(roomId, epoch) {
    return Boolean(this.roomKeys.get(roomId)?.has(epoch));
  }

  getRoomEpochFingerprint(roomId, epoch) {
    return this.roomKeys.get(roomId)?.get(epoch)?.fingerprint ?? null;
  }

  async createAndWrapRoomKey(roomId, newEpoch, members) {
    const rawKeyBytes = randomBytes(32);
    const envelopes = [];

    for (const member of members) {
      const wrapKey = await this.derivePairwiseWrapKey(member.ecdhPubJwk, roomId, newEpoch);
      const iv = randomBytes(12);
      const aad = te.encode(`${roomId}:${newEpoch}:${member.userId}:${this.userId}`);
      const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, wrapKey, rawKeyBytes);

      const ivB64 = toBase64(iv);
      const wrappedKeyB64 = toBase64(ct);
      const sigInput = te.encode(`${roomId}:${newEpoch}:${member.userId}:${this.userId}:${ivB64}:${wrappedKeyB64}`);
      const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keys.ecdsaPriv, sigInput);

      envelopes.push({
        targetUserId: member.userId,
        wrappedKeyB64,
        ivB64,
        signatureB64: toBase64(sig),
      });
    }

    await this.cacheRoomEpochKey(roomId, newEpoch, rawKeyBytes);
    return envelopes;
  }

  async wrapExistingRoomKeyForUser(roomId, epoch, member) {
    const entry = this.roomKeys.get(roomId)?.get(epoch);
    if (!entry) {
      throw new Error(`Missing local key for room ${roomId} epoch ${epoch}`);
    }
    const wrapKey = await this.derivePairwiseWrapKey(member.ecdhPubJwk, roomId, epoch);
    const iv = randomBytes(12);
    const aad = te.encode(`${roomId}:${epoch}:${member.userId}:${this.userId}`);
    const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, wrapKey, entry.rawBytes);

    const ivB64 = toBase64(iv);
    const wrappedKeyB64 = toBase64(ct);
    const sigInput = te.encode(`${roomId}:${epoch}:${member.userId}:${this.userId}:${ivB64}:${wrappedKeyB64}`);
    const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keys.ecdsaPriv, sigInput);

    return {
      targetUserId: member.userId,
      wrappedKeyB64,
      ivB64,
      signatureB64: toBase64(sig),
    };
  }

  async unwrapRoomKeyEnvelope(roomId, env) {
    if (this.hasRoomEpochKey(roomId, env.epoch)) {
      return this.getRoomEpochFingerprint(roomId, env.epoch);
    }

    const senderEcdsa = await this.importEcdsaPub(env.senderEcdsaPubJwk);
    const sigInput = te.encode(
      `${roomId}:${env.epoch}:${this.userId}:${env.senderUserId}:${env.ivB64}:${env.wrappedKeyB64}`
    );
    const sigOk = await subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      senderEcdsa,
      fromBase64(env.signatureB64),
      sigInput
    );
    if (!sigOk) {
      throw new Error(`Invalid signature on room key envelope for epoch ${env.epoch}`);
    }

    const wrapKey = await this.derivePairwiseWrapKey(env.senderEcdhPubJwk, roomId, env.epoch);
    const aad = te.encode(`${roomId}:${env.epoch}:${this.userId}:${env.senderUserId}`);
    const rawKeyBuf = await subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64(env.ivB64), additionalData: aad },
      wrapKey,
      fromBase64(env.wrappedKeyB64)
    );

    return await this.cacheRoomEpochKey(roomId, env.epoch, new Uint8Array(rawKeyBuf));
  }

  async deriveRoomMessageKey(roomId, epoch, saltBytes) {
    const entry = this.roomKeys.get(roomId)?.get(epoch);
    if (!entry) return null;
    return await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltBytes,
        info: te.encode("cipherchat:room-msg:v1"),
      },
      entry.hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async encryptRoomMessage(roomId, epoch, payloadObj) {
    const salt = randomBytes(32);
    const msgKey = await this.deriveRoomMessageKey(roomId, epoch, salt);
    if (!msgKey) {
      throw new Error(`Missing local key for room ${roomId} epoch ${epoch}`);
    }
    const iv = randomBytes(12);
    const aad = te.encode(`${roomId}:${epoch}:${this.userId}`);
    const ct = await subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      msgKey,
      te.encode(JSON.stringify(payloadObj))
    );

    const ivB64 = toBase64(iv);
    const saltB64 = toBase64(salt);
    const ciphertextB64 = toBase64(ct);
    const sigInput = te.encode(`${roomId}:${epoch}:${ivB64}:${saltB64}:${ciphertextB64}`);
    const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keys.ecdsaPriv, sigInput);

    return {
      epoch,
      ciphertextB64,
      ivB64,
      saltB64,
      signatureB64: toBase64(sig),
    };
  }

  async decryptRoomMessage(msg) {
    const senderEcdsa = await this.importEcdsaPub(msg.senderEcdsaPubJwk);
    const sigInput = te.encode(`${msg.scopeId}:${msg.epoch}:${msg.ivB64}:${msg.saltB64}:${msg.ciphertextB64}`);
    const verified = await subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      senderEcdsa,
      fromBase64(msg.signatureB64),
      sigInput
    );

    const msgKey = await this.deriveRoomMessageKey(msg.scopeId, msg.epoch, fromBase64(msg.saltB64));
    if (!msgKey) {
      return {
        decrypted: false,
        verified,
        lockedReason: `Sent in Epoch #${msg.epoch} (before you joined or key unavailable)`,
      };
    }

    const aad = te.encode(`${msg.scopeId}:${msg.epoch}:${msg.senderId}`);
    const plainBuf = await subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64(msg.ivB64), additionalData: aad },
      msgKey,
      fromBase64(msg.ciphertextB64)
    );
    return {
      decrypted: true,
      verified,
      payload: JSON.parse(td.decode(plainBuf)),
    };
  }

  async deriveDmMessageKey(dmId, peerEcdhPubJwk, saltBytes) {
    const peerPub = await this.importEcdhPub(peerEcdhPubJwk);
    const sharedBits = await subtle.deriveBits(
      { name: "ECDH", public: peerPub },
      this.keys.ecdhPriv,
      256
    );
    const hkdf = await subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
    return await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltBytes,
        info: te.encode(`cipherchat:dm:v1:${dmId}`),
      },
      hkdf,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async encryptDmMessage(dmId, peerEcdhPubJwk, payloadObj) {
    const salt = randomBytes(32);
    const msgKey = await this.deriveDmMessageKey(dmId, peerEcdhPubJwk, salt);
    const iv = randomBytes(12);
    const aad = te.encode(`${dmId}:0:${this.userId}`);
    const ct = await subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      msgKey,
      te.encode(JSON.stringify(payloadObj))
    );

    const ivB64 = toBase64(iv);
    const saltB64 = toBase64(salt);
    const ciphertextB64 = toBase64(ct);
    const sigInput = te.encode(`${dmId}:0:${ivB64}:${saltB64}:${ciphertextB64}`);
    const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keys.ecdsaPriv, sigInput);

    return {
      ciphertextB64,
      ivB64,
      saltB64,
      signatureB64: toBase64(sig),
    };
  }

  async decryptDmMessage(msg, peerEcdhPubJwk) {
    const senderEcdsa = await this.importEcdsaPub(msg.senderEcdsaPubJwk);
    const sigInput = te.encode(`${msg.scopeId}:0:${msg.ivB64}:${msg.saltB64}:${msg.ciphertextB64}`);
    const verified = await subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      senderEcdsa,
      fromBase64(msg.signatureB64),
      sigInput
    );

    const msgKey = await this.deriveDmMessageKey(msg.scopeId, peerEcdhPubJwk, fromBase64(msg.saltB64));
    const aad = te.encode(`${msg.scopeId}:0:${msg.senderId}`);
    const plainBuf = await subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64(msg.ivB64), additionalData: aad },
      msgKey,
      fromBase64(msg.ciphertextB64)
    );
    return {
      decrypted: true,
      verified,
      payload: JSON.parse(td.decode(plainBuf)),
    };
  }

  async encryptFile(file) {
    const buf = new Uint8Array(await file.arrayBuffer());
    const sha256 = await sha256Hex(buf);
    const rawKey = randomBytes(32);
    const iv = randomBytes(12);
    const fileKey = await subtle.importKey("raw", rawKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const encryptedBuf = await subtle.encrypt({ name: "AES-GCM", iv }, fileKey, buf);

    return {
      encryptedBytes: new Uint8Array(encryptedBuf),
      meta: {
        name: file.name,
        mimeType: file.type || "application/octet-stream",
        size: buf.byteLength,
        sha256,
        keyB64: toBase64(rawKey),
        ivB64: toBase64(iv),
      },
    };
  }

  async decryptFile(encryptedArrayBuffer, meta) {
    const fileKey = await subtle.importKey(
      "raw",
      fromBase64(meta.keyB64),
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const plainBuf = await subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64(meta.ivB64) },
      fileKey,
      encryptedArrayBuffer
    );
    const plainBytes = new Uint8Array(plainBuf);
    const actualHash = await sha256Hex(plainBytes);
    if (actualHash !== meta.sha256) {
      throw new Error("File integrity check failed (SHA-256 mismatch)");
    }
    return new Blob([plainBytes], { type: meta.mimeType || "application/octet-stream" });
  }
}
