import { p256 } from "@noble/curves/nist.js";
import { gcm } from "@noble/ciphers/aes.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hkdf } from "@noble/hashes/hkdf.js";

function toU8(data: ArrayBuffer | ArrayBufferView): Uint8Array {
  if (data instanceof Uint8Array) return data;
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return new Uint8Array(data);
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(b64u: string): Uint8Array {
  const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
  const b64 = (b64u + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pad32(bytes: Uint8Array): Uint8Array {
  if (bytes.length === 32) return bytes;
  const out = new Uint8Array(32);
  out.set(bytes, 32 - Math.min(32, bytes.length));
  return out;
}

interface ShimKey {
  type: "public" | "private" | "secret";
  algorithm: { name: string; namedCurve?: string; length?: number };
  extractable: boolean;
  usages: string[];
  raw?: Uint8Array;
  jwk?: Record<string, unknown>;
}

export const subtleFallback = {
  async digest(alg: string | { name: string }, data: ArrayBuffer | ArrayBufferView): Promise<ArrayBuffer> {
    const name = typeof alg === "string" ? alg : alg.name;
    if (name !== "SHA-256") throw new Error(`Unsupported digest: ${name}`);
    const out = sha256(toU8(data));
    return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength) as ArrayBuffer;
  },

  async generateKey(
    algorithm: { name: string; namedCurve?: string },
    extractable: boolean,
    keyUsages: string[]
  ): Promise<{ publicKey: ShimKey; privateKey: ShimKey }> {
    if ((algorithm.name !== "ECDH" && algorithm.name !== "ECDSA") || algorithm.namedCurve !== "P-256") {
      throw new Error("Only EC P-256 supported in fallback");
    }
    const { secretKey } = p256.keygen();
    const uncomp = p256.getPublicKey(secretKey, false);
    const x = toBase64Url(uncomp.slice(1, 33));
    const y = toBase64Url(uncomp.slice(33, 65));
    const d = toBase64Url(pad32(secretKey));

    const pubJwk = { kty: "EC", crv: "P-256", x, y, ext: true };
    const privJwk = { kty: "EC", crv: "P-256", x, y, d, ext: true };

    return {
      publicKey: {
        type: "public",
        algorithm: { name: algorithm.name, namedCurve: "P-256" },
        extractable: true,
        usages: keyUsages.filter((u) => u === "verify"),
        raw: uncomp,
        jwk: pubJwk,
      },
      privateKey: {
        type: "private",
        algorithm: { name: algorithm.name, namedCurve: "P-256" },
        extractable,
        usages: keyUsages.filter((u) => u !== "verify"),
        raw: pad32(secretKey),
        jwk: privJwk,
      },
    };
  },

  async importKey(
    format: string,
    keyData: ArrayBuffer | ArrayBufferView | Record<string, unknown>,
    algorithm: string | { name: string; namedCurve?: string; length?: number },
    extractable: boolean,
    keyUsages: string[]
  ): Promise<ShimKey> {
    const algObj = typeof algorithm === "string" ? { name: algorithm } : algorithm;
    if (format === "raw") {
      const raw = new Uint8Array(toU8(keyData as ArrayBuffer | ArrayBufferView));
      return {
        type: "secret",
        algorithm: algObj,
        extractable,
        usages: keyUsages,
        raw,
      };
    }

    if (format === "jwk") {
      const jwk = keyData as Record<string, unknown>;
      if (jwk.kty !== "EC" || jwk.crv !== "P-256") {
        throw new Error("Unsupported JWK curve");
      }
      const x = pad32(fromBase64Url(String(jwk.x)));
      const y = pad32(fromBase64Url(String(jwk.y)));
      if (typeof jwk.d === "string") {
        const d = pad32(fromBase64Url(jwk.d));
        return {
          type: "private",
          algorithm: { name: algObj.name, namedCurve: "P-256" },
          extractable,
          usages: keyUsages,
          raw: d,
          jwk: { kty: "EC", crv: "P-256", x: String(jwk.x), y: String(jwk.y), d: jwk.d, ext: true },
        };
      }
      const uncomp = new Uint8Array(65);
      uncomp[0] = 0x04;
      uncomp.set(x, 1);
      uncomp.set(y, 33);
      return {
        type: "public",
        algorithm: { name: algObj.name, namedCurve: "P-256" },
        extractable,
        usages: keyUsages,
        raw: uncomp,
        jwk: { kty: "EC", crv: "P-256", x: String(jwk.x), y: String(jwk.y), ext: true },
      };
    }

    throw new Error(`Unsupported key format: ${format}`);
  },

  async exportKey(format: string, key: ShimKey): Promise<Record<string, unknown>> {
    if (format !== "jwk" || !key.jwk) throw new Error("Unsupported exportKey");
    return { ...key.jwk };
  },

  async deriveBits(
    algorithm: { name: string; public?: ShimKey; hash?: string; salt?: ArrayBuffer | ArrayBufferView; info?: ArrayBuffer | ArrayBufferView },
    baseKey: ShimKey,
    length: number
  ): Promise<ArrayBuffer> {
    if (algorithm.name === "ECDH") {
      if (!algorithm.public?.raw || !baseKey.raw) throw new Error("Missing ECDH key material");
      const shared = p256.getSharedSecret(baseKey.raw, algorithm.public.raw, false).slice(1, 33);
      const bytes = shared.slice(0, length / 8);
      return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
    }
    if (algorithm.name === "HKDF") {
      if (!baseKey.raw) throw new Error("Missing HKDF base key");
      const salt = algorithm.salt ? toU8(algorithm.salt) : new Uint8Array(0);
      const info = algorithm.info ? toU8(algorithm.info) : new Uint8Array(0);
      const out = hkdf(sha256, baseKey.raw, salt, info, length / 8);
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength) as ArrayBuffer;
    }
    throw new Error(`Unsupported deriveBits: ${algorithm.name}`);
  },

  async deriveKey(
    algorithm: { name: string; hash?: string; salt?: ArrayBuffer | ArrayBufferView; info?: ArrayBuffer | ArrayBufferView },
    baseKey: ShimKey,
    derivedKeyType: { name: string; length?: number },
    extractable: boolean,
    keyUsages: string[]
  ): Promise<ShimKey> {
    const bits = await this.deriveBits(algorithm, baseKey, derivedKeyType.length ?? 256);
    return {
      type: "secret",
      algorithm: derivedKeyType,
      extractable,
      usages: keyUsages,
      raw: new Uint8Array(bits),
    };
  },

  async encrypt(
    algorithm: { name: string; iv: ArrayBuffer | ArrayBufferView; additionalData?: ArrayBuffer | ArrayBufferView },
    key: ShimKey,
    data: ArrayBuffer | ArrayBufferView
  ): Promise<ArrayBuffer> {
    if (algorithm.name !== "AES-GCM" || !key.raw) throw new Error("Unsupported encrypt");
    const iv = toU8(algorithm.iv);
    const aad = algorithm.additionalData ? toU8(algorithm.additionalData) : undefined;
    const ct = gcm(key.raw, iv, aad).encrypt(toU8(data));
    return ct.buffer.slice(ct.byteOffset, ct.byteOffset + ct.byteLength) as ArrayBuffer;
  },

  async decrypt(
    algorithm: { name: string; iv: ArrayBuffer | ArrayBufferView; additionalData?: ArrayBuffer | ArrayBufferView },
    key: ShimKey,
    data: ArrayBuffer | ArrayBufferView
  ): Promise<ArrayBuffer> {
    if (algorithm.name !== "AES-GCM" || !key.raw) throw new Error("Unsupported decrypt");
    const iv = toU8(algorithm.iv);
    const aad = algorithm.additionalData ? toU8(algorithm.additionalData) : undefined;
    const pt = gcm(key.raw, iv, aad).decrypt(toU8(data));
    return pt.buffer.slice(pt.byteOffset, pt.byteOffset + pt.byteLength) as ArrayBuffer;
  },

  async sign(
    algorithm: { name: string; hash?: string },
    key: ShimKey,
    data: ArrayBuffer | ArrayBufferView
  ): Promise<ArrayBuffer> {
    if (algorithm.name !== "ECDSA" || !key.raw) throw new Error("Unsupported sign");
    const sig = p256.sign(toU8(data), key.raw);
    return sig.buffer.slice(sig.byteOffset, sig.byteOffset + sig.byteLength) as ArrayBuffer;
  },

  async verify(
    algorithm: { name: string; hash?: string },
    key: ShimKey,
    signature: ArrayBuffer | ArrayBufferView,
    data: ArrayBuffer | ArrayBufferView
  ): Promise<boolean> {
    if (algorithm.name !== "ECDSA" || !key.raw) throw new Error("Unsupported verify");
    try {
      return p256.verify(toU8(signature), toU8(data), key.raw, { lowS: false });
    } catch {
      return false;
    }
  },
};
