import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/server";
import { rateLimiter } from "../src/security/rateLimit";
import { buildVapidAuthHeader, encryptWebPushPayload, getOrCreateVapidKeys } from "../src/security/webPush";
import {
  E2EEEngine,
  deriveTokenKeys,
  generateAnonymousIdentity,
  parseAnonymousToken,
  subtleFallback,
  unlockVaultWithToken,
} from "../public/js/crypto.js";

let tempDir: string;
let app: ReturnType<typeof createApp>;
let baseUrl: string;

beforeAll(() => {
  tempDir = mkdtempSync(join(tmpdir(), "aegis-test-"));
  app = createApp({
    port: 0,
    host: "127.0.0.1",
    dbPath: join(tempDir, "test.db"),
    uploadsDir: join(tempDir, "uploads"),
    tls: false,
  });
  baseUrl = `http://127.0.0.1:${app.server.port}`;
});

afterAll(() => {
  app.close();
  rmSync(tempDir, { recursive: true, force: true });
});

async function api(path: string, opts: { method?: string; token?: string; body?: unknown; headers?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.token) headers["Authorization"] = `Bearer ${opts.token}`;
  let body: BodyInit | undefined;
  if (opts.body instanceof Uint8Array) {
    body = new Blob([opts.body as unknown as BlobPart]);
  } else if (opts.body !== undefined) {
    headers["Content-Type"] = headers["Content-Type"] ?? "application/json";
    body = JSON.stringify(opts.body);
  }
  const res = await fetch(`${baseUrl}${path}`, {
    method: opts.method ?? "GET",
    headers,
    body,
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: res.status, headers: res.headers, json, text };
}

async function registerUser(nickname: string) {
  rateLimiter.reset("signup:127.0.0.1");
  const identity = await generateAnonymousIdentity();
  const res = await api("/api/auth/signup", {
    method: "POST",
    body: {
      nickname,
      tokenId: identity.tokenId,
      authProof: identity.authProof,
      ecdhPubJwk: identity.ecdhPubJwk,
      ecdsaPubJwk: identity.ecdsaPubJwk,
      keyFingerprint: identity.keyFingerprint,
      encryptedVault: identity.encryptedVault,
    },
  });
  expect(res.status).toBe(201);
  const engine = new E2EEEngine(res.json.user.id, identity.keys);
  return {
    user: res.json.user,
    sessionToken: res.json.sessionToken as string,
    fullToken: identity.fullToken,
    engine,
  };
}

describe("Aegis E2EE Chat API & Cryptography", () => {
  test("Security headers, path traversal, and validation hardening", async () => {
    const health = await api("/api/health");
    expect(health.status).toBe(200);
    expect(health.headers.get("x-content-type-options")).toBe("nosniff");
    expect(health.headers.get("content-security-policy")).toContain("script-src 'self'");

    // Static path traversal blocked (raw request without client URL normalization)
    const http = await import("node:http");
    const travStatus = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        { hostname: "127.0.0.1", port: app.server.port, path: "/..%2f..%2fetc/passwd", method: "GET" },
        (res) => resolve(res.statusCode ?? 0)
      );
      req.on("error", reject);
      req.end();
    });
    expect(travStatus).toBe(403);
    expect((await fetch(`${baseUrl}/etc/passwd`)).status).toBe(404);

    // Unauthenticated API access rejected
    const unauth = await api("/api/rooms");
    expect(unauth.status).toBe(401);

    // Reject private key material in JWK
    const badIdentity = await generateAnonymousIdentity();
    const badSignup = await api("/api/auth/signup", {
      method: "POST",
      body: {
        nickname: "bad_actor",
        tokenId: badIdentity.tokenId,
        authProof: badIdentity.authProof,
        ecdhPubJwk: { ...badIdentity.ecdhPubJwk, d: "SECRET" },
        ecdsaPubJwk: badIdentity.ecdsaPubJwk,
        keyFingerprint: badIdentity.keyFingerprint,
        encryptedVault: badIdentity.encryptedVault,
      },
    });
    expect(badSignup.status).toBe(400);

    // Reject invalid nickname / SQLi characters
    const sqliSignup = await api("/api/auth/signup", {
      method: "POST",
      body: {
        nickname: "admin'; DROP TABLE users;--",
        tokenId: badIdentity.tokenId,
        authProof: badIdentity.authProof,
        ecdhPubJwk: badIdentity.ecdhPubJwk,
        ecdsaPubJwk: badIdentity.ecdsaPubJwk,
        keyFingerprint: badIdentity.keyFingerprint,
        encryptedVault: badIdentity.encryptedVault,
      },
    });
    expect(sqliSignup.status).toBe(400);
  });

  test("Anonymous token signup, zero-knowledge vault signin, and signout", async () => {
    const alice = await registerUser("alice_01");

    // Sign out revokes session
    const out = await api("/api/auth/signout", { method: "POST", token: alice.sessionToken });
    expect(out.status).toBe(200);

    const afterOut = await api("/api/auth/me", { token: alice.sessionToken });
    expect(afterOut.status).toBe(401);

    // Sign back in using anonymous token & decrypt vault
    const parsed = parseAnonymousToken(alice.fullToken);
    const { authProof } = await deriveTokenKeys(parsed.tokenId, parsed.secretBytes);
    const signin = await api("/api/auth/signin", {
      method: "POST",
      body: { tokenId: parsed.tokenId, authProof },
    });
    expect(signin.status).toBe(200);
    const restoredKeys = await unlockVaultWithToken(alice.fullToken, signin.json.encryptedVault);
    expect(restoredKeys.ecdhPriv).toBeDefined();
    expect(restoredKeys.ecdsaPriv).toBeDefined();
  });

  test("Room E2EE with rotating encryption keys per user join, password, settings, and kick", async () => {
    const alice = await registerUser("alice_owner");
    const bob = await registerUser("bob_member");
    const eve = await registerUser("eve_outsider");

    // Alice creates a password-protected room with maxUsers = 2
    const create = await api("/api/rooms", {
      method: "POST",
      token: alice.sessionToken,
      body: {
        name: "Vault Room",
        description: "Top secret",
        isPublic: true,
        password: "secret-passphrase",
        maxUsers: 2,
      },
    });
    expect(create.status).toBe(201);
    const roomId = create.json.room.id;

    // Alice initializes Epoch 1
    const env1 = await alice.engine.createAndWrapRoomKey(roomId, 1, create.json.members);
    const rot1 = await api(`/api/rooms/${roomId}/rotate-key`, {
      method: "POST",
      token: alice.sessionToken,
      body: { expectedEpoch: 0, newEpoch: 1, reason: "Init", envelopes: env1 },
    });
    expect(rot1.status).toBe(200);

    // Alice sends an Epoch 1 message BEFORE Bob joins
    const msg1Enc = await alice.engine.encryptRoomMessage(roomId, 1, {
      v: 1,
      type: "text",
      text: "Secret before Bob joined",
    });
    const send1 = await api(`/api/rooms/${roomId}/messages`, {
      method: "POST",
      token: alice.sessionToken,
      body: { msgType: "text", ...msg1Enc },
    });
    expect(send1.status).toBe(201);

    // Bob fails join with wrong password
    const badJoin = await api(`/api/rooms/${roomId}/join`, {
      method: "POST",
      token: bob.sessionToken,
      body: { password: "wrong" },
    });
    expect(badJoin.status).toBe(401);

    // Bob joins with right password
    const goodJoin = await api(`/api/rooms/${roomId}/join`, {
      method: "POST",
      token: bob.sessionToken,
      body: { password: "secret-passphrase" },
    });
    expect(goodJoin.status).toBe(200);

    // Eve cannot join because maxUsers = 2 is reached
    const fullJoin = await api(`/api/rooms/${roomId}/join`, {
      method: "POST",
      token: eve.sessionToken,
      body: { password: "secret-passphrase" },
    });
    expect(fullJoin.status).toBe(409);

    // Key rotates to Epoch 2 on Bob's join
    const env2 = await alice.engine.createAndWrapRoomKey(roomId, 2, goodJoin.json.members);
    const rot2 = await api(`/api/rooms/${roomId}/rotate-key`, {
      method: "POST",
      token: alice.sessionToken,
      body: { expectedEpoch: 1, newEpoch: 2, reason: "bob joined", envelopes: env2 },
    });
    expect(rot2.status).toBe(200);

    // Bob fetches his envelopes (only gets Epoch 2, NOT Epoch 1!)
    const bobKeys = await api(`/api/rooms/${roomId}/keys`, { token: bob.sessionToken });
    expect(bobKeys.json.envelopes.length).toBe(1);
    expect(bobKeys.json.envelopes[0].epoch).toBe(2);
    await bob.engine.unwrapRoomKeyEnvelope(roomId, bobKeys.json.envelopes[0]);

    // Alice sends message in Epoch 2
    const msg2Enc = await alice.engine.encryptRoomMessage(roomId, 2, {
      v: 1,
      type: "text",
      text: "Welcome Bob in Epoch 2!",
    });
    await api(`/api/rooms/${roomId}/messages`, {
      method: "POST",
      token: alice.sessionToken,
      body: { msgType: "text", ...msg2Enc },
    });

    // Bob reads messages: Epoch 1 is locked, Epoch 2 decrypts + signature verified!
    const msgsRes = await api(`/api/rooms/${roomId}/messages`, { token: bob.sessionToken });
    const dec1 = await bob.engine.decryptRoomMessage(msgsRes.json.messages[0]);
    const dec2 = await bob.engine.decryptRoomMessage(msgsRes.json.messages[1]);
    expect(dec1.decrypted).toBe(false);
    expect(dec2.decrypted).toBe(true);
    expect(dec2.verified).toBe(true);
    expect(dec2.payload.text).toBe("Welcome Bob in Epoch 2!");

    // Alice updates room settings (name & maxUsers)
    const patch = await api(`/api/rooms/${roomId}/settings`, {
      method: "PATCH",
      token: alice.sessionToken,
      body: { name: "Vault Room v2", maxUsers: 5 },
    });
    expect(patch.status).toBe(200);
    expect(patch.json.room.name).toBe("Vault Room v2");

    // Alice kicks & bans Bob, then rotates to Epoch 3 excluding Bob
    const kick = await api(`/api/rooms/${roomId}/kick`, {
      method: "POST",
      token: alice.sessionToken,
      body: { userId: bob.user.id, ban: true },
    });
    expect(kick.status).toBe(200);

    const env3 = await alice.engine.createAndWrapRoomKey(roomId, 3, kick.json.members);
    const rot3 = await api(`/api/rooms/${roomId}/rotate-key`, {
      method: "POST",
      token: alice.sessionToken,
      body: { expectedEpoch: 2, newEpoch: 3, reason: "kicked bob", envelopes: env3 },
    });
    expect(rot3.status).toBe(200);

    // Bob is locked out of room messages & banned from rejoining
    const bobMsgsAfterKick = await api(`/api/rooms/${roomId}/messages`, { token: bob.sessionToken });
    expect(bobMsgsAfterKick.status).toBe(403);
    const bobRejoin = await api(`/api/rooms/${roomId}/join`, {
      method: "POST",
      token: bob.sessionToken,
      body: { password: "secret-passphrase" },
    });
    expect(bobRejoin.status).toBe(403);
  });

  test("E2EE Direct Messages and E2EE File Transfer", async () => {
    const alice = await registerUser("dm_alice");
    const bob = await registerUser("dm_bob");
    const eve = await registerUser("dm_eve");

    // Alice starts DM with Bob
    const dmRes = await api("/api/dms", {
      method: "POST",
      token: alice.sessionToken,
      body: { peerUserId: bob.user.id },
    });
    expect(dmRes.status).toBe(200);
    const dmId = dmRes.json.thread.id;

    // Alice encrypts a secret file and uploads opaque ciphertext
    const secretFileBytes = new TextEncoder().encode("Top secret financial report 2026");
    const fakeFile = {
      name: "secret-report.txt",
      type: "text/plain",
      arrayBuffer: async () => secretFileBytes.buffer,
    };
    const { encryptedBytes, meta } = await alice.engine.encryptFile(fakeFile);

    const uploadRes = await api("/api/files", {
      method: "POST",
      token: alice.sessionToken,
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Scope-Type": "dm",
        "X-Scope-Id": dmId,
      },
      body: encryptedBytes,
    });
    expect(uploadRes.status).toBe(201);
    const fileId = uploadRes.json.fileId;

    // Send DM message containing encrypted file metadata & file key
    const dmPayload = await alice.engine.encryptDmMessage(dmId, bob.user.ecdhPubJwk, {
      v: 1,
      type: "file",
      file: { fileId, ...meta },
    });
    const sendDm = await api(`/api/dms/${dmId}/messages`, {
      method: "POST",
      token: alice.sessionToken,
      body: { msgType: "file", ...dmPayload },
    });
    expect(sendDm.status).toBe(201);

    // Eve cannot access DM messages or encrypted file
    expect((await api(`/api/dms/${dmId}/messages`, { token: eve.sessionToken })).status).toBe(403);
    expect((await api(`/api/files/${fileId}`, { token: eve.sessionToken })).status).toBe(403);

    // Bob fetches DM message, decrypts metadata, downloads encrypted blob, decrypts & verifies SHA-256
    const bobMsgs = await api(`/api/dms/${dmId}/messages`, { token: bob.sessionToken });
    const decMsg = await bob.engine.decryptDmMessage(bobMsgs.json.messages[0], alice.user.ecdhPubJwk);
    expect(decMsg.verified).toBe(true);
    expect(decMsg.payload.file.name).toBe("secret-report.txt");

    const fileRes = await fetch(`${baseUrl}/api/files/${fileId}`, {
      headers: { Authorization: `Bearer ${bob.sessionToken}` },
    });
    expect(fileRes.status).toBe(200);
    const encBuf = await fileRes.arrayBuffer();
    const decryptedBlob = await bob.engine.decryptFile(encBuf, decMsg.payload.file);
    expect(await decryptedBlob.text()).toBe("Top secret financial report 2026");
  });

  test("WebSocket ticket auth and real-time presence", async () => {
    const user = await registerUser("ws_tester");
    const ticketRes = await api("/api/auth/ws-ticket", { method: "POST", token: user.sessionToken });
    expect(ticketRes.status).toBe(200);
    const ticket = ticketRes.json.ticket;

    const wsUrl = `ws://127.0.0.1:${app.server.port}/ws?ticket=${encodeURIComponent(ticket)}`;
    const readyPromise = new Promise<any>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      ws.addEventListener("message", (ev) => {
        const data = JSON.parse(String(ev.data));
        if (data.type === "ws:ready") {
          ws.close();
          resolve(data);
        }
      });
      ws.addEventListener("error", reject);
    });

    const ready = await readyPromise;
    expect(ready.userId).toBe(user.user.id);
    expect(Array.isArray(ready.onlineUserIds)).toBe(true);

    // Reusing single-use ticket must fail
    const reuseRes = await fetch(`${baseUrl}/ws?ticket=${encodeURIComponent(ticket)}`);
    expect(reuseRes.status).toBe(401);
  });

  test("Pure-JS subtleFallback interoperates bit-for-bit with native WebCrypto", async () => {
    // Generate identity using subtleFallback (simulating non-HTTPS LAN device)
    const kp1 = await subtleFallback.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits", "deriveKey"]);
    const sig1 = await subtleFallback.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const kp1PubJwk = await subtleFallback.exportKey("jwk", kp1.publicKey);
    const sig1PubJwk = await subtleFallback.exportKey("jwk", sig1.publicKey);

    // Generate identity using native crypto.subtle
    const kp2 = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits", "deriveKey"]);
    const sig2 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const kp2PubJwk = await crypto.subtle.exportKey("jwk", kp2.publicKey);
    const sig2PubJwk = await crypto.subtle.exportKey("jwk", sig2.publicKey);

    // ECDH shared secret matches between subtleFallback and native crypto.subtle
    const kp2PubOnFallback = await subtleFallback.importKey("jwk", kp2PubJwk, { name: "ECDH", namedCurve: "P-256" }, true, []);
    const sharedFallback = new Uint8Array(
      await subtleFallback.deriveBits({ name: "ECDH", public: kp2PubOnFallback }, kp1.privateKey, 256)
    );

    const kp1PubOnNative = await crypto.subtle.importKey("jwk", kp1PubJwk, { name: "ECDH", namedCurve: "P-256" }, true, []);
    const sharedNative = new Uint8Array(
      await crypto.subtle.deriveBits({ name: "ECDH", public: kp1PubOnNative }, kp2.privateKey, 256)
    );
    expect(Buffer.from(sharedFallback).equals(Buffer.from(sharedNative))).toBe(true);

    // HKDF + AES-GCM encrypt in subtleFallback -> decrypt in native crypto.subtle
    const iv = new Uint8Array(12).fill(9);
    const aad = new TextEncoder().encode("cross-device-aad");
    const hkdfFallback = await subtleFallback.importKey("raw", sharedFallback, "HKDF", false, ["deriveKey"]);
    const aesFallback = await subtleFallback.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32).fill(1), info: new TextEncoder().encode("test") },
      hkdfFallback,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"]
    );
    const ct = await subtleFallback.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      aesFallback,
      new TextEncoder().encode("Hello from LAN HTTP device!")
    );

    const hkdfNative = await crypto.subtle.importKey("raw", sharedNative, "HKDF", false, ["deriveKey"]);
    const aesNative = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32).fill(1), info: new TextEncoder().encode("test") },
      hkdfNative,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, aesNative, ct);
    expect(new TextDecoder().decode(pt)).toBe("Hello from LAN HTTP device!");

    // ECDSA sign in subtleFallback -> verify in native, and sign in native -> verify in subtleFallback
    const msg = new TextEncoder().encode("signed-payload");
    const sFallback = await subtleFallback.sign({ name: "ECDSA", hash: "SHA-256" }, sig1.privateKey, msg);
    const sig1PubOnNative = await crypto.subtle.importKey("jwk", sig1PubJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, sig1PubOnNative, sFallback, msg)).toBe(true);

    const sNative = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, sig2.privateKey, msg);
    const sig2PubOnFallback = await subtleFallback.importKey("jwk", sig2PubJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
    expect(await subtleFallback.verify({ name: "ECDSA", hash: "SHA-256" }, sig2PubOnFallback, sNative, msg)).toBe(true);
  });

  test("HTTPS + WSS self-signed TLS server works end-to-end with HSTS", async () => {
    const tlsDir = mkdtempSync(join(tmpdir(), "ams-tls-test-"));
    const tlsApp = createApp({
      port: 0,
      httpsPort: 0,
      host: "127.0.0.1",
      dbPath: join(tlsDir, "tls.db"),
      uploadsDir: join(tlsDir, "uploads"),
      tls: {
        certPath: join(process.cwd(), "certs", "cert.pem"),
        keyPath: join(process.cwd(), "certs", "key.pem"),
      },
      tlsOnly: true,
    });

    try {
      const port = tlsApp.httpsServer!.port;
      const tlsBase = `https://127.0.0.1:${port}`;
      const res = await fetch(`${tlsBase}/api/health`, { tls: { rejectUnauthorized: false } } as RequestInit);
      expect(res.status).toBe(200);
      expect(res.headers.get("strict-transport-security")).toContain("max-age=31536000");
      const health: any = await res.json();
      expect(health.tlsEnabled).toBe(true);
      expect(health.transport).toBe("HTTPS + WSS");

      // Register user over HTTPS & connect over WSS
      const id = await generateAnonymousIdentity();
      const signupRes = await fetch(`${tlsBase}/api/auth/signup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          nickname: "tls_user",
          tokenId: id.tokenId,
          authProof: id.authProof,
          ecdhPubJwk: id.ecdhPubJwk,
          ecdsaPubJwk: id.ecdsaPubJwk,
          keyFingerprint: id.keyFingerprint,
          encryptedVault: id.encryptedVault,
        }),
        tls: { rejectUnauthorized: false },
      } as RequestInit);
      expect(signupRes.status).toBe(201);
      const signupJson: any = await signupRes.json();

      const ticketRes = await fetch(`${tlsBase}/api/auth/ws-ticket`, {
        method: "POST",
        headers: { Authorization: `Bearer ${signupJson.sessionToken}` },
        tls: { rejectUnauthorized: false },
      } as RequestInit);
      const { ticket }: any = await ticketRes.json();

      const wssReady = await new Promise<any>((resolve, reject) => {
        const wss = new WebSocket(`wss://127.0.0.1:${port}/ws?ticket=${encodeURIComponent(ticket)}`, {
          tls: { rejectUnauthorized: false },
        } as any);
        wss.addEventListener("message", (ev) => {
          const data = JSON.parse(String(ev.data));
          if (data.type === "ws:ready") {
            wss.close();
            resolve(data);
          }
        });
        wss.addEventListener("error", reject);
      });
      expect(wssReady.userId).toBe(signupJson.user.id);
    } finally {
      tlsApp.close();
      rmSync(tlsDir, { recursive: true, force: true });
    }
  });

  test("PWA manifest, Service Worker, icons, and CSP directives are served", async () => {
    const htmlRes = await fetch(`${baseUrl}/`);
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("content-security-policy")).toContain("worker-src 'self'");
    expect(htmlRes.headers.get("content-security-policy")).toContain("manifest-src 'self'");
    const html = await htmlRes.text();
    expect(html).toContain('rel="manifest" href="/manifest.webmanifest"');

    const manifestRes = await fetch(`${baseUrl}/manifest.webmanifest`);
    expect(manifestRes.status).toBe(200);
    expect(manifestRes.headers.get("content-type")).toContain("application/manifest+json");
    const manifest: any = await manifestRes.json();
    expect(manifest.id).toBe("/");
    expect(manifest.name).toBe("AMS Chat");
    expect(manifest.display).toBe("standalone");
    expect(manifest.theme_color).toBe("#123524");
    expect(manifest.icons.some((i: any) => i.purpose === "any")).toBe(true);
    expect(manifest.icons.some((i: any) => i.purpose === "maskable")).toBe(true);
    expect(manifest.icons.some((i: any) => i.purpose === "any maskable")).toBe(false);

    const swRes = await fetch(`${baseUrl}/sw.js`);
    expect(swRes.status).toBe(200);
    expect(swRes.headers.get("content-type")).toContain("application/javascript");
    const swText = await swRes.text();
    expect(swText).toContain("notificationclick");
    expect(swText).toContain('addEventListener("push"');

    expect((await fetch(`${baseUrl}/icons/icon-192.png`)).status).toBe(200);
    expect((await fetch(`${baseUrl}/icons/icon-512.png`)).status).toBe(200);
  });

  test("Personal privacy settings, user blocking, and room/DM muting", async () => {
    const alice = await registerUser("priv_alice");
    const bob = await registerUser("priv_bob");

    // Connect Bob via WS so he'd normally appear online
    const tRes = await api("/api/auth/ws-ticket", { method: "POST", token: bob.sessionToken });
    const wsUrl = `ws://127.0.0.1:${app.server.port}/ws?ticket=${encodeURIComponent(tRes.json.ticket)}`;
    const bobWs = new WebSocket(wsUrl);
    await new Promise<void>((resolve) => {
      bobWs.addEventListener("message", (ev) => {
        if (JSON.parse(String(ev.data)).type === "ws:ready") resolve();
      });
    });

    try {
      // Bob enables hideFromOnline + appearOffline + disables DMs
      const patch = await api("/api/me/settings", {
        method: "PATCH",
        token: bob.sessionToken,
        body: { hideFromOnline: true, appearOffline: true, allowDms: false },
      });
      expect(patch.status).toBe(200);
      expect(patch.json.settings.hideFromOnline).toBe(true);
      expect(patch.json.settings.appearOffline).toBe(true);
      expect(patch.json.settings.allowDms).toBe(false);

      // Alice sees Bob as offline and hidden from online list
      const dir = await api("/api/users", { token: alice.sessionToken });
      const bobInDir = dir.json.users.find((u: any) => u.id === bob.user.id);
      expect(bobInDir.online).toBe(false);
      expect(bobInDir.hideFromOnline).toBe(true);
      expect(bobInDir.allowDms).toBe(false);

      // Alice cannot DM Bob when allowDms is false
      const dmBlocked = await api("/api/dms", {
        method: "POST",
        token: alice.sessionToken,
        body: { peerUserId: bob.user.id },
      });
      expect(dmBlocked.status).toBe(403);

      // Bob re-enables DMs, Alice creates thread, then Bob blocks Alice
      await api("/api/me/settings", {
        method: "PATCH",
        token: bob.sessionToken,
        body: { allowDms: true },
      });
      const dmOk = await api("/api/dms", {
        method: "POST",
        token: alice.sessionToken,
        body: { peerUserId: bob.user.id },
      });
      expect(dmOk.status).toBe(200);
      const dmId = dmOk.json.thread.id;

      const blockRes = await api("/api/me/blocks", {
        method: "POST",
        token: bob.sessionToken,
        body: { userId: alice.user.id },
      });
      expect(blockRes.status).toBe(200);
      expect(blockRes.json.blockedUserIds).toContain(alice.user.id);

      // Blocked user cannot send DM messages and thread is filtered from Bob's list
      const dmEnc = await alice.engine.encryptDmMessage(dmId, bob.user.ecdhPubJwk, {
        v: 1,
        type: "text",
        text: "Should be blocked",
      });
      const sendBlocked = await api(`/api/dms/${dmId}/messages`, {
        method: "POST",
        token: alice.sessionToken,
        body: { msgType: "text", ...dmEnc },
      });
      expect(sendBlocked.status).toBe(403);

      const bobThreads = await api("/api/dms", { token: bob.sessionToken });
      expect(bobThreads.json.threads.some((t: any) => t.id === dmId)).toBe(false);

      // Unblock restores DM messaging
      await api("/api/me/unblock", {
        method: "POST",
        token: bob.sessionToken,
        body: { userId: alice.user.id },
      });
      const sendUnblocked = await api(`/api/dms/${dmId}/messages`, {
        method: "POST",
        token: alice.sessionToken,
        body: { msgType: "text", ...dmEnc },
      });
      expect(sendUnblocked.status).toBe(201);

      // Mute & unmute scope
      const muteRes = await api("/api/me/mute", {
        method: "POST",
        token: bob.sessionToken,
        body: { scopeType: "room", scopeId: "global", muted: true },
      });
      expect(muteRes.status).toBe(200);
      expect(muteRes.json.mutedScopes).toEqual([{ scopeType: "room", scopeId: "global" }]);

      const unmuteRes = await api("/api/me/mute", {
        method: "POST",
        token: bob.sessionToken,
        body: { scopeType: "room", scopeId: "global", muted: false },
      });
      expect(unmuteRes.status).toBe(200);
      expect(unmuteRes.json.mutedScopes).toEqual([]);
    } finally {
      bobWs.close();
    }
  });

  test("Private rooms, Room Fingerprint join, fixed-key mode (rotateOnJoin=false), and leave", async () => {
    const alice = await registerUser("fp_alice");
    const bob = await registerUser("fp_bob");
    const carol = await registerUser("fp_carol");

    // Alice creates a PRIVATE room with key rotation DISABLED
    const create = await api("/api/rooms", {
      method: "POST",
      token: alice.sessionToken,
      body: {
        name: "Hidden Bunker",
        isPublic: false,
        rotateOnJoin: false,
        maxUsers: 10,
      },
    });
    expect(create.status).toBe(201);
    const roomId = create.json.room.id;
    const roomFp = create.json.room.roomFp;
    expect(typeof roomFp).toBe("string");
    expect(roomFp.length).toBeGreaterThanOrEqual(12);
    expect(create.json.room.rotateOnJoin).toBe(false);

    // Bob does NOT see private room in GET /api/rooms before joining
    const bobRoomsBefore = await api("/api/rooms", { token: bob.sessionToken });
    expect(bobRoomsBefore.json.rooms.some((r: any) => r.id === roomId)).toBe(false);

    // Alice initializes Epoch 1
    const env1 = await alice.engine.createAndWrapRoomKey(roomId, 1, create.json.members);
    await api(`/api/rooms/${roomId}/rotate-key`, {
      method: "POST",
      token: alice.sessionToken,
      body: { expectedEpoch: 0, newEpoch: 1, reason: "Init", envelopes: env1 },
    });

    // Bob joins via raw Room FP, Carol joins via full shareable ?joinRoom= URL
    const bobJoin = await api("/api/rooms/join-by-fp", {
      method: "POST",
      token: bob.sessionToken,
      body: { roomFp },
    });
    expect(bobJoin.status).toBe(200);
    expect(bobJoin.json.roomId).toBe(roomId);
    expect(bobJoin.json.rotateOnJoin).toBe(false);
    expect(bobJoin.json.currentEpoch).toBe(1);

    const carolJoin = await api("/api/rooms/join-by-fp", {
      method: "POST",
      token: carol.sessionToken,
      body: { roomFp: `https://localhost:3443/?joinRoom=${roomFp}` },
    });
    expect(carolJoin.status).toBe(200);
    expect(carolJoin.json.roomId).toBe(roomId);

    // Alice shares Epoch 1 key with Bob via /share-key (epoch remains 1)
    const bobMember = bobJoin.json.members.find((m: any) => m.userId === bob.user.id);
    const sharedEnv = await alice.engine.wrapExistingRoomKeyForUser(roomId, 1, bobMember);
    const shareRes = await api(`/api/rooms/${roomId}/share-key`, {
      method: "POST",
      token: alice.sessionToken,
      body: { epoch: 1, ...sharedEnv },
    });
    expect(shareRes.status).toBe(200);

    // Bob unwraps Epoch 1 key and decrypts Alice's Epoch 1 message
    const msg1Enc = await alice.engine.encryptRoomMessage(roomId, 1, {
      v: 1,
      type: "text",
      text: "Shared fixed key works!",
    });
    await api(`/api/rooms/${roomId}/messages`, {
      method: "POST",
      token: alice.sessionToken,
      body: { msgType: "text", ...msg1Enc },
    });

    const bobKeys = await api(`/api/rooms/${roomId}/keys`, { token: bob.sessionToken });
    await bob.engine.unwrapRoomKeyEnvelope(roomId, bobKeys.json.envelopes[0]);
    const msgsRes = await api(`/api/rooms/${roomId}/messages`, { token: bob.sessionToken });
    const dec = await bob.engine.decryptRoomMessage(msgsRes.json.messages[0]);
    expect(dec.decrypted).toBe(true);
    expect(dec.payload.text).toBe("Shared fixed key works!");

    // Carol leaves room; epoch stays 1 since rotateOnJoin is false
    const carolLeave = await api(`/api/rooms/${roomId}/leave`, {
      method: "POST",
      token: carol.sessionToken,
    });
    expect(carolLeave.status).toBe(200);
    const roomAfterLeave = await api(`/api/rooms/${roomId}`, { token: alice.sessionToken });
    expect(roomAfterLeave.json.room.currentEpoch).toBe(1);
    expect(roomAfterLeave.json.room.memberCount).toBe(2);

    // Owner Alice can also leave, transferring ownership to Bob
    const aliceLeave = await api(`/api/rooms/${roomId}/leave`, {
      method: "POST",
      token: alice.sessionToken,
    });
    expect(aliceLeave.status).toBe(200);
    const roomAsBob = await api(`/api/rooms/${roomId}`, { token: bob.sessionToken });
    expect(roomAsBob.json.room.ownerId).toBe(bob.user.id);
    expect(roomAsBob.json.room.myRole).toBe("owner");
  });

  test("Background Web Push VAPID keys, subscription validation, and RFC 8291 encryption", async () => {
    const { createDecipheriv, createECDH, hkdfSync, randomBytes } = await import("node:crypto");
    const alice = await registerUser("push_alice");

    // Fetch persistent VAPID public key
    const vapidRes = await api("/api/push/vapid-key", { token: alice.sessionToken });
    expect(vapidRes.status).toBe(200);
    expect(typeof vapidRes.json.publicKey).toBe("string");
    expect(vapidRes.json.publicKey.length).toBeGreaterThan(80);

    // SSRF / localhost push endpoint must be rejected
    const ua = createECDH("prime256v1");
    ua.generateKeys();
    const p256dh = ua.getPublicKey().toString("base64url");
    const auth = randomBytes(16).toString("base64url");

    const ssrfRes = await api("/api/push/subscribe", {
      method: "POST",
      token: alice.sessionToken,
      body: { endpoint: "https://127.0.0.1/push/123", keys: { p256dh, auth } },
    });
    expect(ssrfRes.status).toBe(400);

    // Valid HTTPS push endpoint succeeds
    const validEndpoint = "https://fcm.googleapis.com/fcm/send/example-token-123456";
    const subRes = await api("/api/push/subscribe", {
      method: "POST",
      token: alice.sessionToken,
      body: { endpoint: validEndpoint, keys: { p256dh, auth } },
    });
    expect(subRes.status).toBe(200);

    // Verify RFC 8291 aes128gcm encryption + decryption round-trip & VAPID header
    const vapid = getOrCreateVapidKeys(app.repo);
    const vapidHeader = buildVapidAuthHeader(validEndpoint, vapid);
    expect(vapidHeader.startsWith("vapid t=")).toBe(true);
    expect(vapidHeader).toContain(`, k=${vapid.publicKeyB64Url}`);

    const encrypted = encryptWebPushPayload(JSON.stringify({ title: "AMS Chat", body: "Ping" }), p256dh, auth);
    const salt = encrypted.subarray(0, 16);
    const idLen = encrypted.readUInt8(20);
    expect(idLen).toBe(65);
    const asPublic = encrypted.subarray(21, 21 + 65);
    const ciphertextWithTag = encrypted.subarray(21 + 65);
    const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);
    const ciphertext = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);

    const ecdhSecret = ua.computeSecret(asPublic);
    const keyInfo = Buffer.concat([Buffer.from("WebPush: info\x00"), ua.getPublicKey(), asPublic]);
    const ikm = Buffer.from(hkdfSync("sha256", ecdhSecret, Buffer.from(auth, "base64url"), keyInfo, 32));
    const cek = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\x00"), 16));
    const nonce = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\x00"), 12));

    const decipher = createDecipheriv("aes-128-gcm", cek, nonce);
    decipher.setAuthTag(tag);
    const decryptedPadded = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    expect(decryptedPadded[decryptedPadded.length - 1]).toBe(0x02);
    const parsed = JSON.parse(decryptedPadded.subarray(0, decryptedPadded.length - 1).toString("utf8"));
    expect(parsed.title).toBe("AMS Chat");
    expect(parsed.body).toBe("Ping");

    // Unsubscribe cleans up
    const unsubRes = await api("/api/push/unsubscribe", {
      method: "POST",
      token: alice.sessionToken,
      body: { endpoint: validEndpoint },
    });
    expect(unsubRes.status).toBe(200);
    expect(app.repo.listPushSubscriptionsForUsers([alice.user.id]).length).toBe(0);
  });

  test("Account deletion removes user, revokes sessions, cleans files, and transfers/deletes rooms", async () => {
    const alice = await registerUser("del_alice");
    const bob = await registerUser("del_bob");

    // Alice creates two rooms: one shared with Bob, one solo
    const sharedRoom = await api("/api/rooms", {
      method: "POST",
      token: alice.sessionToken,
      body: { name: "Shared Room", isPublic: true },
    });
    const sharedId = sharedRoom.json.room.id;
    await api(`/api/rooms/${sharedId}/join`, { method: "POST", token: bob.sessionToken, body: {} });

    const soloRoom = await api("/api/rooms", {
      method: "POST",
      token: alice.sessionToken,
      body: { name: "Solo Room", isPublic: false },
    });
    const soloId = soloRoom.json.room.id;

    // Wrong nickname confirmation fails
    const badDel = await api("/api/auth/account", {
      method: "DELETE",
      token: alice.sessionToken,
      body: { confirmNickname: "wrong_name" },
    });
    expect(badDel.status).toBe(400);

    // Correct confirmation deletes account
    const delRes = await api("/api/auth/account", {
      method: "DELETE",
      token: alice.sessionToken,
      body: { confirmNickname: "del_alice" },
    });
    expect(delRes.status).toBe(200);

    // Session is gone
    expect((await api("/api/auth/me", { token: alice.sessionToken })).status).toBe(401);
    expect(app.repo.getUserById(alice.user.id)).toBeNull();

    // Shared room transferred ownership to Bob, solo room deleted
    const sharedDetails = await api(`/api/rooms/${sharedId}`, { token: bob.sessionToken });
    expect(sharedDetails.status).toBe(200);
    expect(sharedDetails.json.room.ownerId).toBe(bob.user.id);
    expect(app.repo.getRoomById(soloId)).toBeNull();
  });
});
