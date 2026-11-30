# AMS Chat

**AMS Chat** is a zero-knowledge, end-to-end encrypted (E2EE) messaging and file-transfer web application and installable Progressive Web App (PWA) built with **Bun**, **TypeScript**, **SQLite** (`bun:sqlite`), and a framework-free **Vanilla JavaScript** frontend.

The server never sees plaintext messages, filenames, file contents, room keys, or user private keys. All encryption, decryption, key wrapping, and digital signature verification run directly inside the user's browser—including over non-HTTPS local-network origins via a bundled pure-JS `SubtleCrypto` fallback (`@noble/curves`, `@noble/ciphers`, `@noble/hashes`).

---

## Table of Contents

1. [Core Features](#core-features)
2. [Architecture & Project Layout](#architecture--project-layout)
3. [How End-to-End Encryption Works](#how-end-to-end-encryption-works)
4. [Authentication & Zero-Knowledge Key Vault](#authentication--zero-knowledge-key-vault)
5. [Rooms, Key Rotation & Invites](#rooms-key-rotation--invites)
6. [Direct Messages & Encrypted File Transfer](#direct-messages--encrypted-file-transfer)
7. [Privacy, Blocking, Muting & Account Deletion](#privacy-blocking-muting--account-deletion)
8. [Real-Time Presence, WebSockets & Notifications (PWA + Web Push)](#real-time-presence-websockets--notifications-pwa--web-push)
9. [Security Hardening & Database Schema](#security-hardening--database-schema)
10. [HTTPS / WSS Self-Signed & Local CA Certificates](#https--wss-self-signed--local-ca-certificates)
11. [Running & Testing](#running--testing)
12. [REST API & WebSocket Reference](#rest-api--websocket-reference)

---

## Core Features

- **Anonymous Token Identity**: Sign up with a nickname (2–24 chars) and receive a client-generated 256-bit `anon_v1.<tokenId>.<secret>` token—no email, phone number, or password required.
- **Cross-Device E2EE (Including Non-HTTPS LAN)**: Automatic fallback to a pure-JS `SubtleCrypto` shim (`public/vendor/subtle-fallback.js`) whenever `window.crypto.subtle` is unavailable (e.g., `http://192.168.x.x:3000`).
- **Global Lobby, Public Rooms, Private Rooms & DMs**:
  - Built-in `#global` public lobby.
  - Custom rooms (public or unlisted private), optional Argon2id room password, configurable capacity (`2–500` users).
  - Shareable invite links (`/?joinRoom=<roomFp>`) and Room Fingerprint (`room_fp`) joining for both public and private rooms.
- **Configurable Per-Room Key Rotation**:
  - Automatic epoch key rotation on member join, leave, and kick/ban (forward & backward secrecy) by default.
  - Optional fixed-key mode (`rotateOnJoin: false`) where joining/leaving keeps the current epoch key and existing members share the active epoch key via `share-key` (kicking/banning always rotates the key).
- **End-to-End Encrypted File Transfer**: Client-side `AES-256-GCM` encryption + `SHA-256` integrity hash for files up to `15 MB`, with in-browser image preview and drag-and-drop upload.
- **Personal Privacy & Moderation**:
  - *"Don't list me on online members"*, *"Display me as offline"*, and *"Don't let anyone message me"*.
  - Per-user blocking/unblocking, per-room/DM notification muting, room kick/ban/unban, and leaving rooms (with automatic ownership transfer).
  - Permanent account deletion (`DELETE /api/auth/account`).
- **Installable PWA & Background Notifications**:
  - Web App Manifest + Service Worker (`public/sw.js`) for standalone installation and mobile/desktop notifications.
  - Background **Web Push** using server-generated **VAPID (ES256)** keys and **RFC 8291 (`aes128gcm`)** encryption so notifications arrive even when all tabs are closed.
- **Dual HTTP/WS + Native HTTPS/WSS Server**: Runs simultaneously on HTTP/WS (`3000`) and HTTPS/WSS (`3443`) when TLS certificates exist, or in `TLS_ONLY=true` mode.

---

## Architecture & Project Layout

```text
/home/user
├── package.json                  # Scripts & dependencies (@noble/*, @fortawesome/fontawesome-free)
├── tsconfig.json                 # Strict TypeScript config (checks TS + allowJs frontend)
├── scripts/
│   └── gen-cert.ts               # Local Root CA + CA-signed ECDSA P-256 TLS cert generator
├── certs/
│   ├── ca.pem / ca-key.pem       # Local Root CA (optional trust install on desktop/mobile)
│   └── cert.pem / key.pem        # Server TLS certificate & private key
├── data/
│   ├── aegis.db                  # SQLite WAL database
│   └── uploads/                  # Opaque encrypted file blobs (random hex filenames)
├── src/
│   ├── config.ts                 # Ports, paths, payload/file/session limits
│   ├── server.ts                 # Bun HTTP/HTTPS + WS/WSS server & safe static file handler
│   ├── client-shim/
│   │   └── subtle-fallback.ts    # Pure-JS SubtleCrypto implementation (built to public/vendor/)
│   ├── db/
│   │   ├── database.ts           # SQLite schema, migrations & #global room seed
│   │   └── queries.ts            # Prepared queries & atomic transactions (Repo)
│   ├── security/
│   │   ├── crypto.ts             # Argon2id, SHA-256, timingSafeEqual, CSP & security headers
│   │   ├── rateLimit.ts          # Sliding-window IP/user rate limiter
│   │   ├── validation.ts         # Strict JSON size/schema, JWK, Base64 & UUID validators
│   │   └── webPush.ts            # VAPID ES256 JWT + RFC 8291 aes128gcm Web Push sender
│   ├── ws/
│   │   └── hub.ts                # Single-use WS tickets, presence, typing & rotation leader logic
│   └── routes/
│       ├── helpers.ts            # Auth middleware & error/JSON responses
│       ├── auth.ts               # Signup, signin, settings, blocks, mute, push, delete account
│       ├── rooms.ts              # Rooms, join-by-fp, key rotation/sharing, messages, moderation
│       ├── dms.ts                # DM threads & DM messages (with block/allowDms checks)
│       └── files.ts              # Encrypted binary upload/download (<= 15 MB)
├── public/
│   ├── index.html                # Three-pane AMS Chat shell & modals
│   ├── styles.css                # #123524 Phthalo Green theme + responsive mobile layout
│   ├── manifest.webmanifest      # Standalone PWA manifest (192x192 & 512x512 any/maskable icons)
│   ├── sw.js                     # Service Worker (offline shell cache, push & notificationclick)
│   ├── icons/                    # App icons (icon-192.png, icon-512.png, icon.svg)
│   ├── vendor/
│   │   ├── subtle-fallback.js    # Minified ESM bundle (54 KB) for non-HTTPS origins
│   │   └── fontawesome/          # Self-hosted FontAwesome 7.3.1 CSS & woff2 fonts
│   └── js/
│       ├── crypto.js             # Client E2EE engine, token derivation & key vault
│       ├── api.js                # REST client with Bearer token handling
│       ├── ws.js                 # WebSocket client with auto-reconnect & RTT ping
│       ├── ui.js                 # DOM helpers, deterministic avatars & toasts
│       └── app.js                # Application state, UI rendering, PWA & notifications
└── tests/
    └── security_and_api.test.ts  # Automated bun:test security, crypto & API suite
```

---

## How End-to-End Encryption Works

AMS Chat uses **NIST P-256** (`ECDH` + `ECDSA`), **HKDF-SHA256**, and **AES-256-GCM** across all cryptographic operations:

| Purpose | Algorithm | Details |
| :--- | :--- | :--- |
| Key Agreement | `ECDH` (Curve `P-256`) | Pairwise shared secret between sender and recipient |
| Key Derivation | `HKDF-SHA256` | Context-bound per-message and per-epoch keys with 32-byte random salt |
| Message & File Cipher | `AES-256-GCM` | 12-byte random IV + Authenticated Additional Data (`AAD`) |
| Message & Key Signatures | `ECDSA` (`P-256` / `SHA-256`) | Every message and room key envelope is signed by the sender |
| Key Fingerprints | `SHA-256` | `SHA-256(ecdhPubJwk \|\| ecdsaPubJwk)` formatted in hex |

### Cross-Device Non-HTTPS Support (`subtle-fallback.ts`)

Browsers restrict `window.crypto.subtle` to **Secure Contexts** (`https://` or `http://localhost`). When accessing a server over a local LAN IP (`http://192.168.1.x:3000`), `window.crypto.subtle` is `undefined`.

In `public/js/crypto.js`:
1. The client checks `window.isSecureContext && window.crypto?.subtle`.
2. If unavailable, it seamlessly uses `subtleFallback` (bundled from `src/client-shim/subtle-fallback.ts` using `@noble/curves`, `@noble/ciphers`, and `@noble/hashes`).
3. Both implementations produce **identical wire formats** (`raw` ECDH bits, `SPKI`/`JWK`, IEEE P1363 ECDSA signatures with `{ lowS: false }` compatibility, `HKDF-SHA256`, and `AES-256-GCM`), allowing HTTPS/localhost clients and HTTP LAN clients to chat seamlessly in the same room or DM.

---

## Authentication & Zero-Knowledge Key Vault

```text
anon_v1.<tokenId (16B base64url)>.<secret (32B base64url)>
                          │
        ┌─────────────────┴─────────────────┐
        ▼                                   ▼
HKDF(secret, salt=tokenId,           HKDF(secret, salt=tokenId,
 info="cipherchat:auth:v1")           info="cipherchat:vault:v1")
        │                                   │
        ▼                                   ▼
   authProof                           vaultKey (AES-256-GCM)
 (sent to server;                    (never leaves client; encrypts
  hashed with Argon2id)               ECDH + ECDSA private JWKs)
```

1. **Signup**:
   - The browser generates a 256-bit `secret`, a `tokenId`, an `ECDH P-256` keypair, and an `ECDSA P-256` signing keypair.
   - Using `HKDF-SHA256`, the browser derives two independent keys from `secret`:
     - `authProof`: sent to `POST /api/auth/signup` and hashed server-side with **Argon2id** (`19 MiB` memory cost, `t=2`).
     - `vaultKey`: encrypts the user's private keys locally with `AES-256-GCM` into `encryptedVault`, which is stored as opaque ciphertext on the server.
   - The full token (`anon_v1.<tokenId>.<secret>`) is shown once to the user for backup.
2. **Sign-In**:
   - The user pastes their token; the client re-derives `authProof` and sends `{ tokenId, authProof }` to `POST /api/auth/signin`.
   - On success, the server returns a Bearer `sessionToken` (`7-day` TTL, stored server-side only as `SHA-256(sessionToken)`) and the encrypted `encryptedVault`.
   - The client derives `vaultKey` locally and decrypts its private keys in memory.

---

## Rooms, Key Rotation & Invites

### Epoch-Based Key Distribution

Each room has an integer `current_epoch`:
- Every member's copy of an epoch's 256-bit room key is wrapped individually using a pairwise `ECDH P-256` + `HKDF-SHA256` + `AES-256-GCM` envelope (`room_key_envelopes`), signed with the distributor's `ECDSA P-256` key, and verified with `AAD = "${roomId}:${epoch}:${targetUserId}:${senderUserId}"`.
- When sending a message in epoch $E$, the client derives a **per-message** `AES-256-GCM` key using `HKDF-SHA256(roomKey_E, salt=random32B, info="cipherchat:room-msg:v1")`.

### Rotation Modes (`rotateOnJoin`)

1. **Auto-Rotate Enabled (Default, `rotateOnJoin = true`)**:
   - Whenever a member **joins**, **leaves**, or is **kicked**, `WsHub` designates a connected rotation leader (`selectRotationLeader`) and broadcasts `room:rotation_needed`.
   - The leader generates a fresh 256-bit key for `epoch + 1`, wraps it only for current members, and submits `POST /api/rooms/:id/rotate-key` atomically (`rotateRoomKeyAtomic`).
   - New joiners **cannot** decrypt messages from earlier epochs, and removed/kicked users **cannot** decrypt future epochs.
2. **Auto-Rotate Disabled (`rotateOnJoin = false`)**:
   - Configurable during room creation or via **Room Settings**.
   - Joining or leaving preserves the current epoch key: `WsHub` sends `room:share_key_needed` to an online leader, who wraps the existing epoch key for the new member via `POST /api/rooms/:id/share-key` (`wrapExistingRoomKeyForUser`).
   - **Security invariant**: Kicking/banning a user **always** triggers key rotation (`rotate-key`) so banned users lose access to future messages.

### Private Rooms, Room Fingerprint & Shareable Invite Links

- Every room has a 16-hex-character **Room Fingerprint (`roomFp`)** visible in the **Channel & Presence** drawer and **Room Settings**.
- Private rooms (`isPublic = false`) are omitted from `GET /api/rooms` for non-members.
- Users can join any public or private room by:
  - Opening a shareable invite link (`/?joinRoom=<roomFp>`), which automatically triggers join on login (and prompts for a password if the room is password-protected).
  - Clicking **Join** in the sidebar (`#join-fp-btn`) and pasting either the raw `roomFp` or full invite URL (`POST /api/rooms/join-by-fp`).

---

## Direct Messages & Encrypted File Transfer

### Direct Messages
- DMs (`dm_threads`) derive a shared secret via pairwise `ECDH P-256` between the two participants' public keys.
- Each message generates a fresh 32-byte `salt` and derives a unique `AES-256-GCM` key via `HKDF-SHA256(ecdhBits, salt, info="cipherchat:dm:v1:${dmId}")`, bound with `AAD = "${dmId}:0:${senderId}"` and signed with `ECDSA P-256`.

### Encrypted File Transfer
1. Before upload, the client computes `SHA-256(fileBytes)`, generates a fresh random 256-bit `fileKey` and 12-byte `iv`, and encrypts the file with `AES-256-GCM`.
2. The raw ciphertext is uploaded via `POST /api/files` (`application/octet-stream`, up to `15 MB`) and saved in `data/uploads/` under a random hex filename (zero plaintext metadata on disk).
3. The client sends `{ fileId, name, mimeType, size, sha256, keyB64, ivB64 }` inside an encrypted room or DM message.
4. Recipients download the ciphertext from `GET /api/files/:fileId`, decrypt locally, verify the `SHA-256` digest, and either preview images inline or download the file.

---

## Privacy, Blocking, Muting & Account Deletion

### Personal Privacy Settings (`GET/PATCH /api/me/settings`)
- **Don't list me on online members (`hideFromOnline`)**: Hides you from the *Online Users* quick bar, *Online Now* room drawer list, and online counts for other users while you remain connected.
- **Display me as offline (`appearOffline`)**: `WsHub` reports your connection as offline across `ws:ready`, `presence:update`, `/api/users`, rooms, and DMs.
- **Don't let anyone message me (`allowDms = false`)**: Rejects new DM thread creation (`POST /api/dms`) and incoming DM messages (`POST /api/dms/:dmId/messages`) with `403 Forbidden`, and disables DM actions for other users.

### User Blocking (`POST /api/me/blocks`, `POST /api/me/unblock`)
- Bidirectional enforcement: blocks DM creation, DM messages, and DM typing indicators (`403` on REST), hides blocked DM threads from `GET /api/dms`, and filters blocked senders' messages client-side in rooms.

### Muting (`POST /api/me/mute`)
- Persists per-user muted rooms and DM threads (`user_muted_scopes`), marks muted conversations in the sidebar, and suppresses both foreground alerts/audio pings and background Web Push notifications for muted scopes.

### Account Deletion (`DELETE /api/auth/account`)
- Requires confirming your exact nickname (`confirmNickname`).
- Inside a SQLite transaction:
  - Transfers ownership of any shared custom rooms to the earliest remaining member, or deletes empty custom rooms.
  - Deletes DM messages/threads, uploaded encrypted file records & disk blobs in `data/uploads/`, sessions, push subscriptions, blocks, muted scopes, and the `users` row.
  - Disconnects all active WebSocket connections (`hub.disconnectUser`) and triggers `room:rotation_needed` in rotating rooms where other members remain.

---

## Real-Time Presence, WebSockets & Notifications (PWA + Web Push)

### WebSocket Authentication
1. Authenticated clients request a 30-second single-use ticket via `POST /api/auth/ws-ticket`.
2. The client upgrades `/ws?ticket=<ticket>`. Reusing or passing an expired ticket returns `401`.
3. `WsHub` tracks multi-tab connections, heartbeat latency (`ping`/`pong`), typing indicators, presence updates, and room key rotation coordination.

### Progressive Web App & Background Notifications
- **Manifest**: `public/manifest.webmanifest` defines `"id": "/"`, `"display": "standalone"`, `#123524` theme color, and separate `any` and `maskable` PNG icons (`192x192` and `512x512`).
- **Service Worker (`public/sw.js`)**:
  - Caches the static app shell (`network-first` strategy with offline cache fallback, never caching `/api/`, `/ws`, or `/ca.pem`).
  - Handles **foreground/background mobile notifications** via `ServiceWorkerRegistration.showNotification(...)`.
  - Handles **`push` events** when all browser tabs are closed (skipping duplicate popups when a client tab is already visible and focused) and **`notificationclick`** to focus/open the target room or DM.
- **Zero-Knowledge Background Web Push (`src/security/webPush.ts`)**:
  - Automatically generates and persists an **ECDSA P-256 VAPID** keypair in SQLite `app_settings`.
  - Encrypts push payloads per **RFC 8291 (`aes128gcm`)** and signs requests with **RFC 8292 (VAPID ES256 JWT)**.
  - Dispatches notifications only for offline/disconnected, unmuted, unblocked recipients—sending only non-sensitive metadata (e.g., sender nickname and channel name, never message plaintext).
  - Automatically prunes expired (`404`/`410`) subscriptions and validates subscription endpoints against private/loopback IP ranges to prevent SSRF.

---

## Security Hardening & Database Schema

### API & Transport Hardening
- **Content Security Policy**: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self' ws: wss:; font-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self';`
- **Iframe-friendly Preview**: Avoids `X-Frame-Options: DENY` / `frame-ancestors 'none'` while keeping `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, and `Permissions-Policy`.
- **Rate Limiting**: Sliding-window per-IP and per-token/user rate limiting on signup, sign-in (with temporary lockout), room creation, room password attempts, key rotation, messaging, and file uploads.
- **Input & Path Validation**:
  - Rejects private key material (`d` field) inside uploaded public JWKs.
  - Enforces strict JSON body size (`512 KB`), Base64 lengths, UUIDs, nicknames, and URL/path traversal protection (`..`, `%2e%2e`, `\`, `\0`).
  - Uses parameterized SQLite queries throughout.

### SQLite Tables (`src/db/database.ts`)
- `users`: Anonymous accounts, Argon2id `auth_hash`, public JWKs, `encrypted_vault`, and privacy flags (`hide_from_online`, `appear_offline`, `allow_dms`).
- `sessions`: Hashed Bearer tokens with expiry timestamps.
- `rooms`, `room_members`, `room_bans`, `room_key_envelopes`, `room_audit_logs`: Room config (`rotate_on_join`, `room_fp`), membership, bans, per-user epoch key envelopes, and security audit trail.
- `dm_threads`, `messages`, `encrypted_files`: Direct message pairs, encrypted message ciphertexts, and file metadata.
- `user_blocks`, `user_muted_scopes`: Blocking relationships and muted channels.
- `app_settings`, `push_subscriptions`: Persistent VAPID keys and user Web Push endpoints/keys.

---

## HTTPS / WSS Self-Signed & Local CA Certificates

### Option 1: Automated Local Root CA + Server Certificate (`bun run gen-cert`)

Run this **on the host machine** running AMS Chat, passing your LAN IP(s) and/or local hostname(s) so the Subject Alternative Names (SANs) and system clock match your network devices:

```bash
bun run gen-cert 192.168.1.50 amschat.local
```

This creates:
- `certs/ca.pem` & `certs/ca-key.pem`: Local Root CA (`CA:TRUE`).
- `certs/cert.pem` & `certs/key.pem`: ECDSA `prime256v1` server certificate signed by `ca.pem` (`CA:FALSE`, valid 365 days, SANs for `localhost`, `127.0.0.1`, detected local IPv4s, plus CLI arguments).

When `certs/cert.pem` and `certs/key.pem` exist, `bun run start` automatically runs **both**:
- `http://0.0.0.0:3000` (HTTP + WS)
- `https://0.0.0.0:3443` (HTTPS + WSS)

To run **HTTPS/WSS only** (with `Strict-Transport-Security` enabled):

```bash
bun run start:https
# or customize port:
TLS_ONLY=true PORT=3443 bun run start
```

> **Note on `localhost` HSTS**: Dual-mode (`bun run start`) sends `Strict-Transport-Security: max-age=0` on `:3443` so browsers do not cache HSTS across ports and accidentally force `http://localhost:3000` onto `https://localhost:3000`. If Chrome previously cached HSTS for `localhost`, clear it at `chrome://net-internals/#hsts` → **Delete domain security policies**.

### Option 2: Manual OpenSSL Generation

```bash
mkdir -p certs

cat > certs/openssl.cnf << 'EOF'
[req]
prompt = no
default_md = sha256
x509_extensions = v3_req
distinguished_name = dn

[dn]
C = US
O = AMS Chat
CN = localhost

[v3_req]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
IP.2 = 192.168.1.50
EOF

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -days 365 -keyout certs/key.pem -out certs/cert.pem -config certs/openssl.cnf
```

### Trusting the Local CA for PWA & Service Workers

- **Linux (Chrome / Chromium)**: Chrome on Linux uses its own NSS database (`~/.pki/nssdb`) rather than `/etc/ssl/certs`. Import `certs/ca.pem` via **Chrome → Settings → Privacy and security → Security → Manage certificates → Authorities → Import**, or run:
  ```bash
  certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "AMS Chat Local Root CA" -i certs/ca.pem
  ```
- **Android**:
  - You can download `http://<your-lan-ip>:3000/ca.pem` and install it under **Settings → Security → Encryption & credentials → Install a certificate → CA certificate**.
  - Because Android Chrome's native WebAPK installer often rejects private LAN IPs (`192.168.x.x`) or user-installed CAs with *"Cannot install app"*, choose one of:
    1. **LAN Flag**: Open `chrome://flags/#unsafely-treat-insecure-origin-as-secure` on Android Chrome, add `http://<your-lan-ip>:3000`, set to **Enabled**, relaunch, and install from `http://<your-lan-ip>:3000`.
    2. **USB Debugging**: Run `adb reverse tcp:3000 tcp:3000` and open `http://localhost:3000` on Android.
    3. **Publicly Trusted HTTPS**: Expose port `3000` behind **Tailscale HTTPS**, **Cloudflare Tunnel (`cloudflared`)**, or a reverse proxy with **Let's Encrypt**—enabling seamless WebAPK installation and closed-tab Web Push without custom CAs.

---

## Running & Testing

### Install Dependencies & Start

```bash
bun install
bun run gen-cert          # Optional: generates certs/ca.pem + certs/cert.pem
bun run start             # Starts HTTP/WS (:3000) and HTTPS/WSS (:3443 if certs exist)
```

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `3000` | Primary HTTP (or HTTPS if `TLS_ONLY=true`) port |
| `HTTPS_PORT` | `3443` | Secondary HTTPS/WSS port in dual mode |
| `HOST` | `0.0.0.0` | Bind address |
| `TLS_ONLY` | `false` | Set `true` to disable plain HTTP/WS and enable HSTS |
| `TLS_CERT_PATH` | `certs/cert.pem` | Path to TLS certificate PEM |
| `TLS_KEY_PATH` | `certs/key.pem` | Path to TLS private key PEM |
| `DB_PATH` | `data/aegis.db` | SQLite database file path |
| `UPLOADS_DIR` | `data/uploads` | Encrypted file storage directory |

### Typechecking & Automated Test Suite

```bash
bunx tsc --noEmit
bun test
```

The test suite (`tests/security_and_api.test.ts`, **12 tests / 148 assertions**) verifies:
- Security headers, CSP directives, path traversal blocking, and input/JWK validation
- Anonymous token signup, zero-knowledge vault sign-in, and session revocation
- Multi-epoch room E2EE, password protection, capacity limits, settings, and kick/ban exclusion
- Pairwise E2EE DMs and encrypted file upload/download with `SHA-256` verification
- Single-use WebSocket tickets and real-time presence
- Bit-for-bit interoperability between `subtleFallback` and native `crypto.subtle`
- Self-signed HTTPS + WSS + HSTS (`TLS_ONLY=true`)
- PWA manifest, Service Worker `push` listener, and icon metadata
- Privacy settings (`hideFromOnline`, `appearOffline`, `allowDms`), blocking, and scope muting
- Private rooms, `join-by-fp` (raw FP & `?joinRoom=` URLs), `rotateOnJoin: false` key sharing, and leaving rooms
- VAPID key generation, push endpoint SSRF protection, and RFC 8291 `aes128gcm` encryption/decryption
- Account deletion, ownership transfer, empty room removal, and session revocation

---

## REST API & WebSocket Reference

### Auth, Profile & Privacy
- `POST /api/auth/signup` — Register anonymous identity & encrypted vault
- `POST /api/auth/signin` — Verify `authProof`, issue session token & return encrypted vault
- `POST /api/auth/signout` — Revoke current Bearer session
- `GET /api/auth/me` — Fetch self profile, connection status, blocks & muted scopes
- `POST /api/auth/ws-ticket` — Issue 30-second single-use WebSocket ticket
- `DELETE /api/auth/account` (`POST /api/auth/delete-account`) — Permanently delete account (`{ confirmNickname }`)
- `GET /api/users` — User directory with `online`, `hideFromOnline`, `allowDms`, and `isBlocked` flags
- `GET / PATCH /api/me/settings` — Read or update `hideFromOnline`, `appearOffline`, and `allowDms`
- `POST /api/me/blocks` & `POST /api/me/unblock` — Block or unblock a user
- `POST /api/me/mute` — Mute or unmute a `room` or `dm` scope

### Rooms, Keys & Moderation
- `GET /api/rooms` — List public rooms and joined private rooms
- `POST /api/rooms` — Create room (`name`, `description`, `isPublic`, `password`, `maxUsers`, `rotateOnJoin`)
- `POST /api/rooms/join-by-fp` — Join public or private room via Room Fingerprint or `?joinRoom=` URL
- `GET /api/rooms/:id` — Room details, member list, audit logs, and bans (owner only)
- `POST /api/rooms/:id/join` & `POST /api/rooms/:id/leave` — Join or leave a room
- `PATCH /api/rooms/:id/settings` — Update name, description, password, capacity, visibility, or `rotateOnJoin` (owner only)
- `POST /api/rooms/:id/kick` & `POST /api/rooms/:id/unban` — Kick/ban or unban a member (owner only)
- `GET /api/rooms/:id/keys` — Fetch user's wrapped epoch key envelopes
- `POST /api/rooms/:id/rotate-key` — Atomically advance epoch and distribute wrapped keys to all current members
- `POST /api/rooms/:id/share-key` — Share current epoch key with a new joiner when `rotateOnJoin` is disabled
- `GET / POST /api/rooms/:id/messages` — List or post encrypted room messages

### Direct Messages, Files & Push
- `GET / POST /api/dms` — List DM threads or start a DM thread (`{ peerUserId }`)
- `GET / POST /api/dms/:dmId/messages` — List or send encrypted DM messages
- `POST /api/files` — Upload encrypted binary blob (`X-Scope-Type`, `X-Scope-Id`)
- `GET /api/files/:fileId` — Download encrypted binary blob (authorized members/participants only)
- `GET /api/push/vapid-key` — Fetch server's VAPID public key
- `POST /api/push/subscribe` & `POST /api/push/unsubscribe` — Register or remove browser Web Push subscription
- `GET /api/health` — Server status, cipher suite, TLS/transport state, and limits
- `GET /ca.pem` — Download public Local Root CA certificate (when generated)
- `WS /ws?ticket=<ticket>` — Real-time messaging, presence, typing, and key-rotation/share signaling
