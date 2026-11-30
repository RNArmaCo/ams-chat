import { ApiClient, ApiError } from "./api.js";
import {
  E2EEEngine,
  generateAnonymousIdentity,
  parseAnonymousToken,
  deriveTokenKeys,
  unlockVaultWithToken,
} from "./crypto.js";
import {
  clearEl,
  createAvatar,
  el,
  formatBytes,
  formatRelative,
  formatTime,
  icon,
  showToast,
} from "./ui.js";
import { WsClient } from "./ws.js";

const SESSION_KEY = "ams_chat_session_v1";
const NOTIF_PREF_KEY = "ams_chat_notif_v1";
const BASE_TITLE = "AMS Chat · Encrypted Messaging";

class ChatApp {
  constructor() {
    this.api = new ApiClient();
    this.ws = new WsClient(this.api);
    this.e2ee = null;

    this.user = null;
    this.anonymousToken = null;
    this.rooms = [];
    this.dmThreads = [];
    this.directoryUsers = [];
    this.onlineUserIds = new Set();
    this.blockedUserIds = new Set();
    this.mutedScopes = new Set(); // "room:<id>" | "dm:<id>"

    this.activeScope = null; // { type: 'room', id } | { type: 'dm', id }
    this.activeRoomDetails = null; // { room, members, auditLogs, bans }
    this.messages = [];
    this.replyTo = null;
    this.typingUsers = new Map(); // scopeKey -> Map<userId, { nickname, timer }>
    this.pendingFallbackTimers = new Map();
    this.decryptedBlobUrls = new Map(); // fileId -> blobUrl
    this.infoDrawerOpen = window.innerWidth >= 1024;
    this.typingTimeout = null;
    this.isCurrentlyTyping = false;
    this.notificationsEnabled = localStorage.getItem(NOTIF_PREF_KEY) === "1";
    this.unreadTitleCount = 0;
    this.audioCtx = null;
    this.swRegistration = null;
    this.pendingJoinRoomFp = new URLSearchParams(window.location.search).get("joinRoom");

    this.registerServiceWorker();
    this.bindDom();
    this.bindWsEvents();
    this.updateNotifButton();
    this.tryRestoreSession();
  }

  async registerServiceWorker() {
    if (!("serviceWorker" in navigator)) return;
    try {
      this.swRegistration = await navigator.serviceWorker.register("/sw.js", { scope: "/" });
      navigator.serviceWorker.addEventListener("message", (event) => {
        const msg = event.data;
        if (msg?.type === "open-scope" && this.user) {
          if (msg.scopeType === "room" && msg.scopeId) {
            this.openRoom(msg.scopeId);
          } else if (msg.scopeType === "dm" && msg.scopeId) {
            const thread = this.dmThreads.find((t) => t.id === msg.scopeId);
            if (thread) this.openDm(thread);
          }
        }
      });
    } catch (err) {
      console.warn("Service worker registration failed:", err);
    }
  }

  scopeKey(scopeType, scopeId) {
    return `${scopeType}:${scopeId}`;
  }

  isScopeMuted(scopeType, scopeId) {
    return this.mutedScopes.has(this.scopeKey(scopeType, scopeId));
  }

  bindDom() {
    // Auth tabs
    document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tab = btn.getAttribute("data-auth-tab");
        document.querySelectorAll("[data-auth-tab]").forEach((b) => b.classList.toggle("active", b === btn));
        document.getElementById("signup-form").classList.toggle("hidden", tab !== "signup");
        document.getElementById("signin-form").classList.toggle("hidden", tab !== "signin");
        document.getElementById("auth-error").classList.add("hidden");
      });
    });

    document.getElementById("signup-form").addEventListener("submit", (e) => {
      e.preventDefault();
      this.handleSignup();
    });

    document.getElementById("signin-form").addEventListener("submit", (e) => {
      e.preventDefault();
      this.handleSignin();
    });

    // Token reveal confirmation
    document.getElementById("copy-token-btn").addEventListener("click", () => {
      const tok = document.getElementById("generated-token-display").textContent;
      navigator.clipboard?.writeText(tok);
      showToast("Anonymous token copied to clipboard", "success");
    });

    document.getElementById("download-token-btn").addEventListener("click", () => {
      const tok = document.getElementById("generated-token-display").textContent;
      const nick = this.user?.nickname || "identity";
      const content = [
        "AMS CHAT E2EE ANONYMOUS ACCESS TOKEN",
        "=====================================",
        `Nickname: ${nick}`,
        `User ID: ${this.user?.id || ""}`,
        `Key Fingerprint: ${this.user?.keyFingerprint || ""}`,
        `Created: ${new Date().toISOString()}`,
        "",
        `Token: ${tok}`,
        "",
        "WARNING: Keep this token secret. It authenticates your account AND",
        "decrypts your end-to-end encryption private keys.",
      ].join("\n");
      const blob = new Blob([content], { type: "text/plain" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `ams-chat-token-${nick}.txt`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });

    document.getElementById("token-saved-check").addEventListener("change", (e) => {
      document.getElementById("enter-chat-btn").disabled = !e.target.checked;
    });

    document.getElementById("enter-chat-btn").addEventListener("click", async () => {
      document.getElementById("token-reveal-modal").classList.add("hidden");
      await this.enterApp();
    });

    // App controls
    document.getElementById("signout-btn").addEventListener("click", () => this.signOut());
    document.getElementById("notif-btn").addEventListener("click", () => this.toggleNotifications());
    document.getElementById("privacy-settings-btn").addEventListener("click", () => {
      this.closeMobilePanels();
      this.openPrivacySettingsModal();
    });
    document.getElementById("my-security-btn").addEventListener("click", () => this.openMyIdentityModal());
    document.getElementById("join-fp-btn").addEventListener("click", () => {
      this.closeMobilePanels();
      this.openJoinByFpModal();
    });
    document.getElementById("create-room-btn").addEventListener("click", () => {
      this.closeMobilePanels();
      this.openCreateRoomModal();
    });
    document.getElementById("browse-rooms-btn").addEventListener("click", () => {
      this.closeMobilePanels();
      this.openBrowseRoomsModal();
    });
    document.getElementById("new-dm-btn").addEventListener("click", () => {
      this.closeMobilePanels();
      this.openNewDmModal();
    });
    document.getElementById("mute-scope-btn").addEventListener("click", () => this.toggleMuteActiveScope());
    document.getElementById("toggle-info-btn").addEventListener("click", () => this.toggleInfoDrawer());
    document.getElementById("mobile-menu-btn").addEventListener("click", () => this.toggleMobileSidebar());
    document.getElementById("sidebar-close-btn").addEventListener("click", () => this.closeMobilePanels());
    document.getElementById("drawer-close-btn").addEventListener("click", () => this.closeMobilePanels());
    document.getElementById("mobile-overlay").addEventListener("click", () => this.closeMobilePanels());

    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        this.closeModal();
        this.closeMobilePanels();
      }
    });

    window.addEventListener("focus", () => this.resetUnreadTitle());
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) this.resetUnreadTitle();
    });

    // Keep mobile virtual keyboard from displacing composer/inputs
    if (window.visualViewport) {
      const syncViewport = () => {
        const shell = document.getElementById("app-shell");
        if (shell && window.innerWidth <= 960) {
          shell.style.height = `${window.visualViewport.height}px`;
          const feed = document.getElementById("message-feed");
          if (feed) feed.scrollTop = feed.scrollHeight;
        } else if (shell) {
          shell.style.height = "";
        }
      };
      window.visualViewport.addEventListener("resize", syncViewport);
      window.addEventListener("resize", syncViewport);
    }

    document.getElementById("room-settings-btn").addEventListener("click", () => this.openRoomSettingsModal());
    document.getElementById("rotate-key-btn").addEventListener("click", () => this.manualRotateKey());
    document.getElementById("leave-room-btn").addEventListener("click", () => this.leaveActiveRoom());

    // Composer
    const input = document.getElementById("message-input");
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        this.sendTextMessage();
      }
    });
    input.addEventListener("input", () => {
      input.style.height = "auto";
      input.style.height = Math.min(140, input.scrollHeight) + "px";
      this.handleTypingInput();
    });

    document.getElementById("send-btn").addEventListener("click", () => this.sendTextMessage());
    document.getElementById("cancel-reply-btn").addEventListener("click", () => this.setReplyTo(null));

    const fileInput = document.getElementById("file-input");
    document.getElementById("attach-btn").addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) {
        this.sendEncryptedFile(fileInput.files[0]);
        fileInput.value = "";
      }
    });

    // Drag & drop file upload
    const chatMain = document.getElementById("chat-main");
    chatMain.addEventListener("dragover", (e) => {
      e.preventDefault();
      if (this.activeScope) chatMain.classList.add("drag-over");
    });
    chatMain.addEventListener("dragleave", () => chatMain.classList.remove("drag-over"));
    chatMain.addEventListener("drop", (e) => {
      e.preventDefault();
      chatMain.classList.remove("drag-over");
      const file = e.dataTransfer?.files?.[0];
      if (file && this.activeScope) {
        this.sendEncryptedFile(file);
      }
    });

    // Modal close backdrop & button
    document.getElementById("modal-close-btn").addEventListener("click", () => this.closeModal());
    document.getElementById("modal-backdrop").addEventListener("click", (e) => {
      if (e.target.id === "modal-backdrop") this.closeModal();
    });
  }

  bindWsEvents() {
    this.ws.on("status", ({ connected }) => {
      const elStatus = document.getElementById("ws-status-pill");
      if (!elStatus) return;
      const protoLabel = location.protocol === "https:" ? "WSS" : "WS";
      elStatus.className = `status-pill ${connected ? "online" : "offline"}`;
      elStatus.textContent = connected ? `${protoLabel} · E2EE` : "Reconnecting…";
    });

    this.ws.on("latency", ({ latencyMs }) => {
      const elLat = document.getElementById("ws-latency");
      if (elLat) elLat.textContent = `${latencyMs} ms`;
    });

    this.ws.on("ws:ready", ({ onlineUserIds }) => {
      this.onlineUserIds = new Set(onlineUserIds || []);
      this.refreshPresenceUI();
    });

    this.ws.on("presence:update", ({ onlineUserIds }) => {
      this.onlineUserIds = new Set(onlineUserIds || []);
      this.refreshPresenceUI();
    });

    this.ws.on("room:rotation_needed", async (ev) => {
      if (!this.user || !this.e2ee) return;
      // Only designated leader rotates immediately
      if (ev.leaderUserId === this.user.id) {
        try {
          await this.performKeyRotation(ev.roomId, ev.currentEpoch, ev.members, `${ev.trigger}: ${ev.actorNickname}`);
        } catch (err) {
          console.warn("Leader key rotation skipped:", err.message);
        }
      }
      if (this.activeScope?.type === "room" && this.activeScope.id === ev.roomId) {
        await this.reloadActiveRoomDetails();
      }
      await this.loadRooms();
    });

    this.ws.on("room:share_key_needed", async (ev) => {
      if (!this.user || !this.e2ee || !ev.targetUser) return;
      if (ev.leaderUserId === this.user.id) {
        try {
          if (!this.e2ee.hasRoomEpochKey(ev.roomId, ev.epoch)) {
            await this.syncRoomKeys(ev.roomId);
          }
          const env = await this.e2ee.wrapExistingRoomKeyForUser(ev.roomId, ev.epoch, ev.targetUser);
          await this.api.post(`/api/rooms/${encodeURIComponent(ev.roomId)}/share-key`, {
            epoch: ev.epoch,
            targetUserId: ev.targetUser.userId,
            wrappedKeyB64: env.wrappedKeyB64,
            ivB64: env.ivB64,
            signatureB64: env.signatureB64,
          });
        } catch (err) {
          console.warn("Fixed-key share skipped:", err.message);
        }
      }
      if (this.activeScope?.type === "room" && this.activeScope.id === ev.roomId) {
        await this.reloadActiveRoomDetails();
        this.renderHeader();
        this.renderInfoDrawer();
      }
      await this.loadRooms();
    });

    this.ws.on("room:key_rotated", async (ev) => {
      if (!this.e2ee) return;
      // Clear any fallback timer
      const t = this.pendingFallbackTimers.get(ev.roomId);
      if (t) {
        clearTimeout(t);
        this.pendingFallbackTimers.delete(ev.roomId);
      }
      try {
        await this.e2ee.unwrapRoomKeyEnvelope(ev.roomId, ev.envelope);
      } catch (err) {
        console.error("Failed to unwrap rotated key:", err);
      }

      const r = this.rooms.find((x) => x.id === ev.roomId);
      if (r) r.currentEpoch = ev.epoch;

      if (this.activeScope?.type === "room" && this.activeScope.id === ev.roomId) {
        await this.reloadActiveRoomDetails();
        this.appendSystemBanner(`Encryption key synced to Epoch #${ev.epoch} (${ev.reason})`);
        this.renderHeader();
        this.renderInfoDrawer();
      } else {
        showToast(`Key synced to Epoch #${ev.epoch} in ${r?.name || "room"}`, "info", 2600);
      }
      this.renderSidebar();
    });

    this.ws.on("room:message", async ({ message }) => {
      if (this.blockedUserIds.has(message.senderId)) return;
      const isActive = this.activeScope?.type === "room" && this.activeScope.id === message.scopeId;
      const isMuted = this.isScopeMuted("room", message.scopeId);
      if (isActive) {
        await this.appendIncomingMessage(message);
      } else {
        const r = this.rooms.find((x) => x.id === message.scopeId);
        if (r) {
          r.unread = (r.unread || 0) + 1;
          this.renderSidebar();
        }
      }
      if (!isMuted && message.senderId !== this.user?.id && (document.hidden || !isActive)) {
        const roomObj = this.rooms.find((x) => x.id === message.scopeId);
        await this.notifyIncomingMessage(message, roomObj ? `#${roomObj.name}` : "Room");
      }
    });

    this.ws.on("dm:message", async ({ message }) => {
      if (this.blockedUserIds.has(message.senderId)) return;
      await this.loadDmThreads();
      const isActive = this.activeScope?.type === "dm" && this.activeScope.id === message.scopeId;
      const isMuted = this.isScopeMuted("dm", message.scopeId);
      if (isActive) {
        await this.appendIncomingMessage(message);
      } else if (message.senderId !== this.user?.id) {
        const t = this.dmThreads.find((x) => x.id === message.scopeId);
        if (t) t.unread = (t.unread || 0) + 1;
        this.renderSidebar();
        if (!isMuted) showToast(`New encrypted DM from ${message.senderNickname}`, "info");
      }
      if (!isMuted && message.senderId !== this.user?.id && (document.hidden || !isActive)) {
        await this.notifyIncomingMessage(message, "Direct Message");
      }
    });

    this.ws.on("room:updated", async ({ room }) => {
      await this.loadRooms();
      if (this.activeScope?.type === "room" && this.activeScope.id === room.id) {
        await this.reloadActiveRoomDetails();
        this.renderHeader();
        this.renderInfoDrawer();
      }
    });

    this.ws.on("room:kicked", async ({ roomId, roomName, byNickname, banned }) => {
      showToast(
        `You were ${banned ? "kicked and banned" : "kicked"} from "${roomName}" by ${byNickname}`,
        "error",
        6000
      );
      await this.loadRooms();
      if (this.activeScope?.type === "room" && this.activeScope.id === roomId) {
        await this.openRoom("global");
      }
    });

    this.ws.on("typing", (ev) => {
      const scopeKey = `${ev.scopeType}:${ev.scopeId}`;
      let map = this.typingUsers.get(scopeKey);
      if (!map) {
        map = new Map();
        this.typingUsers.set(scopeKey, map);
      }
      const existing = map.get(ev.userId);
      if (existing) clearTimeout(existing.timer);
      if (ev.isTyping) {
        const timer = setTimeout(() => {
          map.delete(ev.userId);
          this.renderTypingIndicator();
        }, 3500);
        map.set(ev.userId, { nickname: ev.nickname, timer });
      } else {
        map.delete(ev.userId);
      }
      this.renderTypingIndicator();
    });
  }

  showAuthError(msg) {
    const box = document.getElementById("auth-error");
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  async tryRestoreSession() {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return;
    try {
      const saved = JSON.parse(raw);
      if (!saved?.sessionToken || !saved?.anonymousToken) return;
      this.api.setToken(saved.sessionToken);
      const { user } = await this.api.get("/api/auth/me");

      // Re-sign in vault using tokenId + saved encryptedVault OR fetch via signin proof?
      // Better: we stored encryptedVault in sessionStorage on signup/signin!
      if (!saved.encryptedVault) throw new Error("Missing vault");
      const keys = await unlockVaultWithToken(saved.anonymousToken, saved.encryptedVault);
      this.user = user;
      this.anonymousToken = saved.anonymousToken;
      this.e2ee = new E2EEEngine(user.id, keys);
      await this.enterApp();
    } catch {
      sessionStorage.removeItem(SESSION_KEY);
      this.api.setToken(null);
    }
  }

  async handleSignup() {
    const nickInput = document.getElementById("signup-nickname");
    const btn = document.getElementById("signup-submit");
    const nickname = nickInput.value.trim();
    document.getElementById("auth-error").classList.add("hidden");

    btn.disabled = true;
    btn.textContent = "Generating E2EE Keys…";
    try {
      const identity = await generateAnonymousIdentity();
      const res = await this.api.post("/api/auth/signup", {
        nickname,
        tokenId: identity.tokenId,
        authProof: identity.authProof,
        ecdhPubJwk: identity.ecdhPubJwk,
        ecdsaPubJwk: identity.ecdsaPubJwk,
        keyFingerprint: identity.keyFingerprint,
        encryptedVault: identity.encryptedVault,
      });

      this.user = res.user;
      this.anonymousToken = identity.fullToken;
      this.api.setToken(res.sessionToken);
      this.e2ee = new E2EEEngine(res.user.id, identity.keys);

      sessionStorage.setItem(
        SESSION_KEY,
        JSON.stringify({
          sessionToken: res.sessionToken,
          anonymousToken: identity.fullToken,
          encryptedVault: identity.encryptedVault,
        })
      );

      // Show generated token modal before entering chat
      document.getElementById("generated-token-display").textContent = identity.fullToken;
      document.getElementById("token-fingerprint-display").textContent = identity.keyFingerprint;
      document.getElementById("token-saved-check").checked = false;
      document.getElementById("enter-chat-btn").disabled = true;
      document.getElementById("token-reveal-modal").classList.remove("hidden");
    } catch (err) {
      this.showAuthError(err.message || "Signup failed");
    } finally {
      btn.disabled = false;
      btn.textContent = "Generate Anonymous Token & Sign Up";
    }
  }

  async handleSignin() {
    const tokInput = document.getElementById("signin-token");
    const btn = document.getElementById("signin-submit");
    const tokenStr = tokInput.value.trim();
    document.getElementById("auth-error").classList.add("hidden");

    btn.disabled = true;
    btn.textContent = "Unlocking Vault…";
    try {
      const { tokenId, secretBytes } = parseAnonymousToken(tokenStr);
      const { authProof } = await deriveTokenKeys(tokenId, secretBytes);
      const res = await this.api.post("/api/auth/signin", { tokenId, authProof });
      const keys = await unlockVaultWithToken(tokenStr, res.encryptedVault);

      this.user = res.user;
      this.anonymousToken = tokenStr;
      this.api.setToken(res.sessionToken);
      this.e2ee = new E2EEEngine(res.user.id, keys);

      sessionStorage.setItem(
        SESSION_KEY,
        JSON.stringify({
          sessionToken: res.sessionToken,
          anonymousToken: tokenStr,
          encryptedVault: res.encryptedVault,
        })
      );

      await this.enterApp();
      showToast(`Signed in as ${res.user.nickname}`, "success");
    } catch (err) {
      this.showAuthError(err.message || "Invalid anonymous token");
    } finally {
      btn.disabled = false;
      btn.textContent = "Decrypt Vault & Sign In";
    }
  }

  async signOut() {
    try {
      await this.api.post("/api/auth/signout");
    } catch {}
    this.ws.disconnect();
    sessionStorage.removeItem(SESSION_KEY);
    this.api.setToken(null);
    this.user = null;
    this.anonymousToken = null;
    this.e2ee = null;
    this.activeScope = null;
    for (const url of this.decryptedBlobUrls.values()) URL.revokeObjectURL(url);
    this.decryptedBlobUrls.clear();
    document.getElementById("app-shell").classList.add("hidden");
    document.getElementById("auth-screen").classList.remove("hidden");
  }

  async enterApp() {
    document.getElementById("auth-screen").classList.add("hidden");
    document.getElementById("app-shell").classList.remove("hidden");
    this.renderMyCard();
    await this.ws.connect();
    await Promise.all([
      this.loadMyPreferences(),
      this.loadRooms(),
      this.loadDmThreads(),
      this.loadDirectory(),
    ]);
    await this.openRoom("global");
    this.updateInfoDrawerVisibility();

    if (this.notificationsEnabled && "Notification" in window && Notification.permission === "granted") {
      void this.syncWebPushSubscription(true);
    }

    if (this.pendingJoinRoomFp) {
      const fp = this.pendingJoinRoomFp;
      this.pendingJoinRoomFp = null;
      const cleanUrl = `${window.location.pathname}${window.location.hash || ""}`;
      window.history.replaceState({}, document.title, cleanUrl);
      await this.tryJoinByFpFromLink(fp);
    }
  }

  async loadMyPreferences() {
    try {
      const res = await this.api.get("/api/me/settings");
      this.user.hideFromOnline = Boolean(res.settings?.hideFromOnline);
      this.user.appearOffline = Boolean(res.settings?.appearOffline);
      this.user.allowDms = res.settings?.allowDms !== false;
      this.blockedUserIds = new Set((res.blockedUsers || []).map((u) => u.id));
      this.mutedScopes = new Set((res.mutedScopes || []).map((s) => this.scopeKey(s.scopeType, s.scopeId)));
      this.renderMyCard();
    } catch {
      // ignore
    }
  }

  renderMyCard() {
    const box = document.getElementById("my-identity-card");
    if (!box || !this.user) return;
    clearEl(box);
    box.append(
      createAvatar(this.user.nickname, this.user.keyFingerprint, !this.user.appearOffline, "md"),
      el(
        "div",
        { class: "my-id-meta" },
        el("div", { class: "my-nick", text: this.user.nickname }),
        el("div", {
          class: "my-fp mono",
          text: this.user.appearOffline ? "Appearing offline" : `FP ${this.user.keyFingerprint.slice(0, 12)}`,
        })
      )
    );
  }

  async loadRooms() {
    const { rooms } = await this.api.get("/api/rooms");
    const prevUnread = new Map(this.rooms.map((r) => [r.id, r.unread || 0]));
    this.rooms = rooms.map((r) => ({ ...r, unread: prevUnread.get(r.id) || 0 }));
    this.renderSidebar();
  }

  async loadDmThreads() {
    const { threads } = await this.api.get("/api/dms");
    const prevUnread = new Map(this.dmThreads.map((t) => [t.id, t.unread || 0]));
    this.dmThreads = threads.map((t) => ({ ...t, unread: prevUnread.get(t.id) || 0 }));
    this.renderSidebar();
  }

  async loadDirectory() {
    const { users } = await this.api.get("/api/users");
    this.directoryUsers = users;
    this.onlineUserIds = new Set(users.filter((u) => u.online).map((u) => u.id));
    this.renderSidebar();
  }

  async refreshPresenceUI() {
    try {
      await Promise.all([this.loadDirectory(), this.loadRooms(), this.loadDmThreads()]);
      if (this.activeScope?.type === "room") {
        await this.reloadActiveRoomDetails();
      }
      this.renderHeader();
      this.renderInfoDrawer();
    } catch {
      // ignore transient errors
    }
  }

  renderSidebar() {
    // Global + Joined rooms
    const roomList = document.getElementById("room-list");
    clearEl(roomList);

    const joinedRooms = this.rooms.filter((r) => r.isMember);
    for (const r of joinedRooms) {
      const isActive = this.activeScope?.type === "room" && this.activeScope.id === r.id;
      const muted = this.isScopeMuted("room", r.id);
      const item = el(
        "button",
        {
          class: `nav-item ${isActive ? "active" : ""}`,
          onClick: () => {
            this.openRoom(r.id);
            this.closeMobilePanels();
          },
        },
        el(
          "span",
          { class: "nav-icon" },
          icon(
            r.isGlobal
              ? "fa-solid fa-globe"
              : !r.isPublic
              ? "fa-solid fa-user-secret"
              : r.hasPassword
              ? "fa-solid fa-lock"
              : "fa-solid fa-hashtag"
          )
        ),
        el(
          "div",
          { class: "nav-label-col" },
          el(
            "span",
            { class: "nav-name" },
            el("span", { text: r.name }),
            muted ? el("i", { class: "fa-solid fa-bell-slash nav-muted-icon", title: "Muted" }) : null
          ),
          el("span", { class: "nav-sub", text: `E#${r.currentEpoch} · ${r.onlineCount} online` })
        ),
        r.unread > 0 ? el("span", { class: "badge-unread", text: String(r.unread) }) : null
      );
      roomList.appendChild(item);
    }

    // DMs
    const dmList = document.getElementById("dm-list");
    clearEl(dmList);
    if (this.dmThreads.length === 0) {
      dmList.appendChild(el("div", { class: "empty-hint", text: "No DMs yet. Click + or an online user." }));
    } else {
      for (const t of this.dmThreads) {
        const isActive = this.activeScope?.type === "dm" && this.activeScope.id === t.id;
        const isOnline = this.onlineUserIds.has(t.peer.id) || t.peer.online;
        const muted = this.isScopeMuted("dm", t.id);
        const item = el(
          "button",
          {
            class: `nav-item ${isActive ? "active" : ""}`,
            onClick: () => {
              this.openDm(t);
              this.closeMobilePanels();
            },
          },
          createAvatar(t.peer.nickname, t.peer.keyFingerprint, isOnline, "sm"),
          el(
            "div",
            { class: "nav-label-col" },
            el(
              "span",
              { class: "nav-name" },
              el("span", { text: t.peer.nickname }),
              muted ? el("i", { class: "fa-solid fa-bell-slash nav-muted-icon", title: "Muted" }) : null
            ),
            el("span", { class: "nav-sub", text: isOnline ? "Online" : `Seen ${formatRelative(t.peer.lastSeenAt)}` })
          ),
          t.unread > 0 ? el("span", { class: "badge-unread", text: String(t.unread) }) : null
        );
        dmList.appendChild(item);
      }
    }

    // Online users quick bar in sidebar (respects hideFromOnline, appearOffline, and blocks)
    const onlineBox = document.getElementById("sidebar-online-users");
    clearEl(onlineBox);
    const othersOnline = this.directoryUsers.filter(
      (u) =>
        u.id !== this.user?.id &&
        !u.hideFromOnline &&
        !this.blockedUserIds.has(u.id) &&
        (this.onlineUserIds.has(u.id) || u.online)
    );
    const visibleOnlineCount = this.directoryUsers.filter(
      (u) => !u.hideFromOnline && (this.onlineUserIds.has(u.id) || u.online)
    ).length;
    document.getElementById("global-online-count").textContent = String(visibleOnlineCount);

    if (othersOnline.length === 0) {
      onlineBox.appendChild(el("div", { class: "empty-hint", text: "Only you online right now" }));
    } else {
      for (const u of othersOnline.slice(0, 12)) {
        onlineBox.appendChild(
          el(
            "button",
            {
              class: "online-chip",
              title: `Start E2EE DM with ${u.nickname}`,
              onClick: () => this.startDmWithUser(u.id),
            },
            createAvatar(u.nickname, u.keyFingerprint, true, "xs"),
            el("span", { text: u.nickname })
          )
        );
      }
    }
  }

  async performKeyRotation(roomId, expectedEpoch, members, reason) {
    const newEpoch = expectedEpoch + 1;
    const envelopes = await this.e2ee.createAndWrapRoomKey(roomId, newEpoch, members);
    await this.api.post(`/api/rooms/${encodeURIComponent(roomId)}/rotate-key`, {
      expectedEpoch,
      newEpoch,
      reason,
      envelopes,
    });
  }

  async syncRoomKeys(roomId, membersHint = null) {
    const { currentEpoch, envelopes } = await this.api.get(`/api/rooms/${encodeURIComponent(roomId)}/keys`);
    for (const env of envelopes) {
      try {
        await this.e2ee.unwrapRoomKeyEnvelope(roomId, env);
      } catch (err) {
        console.warn("Envelope unwrap error:", err);
      }
    }

    // If epoch is 0 (brand new room / empty global) or we don't have currentEpoch key yet
    if (currentEpoch === 0) {
      const members = membersHint || (await this.api.get(`/api/rooms/${encodeURIComponent(roomId)}`)).members;
      try {
        await this.performKeyRotation(roomId, 0, members, "Initial epoch key created");
      } catch (err) {
        if (err instanceof ApiError && err.status === 409) {
          await this.syncRoomKeys(roomId, membersHint);
        }
      }
    } else if (!this.e2ee.hasRoomEpochKey(roomId, currentEpoch)) {
      // Schedule a short fallback rotation if leader hasn't shared/rotated yet
      if (!this.pendingFallbackTimers.has(roomId)) {
        const timer = setTimeout(async () => {
          this.pendingFallbackTimers.delete(roomId);
          if (this.e2ee.hasRoomEpochKey(roomId, currentEpoch)) return;
          try {
            const details = await this.api.get(`/api/rooms/${encodeURIComponent(roomId)}`);
            if (!this.e2ee.hasRoomEpochKey(roomId, details.room.currentEpoch)) {
              await this.performKeyRotation(
                roomId,
                details.room.currentEpoch,
                details.members,
                `${this.user.nickname} synced new epoch`
              );
            }
          } catch {}
        }, 1800);
        this.pendingFallbackTimers.set(roomId, timer);
      }
    }
  }

  async reloadActiveRoomDetails() {
    if (this.activeScope?.type !== "room") return;
    this.activeRoomDetails = await this.api.get(`/api/rooms/${encodeURIComponent(this.activeScope.id)}`);
  }

  async openRoom(roomId) {
    this.activeScope = { type: "room", id: roomId };
    const r = this.rooms.find((x) => x.id === roomId);
    if (r) r.unread = 0;
    this.setReplyTo(null);
    this.renderSidebar();

    try {
      await this.reloadActiveRoomDetails();
      await this.syncRoomKeys(roomId, this.activeRoomDetails.members);
      await this.reloadActiveRoomDetails();

      const { messages } = await this.api.get(`/api/rooms/${encodeURIComponent(roomId)}/messages`);
      this.messages = [];
      for (const m of messages) {
        if (this.blockedUserIds.has(m.senderId)) continue;
        this.messages.push(await this.decryptMessageRecord(m));
      }
      this.renderHeader();
      this.renderMessages();
      this.renderInfoDrawer();
      this.renderTypingIndicator();
    } catch (err) {
      showToast(err.message || "Failed to open room", "error");
    }
  }

  async startDmWithUser(peerUserId) {
    this.closeMobilePanels();
    try {
      const { thread } = await this.api.post("/api/dms", { peerUserId });
      await this.loadDmThreads();
      await this.openDm(thread);
    } catch (err) {
      showToast(err.message || "Failed to start DM", "error");
    }
  }

  async openDm(thread) {
    this.activeScope = { type: "dm", id: thread.id, peer: thread.peer };
    this.activeRoomDetails = null;
    const t = this.dmThreads.find((x) => x.id === thread.id);
    if (t) t.unread = 0;
    this.setReplyTo(null);
    this.renderSidebar();

    try {
      const { messages } = await this.api.get(`/api/dms/${encodeURIComponent(thread.id)}/messages`);
      this.messages = [];
      for (const m of messages) {
        this.messages.push(await this.decryptMessageRecord(m));
      }
      this.renderHeader();
      this.renderMessages();
      this.renderInfoDrawer();
      this.renderTypingIndicator();
    } catch (err) {
      showToast(err.message || "Failed to load DM", "error");
    }
  }

  async decryptMessageRecord(rawMsg) {
    try {
      if (rawMsg.scopeType === "room") {
        const res = await this.e2ee.decryptRoomMessage(rawMsg);
        return { raw: rawMsg, ...res };
      } else {
        const peerPub =
          rawMsg.senderId === this.user.id
            ? this.activeScope.peer.ecdhPubJwk
            : rawMsg.senderEcdhPubJwk;
        const res = await this.e2ee.decryptDmMessage(rawMsg, peerPub);
        return { raw: rawMsg, ...res };
      }
    } catch (err) {
      return {
        raw: rawMsg,
        decrypted: false,
        verified: false,
        lockedReason: `Decryption failed (${err.message})`,
      };
    }
  }

  async appendIncomingMessage(rawMsg) {
    if (this.messages.some((m) => m.raw.id === rawMsg.id)) return;
    if (rawMsg.scopeType === "room" && !this.e2ee.hasRoomEpochKey(rawMsg.scopeId, rawMsg.epoch)) {
      await this.syncRoomKeys(rawMsg.scopeId);
    }
    const dec = await this.decryptMessageRecord(rawMsg);
    this.messages.push(dec);
    const feed = document.getElementById("message-feed");
    feed.appendChild(this.buildMessageNode(dec));
    feed.scrollTop = feed.scrollHeight;
  }

  appendSystemBanner(text) {
    const feed = document.getElementById("message-feed");
    feed.appendChild(
      el(
        "div",
        { class: "system-banner" },
        icon("fa-solid fa-key"),
        el("span", { text })
      )
    );
    feed.scrollTop = feed.scrollHeight;
  }

  renderHeader() {
    const titleEl = document.getElementById("chat-title");
    const subEl = document.getElementById("chat-subtitle");
    const epochBadge = document.getElementById("epoch-badge");
    const muteBtn = document.getElementById("mute-scope-btn");
    const settingsBtn = document.getElementById("room-settings-btn");
    const rotateBtn = document.getElementById("rotate-key-btn");
    const leaveBtn = document.getElementById("leave-room-btn");

    if (!this.activeScope) return;

    const muted = this.isScopeMuted(this.activeScope.type, this.activeScope.id);
    muteBtn.classList.remove("hidden");
    muteBtn.classList.toggle("muted-active", muted);
    clearEl(muteBtn);
    muteBtn.append(
      icon(muted ? "fa-solid fa-bell-slash" : "fa-regular fa-bell"),
      el("span", { text: muted ? "Unmute" : "Mute" })
    );
    muteBtn.title = muted ? "Unmute this channel" : "Mute notifications for this channel";

    if (this.activeScope.type === "room" && this.activeRoomDetails) {
      const r = this.activeRoomDetails.room;
      clearEl(titleEl);
      titleEl.append(
        icon(
          r.isGlobal
            ? "fa-solid fa-globe"
            : !r.isPublic
            ? "fa-solid fa-user-secret"
            : r.hasPassword
            ? "fa-solid fa-lock"
            : "fa-solid fa-hashtag"
        ),
        el("span", { text: ` ${r.name}` })
      );
      subEl.textContent = `${r.onlineCount} online · ${r.memberCount}/${r.maxUsers} members${r.rotateOnJoin ? "" : " · Fixed Key"}`;
      const fp = this.e2ee.getRoomEpochFingerprint(r.id, r.currentEpoch);
      epochBadge.textContent = `Epoch #${r.currentEpoch}${fp ? ` · ${fp.slice(0, 8)}` : ""}`;
      epochBadge.classList.remove("hidden");

      const isOwner = r.ownerId === this.user.id;
      settingsBtn.classList.toggle("hidden", r.isGlobal || !isOwner);
      rotateBtn.classList.toggle("hidden", !r.isGlobal && !isOwner);
      leaveBtn.classList.toggle("hidden", r.isGlobal);
    } else if (this.activeScope.type === "dm") {
      const peer = this.activeScope.peer;
      const isOnline = this.onlineUserIds.has(peer.id) || peer.online;
      clearEl(titleEl);
      titleEl.append(icon("fa-solid fa-at"), el("span", { text: ` ${peer.nickname}` }));
      subEl.textContent = `${isOnline ? "Online" : "Offline"} · Peer FP ${peer.keyFingerprint.slice(0, 12)}`;
      epochBadge.textContent = "E2EE · ECDH-P256 Direct";
      epochBadge.classList.remove("hidden");
      settingsBtn.classList.add("hidden");
      rotateBtn.classList.add("hidden");
      leaveBtn.classList.add("hidden");
    }
  }

  async toggleMuteActiveScope() {
    if (!this.activeScope) return;
    const { type, id } = this.activeScope;
    const nextMuted = !this.isScopeMuted(type, id);
    try {
      const res = await this.api.post("/api/me/mute", {
        scopeType: type,
        scopeId: id,
        muted: nextMuted,
      });
      this.mutedScopes = new Set((res.mutedScopes || []).map((s) => this.scopeKey(s.scopeType, s.scopeId)));
      this.renderHeader();
      this.renderSidebar();
      showToast(nextMuted ? "Channel muted" : "Channel unmuted", "info");
    } catch (err) {
      showToast(err.message || "Failed to update mute setting", "error");
    }
  }

  renderMessages() {
    const feed = document.getElementById("message-feed");
    clearEl(feed);

    if (this.messages.length === 0) {
      feed.appendChild(
        el(
          "div",
          { class: "empty-chat-hero" },
          el("div", { class: "hero-shield" }, icon("fa-solid fa-shield-halved")),
          el("h3", { text: "End-to-End Encrypted Channel" }),
          el("p", {
            text:
              this.activeScope?.type === "room"
                ? "All messages & files are encrypted in your browser with AES-256-GCM + ECDSA signatures. Keys rotate automatically whenever members join, leave, or are kicked."
                : "Direct messages use pairwise ECDH P-256 + per-message HKDF-SHA256 keys. Even the server cannot read them.",
          })
        )
      );
      return;
    }

    for (const m of this.messages) {
      feed.appendChild(this.buildMessageNode(m));
    }
    feed.scrollTop = feed.scrollHeight;
  }

  buildMessageNode(entry) {
    const { raw, decrypted, verified, payload, lockedReason } = entry;
    const isMe = raw.senderId === this.user.id;

    const sigBadge = verified
      ? el(
          "span",
          { class: "sig-ok", title: "ECDSA P-256 signature verified" },
          icon("fa-solid fa-check"),
          el("span", { text: " Signed" })
        )
      : el(
          "span",
          { class: "sig-warn", title: "Signature verification failed!" },
          icon("fa-solid fa-triangle-exclamation"),
          el("span", { text: " Unverified" })
        );

    let bodyNode;
    if (!decrypted) {
      bodyNode = el(
        "div",
        { class: "msg-locked" },
        icon("fa-solid fa-lock"),
        el("span", { text: ` ${lockedReason}` })
      );
    } else if (payload.type === "file" && payload.file) {
      const f = payload.file;
      const previewSlot = el("div", { class: "file-preview-slot" });
      const dlBtn = el(
        "button",
        {
          class: "btn btn-sm btn-primary",
          onClick: () => this.downloadAndDecryptFile(f, dlBtn),
        },
        icon("fa-solid fa-download"),
        el("span", { text: "Decrypt & Download" })
      );
      const isImage = /^image\/(png|jpeg|jpg|webp|gif)$/i.test(f.mimeType || "");
      const previewBtn = isImage
        ? el(
            "button",
            {
              class: "btn btn-sm btn-ghost",
              onClick: () => this.previewEncryptedImage(f, previewSlot, previewBtn),
            },
            icon("fa-regular fa-eye"),
            el("span", { text: "Preview" })
          )
        : null;

      bodyNode = el(
        "div",
        { class: "file-card" },
        el(
          "div",
          { class: "file-card-row" },
          el("span", { class: "file-icon" }, icon(isImage ? "fa-regular fa-file-image" : "fa-solid fa-file-shield")),
          el(
            "div",
            { class: "file-meta" },
            el("div", { class: "file-name", text: f.name }),
            el("div", {
              class: "file-sub mono",
              text: `${formatBytes(f.size)} · SHA256:${(f.sha256 || "").slice(0, 10)}…`,
            })
          ),
          el("div", { class: "file-actions" }, previewBtn, dlBtn)
        ),
        previewSlot
      );
    } else {
      bodyNode = el("div", { class: "msg-text", text: payload.text || "" });
    }

    const replyBlock =
      decrypted && payload?.replyTo
        ? el(
            "div",
            { class: "msg-reply-quote" },
            el(
              "span",
              { class: "reply-author" },
              icon("fa-solid fa-reply"),
              el("span", { text: ` ${payload.replyTo.senderNickname}: ` })
            ),
            el("span", { text: payload.replyTo.snippet })
          )
        : null;

    const replyBtn =
      decrypted && payload?.type === "text"
        ? el(
            "button",
            {
              class: "msg-action-btn",
              title: "Reply",
              onClick: () =>
                this.setReplyTo({
                  id: raw.id,
                  senderNickname: raw.senderNickname,
                  snippet: (payload.text || "").slice(0, 70),
                }),
            },
            icon("fa-solid fa-reply")
          )
        : null;

    const dmBtn =
      !isMe && this.activeScope?.type === "room"
        ? el(
            "button",
            {
              class: "msg-action-btn",
              title: `DM ${raw.senderNickname}`,
              onClick: () => this.startDmWithUser(raw.senderId),
            },
            icon("fa-solid fa-envelope")
          )
        : null;

    return el(
      "div",
      { class: `msg-row ${isMe ? "me" : ""}` },
      createAvatar(raw.senderNickname, raw.senderFingerprint, this.onlineUserIds.has(raw.senderId), "sm"),
      el(
        "div",
        { class: "msg-bubble" },
        el(
          "div",
          { class: "msg-header" },
          el("span", { class: "msg-sender", text: raw.senderNickname }),
          raw.scopeType === "room" ? el("span", { class: "msg-epoch mono", text: `E#${raw.epoch}` }) : null,
          sigBadge,
          el("span", { class: "msg-time", text: formatTime(raw.createdAt) }),
          el("div", { class: "msg-hover-actions" }, replyBtn, dmBtn)
        ),
        replyBlock,
        bodyNode
      )
    );
  }

  setReplyTo(reply) {
    this.replyTo = reply;
    const bar = document.getElementById("reply-bar");
    if (!reply) {
      bar.classList.add("hidden");
    } else {
      document.getElementById("reply-bar-text").textContent = `Replying to ${reply.senderNickname}: "${reply.snippet}"`;
      bar.classList.remove("hidden");
      document.getElementById("message-input").focus();
    }
  }

  handleTypingInput() {
    if (!this.activeScope) return;
    if (!this.isCurrentlyTyping) {
      this.isCurrentlyTyping = true;
      this.ws.sendTyping(this.activeScope.type, this.activeScope.id, true);
    }
    clearTimeout(this.typingTimeout);
    this.typingTimeout = setTimeout(() => {
      this.isCurrentlyTyping = false;
      if (this.activeScope) {
        this.ws.sendTyping(this.activeScope.type, this.activeScope.id, false);
      }
    }, 2000);
  }

  renderTypingIndicator() {
    const elTyp = document.getElementById("typing-indicator");
    if (!this.activeScope) {
      elTyp.textContent = "";
      return;
    }
    const key = `${this.activeScope.type}:${this.activeScope.id}`;
    const map = this.typingUsers.get(key);
    if (!map || map.size === 0) {
      elTyp.textContent = "";
      return;
    }
    const names = Array.from(map.values()).map((v) => v.nickname);
    elTyp.textContent =
      names.length === 1 ? `${names[0]} is typing…` : `${names.slice(0, 3).join(", ")} typing…`;
  }

  async sendTextMessage() {
    if (!this.activeScope || !this.e2ee) return;
    const input = document.getElementById("message-input");
    const text = input.value.trim();
    if (!text) return;

    const payloadObj = {
      v: 1,
      type: "text",
      text,
      replyTo: this.replyTo || undefined,
    };

    try {
      input.value = "";
      input.style.height = "auto";
      this.setReplyTo(null);
      if (this.isCurrentlyTyping) {
        this.isCurrentlyTyping = false;
        this.ws.sendTyping(this.activeScope.type, this.activeScope.id, false);
      }

      if (this.activeScope.type === "room") {
        await this.sendEncryptedRoomPayload(this.activeScope.id, "text", payloadObj);
      } else {
        const enc = await this.e2ee.encryptDmMessage(
          this.activeScope.id,
          this.activeScope.peer.ecdhPubJwk,
          payloadObj
        );
        const { message } = await this.api.post(`/api/dms/${encodeURIComponent(this.activeScope.id)}/messages`, {
          msgType: "text",
          ...enc,
        });
        await this.appendIncomingMessage(message);
      }
    } catch (err) {
      input.value = text;
      showToast(err.message || "Failed to send message", "error");
    }
  }

  async sendEncryptedRoomPayload(roomId, msgType, payloadObj) {
    let epoch = this.activeRoomDetails?.room?.currentEpoch || 1;
    if (!this.e2ee.hasRoomEpochKey(roomId, epoch)) {
      await this.syncRoomKeys(roomId);
      await this.reloadActiveRoomDetails();
      epoch = this.activeRoomDetails.room.currentEpoch;
    }

    const enc = await this.e2ee.encryptRoomMessage(roomId, epoch, payloadObj);
    try {
      const { message } = await this.api.post(`/api/rooms/${encodeURIComponent(roomId)}/messages`, {
        msgType,
        ...enc,
      });
      await this.appendIncomingMessage(message);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        // Epoch changed while sending; sync and retry once
        await this.syncRoomKeys(roomId);
        await this.reloadActiveRoomDetails();
        const newEpoch = this.activeRoomDetails.room.currentEpoch;
        const retryEnc = await this.e2ee.encryptRoomMessage(roomId, newEpoch, payloadObj);
        const { message } = await this.api.post(`/api/rooms/${encodeURIComponent(roomId)}/messages`, {
          msgType,
          ...retryEnc,
        });
        await this.appendIncomingMessage(message);
      } else {
        throw err;
      }
    }
  }

  async sendEncryptedFile(file) {
    if (!this.activeScope || !this.e2ee) return;
    if (file.size > 15 * 1024 * 1024) {
      showToast("File exceeds 15 MB limit", "error");
      return;
    }

    showToast(`Encrypting "${file.name}" (${formatBytes(file.size)})…`, "info", 2400);
    try {
      const { encryptedBytes, meta } = await this.e2ee.encryptFile(file);
      const { fileId } = await this.api.uploadEncryptedFile(
        this.activeScope.type,
        this.activeScope.id,
        encryptedBytes
      );

      const payloadObj = {
        v: 1,
        type: "file",
        file: { fileId, ...meta },
      };

      if (this.activeScope.type === "room") {
        await this.sendEncryptedRoomPayload(this.activeScope.id, "file", payloadObj);
      } else {
        const enc = await this.e2ee.encryptDmMessage(
          this.activeScope.id,
          this.activeScope.peer.ecdhPubJwk,
          payloadObj
        );
        const { message } = await this.api.post(`/api/dms/${encodeURIComponent(this.activeScope.id)}/messages`, {
          msgType: "file",
          ...enc,
        });
        await this.appendIncomingMessage(message);
      }
      showToast(`Encrypted file "${file.name}" sent`, "success");
    } catch (err) {
      showToast(err.message || "Encrypted file upload failed", "error");
    }
  }

  async getDecryptedBlobUrl(fileMeta) {
    if (this.decryptedBlobUrls.has(fileMeta.fileId)) {
      return this.decryptedBlobUrls.get(fileMeta.fileId);
    }
    const encBuf = await this.api.downloadEncryptedFile(fileMeta.fileId);
    const blob = await this.e2ee.decryptFile(encBuf, fileMeta);
    const url = URL.createObjectURL(blob);
    this.decryptedBlobUrls.set(fileMeta.fileId, url);
    return url;
  }

  async downloadAndDecryptFile(fileMeta, btn) {
    btn.disabled = true;
    const labelSpan = btn.querySelector("span");
    const orig = labelSpan ? labelSpan.textContent : btn.textContent;
    if (labelSpan) labelSpan.textContent = "Decrypting…";
    try {
      const url = await this.getDecryptedBlobUrl(fileMeta);
      const a = document.createElement("a");
      a.href = url;
      a.download = fileMeta.name || "decrypted-file";
      a.click();
      showToast(`Decrypted & verified SHA-256: ${fileMeta.name}`, "success");
    } catch (err) {
      showToast(err.message || "File decryption failed", "error");
    } finally {
      btn.disabled = false;
      if (labelSpan) labelSpan.textContent = orig;
    }
  }

  async previewEncryptedImage(fileMeta, slot, btn) {
    btn.disabled = true;
    try {
      const url = await this.getDecryptedBlobUrl(fileMeta);
      clearEl(slot);
      slot.appendChild(el("img", { class: "decrypted-img-preview", src: url, alt: fileMeta.name }));
      btn.remove();
    } catch (err) {
      btn.disabled = false;
      showToast(err.message || "Image preview failed", "error");
    }
  }

  async manualRotateKey() {
    if (this.activeScope?.type !== "room" || !this.activeRoomDetails) return;
    try {
      const { room, members } = await this.api.get(`/api/rooms/${encodeURIComponent(this.activeScope.id)}`);
      await this.performKeyRotation(room.id, room.currentEpoch, members, `Manual rotation by ${this.user.nickname}`);
      showToast(`Room key rotated to Epoch #${room.currentEpoch + 1}`, "success");
    } catch (err) {
      showToast(err.message || "Key rotation failed", "error");
    }
  }

  async leaveActiveRoom() {
    if (this.activeScope?.type !== "room" || this.activeScope.id === "global") return;
    try {
      await this.api.post(`/api/rooms/${encodeURIComponent(this.activeScope.id)}/leave`);
      showToast("Left room", "info");
      await this.loadRooms();
      await this.openRoom("global");
    } catch (err) {
      showToast(err.message || "Failed to leave room", "error");
    }
  }

  toggleMobileSidebar() {
    const sidebar = document.getElementById("left-sidebar");
    const willOpen = !sidebar.classList.contains("open");
    if (willOpen && window.innerWidth <= 960) {
      this.infoDrawerOpen = false;
      this.updateInfoDrawerVisibility();
    }
    sidebar.classList.toggle("open", willOpen);
    this.syncMobileOverlay();
  }

  closeMobilePanels() {
    document.getElementById("left-sidebar")?.classList.remove("open");
    if (window.innerWidth <= 960 && this.infoDrawerOpen) {
      this.infoDrawerOpen = false;
      this.updateInfoDrawerVisibility();
    }
    this.syncMobileOverlay();
  }

  syncMobileOverlay() {
    const overlay = document.getElementById("mobile-overlay");
    if (!overlay) return;
    const isMobile = window.innerWidth <= 960;
    const sidebarOpen = document.getElementById("left-sidebar")?.classList.contains("open");
    const drawerOpen = isMobile && this.infoDrawerOpen;
    overlay.classList.toggle("active", Boolean(isMobile && (sidebarOpen || drawerOpen)));
  }

  toggleInfoDrawer() {
    this.infoDrawerOpen = !this.infoDrawerOpen;
    if (this.infoDrawerOpen && window.innerWidth <= 960) {
      document.getElementById("left-sidebar")?.classList.remove("open");
    }
    this.updateInfoDrawerVisibility();
  }

  updateInfoDrawerVisibility() {
    const drawer = document.getElementById("right-drawer");
    drawer.classList.toggle("hidden", !this.infoDrawerOpen);
    this.syncMobileOverlay();
  }

  urlBase64ToUint8Array(base64String) {
    const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
    const rawData = atob(base64);
    const outputArray = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; i++) {
      outputArray[i] = rawData.charCodeAt(i);
    }
    return outputArray;
  }

  async syncWebPushSubscription(enable) {
    try {
      const reg =
        this.swRegistration ||
        (navigator.serviceWorker?.getRegistration ? await navigator.serviceWorker.getRegistration("/") : null);
      if (!reg || !("pushManager" in reg)) return false;

      const existing = await reg.pushManager.getSubscription();
      if (!enable) {
        if (existing) {
          const endpoint = existing.endpoint;
          await existing.unsubscribe().catch(() => {});
          await this.api.post("/api/push/unsubscribe", { endpoint }).catch(() => {});
        }
        return true;
      }

      if ("Notification" in window && Notification.permission !== "granted") return false;
      const { publicKey } = await this.api.get("/api/push/vapid-key");
      const sub =
        existing ||
        (await reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: this.urlBase64ToUint8Array(publicKey),
        }));
      const subJson = sub.toJSON();
      if (subJson?.endpoint && subJson?.keys?.p256dh && subJson?.keys?.auth) {
        await this.api.post("/api/push/subscribe", {
          endpoint: subJson.endpoint,
          keys: subJson.keys,
        });
        return true;
      }
    } catch (err) {
      console.warn("Background Web Push setup skipped:", err?.message || err);
    }
    return false;
  }

  async toggleNotifications() {
    if (!this.notificationsEnabled) {
      this.notificationsEnabled = true;
      localStorage.setItem(NOTIF_PREF_KEY, "1");
      if ("Notification" in window && Notification.permission === "default") {
        try {
          const perm = await Notification.requestPermission();
          if (perm === "granted") {
            const pushOk = await this.syncWebPushSubscription(true);
            showToast(
              pushOk
                ? "Background push & mobile notifications enabled (works even when closed)"
                : "Desktop & mobile notifications enabled",
              "success"
            );
          } else {
            showToast("Sound & tab notifications enabled (browser popups blocked)", "info");
          }
        } catch {
          showToast("Sound & tab notifications enabled", "info");
        }
      } else if ("Notification" in window && Notification.permission === "denied") {
        showToast("Sound & tab alerts enabled (enable browser permission for popups)", "info");
      } else {
        const pushOk = await this.syncWebPushSubscription(true);
        showToast(
          pushOk
            ? "Background push & mobile notifications enabled (works even when closed)"
            : "Notifications enabled",
          "success"
        );
      }
      this.playPingSound();
    } else {
      this.notificationsEnabled = false;
      localStorage.setItem(NOTIF_PREF_KEY, "0");
      await this.syncWebPushSubscription(false);
      showToast("Notifications muted", "info");
    }
    this.updateNotifButton();
  }

  updateNotifButton() {
    const btn = document.getElementById("notif-btn");
    if (!btn) return;
    clearEl(btn);
    btn.classList.toggle("notif-active", this.notificationsEnabled);
    btn.title = this.notificationsEnabled ? "Notifications Enabled (click to mute)" : "Enable Notifications";
    btn.appendChild(icon(this.notificationsEnabled ? "fa-solid fa-bell" : "fa-regular fa-bell-slash"));
  }

  playPingSound() {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      if (!this.audioCtx) this.audioCtx = new AudioCtx();
      if (this.audioCtx.state === "suspended") this.audioCtx.resume();
      const now = this.audioCtx.currentTime;
      const osc = this.audioCtx.createOscillator();
      const gain = this.audioCtx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(660, now);
      osc.frequency.exponentialRampToValueAtTime(880, now + 0.09);
      gain.gain.setValueAtTime(0.06, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.2);
      osc.connect(gain);
      gain.connect(this.audioCtx.destination);
      osc.start(now);
      osc.stop(now + 0.22);
    } catch {
      // ignore audio context restrictions
    }
  }

  resetUnreadTitle() {
    this.unreadTitleCount = 0;
    document.title = BASE_TITLE;
  }

  async notifyIncomingMessage(rawMsg, channelLabel) {
    if (document.hidden) {
      this.unreadTitleCount += 1;
      document.title = `(${this.unreadTitleCount}) AMS Chat`;
    }

    if (!this.notificationsEnabled) return;
    this.playPingSound();

    // Try decrypting preview for notification body
    let bodyText = "New end-to-end encrypted message";
    try {
      if (rawMsg.scopeType === "room") {
        if (this.e2ee.hasRoomEpochKey(rawMsg.scopeId, rawMsg.epoch)) {
          const dec = await this.e2ee.decryptRoomMessage(rawMsg);
          if (dec.decrypted && dec.payload) {
            bodyText =
              dec.payload.type === "file"
                ? `Sent encrypted file: ${dec.payload.file?.name || "attachment"}`
                : (dec.payload.text || "").slice(0, 120);
          }
        }
      } else {
        const dec = await this.e2ee.decryptDmMessage(rawMsg, rawMsg.senderEcdhPubJwk);
        if (dec.decrypted && dec.payload) {
          bodyText =
            dec.payload.type === "file"
              ? `Sent encrypted file: ${dec.payload.file?.name || "attachment"}`
              : (dec.payload.text || "").slice(0, 120);
        }
      }
    } catch {
      // keep fallback encrypted text
    }

    if ("Notification" in window && Notification.permission === "granted") {
      const title = `${rawMsg.senderNickname} · ${channelLabel}`;
      const tag = `${rawMsg.scopeType}:${rawMsg.scopeId}`;
      try {
        if (this.swRegistration && typeof this.swRegistration.showNotification === "function") {
          await this.swRegistration.showNotification(title, {
            body: bodyText,
            icon: "/icons/icon-192.png",
            badge: "/icons/icon-192.png",
            tag,
            data: { scopeType: rawMsg.scopeType, scopeId: rawMsg.scopeId },
          });
          return;
        }
      } catch {
        // fall through to window Notification
      }
      try {
        const notif = new Notification(title, {
          body: bodyText,
          icon: "/icons/icon-192.png",
          tag,
        });
        notif.onclick = () => {
          window.focus();
          if (rawMsg.scopeType === "room") {
            this.openRoom(rawMsg.scopeId);
          } else {
            const thread = this.dmThreads.find((t) => t.id === rawMsg.scopeId);
            if (thread) this.openDm(thread);
          }
          notif.close();
        };
      } catch {
        // ignore environments without popup support
      }
    }
  }

  async toggleBlockUser(userId, nickname) {
    const isBlocked = this.blockedUserIds.has(userId);
    try {
      const endpoint = isBlocked ? "/api/me/unblock" : "/api/me/blocks";
      const res = await this.api.post(endpoint, { userId });
      this.blockedUserIds = new Set(res.blockedUserIds || []);
      await Promise.all([this.loadDmThreads(), this.loadDirectory()]);
      if (!isBlocked && this.activeScope?.type === "dm" && this.activeScope.peer?.id === userId) {
        await this.openRoom("global");
      } else if (this.activeScope?.type === "room") {
        this.messages = this.messages.filter((m) => !this.blockedUserIds.has(m.raw.senderId));
        this.renderMessages();
      }
      this.renderInfoDrawer();
      showToast(isBlocked ? `Unblocked ${nickname}` : `Blocked ${nickname}`, "info");
    } catch (err) {
      showToast(err.message || "Failed to update block list", "error");
    }
  }

  renderInfoDrawer() {
    const container = document.getElementById("drawer-content");
    clearEl(container);
    if (!this.activeScope) return;

    if (this.activeScope.type === "room" && this.activeRoomDetails) {
      const { room, members, auditLogs } = this.activeRoomDetails;
      const fp = this.e2ee.getRoomEpochFingerprint(room.id, room.currentEpoch);
      const isOwner = room.ownerId === this.user.id;

      // Room Security & Telemetry Section
      container.appendChild(
        el(
          "div",
          { class: "drawer-section" },
          el("h4", { text: "Channel Telemetry" }),
          el(
            "div",
            { class: "info-grid" },
            el("div", { class: "info-kv" }, el("span", { text: "Epoch" }), el("strong", { class: "mono", text: `#${room.currentEpoch}` })),
            el("div", { class: "info-kv" }, el("span", { text: "Key FP" }), el("strong", { class: "mono", text: fp ? fp.slice(0, 12) : "Pending" })),
            el("div", { class: "info-kv" }, el("span", { text: "Online" }), el("strong", { text: `${room.onlineCount} / ${room.memberCount}` })),
            el("div", { class: "info-kv" }, el("span", { text: "Capacity" }), el("strong", { text: `${room.memberCount} / ${room.maxUsers}` })),
            el("div", { class: "info-kv" }, el("span", { text: "Access" }), el("strong", { text: room.hasPassword ? "Password" : room.isPublic ? "Public" : "Private" })),
            el("div", { class: "info-kv" }, el("span", { text: "Key Rotation" }), el("strong", { text: room.rotateOnJoin ? "Auto" : "Manual" })),
            el("div", { class: "info-kv" }, el("span", { text: "Messages" }), el("strong", { text: String(room.messageCount || 0) }))
          ),
          room.description ? el("p", { class: "room-desc", text: room.description }) : null
        )
      );

      // Shareable Invite Link & Room FP (for custom rooms, public or private)
      if (!room.isGlobal && room.roomFp) {
        const inviteUrl = `${window.location.origin}/?joinRoom=${room.roomFp}`;
        container.appendChild(
          el(
            "div",
            { class: "drawer-section" },
            el("h4", { text: "Room Invite & Fingerprint" }),
            el(
              "div",
              { class: "invite-box" },
              el("span", { class: "browse-sub", text: "Room Fingerprint (share to join private rooms):" }),
              el(
                "div",
                { class: "invite-row" },
                el("code", { class: "mono", text: room.roomFp }),
                el(
                  "button",
                  {
                    class: "mini-btn",
                    title: "Copy Room Fingerprint",
                    onClick: () => {
                      navigator.clipboard?.writeText(room.roomFp);
                      showToast("Room Fingerprint copied", "success");
                    },
                  },
                  icon("fa-regular fa-copy")
                )
              ),
              el("span", { class: "browse-sub", text: "Direct Invite Link:" }),
              el(
                "div",
                { class: "invite-row" },
                el("code", { class: "mono", text: inviteUrl }),
                el(
                  "button",
                  {
                    class: "mini-btn accent",
                    title: "Copy Invite Link",
                    onClick: () => {
                      navigator.clipboard?.writeText(inviteUrl);
                      showToast("Invite link copied", "success");
                    },
                  },
                  icon("fa-solid fa-link")
                )
              )
            )
          )
        );
      }

      // Members / Who's Online (respects hideFromOnline for other users)
      const isMemberVisibleOnline = (m) =>
        (m.userId === this.user.id || !m.hideFromOnline) && (this.onlineUserIds.has(m.userId) || m.online);
      const onlineMembers = members.filter(isMemberVisibleOnline);
      const offlineMembers = members.filter((m) => !isMemberVisibleOnline(m));

      const buildMemberRow = (m, isOnline) => {
        const blocked = this.blockedUserIds.has(m.userId);
        return el(
          "div",
          { class: "member-row" },
          createAvatar(m.nickname, m.keyFingerprint, isOnline, "sm"),
          el(
            "div",
            { class: "member-meta" },
            el(
              "div",
              { class: "member-name-row" },
              el("span", { class: "member-name", text: m.nickname }),
              m.role === "owner" ? el("span", { class: "role-badge", text: "Owner" }) : null,
              m.userId === this.user.id ? el("span", { class: "you-badge", text: "You" }) : null,
              blocked ? el("span", { class: "you-badge", text: "Blocked" }) : null
            ),
            el("div", {
              class: "member-sub mono",
              text: `${m.keyFingerprint.slice(0, 10)} · ${isOnline ? "online" : m.hideFromOnline ? "hidden" : formatRelative(m.lastSeenAt)}`,
            })
          ),
          el(
            "div",
            { class: "member-actions" },
            m.userId !== this.user.id && !blocked && m.allowDms !== false
              ? el(
                  "button",
                  {
                    class: "icon-btn-sm",
                    title: "Direct Message",
                    onClick: () => this.startDmWithUser(m.userId),
                  },
                  icon("fa-solid fa-envelope")
                )
              : null,
            m.userId !== this.user.id
              ? el(
                  "button",
                  {
                    class: `icon-btn-sm ${blocked ? "" : "danger"}`,
                    title: blocked ? "Unblock user" : "Block user",
                    onClick: () => this.toggleBlockUser(m.userId, m.nickname),
                  },
                  icon(blocked ? "fa-solid fa-circle-check" : "fa-solid fa-ban")
                )
              : null,
            isOwner && !room.isGlobal && m.userId !== this.user.id
              ? el(
                  "button",
                  {
                    class: "icon-btn-sm danger",
                    title: "Kick user",
                    onClick: () => this.openKickModal(room.id, m),
                  },
                  icon("fa-solid fa-user-slash")
                )
              : null
          )
        );
      };

      container.appendChild(
        el(
          "div",
          { class: "drawer-section" },
          el("h4", { text: `Online Now (${onlineMembers.length})` }),
          onlineMembers.length === 0
            ? el("div", { class: "empty-hint", text: "No members online" })
            : el("div", { class: "member-list" }, onlineMembers.map((m) => buildMemberRow(m, true)))
        )
      );

      if (offlineMembers.length > 0) {
        container.appendChild(
          el(
            "div",
            { class: "drawer-section" },
            el("h4", { text: `Members (${offlineMembers.length})` }),
            el("div", { class: "member-list" }, offlineMembers.map((m) => buildMemberRow(m, false)))
          )
        );
      }

      // Key Rotation & Security Audit Log
      container.appendChild(
        el(
          "div",
          { class: "drawer-section" },
          el("h4", { text: "Key Rotation & Security Log" }),
          el(
            "div",
            { class: "audit-list" },
            (auditLogs || []).slice(0, 15).map((log) =>
              el(
                "div",
                { class: "audit-row" },
                el("span", { class: "audit-epoch mono", text: `E#${log.epoch}` }),
                el("span", { class: "audit-detail", text: log.detail }),
                el("span", { class: "audit-time", text: formatTime(log.created_at) })
              )
            )
          )
        )
      );
    } else if (this.activeScope.type === "dm") {
      const peer = this.activeScope.peer;
      const isOnline = this.onlineUserIds.has(peer.id) || peer.online;
      const blocked = this.blockedUserIds.has(peer.id);
      container.appendChild(
        el(
          "div",
          { class: "drawer-section" },
          el("h4", { text: "Peer Cryptographic Identity" }),
          el(
            "div",
            { class: "peer-profile-card" },
            createAvatar(peer.nickname, peer.keyFingerprint, isOnline, "lg"),
            el("div", { class: "peer-nick", text: peer.nickname }),
            el("div", { class: "peer-status", text: isOnline ? "● Online now" : `Last seen ${formatRelative(peer.lastSeenAt)}` }),
            el("div", { class: "fp-box mono", text: `Fingerprint:\n${peer.keyFingerprint}` }),
            el("div", { class: "cipher-box", text: "Cipher: ECDH P-256 + HKDF-SHA256 + AES-256-GCM + ECDSA P-256" }),
            el(
              "button",
              {
                class: `btn btn-sm ${blocked ? "btn-ghost" : "btn-danger"}`,
                style: "margin-top: 8px; width: 100%;",
                onClick: () => this.toggleBlockUser(peer.id, peer.nickname),
              },
              icon(blocked ? "fa-solid fa-circle-check" : "fa-solid fa-ban"),
              el("span", { text: blocked ? ` Unblock ${peer.nickname}` : ` Block ${peer.nickname}` })
            )
          )
        )
      );
    }
  }

  // --- Modals ---
  openModal(title, bodyNode) {
    document.getElementById("modal-title").textContent = title;
    const body = document.getElementById("modal-body");
    clearEl(body);
    body.appendChild(bodyNode);
    document.getElementById("modal-backdrop").classList.remove("hidden");
  }

  closeModal() {
    document.getElementById("modal-backdrop").classList.add("hidden");
  }

  openMyIdentityModal() {
    const node = el(
      "div",
      { class: "modal-stack" },
      el("div", { class: "kv-line" }, el("span", { text: "Nickname" }), el("strong", { text: this.user.nickname })),
      el("div", { class: "kv-line" }, el("span", { text: "User ID" }), el("code", { class: "mono", text: this.user.id })),
      el("div", { class: "kv-line" }, el("span", { text: "Key Fingerprint" }), el("code", { class: "mono", text: this.user.keyFingerprint })),
      el("div", { class: "kv-line" }, el("span", { text: "Cipher Suite" }), el("strong", { text: "ECDH-P256 · AES-256-GCM · ECDSA-P256" })),
      el(
        "div",
        { class: "token-box-wrap" },
        el("label", { text: "Your Anonymous Recovery Token (kept locally in session):" }),
        el("div", { class: "token-code mono", text: this.anonymousToken || "(hidden)" }),
        el("button", {
          class: "btn btn-sm btn-ghost",
          text: "Copy Anonymous Token",
          onClick: () => {
            navigator.clipboard?.writeText(this.anonymousToken || "");
            showToast("Token copied", "success");
          },
        })
      )
    );
    this.openModal("Anonymous Identity & Security", node);
  }

  openCreateRoomModal() {
    const nameIn = el("input", { class: "input", type: "text", placeholder: "e.g. Ops War Room", required: true });
    const descIn = el("input", { class: "input", type: "text", placeholder: "Optional topic or purpose" });
    const maxIn = el("input", { class: "input", type: "number", value: "50", min: "2", max: "500" });
    const passIn = el("input", { class: "input", type: "password", placeholder: "Optional room password (4+ chars)" });
    const pubCheck = el("input", { type: "checkbox", checked: true });
    const rotateCheck = el("input", { type: "checkbox", checked: true });

    const form = el(
      "form",
      {
        class: "modal-form",
        onSubmit: async (e) => {
          e.preventDefault();
          try {
            const { room, members } = await this.api.post("/api/rooms", {
              name: nameIn.value.trim(),
              description: descIn.value.trim(),
              maxUsers: Number(maxIn.value),
              password: passIn.value || null,
              isPublic: pubCheck.checked,
              rotateOnJoin: rotateCheck.checked,
            });
            await this.performKeyRotation(room.id, 0, members, "Initial epoch key created");
            this.closeModal();
            await this.loadRooms();
            await this.openRoom(room.id);
            showToast(`Created encrypted room "${room.name}"`, "success");
          } catch (err) {
            showToast(err.message || "Failed to create room", "error");
          }
        },
      },
      el("label", { class: "field" }, el("span", { text: "Room Name" }), nameIn),
      el("label", { class: "field" }, el("span", { text: "Description" }), descIn),
      el("label", { class: "field" }, el("span", { text: "Max Users (2–500)" }), maxIn),
      el("label", { class: "field" }, el("span", { text: "Password (Optional)" }), passIn),
      el("label", { class: "checkbox-row" }, pubCheck, el("span", { text: "List room publicly in directory (uncheck for private invite-only)" })),
      el("label", { class: "checkbox-row" }, rotateCheck, el("span", { text: "Auto-rotate E2EE key when members join or leave" })),
      el(
        "div",
        { class: "modal-actions" },
        el("button", { type: "button", class: "btn btn-ghost", text: "Cancel", onClick: () => this.closeModal() }),
        el("button", { type: "submit", class: "btn btn-primary", text: "Create Encrypted Room" })
      )
    );
    this.openModal("Create Chat Room", form);
  }

  async openBrowseRoomsModal() {
    await this.loadRooms();
    const wrap = el("div", { class: "modal-stack" });
    wrap.appendChild(
      el(
        "div",
        { class: "row-gap", style: "justify-content: space-between; align-items: center;" },
        el("span", { class: "browse-sub", text: "Private rooms require a Room Fingerprint or Invite Link." }),
        el("button", {
          type: "button",
          class: "btn btn-sm btn-ghost",
          text: "Join by Room FP",
          onClick: () => this.openJoinByFpModal(),
        })
      )
    );
    const list = el("div", { class: "browse-list" });
    const joinable = this.rooms.filter((r) => !r.isGlobal);
    if (joinable.length === 0) {
      list.appendChild(el("div", { class: "empty-hint", text: "No public rooms listed yet. Create one or join a private room by Fingerprint!" }));
    } else {
      for (const r of joinable) {
        list.appendChild(
          el(
            "div",
            { class: "browse-item" },
            el(
              "div",
              { class: "browse-meta" },
              el(
                "div",
                { class: "browse-title" },
                icon(!r.isPublic ? "fa-solid fa-user-secret" : r.hasPassword ? "fa-solid fa-lock" : "fa-solid fa-hashtag"),
                el("span", { text: ` ${r.name}` })
              ),
              el("div", {
                class: "browse-sub",
                text: `${r.memberCount}/${r.maxUsers} members · ${r.onlineCount} online · Epoch #${r.currentEpoch}`,
              }),
              r.description ? el("div", { class: "browse-desc", text: r.description }) : null
            ),
            r.isMember
              ? el("button", {
                  class: "btn btn-sm btn-ghost",
                  text: "Open",
                  onClick: () => {
                    this.closeModal();
                    this.openRoom(r.id);
                  },
                })
              : el("button", {
                  class: "btn btn-sm btn-primary",
                  text: "Join",
                  onClick: () => this.handleJoinRoomPrompt(r),
                })
          )
        );
      }
    }
    wrap.appendChild(list);
    this.openModal("Browse & Join Rooms", wrap);
  }

  openJoinByFpModal(initialFp = "") {
    const fpIn = el("input", {
      class: "input mono",
      type: "text",
      value: initialFp,
      placeholder: "Paste Room Fingerprint (e.g. a1b2c3d4e5f60708) or Invite URL",
      required: true,
    });
    const passIn = el("input", {
      class: "input",
      type: "password",
      placeholder: "Room password (only if password-protected)",
    });

    const form = el(
      "form",
      {
        class: "modal-form",
        onSubmit: async (e) => {
          e.preventDefault();
          await this.executeJoinByFp(fpIn.value.trim(), passIn.value);
        },
      },
      el("p", {
        class: "browse-desc",
        text: "Enter a Room Fingerprint or paste a shareable ?joinRoom= link to join any public or private room.",
      }),
      el("label", { class: "field" }, el("span", { text: "Room Fingerprint or Invite Link" }), fpIn),
      el("label", { class: "field" }, el("span", { text: "Password (if required)" }), passIn),
      el(
        "div",
        { class: "modal-actions" },
        el("button", { type: "button", class: "btn btn-ghost", text: "Cancel", onClick: () => this.closeModal() }),
        el("button", { type: "submit", class: "btn btn-primary", text: "Join Room" })
      )
    );
    this.openModal("Join Room by Fingerprint", form);
  }

  async tryJoinByFpFromLink(fp) {
    try {
      await this.executeJoinByFp(fp, "");
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        this.openJoinByFpModal(fp);
        showToast("This invited room requires a password", "info");
      }
    }
  }

  async executeJoinByFp(roomFp, password) {
    try {
      const res = await this.api.post("/api/rooms/join-by-fp", { roomFp, password });
      if (!res.alreadyMember) {
        if ((res.rotateOnJoin || res.currentEpoch === 0) && res.onlineExistingCount === 0) {
          try {
            await this.performKeyRotation(
              res.roomId,
              res.currentEpoch,
              res.members,
              `${this.user.nickname} joined (key synced)`
            );
          } catch {}
        }
      }
      this.closeModal();
      await this.loadRooms();
      await this.openRoom(res.roomId);
      showToast(
        res.alreadyMember
          ? "Opened invited room"
          : res.rotateOnJoin
          ? "Joined room — encryption key rotated"
          : "Joined room — receiving shared E2EE key",
        "success"
      );
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        throw err;
      }
      showToast(err.message || "Failed to join room by fingerprint", "error");
    }
  }

  async handleJoinRoomPrompt(room) {
    let password = null;
    if (room.hasPassword) {
      const passIn = el("input", { class: "input", type: "password", placeholder: "Enter room password", required: true });
      const form = el(
        "form",
        {
          class: "modal-form",
          onSubmit: async (e) => {
            e.preventDefault();
            await this.executeJoinRoom(room.id, passIn.value);
          },
        },
        el("p", { text: `"${room.name}" is password protected.` }),
        el("label", { class: "field" }, el("span", { text: "Password" }), passIn),
        el(
          "div",
          { class: "modal-actions" },
          el("button", { type: "button", class: "btn btn-ghost", text: "Cancel", onClick: () => this.closeModal() }),
          el("button", { type: "submit", class: "btn btn-primary", text: "Join Room" })
        )
      );
      this.openModal(`Join ${room.name}`, form);
      return;
    }
    await this.executeJoinRoom(room.id, password);
  }

  async executeJoinRoom(roomId, password) {
    try {
      const res = await this.api.post(`/api/rooms/${encodeURIComponent(roomId)}/join`, { password });
      // If nobody else is online and room rotates (or has no epoch yet), rotate immediately ourselves
      if ((res.rotateOnJoin || res.currentEpoch === 0) && res.onlineExistingCount === 0) {
        try {
          await this.performKeyRotation(
            roomId,
            res.currentEpoch,
            res.members,
            `${this.user.nickname} joined (key rotated)`
          );
        } catch {}
      }
      this.closeModal();
      await this.loadRooms();
      await this.openRoom(roomId);
      showToast(
        res.rotateOnJoin
          ? "Joined room — encryption key rotated for new membership"
          : "Joined room — syncing room key",
        "success"
      );
    } catch (err) {
      showToast(err.message || "Failed to join room", "error");
    }
  }

  async openNewDmModal() {
    await this.loadDirectory();
    const list = el("div", { class: "browse-list" });
    const others = this.directoryUsers.filter((u) => u.id !== this.user.id && !this.blockedUserIds.has(u.id));
    if (others.length === 0) {
      list.appendChild(el("div", { class: "empty-hint", text: "No available users to message." }));
    } else {
      for (const u of others) {
        const isOnline = this.onlineUserIds.has(u.id) || u.online;
        const dmsClosed = u.allowDms === false;
        list.appendChild(
          el(
            "div",
            { class: "browse-item" },
            el(
              "div",
              { class: "dm-user-row" },
              createAvatar(u.nickname, u.keyFingerprint, isOnline, "sm"),
              el(
                "div",
                {},
                el("div", { class: "browse-title", text: u.nickname }),
                el("div", {
                  class: "browse-sub mono",
                  text: `${isOnline ? "Online" : "Offline"} · FP ${u.keyFingerprint.slice(0, 12)}${dmsClosed ? " · DMs disabled" : ""}`,
                })
              )
            ),
            el("button", {
              class: "btn btn-sm btn-primary",
              text: dmsClosed ? "Disabled" : "Message",
              disabled: dmsClosed,
              onClick: () => {
                this.closeModal();
                this.startDmWithUser(u.id);
              },
            })
          )
        );
      }
    }
    this.openModal("Start Direct Message", list);
  }

  openRoomSettingsModal() {
    if (!this.activeRoomDetails) return;
    const { room, bans } = this.activeRoomDetails;

    const nameIn = el("input", { class: "input", type: "text", value: room.name, required: true });
    const descIn = el("input", { class: "input", type: "text", value: room.description || "" });
    const maxIn = el("input", {
      class: "input",
      type: "number",
      value: String(room.maxUsers),
      min: String(Math.max(2, room.memberCount)),
      max: "500",
    });
    const passIn = el("input", {
      class: "input",
      type: "password",
      placeholder: room.hasPassword ? "Leave blank to keep current password" : "Set new password (optional)",
    });
    const clearPassCheck = el("input", { type: "checkbox" });
    const pubCheck = el("input", { type: "checkbox", checked: room.isPublic });
    const rotateCheck = el("input", { type: "checkbox", checked: room.rotateOnJoin });

    const inviteUrl = `${window.location.origin}/?joinRoom=${room.roomFp}`;
    const inviteSection = room.roomFp
      ? el(
          "div",
          { class: "invite-box" },
          el("span", { class: "browse-sub", text: "Room Fingerprint & Invite Link" }),
          el(
            "div",
            { class: "invite-row" },
            el("code", { class: "mono", text: room.roomFp }),
            el("button", {
              type: "button",
              class: "mini-btn",
              text: "Copy FP",
              onClick: () => {
                navigator.clipboard?.writeText(room.roomFp);
                showToast("Room Fingerprint copied", "success");
              },
            })
          ),
          el(
            "div",
            { class: "invite-row" },
            el("code", { class: "mono", text: inviteUrl }),
            el("button", {
              type: "button",
              class: "mini-btn accent",
              text: "Copy Link",
              onClick: () => {
                navigator.clipboard?.writeText(inviteUrl);
                showToast("Invite link copied", "success");
              },
            })
          )
        )
      : null;

    const bansSection =
      bans && bans.length > 0
        ? el(
            "div",
            { class: "bans-box" },
            el("h4", { text: "Banned Users" }),
            bans.map((b) =>
              el(
                "div",
                { class: "ban-row" },
                el("span", { text: b.nickname }),
                el("button", {
                  type: "button",
                  class: "btn btn-sm btn-ghost",
                  text: "Unban",
                  onClick: async () => {
                    await this.api.post(`/api/rooms/${encodeURIComponent(room.id)}/unban`, { userId: b.user_id });
                    await this.reloadActiveRoomDetails();
                    this.openRoomSettingsModal();
                    showToast(`Unbanned ${b.nickname}`, "info");
                  },
                })
              )
            )
          )
        : null;

    const form = el(
      "form",
      {
        class: "modal-form",
        onSubmit: async (e) => {
          e.preventDefault();
          try {
            await this.api.patch(`/api/rooms/${encodeURIComponent(room.id)}/settings`, {
              name: nameIn.value.trim(),
              description: descIn.value.trim(),
              maxUsers: Number(maxIn.value),
              isPublic: pubCheck.checked,
              rotateOnJoin: rotateCheck.checked,
              clearPassword: clearPassCheck.checked,
              password: passIn.value || undefined,
            });
            this.closeModal();
            await this.loadRooms();
            await this.reloadActiveRoomDetails();
            this.renderHeader();
            this.renderInfoDrawer();
            showToast("Room settings updated", "success");
          } catch (err) {
            showToast(err.message || "Failed to update settings", "error");
          }
        },
      },
      el("label", { class: "field" }, el("span", { text: "Room Name" }), nameIn),
      el("label", { class: "field" }, el("span", { text: "Description" }), descIn),
      el("label", { class: "field" }, el("span", { text: "Max Users" }), maxIn),
      el("label", { class: "field" }, el("span", { text: "New Password" }), passIn),
      room.hasPassword
        ? el("label", { class: "checkbox-row" }, clearPassCheck, el("span", { text: "Remove password protection" }))
        : null,
      el("label", { class: "checkbox-row" }, pubCheck, el("span", { text: "Publicly listed" })),
      el("label", { class: "checkbox-row" }, rotateCheck, el("span", { text: "Auto-rotate E2EE key on member join/leave" })),
      inviteSection,
      bansSection,
      el(
        "div",
        { class: "modal-actions" },
        el("button", { type: "button", class: "btn btn-ghost", text: "Cancel", onClick: () => this.closeModal() }),
        el("button", { type: "submit", class: "btn btn-primary", text: "Save Settings" })
      )
    );
    this.openModal(`Room Settings — ${room.name}`, form);
  }

  async openPrivacySettingsModal() {
    let data;
    try {
      data = await this.api.get("/api/me/settings");
    } catch (err) {
      showToast(err.message || "Failed to load settings", "error");
      return;
    }

    const hideOnlineCheck = el("input", { type: "checkbox", checked: Boolean(data.settings?.hideFromOnline) });
    const appearOfflineCheck = el("input", { type: "checkbox", checked: Boolean(data.settings?.appearOffline) });
    const blockDmsCheck = el("input", { type: "checkbox", checked: data.settings?.allowDms === false });

    const blockedUsers = data.blockedUsers || [];
    const blockedBox = el("div", { class: "bans-box" }, el("h4", { text: `Blocked Users (${blockedUsers.length})` }));
    if (blockedUsers.length === 0) {
      blockedBox.appendChild(el("div", { class: "empty-hint", text: "You have not blocked any users." }));
    } else {
      for (const b of blockedUsers) {
        blockedBox.appendChild(
          el(
            "div",
            { class: "ban-row" },
            el("span", { text: `${b.nickname} (${b.keyFingerprint.slice(0, 10)})` }),
            el("button", {
              type: "button",
              class: "btn btn-sm btn-ghost",
              text: "Unblock",
              onClick: async () => {
                await this.toggleBlockUser(b.id, b.nickname);
                this.openPrivacySettingsModal();
              },
            })
          )
        );
      }
    }

    const deleteInput = el("input", {
      class: "input",
      type: "text",
      placeholder: `Type "${this.user.nickname}" to confirm`,
      autocomplete: "off",
    });
    const deleteBtn = el(
      "button",
      {
        type: "button",
        class: "btn btn-sm btn-danger",
        onClick: async () => {
          const typed = deleteInput.value.trim();
          if (typed !== this.user?.nickname) {
            deleteInput.focus();
            showToast(`Type your exact nickname "${this.user?.nickname}" to confirm deletion`, "error");
            return;
          }
          deleteBtn.disabled = true;
          await this.deleteMyAccount(typed, deleteBtn);
        },
      },
      icon("fa-solid fa-trash-can"),
      el("span", { text: " Permanently Delete Account" })
    );

    const dangerZone = el(
      "div",
      { class: "danger-zone" },
      el("h4", {}, icon("fa-solid fa-triangle-exclamation"), el("span", { text: " Delete Account" })),
      el("p", {
        text: "Permanently deletes your anonymous identity, sessions, push subscriptions, DMs, and uploaded files. Custom rooms with other members transfer ownership.",
      }),
      deleteInput,
      deleteBtn
    );

    const form = el(
      "form",
      {
        class: "modal-form",
        onSubmit: async (e) => {
          e.preventDefault();
          try {
            const res = await this.api.patch("/api/me/settings", {
              hideFromOnline: hideOnlineCheck.checked,
              appearOffline: appearOfflineCheck.checked,
              allowDms: !blockDmsCheck.checked,
            });
            this.user = { ...this.user, ...res.user };
            this.renderMyCard();
            this.closeModal();
            await this.refreshPresenceUI();
            showToast("Privacy settings saved", "success");
          } catch (err) {
            showToast(err.message || "Failed to save settings", "error");
          }
        },
      },
      el(
        "div",
        { class: "privacy-toggle-list" },
        el(
          "label",
          { class: "privacy-toggle-item" },
          hideOnlineCheck,
          el(
            "div",
            {},
            el("div", { class: "privacy-toggle-title", text: "Don't list me on online members" }),
            el("div", { class: "privacy-toggle-desc", text: "Hides your name from the Online Users & Online Now lists while staying connected." })
          )
        ),
        el(
          "label",
          { class: "privacy-toggle-item" },
          appearOfflineCheck,
          el(
            "div",
            {},
            el("div", { class: "privacy-toggle-title", text: "Display me as offline" }),
            el("div", { class: "privacy-toggle-desc", text: "Shows your status as offline to all other users across rooms and DMs." })
          )
        ),
        el(
          "label",
          { class: "privacy-toggle-item" },
          blockDmsCheck,
          el(
            "div",
            {},
            el("div", { class: "privacy-toggle-title", text: "Don't let anyone message me" }),
            el("div", { class: "privacy-toggle-desc", text: "Rejects new direct message threads and incoming DMs from other users." })
          )
        )
      ),
      blockedBox,
      dangerZone,
      el(
        "div",
        { class: "modal-actions" },
        el("button", { type: "button", class: "btn btn-ghost", text: "Cancel", onClick: () => this.closeModal() }),
        el("button", { type: "submit", class: "btn btn-primary", text: "Save Privacy Settings" })
      )
    );
    this.openModal("Personal Privacy & Account", form);
  }

  async deleteMyAccount(confirmNickname, btn = null) {
    try {
      await Promise.race([
        this.syncWebPushSubscription(false),
        new Promise((r) => setTimeout(r, 400)),
      ]);
      await this.api.request("/api/auth/account", {
        method: "DELETE",
        body: JSON.stringify({ confirmNickname }),
      });
      this.closeModal();
      this.ws.disconnect();
      sessionStorage.removeItem(SESSION_KEY);
      this.api.setToken(null);
      this.user = null;
      this.anonymousToken = null;
      this.e2ee = null;
      this.activeScope = null;
      this.rooms = [];
      this.dmThreads = [];
      for (const url of this.decryptedBlobUrls.values()) URL.revokeObjectURL(url);
      this.decryptedBlobUrls.clear();
      document.getElementById("app-shell").classList.add("hidden");
      document.getElementById("auth-screen").classList.remove("hidden");
      showToast("Your account has been permanently deleted", "info");
    } catch (err) {
      if (btn) btn.disabled = false;
      showToast(err.message || "Failed to delete account", "error");
    }
  }

  openKickModal(roomId, member) {
    const banCheck = el("input", { type: "checkbox", checked: true });
    const box = el(
      "div",
      { class: "modal-stack" },
      el("p", {
        text: `Kick "${member.nickname}" from this room? The room encryption key will immediately rotate to exclude them from all future messages.`,
      }),
      el("label", { class: "checkbox-row" }, banCheck, el("span", { text: "Also ban user from rejoining" })),
      el(
        "div",
        { class: "modal-actions" },
        el("button", { class: "btn btn-ghost", text: "Cancel", onClick: () => this.closeModal() }),
        el("button", {
          class: "btn btn-danger",
          text: "Kick & Rotate Key",
          onClick: async () => {
            try {
              const { members } = await this.api.post(`/api/rooms/${encodeURIComponent(roomId)}/kick`, {
                userId: member.userId,
                ban: banCheck.checked,
              });
              const curEpoch = this.activeRoomDetails.room.currentEpoch;
              await this.performKeyRotation(
                roomId,
                curEpoch,
                members,
                `Kicked ${member.nickname} — excluded from Epoch #${curEpoch + 1}`
              );
              this.closeModal();
              await this.reloadActiveRoomDetails();
              this.renderHeader();
              this.renderInfoDrawer();
              showToast(`Kicked ${member.nickname} & rotated key`, "success");
            } catch (err) {
              showToast(err.message || "Failed to kick user", "error");
            }
          },
        })
      )
    );
    this.openModal(`Kick ${member.nickname}`, box);
  }
}

window.addEventListener("DOMContentLoaded", () => {
  window.__amsChat = new ChatApp();
});
