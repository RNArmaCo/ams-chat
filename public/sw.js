const CACHE_NAME = "ams-chat-v2";
const SHELL_ASSETS = [
  "/",
  "/styles.css",
  "/manifest.webmanifest",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
  "/vendor/fontawesome/css/all.min.css",
  "/js/app.js",
  "/js/api.js",
  "/js/crypto.js",
  "/js/ui.js",
  "/js/ws.js",
];

self.addEventListener("install", (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS).catch(() => {}))
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/") || url.pathname === "/ws" || url.pathname === "/ca.pem") return;

  event.respondWith(
    fetch(event.request)
      .then((res) => {
        if (res && res.ok) {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone)).catch(() => {});
        }
        return res;
      })
      .catch(async () => {
        const cached = await caches.match(event.request);
        if (cached) return cached;
        return new Response("Offline", { status: 503, statusText: "Service Unavailable" });
      })
  );
});

// Background Web Push handler — works even when all browser tabs are closed
self.addEventListener("push", (event) => {
  let data = {
    title: "AMS Chat",
    body: "New encrypted message",
    scopeType: "room",
    scopeId: "global",
    tag: "ams-chat-msg",
  };
  if (event.data) {
    try {
      const parsed = event.data.json();
      if (parsed && typeof parsed === "object") {
        data = { ...data, ...parsed };
      }
    } catch {
      try {
        data.body = event.data.text() || data.body;
      } catch {}
    }
  }

  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      const hasFocusedClient = clients.some((c) => c.visibilityState === "visible" && c.focused);
      if (hasFocusedClient) return;
      return self.registration.showNotification(data.title, {
        body: data.body,
        icon: "/icons/icon-192.png",
        badge: "/icons/icon-192.png",
        tag: data.tag || `${data.scopeType}:${data.scopeId}`,
        renotify: true,
        data: {
          scopeType: data.scopeType,
          scopeId: data.scopeId,
        },
      });
    })
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const data = event.notification.data || {};
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if ("focus" in client) {
          client.focus();
          client.postMessage({
            type: "open-scope",
            scopeType: data.scopeType,
            scopeId: data.scopeId,
          });
          return;
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow("/");
      }
    })
  );
});
