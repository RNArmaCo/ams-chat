export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (k === "dataset" && typeof v === "object") {
      for (const [dk, dv] of Object.entries(v)) {
        node.dataset[dk] = String(dv);
      }
    } else {
      node.setAttribute(k, v === true ? "" : String(v));
    }
  }
  for (const ch of children.flat()) {
    if (ch === null || ch === undefined || ch === false) continue;
    node.appendChild(typeof ch === "string" ? document.createTextNode(ch) : ch);
  }
  return node;
}

export function icon(faClass, title = "") {
  return el("i", {
    class: faClass,
    "aria-hidden": "true",
    title: title || undefined,
  });
}

export function clearEl(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

const AVATAR_PALETTE = [
  ["#2d6a4f", "#123524"],
  ["#40916c", "#1b4332"],
  ["#3a6b7c", "#18333d"],
  ["#8c6239", "#3d2914"],
  ["#52796f", "#243b35"],
  ["#6b705c", "#2d3026"],
  ["#7f4f24", "#3b230f"],
  ["#3d5a80", "#1b2a3d"],
];

export function avatarColor(seed = "") {
  let hash = 0;
  for (let i = 0; i < seed.length; i++) {
    hash = (hash * 31 + seed.charCodeAt(i)) >>> 0;
  }
  return AVATAR_PALETTE[hash % AVATAR_PALETTE.length];
}

export function createAvatar(nickname, seed, online = null, size = "md") {
  const [fg, bg] = avatarColor(seed || nickname);
  const initials = (nickname || "?").slice(0, 2).toUpperCase();
  const box = el(
    "div",
    {
      class: `avatar avatar-${size}`,
      style: `--av-fg:${fg};--av-bg:${bg}`,
      title: nickname,
    },
    el("span", { text: initials })
  );
  if (online !== null) {
    box.appendChild(el("span", { class: `presence-dot ${online ? "online" : "offline"}` }));
  }
  return box;
}

export function formatTime(ts) {
  if (!ts) return "";
  const d = new Date(ts);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export function formatRelative(ts) {
  if (!ts) return "never";
  const diff = Math.max(0, Date.now() - ts);
  const sec = Math.floor(diff / 1000);
  if (sec < 10) return "just now";
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  return new Date(ts).toLocaleDateString();
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 1024) return `${bytes || 0} B`;
  const units = ["KB", "MB", "GB"];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(val >= 10 ? 1 : 2)} ${units[idx]}`;
}

export function showToast(message, type = "info", durationMs = 3800) {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const iconCls =
    type === "success"
      ? "fa-solid fa-circle-check"
      : type === "error"
      ? "fa-solid fa-circle-exclamation"
      : "fa-solid fa-circle-info";
  const toast = el(
    "div",
    { class: `toast toast-${type}` },
    icon(iconCls),
    el("span", { class: "toast-text", text: message })
  );
  container.appendChild(toast);
  requestAnimationFrame(() => toast.classList.add("show"));
  setTimeout(() => {
    toast.classList.remove("show");
    setTimeout(() => toast.remove(), 220);
  }, durationMs);
}
