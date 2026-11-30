export class ApiError extends Error {
  constructor(message, status, data = null) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

export class ApiClient {
  constructor() {
    this.sessionToken = null;
  }

  setToken(token) {
    this.sessionToken = token;
  }

  async request(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (this.sessionToken) {
      headers.set("Authorization", `Bearer ${this.sessionToken}`);
    }
    if (options.body && !(options.body instanceof Uint8Array) && !(options.body instanceof ArrayBuffer)) {
      if (!headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
      }
    }

    const res = await fetch(path, {
      ...options,
      headers,
    });

    if (options.rawResponse) {
      if (!res.ok) {
        let msg = `Request failed (${res.status})`;
        try {
          const j = await res.json();
          if (j?.error) msg = j.error;
        } catch {}
        throw new ApiError(msg, res.status);
      }
      return res;
    }

    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }

    if (!res.ok) {
      throw new ApiError(data?.error || `Request failed (${res.status})`, res.status, data);
    }
    return data;
  }

  get(path) {
    return this.request(path, { method: "GET" });
  }

  post(path, body) {
    return this.request(path, {
      method: "POST",
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  }

  patch(path, body) {
    return this.request(path, {
      method: "PATCH",
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  }

  async uploadEncryptedFile(scopeType, scopeId, encryptedBytes) {
    return this.request("/api/files", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Scope-Type": scopeType,
        "X-Scope-Id": scopeId,
      },
      body: encryptedBytes,
    });
  }

  async downloadEncryptedFile(fileId) {
    const res = await this.request(`/api/files/${encodeURIComponent(fileId)}`, {
      method: "GET",
      rawResponse: true,
    });
    return await res.arrayBuffer();
  }
}
