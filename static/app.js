(() => {
  const state = {
    allKeys: [],
    filter: "all",
    search: "",
    adminKey: sessionStorage.getItem("admin_api_key") || "",
    authRequired: false,
    defaultRateLimit: 60,
    lastCreatedKey: "",
  };

  // Elements
  const el = (id) => document.getElementById(id);
  const devBanner = el("devBanner");
  const adminAuthBar = el("adminAuthBar");
  const adminAuthForm = el("adminAuthForm");
  const adminKeyInput = el("adminKeyInput");
  const clearAdminKeyBtn = el("clearAdminKeyBtn");
  const adminAuthError = el("adminAuthError");
  const toastEl = el("toast");

  const statTotal = el("statTotal");
  const statActive = el("statActive");
  const statInactive = el("statInactive");
  const statRequests = el("statRequests");

  const keysTableBody = el("keysTableBody");
  const searchInput = el("searchInput");
  const refreshBtn = el("refreshBtn");
  const refreshLogsBtn = el("refreshLogsBtn");
  const logsContainer = el("logsContainer");

  const createModal = el("createModal");
  const createKeyForm = el("createKeyForm");
  const createError = el("createError");
  const openCreateModalBtn = el("openCreateModalBtn");
  const keyRateLimitInput = el("keyRateLimitInput");

  const revealModal = el("revealModal");
  const revealedKeyInput = el("revealedKeyInput");
  const curlSnippetPre = el("curlSnippetPre");
  const copyKeyBtn = el("copyKeyBtn");
  const copyCurlBtn = el("copyCurlBtn");
  const sendToTesterBtn = el("sendToTesterBtn");
  const doneRevealBtn = el("doneRevealBtn");

  const testKeyInput = el("testKeyInput");
  const testEndpointSelect = el("testEndpointSelect");
  const testWriteBodyGroup = el("testWriteBodyGroup");
  const testWriteMessage = el("testWriteMessage");
  const runTestBtn = el("runTestBtn");
  const testResultBox = el("testResultBox");
  const testStatusBadge = el("testStatusBadge");
  const testRateLimitInfo = el("testRateLimitInfo");
  const testResponsePre = el("testResponsePre");

  let toastTimer = null;
  function showToast(message, type = "info") {
    toastEl.textContent = message;
    toastEl.className = `toast ${type === "error" ? "toast-error" : type === "success" ? "toast-success" : ""}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toastEl.classList.add("hidden");
    }, 3200);
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatDate(iso) {
    if (!iso) return "Never";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function formatRelative(iso) {
    if (!iso) return "—";
    const diffSec = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
    if (diffSec < 10) return "just now";
    if (diffSec < 60) return `${diffSec}s ago`;
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
    return formatDate(iso);
  }

  function adminHeaders(extra = {}) {
    const headers = { ...extra };
    if (state.adminKey) {
      headers["X-Admin-Key"] = state.adminKey;
    }
    return headers;
  }

  function showAdminAuthPrompt(errorMessage = "") {
    state.authRequired = true;
    devBanner.classList.add("hidden");
    adminAuthBar.classList.remove("hidden");
    clearAdminKeyBtn.classList.toggle("hidden", !state.adminKey);
    if (errorMessage) {
      adminAuthError.textContent = errorMessage;
      adminAuthError.classList.remove("hidden");
    } else {
      adminAuthError.classList.add("hidden");
    }
  }

  async function apiFetch(url, options = {}) {
    const res = await fetch(url, {
      ...options,
      headers: adminHeaders(options.headers || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && url.startsWith("/api/") && url !== "/api/verify") {
      const msg = data.detail || "Invalid or missing X-Admin-Key header.";
      if (state.adminKey) {
        state.adminKey = "";
        sessionStorage.removeItem("admin_api_key");
        adminKeyInput.value = "";
      }
      showAdminAuthPrompt(msg);
      throw new Error(msg);
    }
    if (!res.ok) {
      const msg = data.detail || `Request failed (${res.status})`;
      throw new Error(msg);
    }
    return data;
  }

  async function loadConfig() {
    try {
      const res = await fetch("/api/config");
      const cfg = await res.json();
      state.authRequired = Boolean(cfg.auth_required);
      state.defaultRateLimit = cfg.default_rate_limit || 60;
      keyRateLimitInput.value = state.defaultRateLimit;

      if (state.authRequired) {
        devBanner.classList.add("hidden");
        if (!state.adminKey) {
          adminAuthBar.classList.remove("hidden");
        }
      } else {
        devBanner.classList.remove("hidden");
        adminAuthBar.classList.add("hidden");
      }
    } catch {
      // Ignore config fetch failure; main requests will display errors.
    }
  }

  async function refreshAll() {
    if (state.authRequired && !state.adminKey) {
      keysTableBody.innerHTML = `<tr><td colspan="9" class="empty-cell">Enter your ADMIN_API_KEY above to view and manage keys.</td></tr>`;
      return;
    }
    await Promise.all([loadKeys(), loadStats(), loadLogs()]);
  }

  async function loadStats() {
    try {
      const stats = await apiFetch("/api/stats");
      statTotal.textContent = stats.total_keys;
      statActive.textContent = stats.active_keys;
      statInactive.textContent = stats.revoked_keys + stats.expired_keys;
      statRequests.textContent = stats.total_requests;
    } catch {
      // Leave previous values.
    }
  }

  async function loadKeys() {
    try {
      const data = await apiFetch("/api/keys?status=all");
      state.allKeys = data.keys || [];
      adminAuthBar.classList.add("hidden");
      adminAuthError.classList.add("hidden");
      renderKeys();
    } catch (err) {
      keysTableBody.innerHTML = `<tr><td colspan="9" class="empty-cell">${escapeHtml(err.message)}</td></tr>`;
    }
  }

  async function loadLogs() {
    try {
      const data = await apiFetch("/api/logs?limit=25");
      const logs = data.logs || [];
      if (!logs.length) {
        logsContainer.innerHTML = `<p class="muted">No activity yet.</p>`;
        return;
      }
      logsContainer.innerHTML = logs
        .map((entry) => {
          const eventClass = escapeHtml(entry.event);
          const name = entry.key_name ? `<strong>${escapeHtml(entry.key_name)}</strong>` : `<span class="muted">Unknown key</span>`;
          const detail = entry.detail ? ` — <span class="muted">${escapeHtml(entry.detail)}</span>` : "";
          return `
            <div class="log-item">
              <div>
                <span class="log-event ${eventClass}">${eventClass.replace("_", " ")}</span>
                ${name}${detail}
              </div>
              <span class="log-time" title="${escapeHtml(entry.created_at)}">${formatRelative(entry.created_at)}</span>
            </div>
          `;
        })
        .join("");
    } catch {
      logsContainer.innerHTML = `<p class="muted">Could not load activity log.</p>`;
    }
  }

  function renderKeys() {
    const query = state.search.trim().toLowerCase();
    const filtered = state.allKeys.filter((k) => {
      if (state.filter !== "all" && k.status !== state.filter) return false;
      if (query) {
        const hay = `${k.name} ${k.key_prefix} ${k.scopes.join(" ")} ${k.environment}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      const emptyMsg = state.allKeys.length === 0
        ? "No API keys yet. Click <strong>+ Create API Key</strong> to generate your first key."
        : "No keys match the current filter.";
      keysTableBody.innerHTML = `<tr><td colspan="9" class="empty-cell">${emptyMsg}</td></tr>`;
      return;
    }

    keysTableBody.innerHTML = filtered
      .map((k) => {
        const scopeBadges = (k.scopes || [])
          .map((s) => `<span class="badge badge-scope">${escapeHtml(s)}</span>`)
          .join("");
        const statusBadge = `<span class="badge badge-${escapeHtml(k.status)}">${escapeHtml(k.status)}</span>`;
        const envBadge = `<span class="badge badge-${escapeHtml(k.environment)}">${escapeHtml(k.environment)}</span>`;
        const lastUsed = k.last_used_at ? `<div class="muted small">Last: ${formatRelative(k.last_used_at)}</div>` : `<div class="muted small">Never used</div>`;
        const expiry = k.expires_at ? escapeHtml(formatDate(k.expires_at)) : `<span class="muted">Never</span>`;
        const canRevoke = k.status === "active";

        return `
          <tr>
            <td>
              <strong>${escapeHtml(k.name)}</strong>
              <div class="muted small">Created ${formatRelative(k.created_at)}</div>
            </td>
            <td class="mono small">${escapeHtml(k.key_prefix)}</td>
            <td>${envBadge}</td>
            <td>${scopeBadges}</td>
            <td>${statusBadge}</td>
            <td>
              <strong>${k.usage_count}</strong>
              ${lastUsed}
            </td>
            <td class="small">${k.rate_limit_per_min}/min</td>
            <td class="small">${expiry}</td>
            <td>
              <div class="actions-cell">
                <button class="btn btn-secondary btn-sm" data-action="rotate" data-id="${escapeHtml(k.id)}" data-name="${escapeHtml(k.name)}">Rotate</button>
                ${canRevoke ? `<button class="btn btn-secondary btn-sm" data-action="revoke" data-id="${escapeHtml(k.id)}" data-name="${escapeHtml(k.name)}">Revoke</button>` : ""}
                <button class="btn btn-danger-ghost btn-sm" data-action="delete" data-id="${escapeHtml(k.id)}" data-name="${escapeHtml(k.name)}">Delete</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  function openModal(modal) {
    modal.classList.remove("hidden");
  }

  function closeModal(modal) {
    modal.classList.add("hidden");
  }

  function showRevealModal(plaintextKey) {
    state.lastCreatedKey = plaintextKey;
    revealedKeyInput.value = plaintextKey;
    const origin = window.location.origin;
    curlSnippetPre.textContent = `curl -H "X-API-Key: ${plaintextKey}" ${origin}/v1/me`;
    openModal(revealModal);
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${label} copied to clipboard.`, "success");
    } catch {
      // Fallback for non-secure contexts
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      showToast(`${label} copied to clipboard.`, "success");
    }
  }

  // Event Listeners
  openCreateModalBtn.addEventListener("click", () => {
    createError.classList.add("hidden");
    createKeyForm.reset();
    keyRateLimitInput.value = state.defaultRateLimit;
    el("keyExpirySelect").value = "30";
    openModal(createModal);
    el("keyNameInput").focus();
  });

  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => {
      closeModal(el(btn.dataset.close));
    });
  });

  adminAuthForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const entered = adminKeyInput.value.trim();
    if (!entered) {
      showAdminAuthPrompt("Please enter your ADMIN_API_KEY.");
      adminKeyInput.focus();
      return;
    }
    state.adminKey = entered;
    sessionStorage.setItem("admin_api_key", state.adminKey);
    adminAuthError.classList.add("hidden");
    clearAdminKeyBtn.classList.remove("hidden");
    await refreshAll();
  });

  clearAdminKeyBtn.addEventListener("click", () => {
    state.adminKey = "";
    sessionStorage.removeItem("admin_api_key");
    adminKeyInput.value = "";
    clearAdminKeyBtn.classList.add("hidden");
    adminAuthError.classList.add("hidden");
    adminKeyInput.focus();
  });

  createKeyForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    createError.classList.add("hidden");

    const name = el("keyNameInput").value.trim();
    const environment = el("keyEnvSelect").value;
    const expiryVal = el("keyExpirySelect").value;
    const rateLimit = parseInt(keyRateLimitInput.value, 10);
    const scopes = Array.from(createKeyForm.querySelectorAll('input[name="scopes"]:checked')).map(
      (cb) => cb.value
    );

    if (!scopes.length) {
      createError.textContent = "Please select at least one scope.";
      createError.classList.remove("hidden");
      return;
    }

    const body = {
      name,
      environment,
      scopes,
      rate_limit_per_min: rateLimit,
      expires_in_days: expiryVal ? parseInt(expiryVal, 10) : null,
    };

    try {
      const submitBtn = el("submitCreateBtn");
      submitBtn.disabled = true;
      const result = await apiFetch("/api/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      closeModal(createModal);
      showRevealModal(result.api_key);
      await refreshAll();
    } catch (err) {
      createError.textContent = err.message;
      createError.classList.remove("hidden");
    } finally {
      el("submitCreateBtn").disabled = false;
    }
  });

  copyKeyBtn.addEventListener("click", () => copyText(revealedKeyInput.value, "API key"));
  copyCurlBtn.addEventListener("click", () => copyText(curlSnippetPre.textContent, "curl command"));
  sendToTesterBtn.addEventListener("click", () => {
    testKeyInput.value = state.lastCreatedKey;
    closeModal(revealModal);
    testKeyInput.scrollIntoView({ behavior: "smooth", block: "center" });
    showToast("Key loaded into tester.", "success");
  });
  doneRevealBtn.addEventListener("click", () => {
    state.lastCreatedKey = "";
    revealedKeyInput.value = "";
    curlSnippetPre.textContent = "";
    closeModal(revealModal);
  });

  // Table Actions (Revoke / Rotate / Delete)
  keysTableBody.addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const { action, id, name } = btn.dataset;

    try {
      if (action === "revoke") {
        if (!confirm(`Revoke "${name}"? Any app using it will immediately get 401 Unauthorized.`)) return;
        await apiFetch(`/api/keys/${encodeURIComponent(id)}/revoke`, { method: "POST" });
        showToast(`Revoked "${name}".`, "success");
        await refreshAll();
      } else if (action === "rotate") {
        if (!confirm(`Rotate "${name}"? The old key will be revoked immediately and replaced with a new one.`)) return;
        const result = await apiFetch(`/api/keys/${encodeURIComponent(id)}/rotate`, { method: "POST" });
        showRevealModal(result.api_key);
        showToast(`Rotated "${name}".`, "success");
        await refreshAll();
      } else if (action === "delete") {
        if (!confirm(`Permanently delete "${name}" from the database?`)) return;
        await apiFetch(`/api/keys/${encodeURIComponent(id)}`, { method: "DELETE" });
        showToast(`Deleted "${name}".`, "success");
        await refreshAll();
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Filters & Search
  document.querySelectorAll(".tab[data-filter]").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab[data-filter]").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      state.filter = tab.dataset.filter;
      renderKeys();
    });
  });

  searchInput.addEventListener("input", () => {
    state.search = searchInput.value;
    renderKeys();
  });

  refreshBtn.addEventListener("click", refreshAll);
  refreshLogsBtn.addEventListener("click", loadLogs);

  // Tester
  testEndpointSelect.addEventListener("change", () => {
    const isPostData = testEndpointSelect.value === "POST /v1/data";
    testWriteBodyGroup.classList.toggle("hidden", !isPostData);
  });

  runTestBtn.addEventListener("click", async () => {
    const key = testKeyInput.value.trim();
    const [method, path] = testEndpointSelect.value.split(" ");
    const headers = {};
    let body;

    if (path === "/api/verify") {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify({ api_key: key });
    } else if (key) {
      headers["X-API-Key"] = key;
    }

    if (method === "POST" && path === "/v1/data") {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify({ message: testWriteMessage.value || "Hello!" });
    }

    try {
      const res = await fetch(path, { method, headers, body });
      const data = await res.json().catch(() => ({}));
      testResultBox.classList.remove("hidden");

      const ok = res.ok && (path !== "/api/verify" || data.valid !== false);
      testStatusBadge.className = `badge ${ok ? "badge-active" : "badge-revoked"}`;
      testStatusBadge.textContent = `HTTP ${res.status} ${res.statusText}`;

      const rlLimit = res.headers.get("X-RateLimit-Limit");
      const rlRemain = res.headers.get("X-RateLimit-Remaining");
      testRateLimitInfo.textContent = rlLimit ? `Rate limit: ${rlRemain}/${rlLimit} remaining` : "";

      testResponsePre.textContent = JSON.stringify(data, null, 2);
      if (path.startsWith("/v1/")) {
        await Promise.all([loadStats(), loadKeys(), loadLogs()]);
      }
    } catch (err) {
      testResultBox.classList.remove("hidden");
      testStatusBadge.className = "badge badge-revoked";
      testStatusBadge.textContent = "Network Error";
      testRateLimitInfo.textContent = "";
      testResponsePre.textContent = err.message;
    }
  });

  // Boot
  (async () => {
    await loadConfig();
    await refreshAll();
  })();
})();
