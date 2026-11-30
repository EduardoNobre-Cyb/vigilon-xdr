function apiKeyEscape(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function apiKeyDate(iso) {
    if (!iso) return "never";
    return new Date(iso).toLocaleString("en-GB", {
        day: "2-digit", month: "2-digit", year: "2-digit", hour: "2-digit", minute: "2-digit",
    });
}

async function submitAddUser(event) {
    event.preventDefault();
    const msg = document.getElementById("add-user-message");
    const body = {
        name: document.getElementById("add-user-name").value.trim(),
        email: document.getElementById("add-user-email").value.trim(),
        contact_email: document.getElementById("add-user-contact").value.trim(),
        role: document.getElementById("add-user-role").value,
        notification_threshold: "medium",
    };
    if (!body.name || !body.email) {
        msg.textContent = "Name and login email are required.";
        msg.style.color = "#f87171";
        return;
    }
    try {
        const res = await authFetch("/api/analysts", { method: "POST", body: JSON.stringify(body) });
        const data = await res.json();
        msg.textContent = data.message || (data.success ? "Account created." : "Failed.");
        msg.style.color = data.success ? "#34d399" : "#f87171";
        if (data.success) {
            document.getElementById("add-user-form").reset();
            if (typeof loadAnalysts === "function") loadAnalysts();
            loadApiKeyOwners();
        }
    } catch (err) {
        msg.textContent = "Could not reach the server.";
        msg.style.color = "#f87171";
    }
}

async function loadApiKeyOwners() {
    const select = document.getElementById("api-key-owner");
    if (!select) return;
    const res = await authFetch("/api/analysts");
    const data = await res.json();
    const accounts = data.analyst || [];
    select.innerHTML = accounts.map((a) => `<option value="${a.id}">${apiKeyEscape(a.name)} (${apiKeyEscape(a.email)}, ${apiKeyEscape(a.role)})</option>`).join("");
}

async function loadApiKeys() {
    const tbody = document.getElementById("api-keys-tbody");
    if (!tbody) return;
    try {
        const res = await authFetch("/api/api-keys");
        const keys = await res.json();
        if (!Array.isArray(keys) || keys.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" class="no-data">No API keys found.</td></tr>`;
            return;
        }
        tbody.innerHTML = keys.map((k) => `
          <tr style="${k.revoked ? "opacity:0.5;" : ""}">
            <td><code>${apiKeyEscape(k.key_prefix)}…</code></td>
            <td>${apiKeyEscape(k.label || "—")}</td>
            <td>${apiKeyEscape(k.owner_name)}<br><small>${apiKeyEscape(k.owner_email)}</small></td>
            <td>${k.sensor_count}</td>
            <td>${apiKeyDate(k.created_at)}</td>
            <td>${apiKeyDate(k.last_used_at)}</td>
            <td>${k.revoked ? '<span style="color:#f87171;">revoked</span>' : `<button class="btn-edr-sm" style="color:#f87171;" onclick="revokeApiKey(${k.id})">Revoke</button>`}</td>
          </tr>
        `).join("");
    } catch (err) {
        tbody.innerHTML = '<tr><td colspan="7" style="color:#f87171;">Failed to load API keys</td></tr>';
    }
}

async function generateApiKey() {
    const ownerId = document.getElementById("api-key-owner").value;
    const label = document.getElementById("api-key-label").value.trim();
    const out = document.getElementById("api-key-new");
    if (!ownerId) return;
    const res = await authFetch("/api/api-keys", {
        method: "POST",
        body: JSON.stringify({ owner_id: parseInt(ownerId, 10), label: label }),
    });
    const data = await res.json();
    if (!res.ok) {
        out.style.display = "block";
        out.innerHTML = `<span style="color:#f87171;">${apiKeyEscape(data.error || "Failed to create key")}</span>`;
        return;
    }
    out.style.display = "block";
    out.innerHTML = `
    <div style="color:#fbbf24; margin-bottom:6px;">Copy this key now. It won't be shown again.</div>
    <code id="api-key-new-value" style="user-select:all; word-break:break-all;">${apiKeyEscape(data.api_key)}</code>
    <button class="btn-edr-actions" style="margin-left:8px;" onclick="copyNewApiKey()">Copy</button>`;
    document.getElementById("api-key-label").value = "";
    loadApiKeys();
}

function copyNewApiKey() {
    const value = document.getElementById("api-key-new-value").textContent;
    navigator.clipboard.writeText(value).then( () => showApiKeyToast("Copied"), () => showApiKeyToast("Select the key and copy it manually"));
}

function showApiKeyToast(text) {
    const out = document.getElementById("api-key-new");
    const note = document.createElement("div");
    note.textContent = text;
    note.style.color = "#34d399";
    out.appendChild(note);
    setTimeout(() => note.remove(), 2000);
}

async function revokeApiKey(id) {
    if (!confirm("Revoke this key? Sensors using it will be disconnected on their next message.")) return;
    const res = await authFetch(`/api/api-keys/${id}/revoke`, { method: "POST" });
    if (!res.ok) {
        alert("Revoke failed");
        return;
    }
    loadApiKeys();
}

async function sendWelcomeEmail(accountId, accountName) {
    const label = prompt(
        "Send a welcome email with a new sensor API key.\n\nName this key (shown in API Keys): ", `${accountName || "User"}'s PC`
    );
    if (label === null) return;
    if (!label.trim()) {
        alert("The key needs a name.");
        return;
    }
    const msg = document.getElementById("add-user-message");
    msg.textContent = "Sending...";
    msg.style.color = "var(--fg-dim)";
    try {
        const res = await authFetch(`/api/analysts/${accountId}/welcome-email`, {
             method: "POST",
             body: JSON.stringify({ label: label.trim().slice(0, 100) }),
            });
        const data = await res.json();
        if (res.ok) {
            msg.textContent = `Welcome email sent to ${data.to} (key "${data.label}", ${data.key_prefix}…).`;
            msg.style.color = "#34d399";
            loadApiKeys();
        } else {
            msg.textContent = data.error || "Sending failed.";
            msg.style.color = "#f87171";
        }
    } catch (err) {
        msg.textContent = "Could not reach the server.";
        msg.style.color = "#f87171";
    }
}

function downloadInstaller(osName) {
    const token = localStorage.getItem("auth_token");
    window.location.href = `/api/downloads/installer/${osName}?token=${encodeURIComponent(token)}`;
}

if (window.IS_ADMIN) {
    document.addEventListener("DOMContentLoaded", () => {
        loadApiKeyOwners();
        loadApiKeys();
    });
}