export function esc(value) {
    return String(value ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
}

export function timeAgo(input) {
    const ms = typeof input === "number" ? input * 1000 : Date.parse(input);
    if (!ms) return "—";
    const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
}

export function clock(unixSeconds) {
    return new Date(unixSeconds * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function dateTime(input) {
    const d = typeof input === "number" ? new Date(input * 1000) : new Date(input);
    return isNaN(d) ? "—" : d.toLocaleString([], { dateStyle: "short", timeStyle: "medium" });
}

export function bytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
    return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

const RULE_LABELS = {
    suspicious_path: "Suspicious Path",
    malformed_headers: "Malformed Headers",
    suspicious_method: "Disallowed Method",
    rate_limit: "Rate Limit",
    blocked_ip: "Blocked IP",
};
export const ruleLabel = (name) => RULE_LABELS[name] || name.replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase());

export function toast(message, kind = "info") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.setAttribute("role", kind === "error" ? "alert" : "status");
    el.textContent = message;
    document.getElementById("toasts").append(el);
    setTimeout(() => el.remove(), 4000);
}

const modal = () => document.getElementById("modal");

export function openModal(title, bodyHtml) {
    const m = modal();
    m.querySelector(".modal-title").textContent = title;
    const oldBody = m.querySelector(".modal-body");
    const body = oldBody.cloneNode(false);
    oldBody.replaceWith(body);
    body.innerHTML = bodyHtml;
    m.hidden = false;
    m.querySelector(".modal-close").focus();
    return body;
}

export function closeModal() {
    modal().hidden = true;
    modal().dispatchEvent(new Event("closed"));
}

export function confirmDialog(message, confirmLabel = "Confirm", danger = true) {
    return new Promise((resolve) => {
        const body = openModal("Are you sure?", `
            <p class="confirm-text">${esc(message)}</p>
            <div class="modal-actions">
                <button class="btn ghost" data-answer="no">Cancel</button>
                <button class="btn ${danger ? "danger" : "primary"}" data-answer="yes">${esc(confirmLabel)}</button>
            </div>`);
        modal().addEventListener("closed", () => resolve(false), { once: true });
        body.addEventListener("click", (e) => {
            const answer = e.target.closest("[data-answer]")?.dataset.answer;
            if (!answer) return;
            resolve(answer === "yes");
            closeModal();
        });
    });
}

export async function runAction(button, fn, successMessage) {
    button.disabled = true;
    try {
        await fn();
        if (successMessage) toast(successMessage, "ok");
        return true;
    } catch (err) {
        toast(err.message, "error");
        return false;
    } finally {
        button.disabled = false;
    }
}

export function emptyState(text) {
    return `<p class="empty">${esc(text)}</p>`;
}

const PREF_DEFAULTS = {
    splash: true,
    reduceMotion: window.matchMedia("(prefers-reduced-motion: reduce)").matches,
    refreshSeconds: 5,
};
export const prefs = {
    get(key) {
        try {
            const raw = localStorage.getItem(`vigilon.${key}`);
            return raw === null ? PREF_DEFAULTS[key] : JSON.parse(raw);
        } catch { return PREF_DEFAULTS[key]; }
    },
    set(key, value) {
        try { localStorage.setItem(`vigilon.${key}`, JSON.stringify(value)); } catch {}
    },
};