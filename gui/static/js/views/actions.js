import { api } from "../api.js";
import {
  closeModal, confirmDialog, dateTime, emptyState, esc, openModal, ruleLabel, runAction, timeAgo,
} from "../ui.js";

export function openAlertModal(alert, ctx, onChange) {
  const canChange = ctx.user.privileged;
  const body = openModal(`${ruleLabel(alert.rule)} · ${alert.ip}`, `
    <dl class="details">
      <dt>Severity</dt><dd><span class="chip ${alert.severity}">${alert.severity}</span></dd>
      <dt>Source IP</dt><dd class="mono">${esc(alert.ip)}${alert.ip_blocked ? ' <span class="chip low">blocklisted</span>' : ""}</dd>
      <dt>Rule</dt><dd>${esc(ruleLabel(alert.rule))}</dd>
      <dt>Reason</dt><dd>${esc(alert.reason)}</dd>
      <dt>Requests</dt><dd class="mono">${alert.count} (${alert.action})</dd>
      <dt>First seen</dt><dd>${dateTime(alert.first_seen)}</dd>
      <dt>Last seen</dt><dd>${dateTime(alert.last_seen)} (${timeAgo(alert.last_seen)})</dd>
      <dt>Paths</dt><dd><ul class="paths">${alert.paths.map((p) => `<li class="mono">${esc(p)}</li>`).join("")}</ul></dd>
    </dl>
    <div class="modal-actions">
      ${alert.acknowledged ? "" : '<button class="btn ghost" data-do="ack">Acknowledge</button>'}
      ${canChange
        ? alert.ip_blocked
          ? '<button class="btn ghost" data-do="unblock">Unblock IP</button>'
          : '<button class="btn danger" data-do="block">Block IP</button>'
        : '<span class="hint">Only admins and managers can block IPs.</span>'}
    </div>`);

  body.addEventListener("click", async (e) => {
    const button = e.target.closest("[data-do]");
    if (!button) return;
    const action = button.dataset.do;
    let ok = false;
    if (action === "ack") {
      ok = await runAction(button, () => api.post("/api/waf/alerts/ack", { id: alert.id }), "Alert acknowledged");
    } else if (action === "block") {
      ok = await runAction(button, () => api.post("/api/waf/blocklist", {
        ip: alert.ip, reason: `${ruleLabel(alert.rule)}: ${alert.count} blocked requests`,
      }), `${alert.ip} blocked`);
    } else if (action === "unblock") {
      ok = await runAction(button, () => api.del(`/api/waf/blocklist/${encodeURIComponent(alert.ip)}`), `${alert.ip} unblocked`);
    }
    if (ok) { closeModal(); onChange?.(); }
  });
}

export const actions = {
  title: "Actions",

  async mount(el, ctx) {
    const locked = ctx.user.privileged ? "" : "disabled";
    el.innerHTML = `
      <section class="panel playbook">
        <header class="panel-head">
          <h2>Auto-response</h2>
          <label class="switch"><input type="checkbox" id="ar-enabled" ${locked}><span></span><span class="sr">Auto-response on</span></label>
        </header>
        <p class="muted">Blocklist an IP automatically after
          <input type="number" id="ar-threshold" min="3" max="1000" ${locked}> blocked requests in
          <input type="number" id="ar-minutes" min="1" max="1440" ${locked}> minutes.</p>
        ${ctx.user.privileged ? '<button class="btn ghost" id="ar-save">Save playbook</button>' : '<p class="hint">Only admins and managers can change the playbook.</p>'}
      </section>
      <section class="panel">
        <header class="panel-head"><h2>Alerts</h2><span class="muted" id="alert-count"></span></header>
        <div class="alert-list"></div>
      </section>
      <section class="panel">
        <header class="panel-head"><h2>Blocklisted IPs</h2></header>
        <div class="blocklist"></div>
      </section>`;

    let alerts = [];
    const list = el.querySelector(".alert-list");
    const blocklist = el.querySelector(".blocklist");

    list.addEventListener("click", (e) => {
      const card = e.target.closest("[data-alert]");
      const alert = alerts.find((a) => a.id === card?.dataset.alert);
      if (alert) openAlertModal(alert, ctx, refresh);
    });

    blocklist.addEventListener("click", async (e) => {
      const button = e.target.closest("[data-unblock]");
      if (!button) return;
      const ip = button.dataset.unblock;
      if (!(await confirmDialog(`Remove ${ip} from the blocklist? Its requests will be allowed again.`, "Unblock"))) return;
      if (await runAction(button, () => api.del(`/api/waf/blocklist/${encodeURIComponent(ip)}`), `${ip} unblocked`)) refresh();
    });

    el.querySelector("#ar-save")?.addEventListener("click", (e) => runAction(e.currentTarget, () => api.post("/api/waf/auto-response", {
      enabled: el.querySelector("#ar-enabled").checked,
      threshold: Number(el.querySelector("#ar-threshold").value),
      window_seconds: Number(el.querySelector("#ar-minutes").value) * 60,
    }), "Playbook saved"));

   try {
      const ar = await api.get("/api/waf/auto-response");
      el.querySelector("#ar-enabled").checked = ar.enabled;
      el.querySelector("#ar-threshold").value = ar.threshold;
      el.querySelector("#ar-minutes").value = Math.round(ar.window_seconds / 60);
    } catch {}

    async function refresh() {
      try {
        const [alertData, blockData] = await Promise.all([api.get("/api/waf/alerts"), api.get("/api/waf/blocklist")]);
        alerts = alertData.alerts;
        const open = alerts.filter((a) => !a.acknowledged).length;
        el.querySelector("#alert-count").textContent = `${open} open`;

        list.innerHTML = alerts.length
          ? alerts.map((a) => `
              <article class="alert-card ${a.acknowledged ? "acked" : ""}" data-alert="${esc(a.id)}">
                <span class="sev ${a.severity}"></span>
                <div class="alert-main">
                  <h3>${esc(ruleLabel(a.rule))} attempt ${a.acknowledged ? '<span class="chip">acknowledged</span>' : ""}</h3>
                  <p class="mono">Source ${esc(a.ip)} · Requests ${a.count} · ${esc(a.paths[0] || "")}</p>
                </div>
                <button class="btn ghost small">View</button>
              </article>`).join("")
          : emptyState("No alerts in the last 24 hours.");

        blocklist.innerHTML = blockData.blocked_ips.length
          ? blockData.blocked_ips.map((b) => `
              <div class="row">
                <div><span class="mono">${esc(b.ip)}</span><p class="muted small">${esc(b.reason)} · by ${esc(b.by)} · ${timeAgo(b.at)}</p></div>
                ${ctx.user.privileged ? `<button class="btn ghost small" data-unblock="${esc(b.ip)}">Unblock</button>` : ""}
              </div>`).join("")
          : emptyState("No IPs are blocklisted.");
      } catch (err) {
        list.innerHTML = emptyState(err.message);
        blocklist.innerHTML = "";
      }
    }

    await refresh();
    return refresh;
  },
};