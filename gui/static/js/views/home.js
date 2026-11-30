import { api } from "../api.js";
import { ringSVG } from "../owl.js";
import { esc, ruleLabel, timeAgo, emptyState } from "../ui.js";
import { openAlertModal } from "./actions.js";

const STATES = {
  active: { text: "ACTIVE", cls: "ok", note: "Blocking attacks" },
  maintenance: { text: "MONITOR", cls: "warn", note: "Logging only, not blocking" },
  offline: { text: "OFFLINE", cls: "crit", note: "WAF not responding" },
};

export const home = {
  title: "Home",

  async mount(el, ctx) {
    el.innerHTML = `
      <div class="home-grid">
        <section class="panel status-panel">
          <div class="slot" id="ring-slot">
            ${ringSVG("home-ring")}
            <div class="ring-text">
              <span class="lbl">WAF status</span>
              <span class="state"></span>
              <span class="upd"></span>
            </div>
          </div>
          <div class="facts"></div>
          <p class="mode-banner" hidden>Maintenance mode: attacks are logged but <strong>not blocked</strong>. Switch back in Settings.</p>
        </section>
        <section class="panel feed-panel">
          <header class="panel-head"><h2>Incident feed</h2><span class="live">Live</span></header>
          <div class="feed"></div>
        </section>
      </div>`;

    let alerts = [];
    const feed = el.querySelector(".feed");
    feed.addEventListener("click", (e) => {
      const row = e.target.closest("[data-alert]");
      const alert = alerts.find((a) => a.id === row?.dataset.alert);
      if (alert) openAlertModal(alert, ctx, refresh);
    });

    const paint = (status, error) => {
      const state = error ? STATES.offline : STATES[status.mode] || STATES.offline;
      const stateEl = el.querySelector(".state");
      stateEl.textContent = state.text;
      stateEl.className = `state ${state.cls}`;
      el.querySelector(".upd").textContent = state.note;
      el.querySelectorAll(".home-ring .seg").forEach((seg) => seg.setAttribute("class", `seg ${state.cls}`));
      el.querySelector(".mode-banner").hidden = error || status.mode !== "maintenance";

      const facts = error
        ? [["Rules", "—"], ["Blocked today", "—"], ["Blocklisted IPs", "—"]]
        : [
            ["Rules on", `${status.rules_enabled} / ${status.rules_loaded}`],
            ["Blocked today", status.blocked_today.toLocaleString()],
            ["Blocklisted IPs", status.blocked_ips],
          ];
      el.querySelector(".facts").innerHTML = facts
        .map(([k, v]) => `<div class="fact"><span class="k">${k}</span><span class="v">${esc(v)}</span></div>`).join("");

      feed.innerHTML = error
        ? emptyState("Can't load incidents while the WAF is offline.")
        : alerts.length
          ? alerts.slice(0, 8).map((a) => `
              <button class="inc ${a.acknowledged ? "acked" : ""}" data-alert="${esc(a.id)}">
                <span class="sev ${a.severity}"></span>
                <span class="inc-main">
                  <span class="t">${esc(ruleLabel(a.rule))}</span>
                  <span class="m">${esc(a.ip)} · ×${a.count}${a.ip_blocked ? " · blocklisted" : ""}</span>
                </span>
                <span class="ago">${timeAgo(a.last_seen)}</span>
              </button>`).join("")
          : emptyState("No blocked requests in the last 24 hours.");
    };

    async function refresh() {
      try {
        const status = ctx.cache.status || (await api.get("/api/waf/status"));
        const alertData = ctx.cache.alerts || (await api.get("/api/waf/alerts"));
        ctx.cache = {};
        alerts = alertData.alerts;
        paint(status, null);
      } catch (err) {
        ctx.cache = {};
        paint(null, err);
      }
    }

    await refresh();
    return refresh;
  },
};