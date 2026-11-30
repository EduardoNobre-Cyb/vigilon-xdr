import { api } from "../api.js";
import { emptyState, esc, ruleLabel, timeAgo } from "../ui.js";

function bars(items, labelKey, labelFn = (x) => x) {
  const total = items.reduce((sum, i) => sum + i.count, 0) || 1;
  return items.map((i) => {
    const pct = Math.round((i.count / total) * 100);
    return `
      <div class="bar-row">
        <span class="bar-label">${esc(labelFn(i[labelKey]))}</span>
        <span class="bar"><span data-pct="${pct}"></span></span>
        <span class="bar-value">${pct}%</span>
      </div>`;
  }).join("");
}

function timelineChart(timeline) {
  const max = Math.max(...timeline, 1);
  const cols = timeline.map((v, i) => {
    const hoursAgo = 23 - i;
    const label = hoursAgo === 0 ? "this hour" : `${hoursAgo}h ago`;
    return `<span class="col" data-h="${(v / max) * 100}" title="${v} events, ${label}"></span>`;
  }).join("");
  return `<div class="timeline">${cols}</div><div class="timeline-axis"><span>24h ago</span><span>now</span></div>`;
}

export const stats = {
  title: "Statistics",
  refreshEvery: 15,

  async mount(el) {
    let showAllIps = false;
    el.innerHTML = `<div class="stats-grid"><p class="muted">Loading…</p></div>`;
    const grid = el.querySelector(".stats-grid");

    grid.addEventListener("click", (e) => {
      if (e.target.closest("#ip-expand")) { showAllIps = !showAllIps; refresh(); }
    });

    async function refresh() {
      try {
        const s = await api.get("/api/waf/stats");
        const ips = showAllIps ? s.top_ips : s.top_ips.slice(0, 5);
        grid.innerHTML = `
          <section class="panel span-2">
            <header class="panel-head"><h2>Last 24 hours</h2><span class="big-number">${s.total_24h.toLocaleString()}<small> events</small></span></header>
            ${timelineChart(s.timeline)}
          </section>
          <section class="panel">
            <header class="panel-head"><h2>Attack types</h2></header>
            ${s.by_rule.length ? bars(s.by_rule, "rule", ruleLabel) : emptyState("Nothing blocked yet.")}
          </section>
          <section class="panel">
            <header class="panel-head"><h2>Where attacks come from</h2></header>
            ${s.by_network.length ? bars(s.by_network, "network") : emptyState("Nothing blocked yet.")}
            <p class="hint">Country breakdown needs a GeoIP database (see the guide's next steps).</p>
          </section>
          <section class="panel span-2">
            <header class="panel-head"><h2>Top IPs</h2></header>
            ${s.top_ips.length ? `
              <div class="table-wrap"><table>
                <thead><tr><th>IP</th><th class="num">Hits</th><th>Top rule</th><th>Last seen</th></tr></thead>
                <tbody>${ips.map((i) => `
                  <tr><td class="mono">${esc(i.ip)}</td><td class="num">${i.hits}</td>
                  <td>${esc(ruleLabel(i.top_rule))}</td><td>${timeAgo(i.last_seen)}</td></tr>`).join("")}
                </tbody></table></div>
              ${s.top_ips.length > 5 ? `<button class="btn ghost small" id="ip-expand">${showAllIps ? "Show fewer" : `Show all ${s.top_ips.length}`}</button>` : ""}`
              : emptyState("No traffic has been blocked in the last 24 hours.")}
          </section>`;

        grid.querySelectorAll("[data-pct]").forEach((bar) => { bar.style.width = `${bar.dataset.pct}%`; });
        grid.querySelectorAll("[data-h]").forEach((col) => { col.style.setProperty("--h", `${col.dataset.h}%`); });
      } catch (err) {
        grid.innerHTML = emptyState(err.message);
      }
    }

    await refresh();
    return refresh;
  },
};