import { api } from "../api.js";
import { bytes, clock, confirmDialog, emptyState, esc, openModal, ruleLabel, runAction } from "../ui.js";

function eventTable(events) {
  if (!events.length) return emptyState("No events yet.");
  return `
    <div class="table-wrap"><table>
      <thead><tr><th>Time</th><th>Source IP</th><th>Rule</th><th>Path</th><th>Result</th></tr></thead>
      <tbody>${events.map((e) => `
        <tr>
          <td class="mono">${clock(e.timestamp)}</td>
          <td class="mono">${esc(e.ip)}</td>
          <td>${esc(ruleLabel(e.rule_name))}</td>
          <td class="mono path">${esc(e.path)}</td>
          <td><span class="chip ${e.action === "blocked" ? "high" : "medium"}">${esc(e.action)}</span></td>
        </tr>`).join("")}
      </tbody></table></div>`;
}

export const logs = {
  title: "Logs",

  async mount(el, ctx) {
    let tab = "live";
    el.innerHTML = `
      <div class="tabs-seg" role="tablist">
        <button role="tab" data-tab="live" aria-selected="true">Live</button>
        <button role="tab" data-tab="files" aria-selected="false">Daily files</button>
      </div>
      <section class="panel"><div class="log-content"></div></section>`;
    const content = el.querySelector(".log-content");

    el.querySelector(".tabs-seg").addEventListener("click", (e) => {
      const button = e.target.closest("[data-tab]");
      if (!button) return;
      tab = button.dataset.tab;
      el.querySelectorAll("[data-tab]").forEach((b) => b.setAttribute("aria-selected", b === button));
      content.innerHTML = `<p class="muted">Loading…</p>`;
      refresh();
    });

    content.addEventListener("click", async (e) => {
      const button = e.target.closest("[data-file-action]");
      if (!button) return;
      const day = button.dataset.day;
      const action = button.dataset.fileAction;

      if (action === "view") {
        const body = openModal(`WAF log · ${day}`, `<p class="muted">Loading…</p>`);
        try {
          const data = await api.get(`/api/waf/logs/${day}`);
          body.innerHTML = `<p class="muted small">Newest first, up to 500 entries.</p>${eventTable(data.entries)}`;
        } catch (err) {
          body.innerHTML = emptyState(err.message);
        }
      } else if (action === "archive") {
        if (await runAction(button, () => api.post(`/api/waf/logs/${day}/archive`), `${day} archived; it won't be auto-deleted`)) refresh();
      } else if (action === "delete") {
        if (!(await confirmDialog(`Delete the WAF log for ${day}? This can't be undone.`, "Delete log"))) return;
        if (await runAction(button, () => api.del(`/api/waf/logs/${day}`), `${day} deleted`)) refresh();
      }
    });

    async function refresh() {
      try {
        if (tab === "live") {
          const { events } = await api.get("/api/waf/events?limit=50");
          content.innerHTML = eventTable(events);
          return;
        }
        const { files, retention_days: keep } = await api.get("/api/waf/logs");
        content.innerHTML = `<p class="muted small">Files are deleted automatically after ${keep} days unless archived.</p>` + (files.length
          ? files.map((f) => `
              <div class="log-file">
                <div>
                  <h3>${esc(f.day)}</h3>
                  <p class="muted small">${bytes(f.size_bytes)} · ${f.archived ? "Archived, kept forever" : `${f.days_left} day${f.days_left === 1 ? "" : "s"} until auto-delete`}</p>
                </div>
                <div class="log-actions">
                  <button class="btn ghost small" data-file-action="view" data-day="${esc(f.day)}">View</button>
                  ${ctx.user.privileged && !f.archived ? `<button class="btn ghost small" data-file-action="archive" data-day="${esc(f.day)}">Archive</button>` : ""}
                  ${ctx.user.privileged ? `<button class="btn danger small" data-file-action="delete" data-day="${esc(f.day)}">Delete</button>` : ""}
                </div>
              </div>`).join("")
          : emptyState("No log files yet. One is created the first time the WAF blocks something each day."));
      } catch (err) {
        content.innerHTML = emptyState(err.message);
      }
    }

    await refresh();
    return refresh;
  },
};