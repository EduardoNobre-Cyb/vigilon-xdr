import { api } from "../api.js";
import { closeModal, confirmDialog, dateTime, emptyState, esc, openModal, ruleLabel, runAction, toast } from "../ui.js";

function openNewPolicy(onCreated) {
  const body = openModal("New policy", `
    <form class="form" id="policy-form">
      <label>Name <small>lowercase letters, numbers and _</small>
        <input id="p-name" required pattern="[a-z0-9_]{3,40}" placeholder="block_wp_admin"></label>
      <label>Description
        <input id="p-desc" required maxlength="200" placeholder="Block WordPress admin probes"></label>
      <label>Patterns <small>one per line; a request is blocked if its path or query contains any of them</small>
        <textarea id="p-patterns" rows="4" required placeholder="wp-admin&#10;xmlrpc.php"></textarea></label>
      <div class="modal-actions">
        <button type="button" class="btn ghost" data-cancel>Cancel</button>
        <button class="btn primary">Create policy</button>
      </div>
    </form>`);

  body.querySelector("[data-cancel]").addEventListener("click", closeModal);
  body.querySelector("form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      name: body.querySelector("#p-name").value.trim(),
      description: body.querySelector("#p-desc").value.trim(),
      patterns: body.querySelector("#p-patterns").value.split("\n").map((p) => p.trim()).filter(Boolean),
    };
    const ok = await runAction(e.submitter, () => api.post("/api/waf/rules", payload), `Policy ${payload.name} created`);
    if (ok) { closeModal(); onCreated(); }
  });
}

export const policies = {
  title: "Policies",
  refreshEvery: 0,

  async mount(el, ctx) {
    const canChange = ctx.user.privileged;
    el.innerHTML = `
      <div class="toolbar">
        ${canChange ? '<button class="btn primary" id="new-policy">+ New policy</button>' : '<p class="hint">You can view policies. Only admins and managers can change them.</p>'}
      </div>
      <div class="policy-list"></div>`;
    const list = el.querySelector(".policy-list");
    const expanded = new Set();

    el.querySelector("#new-policy")?.addEventListener("click", () => openNewPolicy(refresh));

    list.addEventListener("click", async (e) => {
      const card = e.target.closest("[data-rule]");
      if (!card) return;
      const name = card.dataset.rule;

      if (e.target.closest(".expand")) {
        expanded.has(name) ? expanded.delete(name) : expanded.add(name);
        card.classList.toggle("open");
        card.querySelector(".expand").setAttribute("aria-expanded", card.classList.contains("open"));
      }

      const del = e.target.closest("[data-delete]");
      if (del && (await confirmDialog(`Delete the policy "${name}"? Requests it blocks will be allowed again.`, "Delete policy"))) {
        if (await runAction(del, () => api.del(`/api/waf/rules/${encodeURIComponent(name)}`), `Policy ${name} deleted`)) refresh();
      }
    });

    list.addEventListener("change", async (e) => {
      const toggle = e.target.closest("[data-toggle]");
      if (!toggle) return;
      const name = toggle.dataset.toggle;
      try {
        await api.patch(`/api/waf/rules/${encodeURIComponent(name)}`, { enabled: toggle.checked });
        toast(`${ruleLabel(name)} ${toggle.checked ? "enabled" : "disabled"}`, "ok");
      } catch (err) {
        toggle.checked = !toggle.checked;
        toast(err.message, "error");
      }
    });

    async function refresh() {
      try {
        const { rules } = await api.get("/api/waf/rules");
        list.innerHTML = rules.length ? rules.map((r) => `
          <article class="policy ${expanded.has(r.name) ? "open" : ""} ${r.enabled ? "" : "off"}" data-rule="${esc(r.name)}">
            <div class="policy-head">
              <button class="expand" aria-expanded="${expanded.has(r.name)}" aria-label="Show details">
                <svg viewBox="0 0 24 24"><path d="m6 9 6 6 6-6"/></svg>
              </button>
              <div class="policy-title">
                <h3>${esc(ruleLabel(r.name))}</h3>
                <span class="chip">${r.custom ? "custom" : "built-in"}</span>
              </div>
              <label class="switch"><input type="checkbox" data-toggle="${esc(r.name)}" ${r.enabled ? "checked" : ""} ${canChange ? "" : "disabled"}><span></span><span class="sr">Enabled</span></label>
            </div>
            <div class="policy-body">
              <dl class="details">
                <dt>Rule ID</dt><dd class="mono">${esc(r.name)}</dd>
                <dt>Description</dt><dd>${esc(r.description)}</dd>
                <dt>Action</dt><dd>${esc(r.action)}</dd>
                ${r.patterns ? `<dt>Patterns</dt><dd>${r.patterns.map((p) => `<code>${esc(p)}</code>`).join(" ")}</dd>` : ""}
                <dt>Created by</dt><dd>${esc(r.created_by)}${r.created_at ? ` · ${dateTime(r.created_at)}` : ""}</dd>
              </dl>
              ${r.custom && canChange ? '<button class="btn danger small" data-delete>Delete policy</button>' : ""}
            </div>
          </article>`).join("") : emptyState("No rules loaded.");
      } catch (err) {
        list.innerHTML = emptyState(err.message);
      }
    }

    await refresh();
    return refresh;
  },
};