import { api } from "../api.js";
import { confirmDialog, esc, openModal, prefs, runAction, toast } from "../ui.js";

async function showPhoneLink() {
  const link = await api.get("/api/phone-link");
  if (!link.phone_access) {
    openModal("Open on your phone", `
      <p>Phone access is <strong>off</strong>. The app only listens on this laptop right now</p>
      <p class="muted small">Turn on your iPhone's Personal Hotspot, connect this laptop to it, then run this in <code>threat-defense-system/</code>:</p>
      <pre class="cmd">GUI_BIND=0.0.0.0 docker-compose up -d gui</pre>
      <p class="muted small">Then sign in again and press Generate.</p>`);
    return;
  }
  if (!link.addresses.length) {
    openModal("Open on your phone", `<p>this laptop isn't connected to any network. Connect it to your iPhone's hotspot first.</p>`);
    return;
  }

  const body = openModal("Open on your phone", `
    <div class="qr-wrap">
      <img class="qr-img" alt="QR code for Vigilon Rampart address">
      <p class="qr-url mono"></p>
      <p class="qr-warn small" hidden></p>
      <div class="qr-choices"></div>
      <p class="muted small">Scan with the iPhone Camera, open it in Safari, sign in, then Share → <strong>Add to Home Screen</strong>.</p>`);

  const show = (addr) => {
    body.querySelector(".qr-img").src = `/api/phone-link/qr.svg?ip=${encodeURIComponent(addr.ip)}`;
    body.querySelector(".qr-url").textContent = addr.url;
    const warn = body.querySelector(".qr-warn");
    warn.hidden = addr.hotspot
    warn.textContent = `${addr.interface} is not your iPhone hotspot. Anyone on this network can reach the sign-in page.`;
    body.querySelectorAll("[data-ip]").forEach((b) => b.setAttribute("aria-selected", b.dataset.ip === addr.ip));
  };

  if (link.addresses.length > 1) {
    const choices = body.querySelector(".qr-choices");
    choices.innerHTML = link.addresses.map((a) => `<button class="btn small ghost" data-ip="${esc(a.ip)}">${esc(a.interface)} · ${esc(a.ip)}</button>`).join("");
    choices.addEventListener("click", (e) => {
      const ip = e.target.closest("[data-ip]")?.dataset.ip;
      if (ip) show(link.addresses.find((a) => a.ip === ip));
    });
  }
  show(link.addresses[0]);
}

function uptime(seconds) {
  const d = Math.floor(seconds / 86400), h = Math.floor((seconds % 86400) / 3600), m = Math.floor((seconds % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}

export const settings = {
  title: "Settings",
  refreshEvery: 0,

  async mount(el, ctx) {
    const u = ctx.user;
    el.innerHTML = `
      <div class="settings-grid">
        <section class="panel">
          <header class="panel-head"><h2>Account</h2></header>
          <dl class="details">
            <dt>Name</dt><dd>${esc(u.name)}</dd>
            <dt>Email</dt><dd>${esc(u.email)}</dd>
            <dt>Role</dt><dd><span class="chip">${esc(u.role)}</span></dd>
          </dl>
          <button class="btn ghost" id="sign-out">Sign out</button>
        </section>

        <section class="panel">
          <header class="panel-head"><h2>WAF mode</h2></header>
          <div class="tabs-seg" id="mode-seg">
            <button data-mode="active">Active</button>
            <button data-mode="maintenance">Maintenance</button>
          </div>
          <p class="muted small"><strong>Active</strong> blocks attacks. <strong>Maintenance</strong> only logs them and lets everything through, which is useful while you test a new rule.</p>
          ${u.privileged ? "" : '<p class="hint">Only admins and managers can change the mode.</p>'}
          <p class="muted small" id="waf-uptime"></p>
        </section>

        <section class="panel">
          <header class="panel-head"><h2>This device</h2></header>
          <label class="check"><input type="checkbox" id="pref-splash"> Play the splash animation after signing in</label>
          <label class="check"><input type="checkbox" id="pref-motion"> Reduce motion</label>
          <label class="field">Refresh live screens every
            <select id="pref-refresh">
              <option value="5">5 seconds</option><option value="10">10 seconds</option><option value="30">30 seconds</option>
            </select>
          </label>
        </section>

        <section class="panel">
          <header class="panel-head"><h2>Open on your phone</h2></header>
          <p class="muted small">Shows a QR code for this laptop's address. Scan it with your iPhone to open Vigilon Rampart, then add it to your Home Screen.</p>
          <button class="btn primary" id="phone-link">Generate QR code</button>
        </section>
      </div>`;

    el.querySelector("#sign-out").addEventListener("click", () => ctx.signOut());
    el.querySelector("#phone-link").addEventListener("click", (e) => runAction(e.currentTarget, showPhoneLink));

   const splash = el.querySelector("#pref-splash"), motion = el.querySelector("#pref-motion"), refreshSel = el.querySelector("#pref-refresh");
    splash.checked = prefs.get("splash");
    motion.checked = prefs.get("reduceMotion");
    refreshSel.value = String(prefs.get("refreshSeconds"));
    splash.addEventListener("change", () => prefs.set("splash", splash.checked));
    motion.addEventListener("change", () => prefs.set("reduceMotion", motion.checked));
    refreshSel.addEventListener("change", () => { prefs.set("refreshSeconds", Number(refreshSel.value)); toast("Saved", "ok"); });

    const seg = el.querySelector("#mode-seg");
    const showMode = (mode) => seg.querySelectorAll("[data-mode]").forEach((b) => {
      b.setAttribute("aria-selected", b.dataset.mode === mode);
      b.disabled = !u.privileged;
    });

    try {
      const status = await api.get("/api/waf/status");
      showMode(status.mode);
      el.querySelector("#waf-uptime").textContent = `WAF running for ${uptime(status.uptime_seconds)}.`;
    } catch (err) {
      showMode(null);
      el.querySelector("#waf-uptime").textContent = err.message;
    }

    seg.addEventListener("click", async (e) => {
      const button = e.target.closest("[data-mode]");
      if (!button || button.getAttribute("aria-selected") === "true") return;
      const mode = button.dataset.mode;
      if (mode === "maintenance" && !(await confirmDialog("Switch to maintenance mode? Attacks will be logged but NOT blocked until you switch back.", "Switch to maintenance"))) return;
      if (await runAction(button, () => api.post("/api/waf/mode", { mode }), `WAF mode: ${mode}`)) showMode(mode);
    });

    return null;
  },
};