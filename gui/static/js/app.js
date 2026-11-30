import { api, setUnauthorizedHandler } from "./api.js";
import { owlMark } from "./owl.js";
import { playSplash } from "./splash.js";
import { closeModal, prefs, toast } from "./ui.js";
import { home } from "./views/home.js";
import { actions } from "./views/actions.js";
import { stats } from "./views/stats.js";
import { policies } from "./views/policies.js";
import { logs } from "./views/logs.js";
import { settings } from "./views/settings.js";

const VIEWS = { home, actions, stats, policies, logs, settings };

const NAV = [
  { id: "home", label: "Home", short: "Home", icon: "M3 11 12 4l9 7v9h-6v-6H9v6H3z" },
  { id: "actions", label: "Actions", short: "Actions", icon: "M13 2 4 14h7l-1 8 9-12h-7z" },
  { id: "stats", label: "Statistics", short: "Stats", icon: "M5 20V11M11 20V5M17 20v-6M3 20h18" },
  { id: "policies", label: "Policies", short: "Policies", icon: "M6 3h9l4 4v14H6zM9 12h7M9 16h7" },
  { id: "logs", label: "Logs", short: "Logs", icon: "M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01" },
  { id: "settings", label: "Settings", short: "Settings", icon: "M12 8.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1" },
];

const $ = (sel) => document.querySelector(sel);
const loginView = $("#login-view"), appEl = $("#app"), viewEl = $("#view"), splashEl = $("#splash");

const ctx = { user: null, cache: {}, signOut };

let stopPolling = () => {};
let currentView = null;

function buildNav() {
  const icon = (d) => `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${d}"/></svg>`;
  $("#side-nav").innerHTML = NAV.map((n) => `<a href="#/${n.id}" data-nav="${n.id}">${icon(n.icon)}<span>${n.label}</span></a>`).join("");
  $("#tab-bar").innerHTML = NAV
    .map((n) => `<a href="#/${n.id}" data-nav="${n.id}">${icon(n.icon)}<span>${n.short}</span></a>`).join("");
  document.querySelectorAll(".brand-mark").forEach((el) => { el.innerHTML = owlMark(); });
}

function routeFromHash() {
  const id = location.hash.replace("#/", "");
  return VIEWS[id] ? id : "home";
}

async function showView(id) {
  stopPolling();
  currentView = id;
  const view = VIEWS[id];
  document.querySelectorAll("[data-nav]").forEach((a) => a.toggleAttribute("aria-current", a.dataset.nav === id));
  $("#page-title").textContent = view.title;
  document.title = `${view.title} · Vigilon Rampart`;
  viewEl.scrollTop = 0;

  const refresh = await view.mount(viewEl, ctx);
  if (currentView !== id) return;

  const seconds = view.refreshEvery ?? prefs.get("refreshSeconds");
  if (refresh && seconds) {
    const timer = setInterval(() => { if (!document.hidden) refresh(); }, seconds * 1000);
    stopPolling = () => clearInterval(timer);
  } else {
    stopPolling = () => {};
  }
}

window.addEventListener("hashchange", () => { if (ctx.user) showView(routeFromHash()); });

function showLogin(message) {
  stopPolling();
  ctx.user = null;
  appEl.hidden = true;
  loginView.hidden = false;
  $("#login-error").textContent = message || "";
  $("#email").focus();
}

async function enterApp({ withSplash }) {
  loginView.hidden = true;
  $("#user-chip").textContent = ctx.user.name;

  if (!withSplash) {
    appEl.hidden = false;
    await showView(routeFromHash());
    return;
  }

  const failed = await playSplash({
    root: splashEl,
    appEl,
    reduceMotion: prefs.get("reduceMotion"),
    steps: [
      { label: "Verifying session", run: async () => { await api.me(); } },
      { label: "Connecting to the WAF", failLabel: "WAF not responding", run: async () => { ctx.cache.status = await api.get("/api/waf/status"); } },
      { label: "Loading WAF rules", failLabel: "Couldn't load rules", run: () => api.get("/api/waf/rules") },
      { label: "Syncing alerts", failLabel: "Couldn't load alerts", run: async () => { ctx.cache.alerts = await api.get("/api/waf/alerts"); } },
    ],
    landIn: async () => {
      history.replaceState(null, "", "#/home");
      await showView("home");
      return document.getElementById("ring-slot");
    },
  });
  if (failed) toast("Signed in, but the WAF isn't responding. Home shows OFFLINE until it's back.", "error");
}

async function signOut() {
  try { await api.logout(); } catch {}
  showLogin("You're signed out.");
}

setUnauthorizedHandler(() => { if (ctx.user) showLogin("Your session expired. Sign in again."); });

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const button = e.submitter;
  button.disabled = true;
  $("#login-error").textContent = "";
  try {
    ctx.user = await api.login($("#email").value.trim(), $("#password").value);
    $("#password").value = "";
    await enterApp({ withSplash: prefs.get("splash") });
  } catch (err) {
    $("#login-error").textContent = err.message;
  } finally {
    button.disabled = false;
  }
});

$("#modal").addEventListener("click", (e) => {
  if (e.target.id === "modal" || e.target.closest(".modal-close")) closeModal();
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("#modal").hidden) closeModal(); });

buildNav();
try {
  ctx.user = await api.me();
  await enterApp({ withSplash: false });
} catch {
  showLogin();
}