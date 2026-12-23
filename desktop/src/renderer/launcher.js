"use strict";
/* VulnDetection launcher UI. Talks to the main process over the `dc` bridge. */

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let toastTimer = null;
function toast(msg, kind) {
  const t = $("toast");
  t.textContent = msg; t.className = "show" + (kind === "err" ? " err" : "");
  clearTimeout(toastTimer); toastTimer = setTimeout(() => (t.className = ""), 3200);
}

function tile(label, onValue, value, sub) {
  const dot = onValue === null ? "" : `<span class="dot ${onValue ? "on" : "off"}"></span>`;
  return `<div class="stat"><div class="v">${dot}${esc(value)}</div><div class="l">${esc(label)}</div><div class="s">${esc(sub || "")}</div></div>`;
}

let serverUp = false;

async function refresh() {
  let st;
  try { st = await window.dc.request("server:status"); } catch { st = { up: false }; }
  serverUp = !!st.up;
  const d = st.dashboard || {};
  const llm = d.llm || {}, dk = d.docker || {}, kv = d.kev || {}, ct = d.counts || {};
  $("stats").innerHTML =
    tile("Server", serverUp, serverUp ? "Running" : "Stopped", serverUp ? d.server ? `${d.server.host}:${d.server.port}` : "" : "not started") +
    tile("LLM", serverUp ? !!llm.configured : null, serverUp ? (llm.configured ? "Ready" : "Not set") : "—", esc(llm.model || llm.provider || "")) +
    tile("Docker", serverUp ? !!dk.available : null, serverUp ? (dk.available ? "Available" : "Missing") : "—", esc(dk.poc_runner_image || "")) +
    tile("CVEs / packs", null, serverUp ? `${ct.cves ?? "—"} / ${ct.packs ?? "—"}` : "—", "catalogue") +
    tile("CISA KEV", null, kv.count || 0, kv.catalogVersion ? "v" + kv.catalogVersion : "not loaded");

  $("btn-start").disabled = serverUp;
  $("btn-open").disabled = !serverUp;
  $("btn-stop").disabled = !serverUp;
  $("btn-kev").disabled = !serverUp;
  $("btn-nvd").disabled = !serverUp;
  $("btn-save-llm").disabled = !serverUp;
  if (serverUp) loadLlmForm(d);
  if (d.app_name) $("title").textContent = d.app_name + " — control center";
}

async function loadLlmForm(dash) {
  try {
    const provs = await window.dc.request("llm:get");
    const list = provs.providers || provs || [];
    const cur = (dash.llm && dash.llm.provider) || "anthropic";
    $("llm-provider").innerHTML = list.map((p) => `<option value="${esc(p.id)}" ${p.id === cur ? "selected" : ""}>${esc(p.label || p.id)}</option>`).join("");
    if (dash.llm && dash.llm.model) $("llm-model").placeholder = dash.llm.model;
  } catch {}
}

// The Docker / startup settings work on disk, so they load whether or not the
// server is running.
async function loadLocalForms() {
  try {
    const cfg = await window.dc.request("config:get");
    $("cfg-name").value = cfg.app_name || "";
    $("cfg-image").value = cfg.poc_runner_image || "";
    $("cfg-docker-timeout").value = cfg.docker_timeout ?? "";
    $("cfg-poc-timeout").value = cfg.poc_timeout ?? "";
  } catch {}
  try {
    const p = await window.dc.request("prefs:get");
    $("pref-docker").checked = p.dockerEnabled !== false;
    $("pref-poc").checked = p.pocEnabled !== false;
    if (p.port) $("cfg-port").value = p.port;
  } catch {}
  try {
    const s = await window.dc.request("launcher:state");
    if (s.port) $("cfg-port").placeholder = String(s.port);
  } catch {}
}

async function run(btn, fn, busyLabel) {
  const el = $(btn); const orig = el.textContent;
  el.disabled = true; el.textContent = busyLabel || "Working…";
  try { await fn(); }
  catch (e) { toast(e.message, "err"); }
  finally { el.textContent = orig; await refresh(); }
}

window.addEventListener("DOMContentLoaded", async () => {
  try { const s = await window.dc.request("launcher:state"); $("version").textContent = "v" + s.version; if (s.logs && s.logs.length) $("log").textContent = s.logs.join("\n"); } catch {}

  $("btn-start").onclick = () => run("btn-start", async () => { await window.dc.request("server:start"); toast("Server started."); }, "Starting…");
  $("btn-stop").onclick = () => run("btn-stop", async () => { await window.dc.request("server:stop"); toast("Server stopped."); }, "Stopping…");
  $("btn-open").onclick = () => run("btn-open", async () => { await window.dc.request("server:open"); toast("Opening app…"); }, "Opening…");
  $("btn-kev").onclick = () => run("btn-kev", async () => { const r = await window.dc.request("kev:update"); toast(`KEV updated: v${r.catalogVersion} (${r.count}).`); }, "Updating…");
  $("btn-nvd").onclick = () => run("btn-nvd", async () => { const r = await window.dc.request("nvd:refresh-all"); toast(r.total ? `NVD refreshed: ${r.refreshed}/${r.total}${r.failed ? ` (${r.failed} failed)` : ""}.` : "No CVEs with a real id to refresh."); }, "Refreshing NVD…");
  $("btn-save-llm").onclick = () => run("btn-save-llm", async () => {
    const body = { provider: $("llm-provider").value, api_key: $("llm-key").value, model: $("llm-model").value.trim() };
    if (!body.api_key) delete body.api_key;
    await window.dc.request("llm:set", body); $("llm-key").value = ""; toast("LLM settings saved.");
  }, "Saving…");
  $("btn-save-cfg").onclick = () => run("btn-save-cfg", async () => {
    await window.dc.request("config:set", {
      app_name: $("cfg-name").value.trim(),
      poc_runner_image: $("cfg-image").value.trim(),
      docker_timeout: Number($("cfg-docker-timeout").value) || undefined,
      poc_timeout: Number($("cfg-poc-timeout").value) || undefined,
    });
    await window.dc.request("prefs:set", { dockerEnabled: $("pref-docker").checked, pocEnabled: $("pref-poc").checked });
    toast(serverUp ? "Saved and applied." : "Saved — takes effect when you start the server.");
  }, "Saving…");

  $("btn-save-port").onclick = () => run("btn-save-port", async () => {
    const raw = $("cfg-port").value.trim();
    const port = raw ? Number(raw) : undefined;
    if (raw && !(Number.isInteger(port) && port >= 1 && port <= 65535)) { toast("Enter a port between 1 and 65535.", "err"); return; }
    const wasUp = serverUp;
    await window.dc.request("prefs:set", { port });
    if (wasUp) { await window.dc.request("server:restart"); toast("Port saved — server restarted on " + (port || 8700) + "."); }
    else toast("Port saved — takes effect when you start the server.");
  }, "Saving…");

  await loadLocalForms();

  window.dc.on("server:log", (line) => {
    const el = $("log");
    el.textContent = (el.textContent === "Server not started." ? "" : el.textContent + "\n") + line;
    el.scrollTop = el.scrollHeight;
  });
  window.dc.on("server:changed", refresh);

  await refresh();
});
