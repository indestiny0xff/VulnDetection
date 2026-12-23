"use strict";
// VulnDetection desktop launcher.
//
// Shows a control-center window first: start/stop the
// local server, update the KEV catalogue, configure the LLM and branding, then
// open the app. The server binds to loopback only.

const { app, BrowserWindow, shell, ipcMain } = require("electron");
const { spawn } = require("node:child_process");
const http = require("node:http");
const path = require("node:path");
const fs = require("node:fs");

const HOST = "127.0.0.1";
// The port is user-configurable from the launcher (saved in launcher.json), so
// it is resolved dynamically rather than fixed at load. Env still wins as a
// one-off override; otherwise the saved preference, otherwise 8700.
function getPort() {
  const p = Number((readPrefs() || {}).port);
  if (Number.isInteger(p) && p >= 1 && p <= 65535) return p;
  return Number(process.env.DETECT_PORT) || 8700;
}
function base() { return `http://${HOST}:${getPort()}`; }

let serverProc = null;
let launcher = null;
let appWin = null;
let logTail = [];

// ── server process ───────────────────────────────────────────────────────────

function serverDir() {
  const packaged = path.join(process.resourcesPath || "", "server");
  if (fs.existsSync(path.join(packaged, "app", "main.py"))) return packaged;
  return path.join(__dirname, "..", "..", "..");
}

function isPackaged() {
  return serverDir() === path.join(process.resourcesPath || "", "server");
}

function venvPython(venv) {
  return process.platform === "win32" ? path.join(venv, "Scripts", "python.exe") : path.join(venv, "bin", "python");
}

// Run a command to completion. Never rejects: a missing program gives code -1.
function runCmd(cmd, args, log) {
  return new Promise((resolve) => {
    let out = "";
    let proc;
    try { proc = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], windowsHide: true }); }
    catch { resolve({ code: -1, out }); return; }
    const onData = (d) => { out += d; if (log) pushLog(String(d).trimEnd()); };
    proc.stdout.on("data", onData);
    proc.stderr.on("data", onData);
    proc.on("error", () => resolve({ code: -1, out }));
    proc.on("exit", (code) => resolve({ code, out }));
  });
}

async function findBasePython() {
  const candidates = process.platform === "win32"
    ? [["py", "-3"], ["python"], ["python3"]]
    : [["python3.13"], ["python3.12"], ["python3"], ["python"]];
  const probe = ["-c", "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)"];
  for (const [cmd, ...pre] of candidates) {
    if ((await runCmd(cmd, [...pre, ...probe])).code === 0) return [cmd, ...pre];
  }
  return null;
}

// The Python that runs the server. A source checkout uses the project's .venv
// (created by the CLI launcher). An installed app has no Python of its own, so
// the first start creates a virtualenv in the user's app-data folder and
// installs the dependencies there; later starts reuse it.
async function resolvePython(dir) {
  if (process.env.DETECT_PYTHON) return process.env.DETECT_PYTHON;
  const local = venvPython(path.join(dir, ".venv"));
  if (fs.existsSync(local)) return local;

  const venv = path.join(app.getPath("userData"), "venv");
  const py = venvPython(venv);
  if (!fs.existsSync(py)) {
    const base = await findBasePython();
    if (!base) throw new Error("Python 3.12 or newer is required. Install it from python.org, then start the server again.");
    pushLog("First start: creating the Python environment…");
    const made = await runCmd(base[0], [...base.slice(1), "-m", "venv", venv], true);
    if (made.code !== 0 || !fs.existsSync(py)) throw new Error("Could not create the Python environment. See the log below.");
  }
  const requirements = path.join(dir, "requirements.txt");
  const stamp = path.join(venv, ".deps-installed");
  if (fs.existsSync(requirements)) {
    const wanted = fs.readFileSync(requirements, "utf8");
    const have = fs.existsSync(stamp) ? fs.readFileSync(stamp, "utf8") : null;
    if (have !== wanted) {
      pushLog("Installing the server dependencies (a few minutes, once)…");
      const pip = await runCmd(py, ["-m", "pip", "install", "--disable-pip-version-check", "-r", requirements], true);
      if (pip.code !== 0) throw new Error("Could not install the server dependencies. Check your internet connection and the log below.");
      fs.writeFileSync(stamp, wanted);
    }
  }
  return py;
}

// An installed app has no .env: keep the data and the key that encrypts saved
// API keys in the user's app-data folder so they survive restarts and updates.
function packagedEnv() {
  const home = app.getPath("userData");
  const env = {};
  if (!process.env.DETECT_DATA_DIR) env.DETECT_DATA_DIR = path.join(home, "data");
  if (!process.env.DETECT_SECRET) {
    const file = path.join(home, "secret");
    if (!fs.existsSync(file)) {
      fs.mkdirSync(home, { recursive: true });
      fs.writeFileSync(file, require("node:crypto").randomBytes(32).toString("hex"), { mode: 0o600 });
    }
    env.DETECT_SECRET = fs.readFileSync(file, "utf8").trim();
  }
  return env;
}

function httpGet(url, timeoutMs) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, { timeout: timeoutMs || 1500 }, (res) => {
      let body = "";
      res.on("data", (d) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode || 0, body }));
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
  });
}

function httpJson(method, pathname, payload) {
  return new Promise((resolve, reject) => {
    const data = payload ? JSON.stringify(payload) : null;
    const req = http.request(
      base() + pathname,
      { method, timeout: 70000, headers: data ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(data) } : {} },
      (res) => {
        let body = "";
        res.on("data", (d) => (body += d));
        res.on("end", () => {
          let parsed = {};
          try { parsed = body ? JSON.parse(body) : {}; } catch {}
          if ((res.statusCode || 0) >= 400) return reject(new Error(parsed.detail || `HTTP ${res.statusCode}`));
          resolve(parsed);
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    if (data) req.write(data);
    req.end();
  });
}

async function serverUp() {
  try { return (await httpGet(`${base()}/api/health`, 1200)).status < 500; } catch { return false; }
}

async function waitForServer(tries) {
  for (let i = 0; i < (tries || 60); i++) {
    if (await serverUp()) return true;
    await new Promise((r) => setTimeout(r, 1000));
  }
  return false;
}

function pushLog(line) {
  logTail.push(line);
  if (logTail.length > 300) logTail = logTail.slice(-300);
  send("server:log", line);
}

// ── config the launcher can edit before the server starts ────────────────────
// The server reads appconfig.json at startup; letting the launcher read and
// write it on disk means the operator can tune the Docker knobs before the
// first launch, not only once the server is already up.

function dataDir() {
  if (process.env.DETECT_DATA_DIR) return process.env.DETECT_DATA_DIR;
  return isPackaged() ? path.join(app.getPath("userData"), "data") : path.join(serverDir(), "data");
}

const APP_CONFIG_DEFAULTS = { app_name: "VulnDetection", accent: "black",
  poc_runner_image: "python:3.11-slim", docker_timeout: 300, poc_timeout: 240 };
const APP_CONFIG_FIELDS = Object.keys(APP_CONFIG_DEFAULTS);

function readAppConfig() {
  const base = { ...APP_CONFIG_DEFAULTS };
  try {
    const saved = JSON.parse(fs.readFileSync(path.join(dataDir(), "appconfig.json"), "utf8"));
    for (const k of APP_CONFIG_FIELDS) if (saved[k] !== undefined) base[k] = saved[k];
  } catch {}
  return base;
}

function writeAppConfig(values) {
  const cur = readAppConfig();
  for (const k of APP_CONFIG_FIELDS) {
    if (values[k] !== undefined && values[k] !== null && values[k] !== "") cur[k] = values[k];
  }
  cur.docker_timeout = Number(cur.docker_timeout) || APP_CONFIG_DEFAULTS.docker_timeout;
  cur.poc_timeout = Number(cur.poc_timeout) || APP_CONFIG_DEFAULTS.poc_timeout;
  fs.mkdirSync(dataDir(), { recursive: true });
  fs.writeFileSync(path.join(dataDir(), "appconfig.json"), JSON.stringify(cur, null, 2));
  return cur;
}

// Launcher-only preferences (the Docker / PoC enable switches, which are env
// settings the server reads at startup, not part of appconfig.json).
function prefsFile() { return path.join(app.getPath("userData"), "launcher.json"); }
function readPrefs() {
  try { return { dockerEnabled: true, pocEnabled: true, ...JSON.parse(fs.readFileSync(prefsFile(), "utf8")) }; }
  catch { return { dockerEnabled: true, pocEnabled: true }; }
}
function writePrefs(values) {
  const cur = { ...readPrefs(), ...values };
  if ("port" in cur) {
    const p = Number(cur.port);
    if (Number.isInteger(p) && p >= 1 && p <= 65535) cur.port = p; else delete cur.port;
  }
  fs.mkdirSync(app.getPath("userData"), { recursive: true });
  fs.writeFileSync(prefsFile(), JSON.stringify(cur, null, 2));
  return cur;
}

// ── start on sign-in ──────────────────────────────────────────────────────────
// One mechanism per OS, matched to what the Windows installer writes, so the
// toggle and the installer option stay in agreement.
const WIN_RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const WIN_RUN_NAME = "VulnDetection";

function linuxAutostartFile() {
  return path.join(app.getPath("home"), ".config", "autostart", "vulndetection.desktop");
}

async function startupState() {
  if (process.platform === "linux") return { supported: true, enabled: fs.existsSync(linuxAutostartFile()) };
  if (process.platform === "win32") {
    const r = await runCmd("reg", ["query", WIN_RUN_KEY, "/v", WIN_RUN_NAME]);
    return { supported: true, enabled: r.code === 0 };
  }
  return { supported: true, enabled: app.getLoginItemSettings().openAtLogin };
}

async function setStartup(enabled) {
  if (process.platform === "linux") {
    const file = linuxAutostartFile();
    if (enabled) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      const exec = process.env.APPIMAGE || process.execPath;
      fs.writeFileSync(file, `[Desktop Entry]\nType=Application\nName=VulnDetection\nExec="${exec}"\nX-GNOME-Autostart-enabled=true\n`);
    } else { try { fs.unlinkSync(file); } catch {} }
  } else if (process.platform === "win32") {
    if (enabled) await runCmd("reg", ["add", WIN_RUN_KEY, "/v", WIN_RUN_NAME, "/t", "REG_SZ", "/d", process.execPath, "/f"]);
    else await runCmd("reg", ["delete", WIN_RUN_KEY, "/v", WIN_RUN_NAME, "/f"]);
  } else {
    app.setLoginItemSettings({ openAtLogin: !!enabled });
  }
  return startupState();
}

let starting = null;

function startServer() {
  if (serverProc) return Promise.resolve(serverProc);
  if (!starting) starting = launchServer().finally(() => { starting = null; });
  return starting;
}

async function launchServer() {
  const dir = serverDir();
  const py = await resolvePython(dir);
  const prefs = readPrefs();
  const port = getPort();
  const env = {
    ...process.env, ...(isPackaged() ? packagedEnv() : {}),
    DETECT_HOST: HOST, DETECT_PORT: String(port),
    DETECT_DOCKER_ENABLED: prefs.dockerEnabled ? "true" : "false",
    DETECT_POC_ENABLED: prefs.pocEnabled ? "true" : "false",
  };
  const proc = spawn(py, ["-m", "uvicorn", "app.main:app", "--host", HOST, "--port", String(port)], {
    cwd: dir, env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true,
  });
  proc.on("error", (e) => { pushLog(`[could not start the server: ${e.message}]`); if (serverProc === proc) serverProc = null; });
  proc.stdout.on("data", (d) => pushLog(String(d).trimEnd()));
  proc.stderr.on("data", (d) => pushLog(String(d).trimEnd()));
  proc.on("exit", (code) => { pushLog(`[server exited ${code}]`); if (serverProc === proc) serverProc = null; send("server:changed"); });
  serverProc = proc;
  return proc;
}

function stopServer() {
  if (serverProc && !serverProc.killed) {
    try { serverProc.kill(); } catch {}
    serverProc = null;
  }
}

// ── windows ───────────────────────────────────────────────────────────────────

// The app icon (the radar favicon). Windows and macOS take it from the packaged
// binary; Linux needs it set on the window explicitly.
const APP_ICON = path.join(__dirname, "..", "..", "build", "icon.png");

function createLauncher() {
  if (launcher && !launcher.isDestroyed()) { launcher.show(); launcher.focus(); return launcher; }
  launcher = new BrowserWindow({
    width: 940, height: 720, minWidth: 720, minHeight: 560,
    title: "VulnDetection", backgroundColor: "#000000", show: false,
    icon: APP_ICON,
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "..", "preload", "preload.js"),
      contextIsolation: true, nodeIntegration: false, sandbox: true,
    },
  });
  launcher.loadFile(path.join(__dirname, "..", "renderer", "launcher.html"));
  launcher.once("ready-to-show", () => launcher.show());
  launcher.webContents.on("will-navigate", (e) => e.preventDefault());
  launcher.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  launcher.on("closed", () => { launcher = null; });
  return launcher;
}

function openApp() {
  if (appWin && !appWin.isDestroyed()) { appWin.show(); appWin.focus(); return; }
  appWin = new BrowserWindow({
    width: 1280, height: 860, minWidth: 900, minHeight: 600,
    backgroundColor: "#000000", title: "VulnDetection", icon: APP_ICON,
    webPreferences: { contextIsolation: true, nodeIntegration: false },
  });
  appWin.setMenuBarVisibility(false);
  // window.open / target=_blank: app pages stay in-window, the internet opens
  // in the system browser (never inside the app).
  const origin = base();
  appWin.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith(origin)) { appWin.loadURL(url); return { action: "deny" }; }
    if (/^https?:\/\//.test(url)) shell.openExternal(url);
    return { action: "deny" };
  });
  // Direct navigations (clicking an <a>): keep same-origin inside the window;
  // send any external link to the system browser so the app never leaves the app.
  appWin.webContents.on("will-navigate", (event, url) => {
    if (url.startsWith(origin)) return; // in-app page (home, KEV, Logs, Docs, API)
    event.preventDefault();
    if (/^https?:\/\//.test(url)) shell.openExternal(url);
  });
  appWin.loadURL(origin);
  appWin.on("closed", () => { appWin = null; });
}

function send(channel, payload) {
  if (launcher && !launcher.isDestroyed()) launcher.webContents.send(channel, payload);
}

// ── bridge ────────────────────────────────────────────────────────────────────

function handle(channel, fn) {
  ipcMain.handle(channel, async (event, ...args) => {
    if (!launcher || event.sender !== launcher.webContents) return { ok: false, error: "Not allowed" };
    try { return { ok: true, value: await fn(...args) }; }
    catch (e) { return { ok: false, error: e && e.message ? e.message : "Something went wrong" }; }
  });
}

function registerBridge() {
  handle("launcher:state", async () => ({
    version: app.getVersion(), platform: process.platform, base: base(), port: getPort(),
    serverUp: await serverUp(), logs: logTail.slice(-120),
  }));
  handle("server:status", async () => {
    const up = await serverUp();
    let dash = null;
    if (up) { try { dash = await httpJson("GET", "/api/dashboard"); } catch {} }
    return { up, dashboard: dash };
  });
  handle("server:start", async () => {
    if (!(await serverUp())) await startServer();
    const ok = await waitForServer(60);
    send("server:changed");
    if (!ok) throw new Error("The server did not come up. See the log below.");
    return true;
  });
  handle("server:stop", async () => { stopServer(); send("server:changed"); return true; });
  handle("server:restart", async () => {
    stopServer();
    await new Promise((r) => setTimeout(r, 600));  // let the old port free up
    await startServer();
    const ok = await waitForServer(60);
    send("server:changed");
    if (!ok) throw new Error("The server did not come back up. See the log below.");
    return true;
  });
  handle("server:open", async () => {
    if (!(await serverUp())) throw new Error("Start the server first.");
    openApp();
    return true;
  });
  handle("kev:update", () => httpJson("POST", "/api/kev/update", {}));
  handle("nvd:refresh-all", () => httpJson("POST", "/api/nvd/refresh_all", {}));
  // Config is read/written on disk so it can be tuned before the server starts;
  // when the server is up the change is also pushed so it applies live.
  handle("config:get", async () => ((await serverUp()) ? httpJson("GET", "/api/config").catch(readAppConfig) : readAppConfig()));
  handle("config:set", async (values) => {
    const saved = writeAppConfig(values || {});
    if (await serverUp()) { try { await httpJson("POST", "/api/config", values || {}); } catch {} }
    return saved;
  });
  handle("prefs:get", () => readPrefs());
  handle("prefs:set", (values) => writePrefs(values || {}));
  handle("startup:get", () => startupState());
  handle("startup:set", (v) => setStartup(!!(v && v.enabled)));
  handle("llm:get", () => httpJson("GET", "/api/providers"));
  handle("llm:set", (values) => httpJson("POST", "/api/settings/llm", values || {}));
  handle("app:openExternal", (url) => { if (/^https?:\/\//.test(String(url))) shell.openExternal(String(url)); return true; });
}

// ── lifecycle ───────────────────────────────────────────────────────────────

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on("second-instance", createLauncher);
  app.whenReady().then(() => {
    registerBridge();
    createLauncher();
    app.on("activate", () => { if (BrowserWindow.getAllWindows().length === 0) createLauncher(); });
  });
  app.on("window-all-closed", () => { stopServer(); if (process.platform !== "darwin") app.quit(); });
  app.on("before-quit", stopServer);
  process.on("exit", stopServer);
}
