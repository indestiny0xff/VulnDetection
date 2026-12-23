"use strict";
// The only bridge the launcher page gets: a fixed list of named requests and
// an event feed. No Node, no generic channel.

const { contextBridge, ipcRenderer } = require("electron");

const REQUESTS = [
  "launcher:state",
  "server:start", "server:stop", "server:restart", "server:open", "server:status",
  "kev:update", "nvd:refresh-all", "config:get", "config:set", "prefs:get", "prefs:set",
  "startup:get", "startup:set", "llm:get", "llm:set",
  "app:openExternal",
];
const EVENTS = ["server:log", "server:changed"];

contextBridge.exposeInMainWorld("dc", {
  async request(name, ...args) {
    if (!REQUESTS.includes(name)) throw new Error("Unknown request");
    const reply = await ipcRenderer.invoke(name, ...args);
    if (!reply || !reply.ok) throw new Error((reply && reply.error) || "Something went wrong");
    return reply.value;
  },
  on(name, cb) {
    if (!EVENTS.includes(name) || typeof cb !== "function") return;
    ipcRenderer.on(name, (_e, payload) => cb(payload));
  },
});
