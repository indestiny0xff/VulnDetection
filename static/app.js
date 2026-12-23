"use strict";

const api = {
  async get(u){ const r = await fetch(u); if(!r.ok) throw await err(r); return r.json(); },
  async post(u,b){ const r = await fetch(u,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)}); if(!r.ok) throw await err(r); return r.json(); },
  async del(u){ const r = await fetch(u,{method:"DELETE"}); if(!r.ok) throw await err(r); return r.json(); },
};
async function err(r){ let d={}; try{d=await r.json();}catch{} return new Error(d.detail || `HTTP ${r.status}`); }
const esc = s => String(s??"").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

const state = {
  cves: [], providers: [],
  selected: null, cve: null, pack: null, tab: "summary",
  lab: null,            // last generated/launched lab
  capture: null,        // last log-diff / poc capture
  pocs: null,           // nomi-sec search results
  pocPrep: null,        // prepared PoC (cloned)
  chat: [],             // assistant history
  agent: "general",     // selected chat agent
  agents: null,         // roster (loaded once)
  dash: null,           // dashboard status
  homeQ: "",            // home filter query
};

const UI = {
  async init(){
    try { const h = await api.get("/api/health"); this.setLlmPill(h.llm_configured, h.llm_model); }
    catch { this.setLlmPill(false); }
    try { state.providers = (await api.get("/api/providers")).providers; } catch {}
    this.syncModeIcon(); this.markAccent();
    this.initDrawerResize();
    await this.loadCves();
    this.loadDashboard();
    const qp = new URLSearchParams(location.search).get("cve");
    if(qp) this.ensureCve(qp);
  },
  async ensureCve(id){
    id=id.trim(); if(!/^CVE-\d{4}-\d+$/i.test(id)){ return; }
    try {
      if(!state.cves.some(c=>c.cve_id.toUpperCase()===id.toUpperCase())){
        await api.post("/api/cves",{cve_id:id,title:"",description:"",tags:[]});
        try{ await api.post(`/api/cves/${encodeURIComponent(id)}/nvd`,{}); }catch(e){}
        await this.loadCves();
      }
      this.selectCve(id);
    } catch(e){ toast(e.message,"err"); }
  },

  // ── accent theme ───────────────────────────────────────────────────────
  toggleThemeMenu(ev){ ev.stopPropagation(); const m=document.getElementById("theme-menu"); const open=m.classList.toggle("open"); ev.currentTarget.setAttribute("aria-expanded",open); },
  setAccent(name){ document.documentElement.setAttribute("data-accent",name); try{localStorage.setItem("dc-accent",name);}catch(e){} this.markAccent(); document.getElementById("theme-menu").classList.remove("open"); },
  markAccent(){ const cur=document.documentElement.getAttribute("data-accent")||"black";
    document.querySelectorAll("#theme-list button").forEach(b=>b.classList.toggle("active",b.getAttribute("data-accent")===cur)); },

  // ── theme ────────────────────────────────────────────────────────────────
  toggleMode(){
    const root = document.documentElement;
    const light = root.getAttribute("data-theme") === "light";
    if (light){ root.removeAttribute("data-theme"); localStorage.setItem("dc-mode","dark"); }
    else { root.setAttribute("data-theme","light"); localStorage.setItem("dc-mode","light"); }
    document.querySelector('meta[name=theme-color]')?.setAttribute("content", light ? "#000000" : "#ffffff");
    this.syncModeIcon();
  },
  syncModeIcon(){
    const light = document.documentElement.getAttribute("data-theme") === "light";
    const ico = document.getElementById("mode-ico");
    if (ico) ico.innerHTML = light
      ? '<circle cx="12" cy="12" r="4.5"/><path d="M12 2v2M12 20v2M4 12H2M22 12h-2M5 5l1.5 1.5M17.5 17.5 19 19M19 5l-1.5 1.5M6.5 17.5 5 19"/>'
      : '<path d="M21 12.8A9 9 0 1 1 11.2 3 7 7 0 0 0 21 12.8z"/>';
  },

  // ── mobile sidebar ─────────────────────────────────────────────────────
  toggleSidebar(){ const s=document.getElementById("side"); const open=s.classList.toggle("show"); document.getElementById("scrim").classList.toggle("show",open); },
  closeSidebar(){ document.getElementById("side").classList.remove("show"); document.getElementById("scrim").classList.remove("show"); },

  setLlmPill(ok, model){
    const p = document.getElementById("llm-pill");
    p.className = "pill " + (ok ? "ok" : "");
    p.innerHTML = `<span class="d"></span>${ok ? esc(model||"ready") : "no LLM"}`;
  },

  async loadCves(){ state.cves = (await api.get("/api/cves")).cves; if(!state.selected) this.renderHome(); },

  // ── home: filter bar + clickable CVE cards ────────────────────────────────
  renderHome(){
    const main = document.getElementById("main");
    main.innerHTML = `
      <div class="home-head"><h1>CVE Catalogue</h1><div class="sub"><span id="home-count"></span> · click a card to generate detection content</div></div>
      <div class="search home-search">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>
        <input id="home-search" placeholder="Filter by CVE, product, tag…" oninput="UI.filterHome()"/>
      </div>
      <div class="cve-grid" id="cve-grid"></div>`;
    const inp = document.getElementById("home-search"); if(inp) inp.value = state.homeQ || "";
    this.filterHome();
  },
  homeCards(q){
    const items = state.cves.filter(c => !q || (c.cve_id+" "+(c.title||"")+" "+(c.tags||[]).join(" ")).toLowerCase().includes(q));
    const html = items.map(c => {
      const sev = (c.nvd && c.nvd.cvss && c.nvd.cvss.severity) ? c.nvd.cvss.severity : "";
      const score = (c.nvd && c.nvd.cvss && c.nvd.cvss.score!=null) ? c.nvd.cvss.score : null;
      return `<div class="cve-card" onclick="UI.selectCve('${esc(c.cve_id)}')">
        <button class="cve-del" title="Remove this CVE from the catalogue" onclick="event.stopPropagation();UI.deleteCve('${esc(c.cve_id)}')">×</button>
        <div class="top"><span class="cid">${esc(c.cve_id)}</span>${sev?`<span class="sev ${esc(sev.toLowerCase())}">${esc(sev)}</span>`:''}</div>
        <div class="ttl">${esc(c.title||"—")}</div>
        <div class="tagrow">${(c.tags||[]).slice(0,4).map(t=>`<span class="tag ${/needs-details|target/.test(t)?'warn':''}">${esc(t)}</span>`).join("")}</div>
        <div class="foot">${score!=null?`<span class="score ${esc((sev||'').toLowerCase())}">CVSS ${esc(score)}</span>`:''}
          ${c.pack_count?`<span class="badge">${c.pack_count} pack${c.pack_count>1?'s':''}</span>`:'<span class="muted" style="font-size:.7rem">no pack yet</span>'}</div>
      </div>`;}).join("");
    return { html, n: items.length };
  },
  filterHome(){
    const q = (document.getElementById("home-search")?.value || "").toLowerCase();
    state.homeQ = q;
    const { html, n } = this.homeCards(q);
    const grid = document.getElementById("cve-grid"); if(grid) grid.innerHTML = html || '<div class="empty">No CVEs match your filter.</div>';
    const cnt = document.getElementById("home-count"); if(cnt) cnt.textContent = `${n} vulnerabilit${n===1?'y':'ies'}`;
  },

  // Branding only — the control center (launch/update/config) lives in the
  // desktop launcher now, not in the app page.
  async loadDashboard(){
    try { const d = await api.get("/api/dashboard"); if(d.app_name) this.applyName(d.app_name); }
    catch(e){ /* best-effort */ }
  },
  applyName(name){
    document.title = name;
    const b=document.querySelector(".brand span"); if(!b) return;
    // Two-tone wordmark: split at the camelCase boundary (VulnDetection ->
    // "Vuln" + "Detection"), matching the static pages. Single-word names render whole.
    const m = String(name).match(/^([A-Za-z][a-z0-9]*)([A-Z].*)$/);
    b.innerHTML = (m && m[2]) ? `<b>${esc(m[1])}</b><b class="b2">${esc(m[2])}</b>` : `<b>${esc(name)}</b>`;
  },

  goHome(){ state.selected=null; state.pack=null; state.lab=null; state.capture=null; this.renderHome(); this.closeSidebar(); },
  async deleteCve(id){
    if(!confirm(`Remove ${id} from the catalogue?\n\nThis deletes its packs, captures, validations and lab files too. This cannot be undone.`)) return;
    try{
      await api.del("/api/cves/"+encodeURIComponent(id));
      if(state.selected===id){ this.goHome(); }
      await this.loadCves();
      this.filterHome();
      toast(`${id} removed from the catalogue.`);
    }catch(e){ toast(e.message||"Delete failed","err"); }
  },

  async selectCve(id){
    state.selected = id; state.pack = null; state.tab = "summary"; state.lab = null; state.capture = null; state.pocs = null; state.pocPrep = null;
    this.closeSidebar();
    state.cve = await api.get("/api/cves/" + encodeURIComponent(id));
    this.renderCveDetail();
  },

  renderCveDetail(){
    const cve = state.cve;
    const needs = (cve.tags||[]).includes("needs-details");
    const isCve = /^CVE-\d{4}-\d+$/i.test(cve.cve_id);
    const main = document.getElementById("main");
    main.innerHTML = `
      ${this.nvdCard(cve, isCve)}
      <div class="card">
        <div class="cardhead"><h3>${esc(cve.cve_id)}</h3></div>
        <div class="sub">${esc(cve.title||"")}</div>
        <div class="kv"><div class="k">Description</div><div class="v">${esc(cve.description||"—")}</div></div>
        ${needs?'<div class="note warn">Placeholder target — click <b>Edit</b> and fill in the real product/version/CVE for accurate content.</div>':''}
        <div class="btn-row" style="margin-top:1rem">
          <button class="btn primary" id="gen-btn" onclick="UI.generate()">Generate detection pack</button>
          <button class="btn" onclick="UI.editCve()">Edit</button>
          <button class="btn ghost" onclick="UI.openAssistant()">Ask AI</button>
        </div>
        <div class="sub" style="margin-top:.8rem">…or generate a single element${state.pack?' (updates the open pack)':''}:</div>
        <div class="btn-row" style="margin-top:.35rem;flex-wrap:wrap">
          ${[["overview","Overview"],["sigma","Sigma"],["suricata","Suricata"],["falco","Falco"],["hunting","Hunting"],["eventlog","Event logs"],["check","Discovery check"],["mitigations","Mitigations"],["references","References"]]
            .map(([k,l])=>`<button class="btn sm ghost" data-sec="${k}" onclick="UI.generateSection('${k}')">${l}</button>`).join("")}
        </div>
      </div>
      ${this.labCard(cve)}
      ${this.pocCard()}
      ${(cve.packs&&cve.packs.length)?`<div class="card"><h3>Previous packs</h3><div class="sub">${cve.packs.length} generated</div>
        ${cve.packs.map(p=>`<div class="btn-row" style="justify-content:space-between;border-bottom:1px solid var(--border);padding:.45rem 0">
          <div style="font-family:var(--mono);font-size:.74rem">${esc(p.run_id)} <span class="muted">· ${esc(p.vuln_class||'')}</span></div>
          <div class="btn-row"><button class="btn sm" onclick="UI.openPack('${esc(cve.cve_id)}','${esc(p.run_id)}')">Open</button>
          <button class="btn sm ghost danger" title="Delete this pack" onclick="UI.deletePack('${esc(cve.cve_id)}','${esc(p.run_id)}')">Delete</button></div></div>`).join("")}</div>`:''}
      ${this.capturesCard(cve)}
      <div id="pack-area"></div>`;
  },

  // ── Captured telemetry / log diffs ──────────────────────────────────────
  capturesCard(cve){
    const caps = cve.captures||[];
    if(!caps.length) return '';
    const badge=(c)=>{
      const parts=[`<b>${c.added_count}</b> new lines`];
      const files=(c.log_paths||[]).length;
      if(files) parts.push(`${files} log file${files>1?'s':''}${c.log_paths_source==='ai-guess'?' (AI-guessed)':''}`);
      if(c.has_pcap) parts.push('pcap');
      if(c.is_poc) parts.push(`PoC exit ${c.poc_exit}`);
      else if(c.check_verdict) parts.push(c.check_verdict.vulnerable===true?'vulnerable':c.check_verdict.vulnerable===false?'not vulnerable':'inconclusive');
      return parts.join(' · ');
    };
    return `<div class="card"><h3>Captured telemetry <span class="muted" style="font-weight:600;font-size:.72rem">(log diffs)</span></h3>
      <div class="sub">${caps.length} capture${caps.length>1?'s':''} from PoC runs and discovery checks against the lab. Open one to see the real log diff.</div>
      ${caps.map(c=>`<div class="btn-row" style="justify-content:space-between;align-items:flex-start;border-bottom:1px solid var(--border);padding:.5rem 0">
        <div style="min-width:0">
          <div style="font-size:.76rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(c.action||'capture')}</div>
          <div class="muted" style="font-size:.68rem;margin-top:.15rem">${esc((c.created_at||'').slice(0,19).replace('T',' '))} · ${badge(c)}</div>
        </div>
        <button class="btn sm" onclick="UI.openCapture('${esc(c.capture_id)}')">View diff</button></div>`).join("")}
      <div id="capture-view" style="margin-top:.2rem"></div></div>`;
  },

  async openCapture(id){
    const view=document.getElementById("capture-view");
    if(view) view.innerHTML='<div class="muted" style="font-size:.74rem;padding:.6rem 0"><span class="spinner w"></span>Loading diff…</div>';
    try{
      const cap=await api.get(`/api/cves/${encodeURIComponent(state.selected)}/captures/${encodeURIComponent(id)}`);
      state.capture=cap;
      if(view){ view.innerHTML=this.logDiffBody(cap); view.scrollIntoView({behavior:"smooth",block:"nearest"}); }
    }catch(e){ toast(e.message,"err"); if(view) view.innerHTML=''; }
  },

  // ── NVD card ────────────────────────────────────────────────────────────
  nvdCard(cve, isCve){
    const n = cve.nvd;
    if (!n){
      return `<div class="card"><div class="cardhead"><h3>NVD</h3><div class="spacer"></div>
        ${isCve?`<button class="btn sm" id="nvd-btn" onclick="UI.enrichNvd()">Fetch from NVD</button>`:`<span class="muted" style="font-size:.74rem">Not a real CVE id</span>`}</div>
        <div class="sub">National Vulnerability Database summary, CVSS and affected versions.</div></div>`;
    }
    const c = n.cvss||{};
    return `<div class="card">
      <div class="cardhead"><h3>NVD</h3><div class="spacer"></div>
        <span class="muted" style="font-size:.72rem">${esc((n.published||'').slice(0,10))} · ${esc(n.status||'')}</span>
        <button class="btn sm ghost" onclick="UI.enrichNvd()">Refresh</button></div>
      <div class="nvd">
        <div class="cvss"><div class="n">${c.score??'—'}</div><div class="l">${esc(c.severity||'CVSS')}</div></div>
        <div>
          <div class="v" style="font-size:.86rem">${esc(n.summary||'')}</div>
          ${n.latest_vulnerable_version?`<div class="verlist"><span class="verchip">Latest vulnerable: <b>${esc(n.latest_vulnerable_version)}</b></span>
            ${(n.cwe||[]).slice(0,3).map(w=>`<span class="verchip">${esc(w)}</span>`).join("")}</div>`:''}
        </div>
      </div>
      ${(n.affected&&n.affected.length)?`<div style="margin-top:.8rem"><div class="k" style="font-size:.7rem;text-transform:uppercase;color:var(--muted);font-weight:700;margin-bottom:.3rem">Affected</div>
        <div class="verlist">${n.affected.slice(0,8).map(a=>`<span class="verchip">${esc(a.vendor)}/${esc(a.product)} <b>${esc(a.range)}</b></span>`).join("")}</div></div>`:''}
      ${c.vector?`<div class="note" style="font-family:var(--mono);font-size:.7rem">${esc(c.vector)}</div>`:''}
      ${(n.references&&n.references.length)?`<details style="margin-top:.6rem"><summary class="muted" style="cursor:pointer;font-size:.74rem">${n.references.length} references</summary>
        <ul class="clean" style="margin-top:.4rem">${n.references.map(r=>`<li><a href="${esc(r)}" target="_blank" rel="noopener">${esc(r)}</a></li>`).join("")}</ul></details>`:''}
    </div>`;
  },

  async enrichNvd(){
    const btn = document.getElementById("nvd-btn");
    if (btn){ btn.disabled=true; btn.innerHTML='<span class="spinner"></span>Fetching'; }
    try { await api.post(`/api/cves/${encodeURIComponent(state.selected)}/nvd`, {});
      await this.loadCves(); state.cve = await api.get("/api/cves/"+encodeURIComponent(state.selected));
      this.renderCveDetail(); toast("Enriched from NVD.");
    } catch(e){ toast(e.message,"err"); if(btn){btn.disabled=false;btn.textContent="Fetch from NVD";} }
  },

  // ── Docker lab ────────────────────────────────────────────────────────
  labCard(cve){
    const l = state.lab;
    const running = l && l.launched;
    const latest = (cve.nvd && cve.nvd.latest_vulnerable_version) || "";
    return `<div class="card">
      <div class="cardhead"><h3>Lab instance <span class="muted" style="font-weight:600;font-size:.72rem">(Docker)</span></h3><div class="spacer"></div>
        <button class="btn sm" id="lab-gen" onclick="UI.genLab()">Build vulnerable lab</button></div>
      <div class="sub">Spin up an intentionally-vulnerable container of the affected version to validate against. Loopback-only.</div>
      <div class="row" style="margin:.2rem 0 .1rem"><div class="field" style="flex:2;margin:0"><label>Version to build</label>
          <input id="lab-version" value="${esc(latest)}" placeholder="latest known vulnerable"/></div>
        <div class="field" style="flex:2;margin:0"><label>Product (optional)</label><input id="lab-product" placeholder="auto from NVD"/></div></div>
      <div class="note" style="margin-top:0">Defaults to the <b>latest known vulnerable version</b>${latest?` (<span style="font-family:var(--mono)">${esc(latest)}</span>)`:''} — change it to pin a specific version.</div>
      <div id="lab-body">${l?this.labBody(l):'<div class="note warn">These are intentionally-vulnerable containers for your own authorized lab. Review the compose before launching.</div>'}</div>
    </div>`;
  },
  labBody(l){
    return `<div class="kv" style="margin-bottom:.6rem">
        <div class="k">Image</div><div class="v" style="font-family:var(--mono)">${esc(l.image||'—')}</div>
        <div class="k">Port</div><div class="v">127.0.0.1:${(l.ports||[]).join(', ')||esc(l.declared_port||'?')}</div></div>
      ${l.notes?`<div class="note">${esc(l.notes)}</div>`:''}
      <div class="codehead" style="margin-top:.6rem"><span class="lbl">docker-compose.yml ${l.launched?'(ports forced to loopback)':'— edit it if you want before launching (ports are forced to loopback on launch)'}</span>
        <button class="btn sm" onclick="UI.copy(this)" data-code="${esc(l.compose||'')}">Copy</button></div>
      ${l.launched
        ? `<pre class="code" style="max-height:300px">${esc(l.compose||'')}</pre>`
        : `<textarea id="lab-compose-edit" class="code" spellcheck="false" style="width:100%;min-height:200px;height:280px;resize:vertical">${esc(l.compose||'')}</textarea>`}
      ${l.launched
        ? `<div class="verdict ${l.ok?'vuln':'unknown'}"><span class="ic">${l.ok?'▶':'!'}</span>
          ${l.ok?`Running — reach it at 127.0.0.1:${(l.ports||[]).join(', ')}`:'Launch reported an error (see output)'}</div>
        ${(l.stderr||l.stdout)?`<details><summary class="muted" style="cursor:pointer;font-size:.74rem">docker output</summary><pre class="code">${esc(l.stdout||'')}${l.stderr?'\n[stderr]\n'+esc(l.stderr):''}</pre></details>`:''}`
        : `<div class="note" style="margin-top:.6rem">The lab starts automatically when you run a check or a PoC — you don't need to launch it yourself.</div>`}
      <div class="btn-row" style="margin-top:.6rem">
        ${l.launched?`<button class="btn" onclick="UI.teardownLab()" title="docker compose down: removes the containers, volumes, networks and images this lab used">Tear down (containers + images)</button>`:''}
        ${state.pack?`<button class="btn" onclick="UI.useLabForValidation()">Validate check</button>
        <button class="btn primary" onclick="UI.captureLogDiff()">Run check &amp; diff logs</button>`:'<span class="muted" style="font-size:.74rem;align-self:center">Generate a pack to diff logs</span>'}</div>
      <div id="logdiff">${state.capture?this.logDiffBody(state.capture):''}</div>`;
  },
  async genLab(){
    const btn = document.getElementById("lab-gen");
    if(btn){btn.disabled=true;btn.innerHTML='<span class="spinner"></span>Designing lab…';}
    const version=(document.getElementById("lab-version")||{}).value||"";
    const product=(document.getElementById("lab-product")||{}).value||"";
    try { const r = await api.post("/api/lab/compose", {cve_id: state.selected, version: version.trim(), product: product.trim()});
      state.lab = {...r, launched:false}; this.refreshLab(); toast(`Lab compose ready (${r.image||'image'}) — it starts automatically when you run a check or PoC.`);
    } catch(e){ toast(e.message,"err"); } finally { if(btn){btn.disabled=false;btn.textContent="Build vulnerable lab";} }
  },
  async teardownLab(){
    try { await api.post("/api/lab/teardown", {cve_id: state.selected, lab_id: state.lab.lab_id});
      state.lab.launched=false; this.rerenderDetail(); toast("Lab torn down.");
    } catch(e){ toast(e.message,"err"); }
  },
  async useLabForValidation(){
    if(!(await this.ensureLabUp())) return;
    const port = (state.lab.ports||[])[0];
    document.getElementById("pack-area")?.scrollIntoView({behavior:"smooth"});
    setTimeout(()=>{ const h=document.getElementById("v-host"), p=document.getElementById("v-port");
      if(h) h.value="127.0.0.1"; if(p&&port) p.value=port; toast("Target set to the lab. Click Run check."); },300);
  },
  refreshLab(){ const b=document.getElementById("lab-body"); if(b&&state.lab) b.innerHTML=this.labBody(state.lab); },
  rerenderDetail(){ this.renderCveDetail(); if(state.pack) this.renderPack(false); },
  // Make sure a lab is running — designing and launching one automatically if
  // needed — so the user never has to click a separate "launch" button first.
  async ensureLabUp(){
    if(state.lab && state.lab.launched) return true;
    try{
      if(!state.lab || !state.lab.compose){ toast("Designing a lab for this CVE…"); await this.genLab(); }
      if(!state.lab || !state.lab.compose){ toast("Could not prepare a lab — build one in the Lab card.","err"); return false; }
      toast("Starting the lab — pulling images can take a while…");
      const edited=(document.getElementById("lab-compose-edit")||{}).value;
      if(edited&&edited.trim()) state.lab.compose=edited;
      const r=await api.post("/api/lab/launch",{cve_id:state.selected,compose:state.lab.compose,ports:state.lab.ports});
      state.lab={...state.lab,...r,launched:!!r.ok}; this.refreshLab();
      if(!r.ok){ toast("Lab launch error — see the Lab card.","err"); return false; }
      toast("Lab is up."); return true;
    }catch(e){ toast(e.message,"err"); return false; }
  },

  async captureLogDiff(){
    if(!state.pack){ toast("Generate a pack first.","err"); return; }
    if(!(await this.ensureLabUp())) return;
    const port=(state.lab.ports||[])[0];
    if(!port){ toast("No lab port.","err"); return; }
    toast("Capturing baseline, probing, diffing logs…");
    try {
      const r=await api.post("/api/lab/logdiff",{cve_id:state.selected,lab_id:state.lab.lab_id,run_id:state.pack.run_id,host:"127.0.0.1",port});
      state.capture=r; this.refreshLab();
      document.getElementById("logdiff")?.scrollIntoView({behavior:"smooth"});
    } catch(e){ toast(e.message,"err"); }
  },
  // ── PoC runner ──────────────────────────────────────────────────────────
  pocCard(){
    const prep=state.pocPrep;
    const labUp = state.lab && state.lab.launched;
    return `<div class="card">
      <div class="cardhead"><h3>Proof-of-concept</h3><div class="spacer"></div>
        <button class="btn sm" onclick="UI.findPocs()">Find PoCs</button></div>
      <div class="sub">Choose a PoC for this CVE (from nomi-sec) or paste a git URL, then run it against your launched lab to produce real exploit telemetry.</div>
      <div class="note warn">Runs third-party, untrusted exploit code in a <b>disposable Docker sandbox</b> sharing only the lab container's network — never the host. Authorized own-lab use only; review the PoC first.</div>
      ${!labUp?'<div class="note">Prepare a PoC, then hit <b>Run</b> — the lab is built and launched automatically if it isn\'t up yet.</div>':''}
      <div class="row" style="margin-top:.6rem"><div class="field" style="flex:3;margin:0"><input id="poc-url" placeholder="…or paste a PoC git URL"/></div>
        <div class="field" style="flex:0 0 auto;margin:0"><button class="btn" onclick="UI.preparePoc(document.getElementById('poc-url').value)">Prepare</button></div></div>
      <div id="poc-filter-wrap" style="margin-top:.6rem;${state.pocs&&state.pocs.length?'':'display:none'}">
        <input id="poc-q" type="search" placeholder="Filter PoCs by name or description…" oninput="UI.filterPocs()" autocomplete="off"/>
        <div id="poc-count" class="muted" style="font-size:.68rem;margin-top:.2rem"></div>
      </div>
      <div id="poc-list">${state.pocs?this.pocList(state.pocs):''}</div>
      <div id="poc-readme"></div>
      <div id="poc-prep">${prep?this.pocPrepBody(prep):''}</div>
    </div>`;
  },
  filterPocs(){
    const all=state.pocs||[];
    const q=((document.getElementById("poc-q")||{}).value||"").toLowerCase();
    const terms=q.split(/\s+/).filter(Boolean);
    const rows=terms.length?all.filter(p=>{const h=((p.name||'')+' '+(p.description||'')).toLowerCase();return terms.every(t=>h.includes(t));}):all;
    const list=document.getElementById("poc-list"); if(list) list.innerHTML=this.pocList(rows);
    const c=document.getElementById("poc-count");
    if(c) c.textContent=all.length?`${rows.length} of ${all.length} match${rows.length>25?' · showing first 25':''}`:'';
  },
  pocList(rows){
    if(!rows.length) return (state.pocs&&state.pocs.length)
      ? '<div class="muted" style="font-size:.76rem;margin-top:.5rem">No PoCs match the filter. Clear it to see all.</div>'
      : '<div class="muted" style="font-size:.76rem;margin-top:.5rem">No PoCs indexed for this CVE. Paste a URL instead.</div>';
    return `<div style="margin-top:.5rem;max-height:240px;overflow:auto">${rows.slice(0,25).map(p=>`
      <div class="btn-row" style="justify-content:space-between;align-items:center;border-bottom:1px solid var(--border);padding:.4rem 0">
        <div style="min-width:0"><div style="font-size:.78rem;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">★ ${p.stars} · ${esc(p.name)}</div>
          <div class="muted" style="font-size:.68rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(p.description||'')}</div></div>
        <div class="btn-row"><a class="btn sm ghost" href="${esc(p.html_url)}" target="_blank" rel="noopener">View</a>
          <button class="btn sm ghost" onclick="UI.pocReadme('${esc(p.html_url)}')">README</button>
          <button class="btn sm" onclick="UI.preparePoc('${esc(p.html_url)}')">Use</button></div>
      </div>`).join('')}</div>`;
  },
  pocPrepBody(prep){
    return `<div style="margin-top:.7rem;border:1px solid var(--border2);border-radius:10px;padding:.7rem">
      <div style="font-size:.78rem;font-weight:700">Prepared: <span style="font-family:var(--mono)">${esc(prep.repo_url)}</span>${prep.language&&prep.language!=='other'?` <span class="chip">${esc({c:'C / C++',python:'Python 3',python2:'Python 2'}[prep.language]||prep.language)}</span>`:''}</div>
      <div class="muted" style="font-size:.7rem;margin:.2rem 0">${(prep.python_files||[]).length} python · ${(prep.c_files||[]).length} C/C++ · ${(prep.files||[]).length} files · entry: <span style="font-family:var(--mono)">${esc(prep.main||'?')}</span></div>
      ${prep.language==='c'?`<div class="note">This PoC is <b>C/C++</b> — the run command below <b>compiles it first</b> (artifacts go to <code>/tmp</code> since the clone is read-only), then runs it. It executes in a compiler image (<code>gcc</code>), pulled once on first use.</div>`:''}
      ${prep.language==='python2'?`<div class="note">This PoC looks like <b>Python 2</b> — the run command uses <code>python2</code> and runs in a Python 2 image (<code>python:2.7-slim</code>), pulled once on first use.</div>`:''}
      ${prep.readme?`<details style="margin:.3rem 0" open><summary class="muted" style="cursor:pointer;font-size:.72rem">README</summary><div class="md-scroll" style="max-height:300px">${this.md(prep.readme)}</div></details>`:''}
      ${(prep.editables||prep.python_files||[]).length?`<details class="poc-edit" style="margin:.3rem 0" ontoggle="if(this.open)UI.pocEditLoad()">
        <summary style="cursor:pointer;font-size:.72rem;color:var(--accent)">✎ Edit PoC code (live)</summary>
        <div class="muted" style="font-size:.7rem;margin:.35rem 0">Edit the PoC before you run it — changes are saved into your private clone and are what runs in the sandbox.</div>
        <div class="row" style="align-items:flex-end;gap:.5rem">
          <div class="field" style="flex:1"><label>File</label>
            <select id="poc-edit-file" onchange="UI.pocEditLoad()">${(prep.editables||prep.python_files||[]).map(f=>`<option ${f===prep.main?'selected':''}>${esc(f)}</option>`).join("")}</select></div>
          <button class="btn sm" id="poc-edit-save" onclick="UI.pocEditSave()">Save changes</button>
        </div>
        <textarea id="poc-edit-area" class="code-edit" rows="16" spellcheck="false" placeholder="loading…"></textarea>
        <div id="poc-edit-status" class="muted" style="font-size:.7rem;min-height:1em"></div>
      </details>`:''}
      <div class="codehead" style="margin-top:.5rem"><span class="lbl">Usage (auto-probed: --help / -h / no args)</span>
        <button class="btn sm" onclick="UI.probePocHelp()">Re-probe</button></div>
      <pre class="code" id="poc-help" style="max-height:240px">probing the PoC for its usage…</pre>
      <label style="margin-top:.4rem">Run commands — one or more, one per line (<code>{host}</code>/<code>{port}</code> → the lab's ip:port). Runs as a shell script in the sandbox, so <code>cd</code>, <code>pip install</code>, pipes and <code>&amp;&amp;</code> all work.</label>
      <textarea id="poc-cmd" rows="5">${esc(prep.suggested_command||'')}</textarea>
      <label style="margin-top:.6rem">Send to the PoC's stdin — <span class="muted">optional</span>. For interactive PoCs that drop into a <code>$</code>/<code>&gt;</code> shell: one line per prompt, fed as if typed, then stdin closes (EOF). Leave empty for non-interactive PoCs.</label>
      <textarea id="poc-stdin" rows="3" spellcheck="false" placeholder="id&#10;uname -a&#10;whoami"></textarea>
      <label class="poc-trace" style="display:flex;align-items:center;gap:.45rem;margin-top:.5rem;font-size:.74rem;color:var(--dim);cursor:pointer">
        <input type="checkbox" id="poc-autoclean" style="width:16px;height:16px;flex:0 0 auto"/>
        Delete the cloned repo after the run finishes (clean up disk)
      </label>
      <div class="btn-row" style="margin-top:.5rem">
        <button class="btn primary" id="poc-run" onclick="UI.runPoc()">Run PoC against lab &amp; diff logs</button>
        <button class="btn ghost danger" onclick="UI.cleanupPoc()" title="Delete this PoC's cloned repo from disk now">Remove PoC (delete clone)</button></div>
    </div>`;
  },
  // Tiny, dependency-free, XSS-safe Markdown → HTML for PoC READMEs.
  md(src){
    if(!src) return "";
    const E=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
    const safe=u=>{u=(u||"").trim();return /^(https?:\/\/|mailto:|#)/i.test(u)?u:"";};
    const fences=[];
    src=String(src).replace(/```[^\n]*\n([\s\S]*?)```/g,(_,c)=>{fences.push(E(c.replace(/\n$/,"")));return "\u0000F"+(fences.length-1)+"\u0000";});
    src=src.replace(/\r\n?/g,"\n");
    const inline=t=>{
      const codes=[];
      t=t.replace(/`([^`]+)`/g,(_,c)=>{codes.push(E(c));return "\u0000C"+(codes.length-1)+"\u0000";});
      t=E(t);
      t=t.replace(/!\[([^\]]*)\]\(([^)]+)\)/g,(_,a,u)=>{const s=safe(u);return s?`<a href="${s}" target="_blank" rel="noopener" class="md-img">🖼 ${a||"image"}</a>`:E(a);});
      t=t.replace(/\[([^\]]+)\]\(([^)]+)\)/g,(_,x,u)=>{const s=safe(u);return s?`<a href="${s}" target="_blank" rel="noopener">${x}</a>`:E(x);});
      t=t.replace(/\*\*([^*]+)\*\*/g,"<b>$1</b>").replace(/__([^_]+)__/g,"<b>$1</b>");
      t=t.replace(/(^|[^*])\*([^*\n]+)\*/g,"$1<i>$2</i>").replace(/(^|[^_])_([^_\n]+)_/g,"$1<i>$2</i>");
      t=t.replace(/~~([^~]+)~~/g,"<s>$1</s>");
      t=t.replace(/\u0000C(\d+)\u0000/g,(_,i)=>`<code>${codes[+i]}</code>`);
      return t;
    };
    const lines=src.split("\n"), out=[]; let i=0, para=[], list=null;
    const flushP=()=>{if(para.length){out.push("<p>"+para.map(inline).join("<br>")+"</p>");para=[];}};
    const flushL=()=>{if(list){out.push(`<${list.t}>`+list.items.map(x=>"<li>"+inline(x)+"</li>").join("")+`</${list.t}>`);list=null;}};
    while(i<lines.length){
      const ln=lines[i]; const fence=ln.match(/^\u0000F(\d+)\u0000$/);
      if(fence){flushP();flushL();out.push(`<pre class="code">${fences[+fence[1]]}</pre>`);i++;continue;}
      if(/^\s*$/.test(ln)){flushP();flushL();i++;continue;}
      let m;
      if((m=ln.match(/^(#{1,6})\s+(.*)$/))){flushP();flushL();out.push(`<h${m[1].length}>${inline(m[2])}</h${m[1].length}>`);i++;continue;}
      if(/^\s*(?:[-*_]\s*){3,}$/.test(ln)){flushP();flushL();out.push("<hr>");i++;continue;}
      if((m=ln.match(/^\s*>\s?(.*)$/))){flushP();flushL();out.push(`<blockquote>${inline(m[1])}</blockquote>`);i++;continue;}
      if((m=ln.match(/^\s*[-*+]\s+(.*)$/))){flushP();if(!list||list.t!=="ul"){flushL();list={t:"ul",items:[]};}list.items.push(m[1]);i++;continue;}
      if((m=ln.match(/^\s*\d+\.\s+(.*)$/))){flushP();if(!list||list.t!=="ol"){flushL();list={t:"ol",items:[]};}list.items.push(m[1]);i++;continue;}
      flushL();para.push(ln);i++;
    }
    flushP();flushL();
    return `<div class="md">${out.join("")}</div>`;
  },
  async pocEditLoad(){
    const prep=state.pocPrep; if(!prep) return;
    const sel=document.getElementById("poc-edit-file"), area=document.getElementById("poc-edit-area"), status=document.getElementById("poc-edit-status");
    if(!sel||!area) return;
    const path=sel.value; area.value=""; area.placeholder="loading "+path+"…"; if(status)status.textContent="";
    try{ const r=await api.post("/api/poc/file",{cve_id:state.selected,poc_id:prep.poc_id,path}); area.value=r.content||""; }
    catch(e){ if(status)status.textContent=e.message; area.placeholder="could not load this file"; }
  },
  async pocEditSave(){
    const prep=state.pocPrep; if(!prep) return;
    const sel=document.getElementById("poc-edit-file"), area=document.getElementById("poc-edit-area"), status=document.getElementById("poc-edit-status"), btn=document.getElementById("poc-edit-save");
    if(!sel||!area) return;
    const path=sel.value; if(btn){btn.disabled=true;btn.textContent="Saving…";}
    try{ const r=await api.post("/api/poc/save",{cve_id:state.selected,poc_id:prep.poc_id,path,content:area.value});
      if(status)status.textContent=`Saved ${esc(path)} (${r.bytes} bytes) — this edited version is what runs.`; toast("PoC saved."); }
    catch(e){ if(status)status.textContent=e.message||"save failed"; }
    finally{ if(btn){btn.disabled=false;btn.textContent="Save changes";} }
  },
  async pocReadme(url){
    const box=document.getElementById("poc-readme");
    box.innerHTML='<div class="muted" style="font-size:.74rem;margin:.5rem 0">Loading README…</div>';
    try { const r=await api.post("/api/poc/readme",{repo_url:url});
      box.innerHTML=`<div style="margin:.5rem 0;border:1px solid var(--border2);border-radius:10px;padding:.7rem">
        <div class="codehead"><span class="lbl">README — ${esc(r.source||url)}</span><button class="btn sm ghost" onclick="document.getElementById('poc-readme').innerHTML=''">Close</button></div>
        ${r.readme?`<div class="md-scroll" style="max-height:380px">${this.md(r.readme)}</div>`:`<div class="note">${esc(r.note||'No README found.')}</div>`}</div>`;
      box.scrollIntoView({behavior:"smooth"});
    } catch(e){ box.innerHTML=`<div class="note warn" style="margin:.5rem 0">${esc(e.message)}</div>`; }
  },
  async findPocs(){
    toast("Searching nomi-sec…");
    try {
      const r=await api.post("/api/poc/search",{cve_id:state.selected}); state.pocs=r.pocs;
      const wrap=document.getElementById("poc-filter-wrap"); if(wrap) wrap.style.display=(r.pocs&&r.pocs.length)?'':'none';
      const q=document.getElementById("poc-q"); if(q) q.value="";
      this.filterPocs();
    }
    catch(e){ toast(e.message,"err"); }
  },
  async preparePoc(url){
    if(!url||!url.trim()){ toast("Enter a PoC git URL.","err"); return; }
    toast("Cloning PoC (isolated)…");
    try { const r=await api.post("/api/poc/prepare",{cve_id:state.selected,repo_url:url.trim()});
      state.pocPrep=r; document.getElementById("poc-prep").innerHTML=this.pocPrepBody(r);
      document.getElementById("poc-prep").scrollIntoView({behavior:"smooth"});
      this.probePocHelp();   // auto-probe usage so the operator sees what args to pass
    } catch(e){ toast(e.message,"err"); }
  },
  async probePocHelp(){
    if(!state.pocPrep){ return; }
    const box=document.getElementById("poc-help"); if(box) box.textContent="probing the PoC for its usage (first run pulls the sandbox image)…";
    try { const r=await api.post("/api/poc/help",{cve_id:state.selected,poc_id:state.pocPrep.poc_id});
      const b=document.getElementById("poc-help"); if(b) b.textContent=r.help_output||"(no output)";
    } catch(e){ const b=document.getElementById("poc-help"); if(b) b.textContent="Could not probe: "+e.message; }
  },
  async runPoc(){
    if(!state.pocPrep){ toast("Prepare a PoC first.","err"); return; }
    const cmd=(document.getElementById("poc-cmd")||{}).value.trim();
    if(!cmd){ toast("Enter a run command.","err"); return; }
    const stdin=(document.getElementById("poc-stdin")||{}).value||"";
    const autoclean=!!(document.getElementById("poc-autoclean")||{}).checked;
    const poc_id=state.pocPrep.poc_id;
    const setBtn=(html,dis)=>{ const b=document.getElementById("poc-run"); if(b){ b.disabled=dis; b.innerHTML=html; } };
    setBtn('<span class="spinner w"></span>Preparing lab…',true);
    if(!(await this.ensureLabUp())){ setBtn("Run PoC against lab &amp; diff logs",false); return; }
    setBtn('<span class="spinner w"></span>Running PoC in sandbox…',true);
    try {
      const r=await api.post("/api/poc/run",{cve_id:state.selected,lab_id:state.lab.lab_id,poc_id,run_id:(state.pack&&state.pack.run_id)||"",command:cmd,trace:false,stdin});
      state.capture=r; this.refreshLab();
      document.getElementById("logdiff")?.scrollIntoView({behavior:"smooth"});
      toast("PoC finished — see the log diff.");
      if(autoclean) await this.cleanupPoc(true);
    } catch(e){ toast(e.message,"err"); setBtn("Run PoC against lab &amp; diff logs",false); }
  },
  async cleanupPoc(silent){
    if(!state.pocPrep) return;
    try{
      const r=await api.post("/api/poc/cleanup",{cve_id:state.selected,poc_id:state.pocPrep.poc_id});
      state.pocPrep=null;
      const el=document.getElementById("poc-prep"); if(el) el.innerHTML='';
      if(!silent) toast(r.removed?"PoC clone removed.":"Nothing to remove.");
      else toast("Cleaned up the PoC clone.");
    }catch(e){ toast(e.message,"err"); }
  },

  logDiffBody(cap){
    const poc=cap.poc; const v=cap.check_verdict||{};
    const vcls=v.vulnerable===true?"vuln":v.vulnerable===false?"safe":"unknown";
    const lines=(cap.added_lines||[]);
    const srcs=cap.log_sources||{}; const srcKeys=Object.keys(srcs).filter(k=>srcs[k]>0);
    const paths=cap.log_paths||[];
    const srcLine=srcKeys.length?`<div class="muted" style="font-size:.7rem;margin:.1rem 0">New lines by source: ${srcKeys.map(k=>`${esc(k)} <b>${srcs[k]}</b>`).join(' · ')}</div>`:'';
    const pathLine=paths.length?`<div class="muted" style="font-size:.68rem;margin:.1rem 0">Also read inside the container: ${paths.map(p=>`<code>${esc(p)}</code>`).join(', ')}${cap.log_paths_source==='ai-guess'?` · <span style="color:var(--accent)">AI-guessed</span>, saved to the <a href="/static/logs.html" target="_blank" rel="noopener">Log-file reference</a>`:cap.log_paths_source==='reference'?' · from the Log-file reference':''}</div>`:'';
    return `<div style="margin-top:.9rem;border-top:1px solid var(--border);padding-top:.8rem">
      <div class="k" style="font-size:.7rem;text-transform:uppercase;color:var(--muted);font-weight:700">Concrete log diff</div>
      <div class="muted" style="font-size:.72rem;margin:.2rem 0">Action: ${esc(cap.action||'')} · ${cap.before_lines}→${cap.after_lines} lines · <b>${lines.length} new</b></div>
      ${srcLine}${pathLine}
      ${poc?`<div class="verdict ${poc.exit_code===0?'vuln':'unknown'}" style="margin:.5rem 0"><span class="ic">${poc.exit_code===0?'▶':'!'}</span>PoC ran against ${esc(poc.target||'lab')} — exit ${poc.exit_code}${poc.timed_out?' (timed out)':''}</div>
        ${(poc.stdout||poc.stderr)?`<details style="margin:.3rem 0"><summary class="muted" style="cursor:pointer;font-size:.72rem">PoC output</summary><pre class="code">${esc(poc.stdout||'')}${poc.stderr?'\n[stderr]\n'+esc(poc.stderr):''}</pre></details>`:''}`
      :`<div class="verdict ${vcls}" style="margin:.5rem 0"><span class="ic">${v.vulnerable===true?'!':v.vulnerable===false?'✓':'?'}</span>Check verdict: ${v.vulnerable===true?'vulnerable':v.vulnerable===false?'not vulnerable':'inconclusive'}${v.evidence?` — ${esc(v.evidence)}`:''}</div>`}
      <div class="codehead"><span class="lbl">New log lines emitted by the target</span><button class="btn sm" onclick="UI.copy(this)" data-code="${esc(lines.join('\n'))}">Copy</button></div>
      <pre class="code">${lines.length?esc(lines.join('\n')):'(the probe produced no new log lines)'}</pre>
      <div class="btn-row" style="margin-top:.6rem">
        <button class="btn primary" id="interp-btn" onclick="UI.interpretCapture()">Interpret this diff with AI</button>
        ${(lines.length>0||(poc&&poc.pcap_captured))?`<button class="btn" id="ground-btn" onclick="UI.groundPack()" title="Feed this real captured attack to the model and (re)build the detection pack so its rules fire on the observed telemetry">⚡ Build detection pack from this attack</button>`:''}
      </div>
      ${(lines.length>0||(poc&&poc.pcap_captured))?'<div class="muted" style="font-size:.68rem;margin-top:.35rem">Grounds a new pack version in these real log lines instead of guessing from the CVE text. Keeps the previous pack.</div>':''}
      <div id="interp-out"></div></div>`;
  },
  async interpretCapture(){
    const btn=document.getElementById("interp-btn");
    if(btn){btn.disabled=true;btn.innerHTML='<span class="spinner w"></span>Interpreting…';}
    try {
      const r=await api.post("/api/lab/interpret",{cve_id:state.selected,run_id:(state.pack&&state.pack.run_id)||"",capture_id:state.capture.capture_id});
      const out=document.getElementById("interp-out");
      if(out) out.innerHTML=`<div class="note" style="margin-top:.7rem;white-space:pre-wrap">${this.mdlite(r.interpretation)}</div>`;
    } catch(e){ toast(e.message,"err"); }
    finally { if(btn){btn.disabled=false;btn.textContent="Interpret this diff with AI";} }
  },
  async groundPack(){
    const btn=document.getElementById("ground-btn");
    if(btn){btn.disabled=true;btn.innerHTML='<span class="spinner w"></span>Building pack from real telemetry…';}
    try {
      const rec=await api.post("/api/generate/from_capture",{cve_id:state.selected,capture_id:state.capture.capture_id,base_run_id:(state.pack&&state.pack.run_id)||""});
      state.pack=rec; state.tab="sigma";
      await this.loadCves(); state.cve=await api.get("/api/cves/"+encodeURIComponent(state.selected));
      this.renderCveDetail(); this.renderPack(true);
      toast("Detection pack grounded in the captured attack — test the rules to confirm they fire.");
    } catch(e){ toast(e.message,"err"); if(btn){btn.disabled=false;btn.innerHTML="⚡ Build detection pack from this attack";} }
  },

  // ── generation ──────────────────────────────────────────────────────────
  async generate(feedback){
    const btn = document.getElementById("gen-btn");
    if (btn){ btn.disabled=true; btn.innerHTML='<span class="spinner w"></span>Generating (up to a couple minutes)…'; }
    try {
      const rec = await api.post("/api/generate", { cve_id: state.selected, feedback: feedback||"" });
      state.pack = rec; state.tab = "summary";
      await this.loadCves(); state.cve = await api.get("/api/cves/"+encodeURIComponent(state.selected));
      this.renderCveDetail(); this.renderPack(true); toast("Detection pack generated.");
    } catch(e){ toast(e.message,"err"); if(btn){btn.disabled=false;btn.textContent="Generate detection pack";} }
  },
  async generateSection(section){
    const tabFor={overview:"summary",references:"refs"};
    const btn=document.querySelector(`[data-sec="${section}"]`);
    const orig=btn?btn.textContent:"";
    if(btn){btn.disabled=true;btn.innerHTML='<span class="spinner"></span>';}
    try {
      const rec=await api.post("/api/generate/section",{cve_id:state.selected, section, run_id:(state.pack&&state.pack.run_id)||""});
      state.pack=rec; state.tab=tabFor[section]||section;
      await this.loadCves(); state.cve=await api.get("/api/cves/"+encodeURIComponent(state.selected));
      this.renderCveDetail(); this.renderPack(true); toast(`Generated: ${orig}.`);
    } catch(e){ toast(e.message,"err"); }
    finally { if(btn){btn.disabled=false;btn.textContent=orig;} }
  },
  async openPack(cve, run){
    state.pack = await api.get(`/api/packs/${encodeURIComponent(cve)}/${encodeURIComponent(run)}`);
    state.selected = cve; state.tab = "summary"; this.renderPack(true);
  },
  async deletePack(cve, run){
    if(!confirm(`Delete pack ${run}? This cannot be undone.`)) return;
    try{
      await api.del(`/api/packs/${encodeURIComponent(cve)}/${encodeURIComponent(run)}`);
      if(state.pack && state.pack.run_id===run) state.pack=null;
      await this.loadCves(); state.cve = await api.get("/api/cves/"+encodeURIComponent(cve));
      this.renderCveDetail(); if(state.pack) this.renderPack(false);
      toast("Pack deleted.");
    }catch(e){ toast(e.message,"err"); }
  },
  renderPack(scroll){
    const rec = state.pack; if (!rec) return;
    const p = rec.pack || {};
    let area = document.getElementById("pack-area");
    if (!area){ this.renderCveDetail(); area = document.getElementById("pack-area"); }
    const tabs = [["summary","Summary"],["sigma","Sigma"],["suricata","Suricata"],["falco","Falco"],["hunting","Hunting"],["eventlog","Event logs"],["check","Discovery check"],["mitigations","Mitigations"],["refs","References"]];
    area.innerHTML = `<div class="card">
      <div class="cardhead"><h3>Detection pack</h3><span class="muted" style="font-family:var(--mono);font-size:.72rem">${esc(rec.run_id)}</span>${p._grounded_on?`<span class="chip" title="Rules grounded in a real captured attack${p._refined_from?' (refined from '+esc(p._refined_from)+')':''}">⚡ telemetry-grounded</span>`:''}<div class="spacer"></div><span class="muted" style="font-size:.72rem">${esc(p._model||"")}</span></div>
      <div class="tabs">${tabs.map(([k,l])=>`<button class="tab ${state.tab===k?'active':''}" onclick="UI.setTab('${k}')">${l}</button>`).join("")}</div>
      <div id="tab-body"></div></div>${this.validationCard()}`;
    this.renderTab();
    if (scroll) area.scrollIntoView({behavior:"smooth"});
  },
  setTab(k){ state.editing=null; state.tab=k; this.renderPack(); },
  // Editable code block (like the PoC editor): view with ✎ Edit, or a textarea
  // with Save/Cancel when this field is being edited.
  codeBlock(lbl,text,field){
    if(state.editing===field){
      return `<div class="codehead"><span class="lbl">${esc(lbl)} — editing</span>
        <span class="btn-row"><button class="btn sm primary" onclick="UI.saveField('${field}')">Save</button>
        <button class="btn sm ghost" onclick="UI.cancelEdit()">Cancel</button></span></div>
        <textarea id="edit-${field}" class="code-edit" spellcheck="false" rows="20">${esc(text||"")}</textarea>
        <div class="sub" style="margin-top:.3rem">Save, then use <b>Prove it</b> below to test your edited rule against the captured telemetry.</div>`;
    }
    return `<div class="codehead"><span class="lbl">${esc(lbl)}</span>
      <span class="btn-row"><button class="btn sm ghost" onclick="UI.startEdit('${field}')">✎ Edit</button>
      <button class="btn sm" onclick="UI.copy(this)" data-code="${esc(text)}">Copy</button></span></div>
      <pre class="code">${esc(text||"(empty)")}</pre>`;
  },
  startEdit(field){ state.editing=field; this.renderTab(); },
  cancelEdit(){ state.editing=null; this.renderTab(); },
  async saveField(field){
    const ta=document.getElementById("edit-"+field); if(!ta||!state.pack) return;
    const value=ta.value;
    try{
      const rec=await api.post("/api/pack/field",{cve_id:state.selected,run_id:state.pack.run_id,field,value});
      state.pack=rec; state.editing=null; this.renderTab();
      toast("Saved — re-run Prove it to test the edited rule.");
    }catch(e){ toast(e.message,"err"); }
  },
  renderTab(){
    const p = (state.pack||{}).pack || {};
    const body = document.getElementById("tab-body"); if (!body) return;
    const cb = (lbl,text)=>`<div class="codehead"><span class="lbl">${esc(lbl)}</span><button class="btn sm" onclick="UI.copy(this)" data-code="${esc(text)}">Copy</button></div><pre class="code">${esc(text||"(empty)")}</pre>`;
    let h="";
    switch(state.tab){
      case "summary": h=`<div class="kv" style="margin-top:.4rem">
        <div class="k">Summary</div><div class="v">${esc(p.summary)}</div>
        <div class="k">Vuln class</div><div class="v">${esc(p.vuln_class)}</div>
        <div class="k">Affected</div><div class="v">${esc(p.affected)}</div>
        <div class="k">Attack surface</div><div class="v">${esc(p.attack_surface)}</div></div>`; break;
      case "sigma": h=this.codeBlock("Sigma rule (YAML)",p.sigma,"sigma")+this.provePanel("sigma","Run this rule against the real log lines captured from the lab"); break;
      case "suricata": h=this.codeBlock("Suricata rules",p.suricata,"suricata")+this.provePanel("suricata","Validate the rule loads in Suricata, then replay it on the captured attack pcap"); break;
      case "falco": {
        const fv=(p.falco||"").trim();
        if(!fv) h='<div class="empty">No Falco rule in this pack.</div>';
        else if(fv.toUpperCase().startsWith("N/A")) h=`<div class="note">${esc(fv)}</div><div class="sub" style="margin:.4rem 0">Falco is the runtime (eBPF/syscall) engine for <b>local / kernel / container</b> exploits — it applies when the vuln is exploited on the host kernel, not over the network.</div>`+this.codeBlock("Falco rule (override if you want one)",p.falco,"falco");
        else h=this.codeBlock("Falco rule (runtime syscall detection)",p.falco,"falco")+this.provePanel("falco","Validate the rule loads in Falco. Behavioural proof: run the PoC under a syscall trace, then test the Sigma (auditd) rule on it via the Sigma tab");
        break; }
      case "hunting": h=(p.hunting_queries||[]).map(q=>`<div class="query-block"><div class="plat">${esc(q.platform)}</div>
        <div class="codehead"><span class="lbl"></span><button class="btn sm" onclick="UI.copy(this)" data-code="${esc(q.query)}">Copy</button></div><pre class="code">${esc(q.query)}</pre></div>`).join("")||'<div class="empty">None.</div>'; break;
      case "eventlog": h=this.codeBlock("Event-log guidance",p.eventlog_guidance,"eventlog_guidance"); break;
      case "check": { const c=p.check||{}; h=`<div class="note">Usage: <code>${esc(c.usage||"python3 check.py <host> <port>")}</code></div>${c.notes?`<div class="note">${esc(c.notes)}</div>`:""}${this.codeBlock("Non-intrusive discovery check (Python)",c.code,"check_code")}`; } break;
      case "mitigations": h=`<ul class="clean">${(p.mitigations||[]).map(m=>`<li>${esc(m)}</li>`).join("")||'<li>—</li>'}</ul>`; break;
      case "refs": h=`<ul class="clean">${(p.references||[]).map(r=>`<li><a href="${esc(r)}" target="_blank" rel="noopener">${esc(r)}</a></li>`).join("")||'<li>—</li>'}</ul>`; break;
    }
    body.innerHTML=h;
  },

  // ── prove the rules against real telemetry ──────────────────────────────
  provePanel(kind,desc){
    const hasCap = !!state.capture;
    const needsCap = kind==="sigma"; // validate (suricata/falco) works without a capture
    const label = kind==="sigma" ? "Test against telemetry" : "Validate / test";
    return `<div class="prove"><div class="prove-h">
        <div><b>Prove it — don't trust it</b><div class="sub">${esc(desc)}.</div></div>
        <div class="btn-row">
          <button class="btn sm" id="ts-${kind}" onclick="UI.troubleshoot('${kind}')" title="Hand the failing rule and the engine's error output to the model and apply its fix">AI troubleshoot</button>
          <button class="btn sm primary" onclick="UI.testRule('${kind}')" ${(!needsCap||hasCap)?"":"disabled"}>${label}</button>
        </div>
      </div>
      ${(needsCap&&!hasCap)?'<div class="note warn">Run a PoC against the lab first (Lab instance below) to capture real telemetry.</div>':""}
      <div id="prove-${kind}" class="prove-res"></div></div>`;
  },
  async troubleshoot(kind){
    if(!state.pack){ toast("Generate a pack first.","err"); return; }
    const box=document.getElementById("prove-"+kind);
    const err=box?box.innerText.trim():"";
    const btn=document.getElementById("ts-"+kind);
    if(btn){ btn.disabled=true; btn.innerHTML='<span class="spinner w"></span>AI fixing the rule…'; }
    try{
      const rec=await api.post("/api/pack/troubleshoot",{cve_id:state.selected,run_id:state.pack.run_id,section:kind,error:err,capture_id:(state.capture||{}).capture_id||""});
      state.pack=rec; this.renderPack(false);
      toast(`AI updated the ${kind} rule — re-run Prove it to confirm the fix.`);
    }catch(e){ toast(e.message,"err"); if(btn){ btn.disabled=false; btn.innerHTML="AI troubleshoot"; } }
  },
  async testRule(kind){
    const box=document.getElementById("prove-"+kind); if(!box) return;
    if(!state.pack){toast("Generate a pack first.");return;}
    box.innerHTML='<div class="muted" style="font-size:.8rem">Running the engine…</div>';
    try{
      const r=await api.post("/api/test/"+kind,{cve_id:state.selected,run_id:state.pack.run_id,capture_id:(state.capture||{}).capture_id||""});
      box.innerHTML = kind==="sigma"?this.sigmaResult(r):kind==="falco"?this.falcoResult(r):this.suricataResult(r);
    }catch(e){ box.innerHTML=`<div class="note warn">${esc(e.message||"Test failed")}</div>`; }
  },
  falcoResult(r){
    const v=r.validate||{};
    if(v.available===false) return `<div class="note">${esc(v.note||"Falco is not installed on the server.")}</div>`;
    return this.verdict(v.valid,"Falco loads the rule (valid syntax).","Falco rejected the rule — it would not load.")
      + (v.valid?"":`<pre class="code" style="max-height:160px">${esc((v.output||"").slice(-900))}</pre>`);
  },
  verdict(ok,yes,no){ return `<div class="verdict ${ok?'vuln':'safe'}"><span class="ic">${ok?'✓':'✗'}</span>${esc(ok?yes:no)}</div>`; },
  sigmaResult(r){
    const d=r.result||{};
    if(!d.ok) return `<div class="note warn">${esc(d.error||"Could not evaluate rule")}</div>`;
    const lines=(d.matched_lines||[]).map(l=>`<div class="hit">${esc(l)}</div>`).join("");
    return this.verdict(d.matched,
        `Sigma rule FIRES — matched ${d.match_count} of ${d.lines_tested} captured log line(s).`,
        `Sigma rule does NOT fire on the ${d.lines_tested} captured line(s) — likely a detection gap.`)
      + `<div class="sub" style="margin:.3rem 0">condition: <code>${esc(d.condition)}</code> · selections: ${esc((d.selections||[]).join(", "))}</div>`
      + (lines?`<div class="hits"><div class="sub">Matched lines:</div>${lines}</div>`:"");
  },
  suricataResult(r){
    const v=r.validate||{}, s=r.scan||{};
    let h="";
    if(v.available===false){ h+=`<div class="note warn">${esc(v.note||"Suricata is not installed on the server.")}</div>`; }
    else h+=this.verdict(v.valid,"Suricata loads the rule (valid signature).","Suricata rejected the rule — it would not load.")
          + (v.valid?"":`<pre class="code" style="max-height:140px">${esc((v.output||"").slice(-800))}</pre>`);
    if(s.ran){
      h+=this.verdict(s.fired,
          `Rule ALERTS on the captured attack traffic — ${s.alert_count} alert(s).`,
          "Rule did NOT alert on the captured attack pcap — likely a detection gap.");
      h+=(s.alerts||[]).map(a=>`<div class="hit">${esc(a.signature)} · sid ${esc(a.sid)} · ${esc(a.src||"")} → ${esc(a.dest||"")}${a.dport?":"+esc(a.dport):""}</div>`).join("");
    } else if(v.available!==false){
      h+=`<div class="note">${esc(s.note||"No attack pcap to replay yet.")}</div>`;
    }
    return h;
  },

  // ── validation ────────────────────────────────────────────────────────
  labTarget(){
    // The vulnerable lab's loopback port: the in-session lab if launched, else
    // the most recent saved lab for this CVE (survives reloads / reopening a pack).
    if(state.lab && state.lab.launched && (state.lab.ports||[]).length) return {port:state.lab.ports[0], live:true};
    const labs=(state.cve&&state.cve.labs)||[];
    const withPort=labs.find(l=>(l.ports||[]).length);
    if(withPort) return {port:withPort.ports[0], live:false};
    return {port:"", live:false};
  },
  validationCard(){
    const rec=state.pack; if(!rec) return "";
    const vals=rec.validations||[];
    const t=this.labTarget();
    const note = t.port
      ? `<div class="note">Target filled from your lab: <b style="font-family:var(--mono)">127.0.0.1:${esc(t.port)}</b>${t.live?' (running)':' — make sure it is launched (lab card above)'}.</div>`
      : `<div class="note warn">Click <b>Validate check</b> on the lab card and its host/port fill in here automatically (the lab starts automatically if needed). A manual loopback/private target also works.</div>`;
    return `<div class="card"><h3>Validate the discovery check</h3>
      <div class="sub">Runs the non-intrusive check against the vulnerable lab server — host &amp; port are filled in for you.</div>
      ${note}
      <div class="row">
        <div class="field" style="flex:2"><label>Lab host</label><input id="v-host" value="127.0.0.1"/></div>
        <div class="field"><label>Port</label><input id="v-port" type="number" value="${esc(t.port)}" placeholder="launch a lab"/></div>
        <div class="field" style="flex:0 0 auto;display:flex;align-items:flex-end"><button class="btn primary" id="v-btn" onclick="UI.validate()">Run check &amp; show result</button></div>
      </div>
      <div id="val-results">${vals.map(v=>this.renderValidation(v)).join("")}</div>
      <div style="margin-top:1rem;border-top:1px solid var(--border);padding-top:.8rem">
        <label style="font-size:.74rem;font-weight:700">Regenerate the pack with feedback</label>
        <div class="sub" style="font-size:.72rem;margin:.15rem 0 .45rem">Tell the model what to fix — what the check got wrong, the real banner/version, a field it missed. Leave blank for a fresh attempt.</div>
        <textarea id="regen-fb" rows="3" spellcheck="false" placeholder="e.g. the check keyed on a banner this version doesn't emit — use the X-Powered-By header instead">${esc(state.regenFb||'')}</textarea>
        <div class="btn-row" style="margin-top:.5rem"><button class="btn primary" id="regen-btn" onclick="UI.regen()">Regenerate pack</button></div>
      </div></div>`;
  },
  renderValidation(v){
    const r=v.result||{}; const verdict=r.verdict||null;
    let cls="unknown",label="Could not determine",ic="?";
    if(verdict){ if(verdict.vulnerable===true){cls="vuln";label="Target appears VULNERABLE";ic="!";}
      else if(verdict.vulnerable===false){cls="safe";label="Target appears NOT vulnerable";ic="✓";}
      else {cls="unknown";label="Inconclusive";ic="?";} }
    else if(r.timed_out){label="Check timed out";}
    const conf=verdict&&verdict.confidence?` · ${esc(verdict.confidence)} confidence`:"";
    return `<div style="margin-top:.8rem;border-top:1px solid var(--border);padding-top:.7rem">
      <div class="muted" style="font-size:.7rem;font-family:var(--mono)">${esc((v.created_at||'').slice(0,19).replace('T',' '))} → ${esc((r.target||{}).host)}:${esc((r.target||{}).port)}</div>
      <div class="verdict ${cls}"><span class="ic">${ic}</span>${label}${conf}</div>
      ${verdict&&verdict.evidence?`<div class="note">${esc(verdict.evidence)}</div>`:""}
      ${r.stdout?`<details style="margin-top:.4rem"><summary class="muted" style="cursor:pointer;font-size:.72rem">Raw output</summary><pre class="code">${esc(r.stdout)}${r.stderr?"\n[stderr]\n"+esc(r.stderr):""}</pre></details>`:""}</div>`;
  },
  async validate(){
    const host=document.getElementById("v-host").value.trim(), port=parseInt(document.getElementById("v-port").value,10);
    if(!host||!port){ toast("Enter a lab host and port.","err"); return; }
    const btn=document.getElementById("v-btn"); btn.disabled=true; btn.innerHTML='<span class="spinner w"></span>Checking';
    try { await api.post("/api/validate",{cve_id:state.pack.cve_id,run_id:state.pack.run_id,host,port});
      state.pack=await api.get(`/api/packs/${encodeURIComponent(state.pack.cve_id)}/${encodeURIComponent(state.pack.run_id)}`);
      this.renderPack(); toast("Check complete.");
    } catch(e){ toast(e.message,"err"); btn.disabled=false; btn.textContent="Run check"; }
  },
  async regen(){
    const el=document.getElementById("regen-fb"); const fb=el?el.value.trim():"";
    state.regenFb=fb;
    const b=document.getElementById("regen-btn"); if(b){ b.disabled=true; b.innerHTML='<span class="spinner w"></span>Regenerating…'; }
    try{ await this.generate(fb); state.regenFb=""; }
    finally{ const b2=document.getElementById("regen-btn"); if(b2){ b2.disabled=false; b2.textContent="Regenerate pack"; } }
  },
  copy(b){ navigator.clipboard.writeText(b.getAttribute("data-code")||"").then(()=>toast("Copied.")); },

  // ── AI assistant ────────────────────────────────────────────────────────
  async openAssistant(){
    document.getElementById("ai-drawer").classList.add("show");
    document.getElementById("ai-scrim").classList.add("show");
    await this.loadAgents();
    if(!state.chat.length){
      const a=(state.agents||[]).find(x=>x.key===state.agent);
      this.renderChat([{role:"sys",content:`${a?a.name:'Assistant'} ready.${state.selected?` Context: ${state.selected}.`:' Select a CVE for context.'}`}]);
    }
    document.getElementById("ai-input").focus();
  },
  closeAssistant(){ document.getElementById("ai-drawer").classList.remove("show"); document.getElementById("ai-scrim").classList.remove("show"); },
  initDrawerResize(){
    const d=document.getElementById("ai-drawer"), h=document.getElementById("ai-resize");
    if(!d||!h) return;
    const maxW=()=>Math.round(window.innerWidth*0.95), minW=360;
    const saved=parseInt(localStorage.getItem("ai-drawer-w")||"",10);
    if(saved) d.style.width=Math.max(minW,Math.min(saved,maxW()))+"px";
    let dragging=false;
    const onMove=(e)=>{ if(!dragging) return; const w=Math.max(minW,Math.min(Math.round(window.innerWidth-e.clientX),maxW())); d.style.width=w+"px"; };
    const onUp=()=>{ if(!dragging) return; dragging=false; h.classList.remove("drag"); document.body.style.userSelect="";
      localStorage.setItem("ai-drawer-w",String(parseInt(d.style.width,10)||440));
      document.removeEventListener("mousemove",onMove); document.removeEventListener("mouseup",onUp); };
    h.addEventListener("mousedown",(e)=>{ dragging=true; h.classList.add("drag"); document.body.style.userSelect="none"; e.preventDefault();
      document.addEventListener("mousemove",onMove); document.addEventListener("mouseup",onUp); });
  },
  async loadAgents(){
    if(!state.agents){
      try{ const r=await api.get("/api/assistant/agents"); state.agents=r.agents||[]; }
      catch(e){ state.agents=[{key:"general",name:"Detection assistant",blurb:""}]; }
    }
    this.renderAgents();
  },
  renderAgents(){
    const el=document.getElementById("ai-agents"); if(!el) return;
    el.innerHTML=(state.agents||[]).map(a=>`<button class="agent-chip${a.key===state.agent?' active':''}" title="${esc(a.blurb||'')}" onclick="UI.pickAgent('${esc(a.key)}')">${esc(a.name)}</button>`).join("");
  },
  pickAgent(key){
    if(key===state.agent) return;
    state.agent=key; this.renderAgents();
    const a=(state.agents||[]).find(x=>x.key===key);
    state.chat.push({role:"sys",content:`Switched to ${a?a.name:key}${a&&a.blurb?` — ${a.blurb}`:''}`});
    this.renderChat();
  },
  renderChat(extra){
    const body=document.getElementById("ai-body");
    const msgs=[...(extra||[]), ...state.chat];
    body.innerHTML=msgs.map(m=>{
      const cls=m.role==='user'?'user':m.role==='sys'?'sys':'ai';
      const isReply=m.role==='assistant'&&m.content&&m.content!=='…';
      const actions=isReply?`<div class="msg-actions">
        <button class="btn sm ghost" onclick="UI.copy(this)" data-code="${esc(m.content)}">Copy</button>
        <button class="btn sm ghost" onclick="UI.downloadMd(this)" data-code="${esc(m.content)}">Download .md</button></div>`:'';
      return `<div class="msg ${cls}">${this.mdlite(m.content)}${actions}</div>`;
    }).join("");
    body.scrollTop=body.scrollHeight;
  },
  downloadMd(b){
    const md=b.getAttribute("data-code")||"";
    const stamp=new Date().toISOString().slice(0,19).replace(/[:T]/g,"-");
    const name=`vulndetection-${state.selected||"chat"}-${stamp}.md`;
    const url=URL.createObjectURL(new Blob([md],{type:"text/markdown"}));
    const a=document.createElement("a"); a.href=url; a.download=name;
    document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
    toast("Downloaded "+name);
  },
  mdlite(t){ // minimal: escape, then render ``` code fences ```
    const parts=String(t).split(/```/);
    return parts.map((seg,i)=> i%2 ? `<pre class="code" style="margin:.3rem 0">${esc(seg.replace(/^\w*\n/,''))}</pre>` : esc(seg)).join("");
  },
  async sendAssistant(){
    const inp=document.getElementById("ai-input"); const text=inp.value.trim(); if(!text) return;
    inp.value=""; state.chat.push({role:"user",content:text}); this.renderChat();
    state.chat.push({role:"assistant",content:"…"}); this.renderChat();
    const btn=document.getElementById("ai-send"); btn.disabled=true;
    try {
      const hist=state.chat.filter(m=>m.content!=="…"&&m.role!=="sys");
      const r=await api.post("/api/assistant",{cve_id:state.selected||"",run_id:(state.pack&&state.pack.run_id)||"",agent:state.agent,messages:hist});
      state.chat[state.chat.length-1]={role:"assistant",content:r.reply};
    } catch(e){ state.chat[state.chat.length-1]={role:"assistant",content:"⚠ "+e.message}; }
    finally { btn.disabled=false; this.renderChat(); }
  },

  // ── CVE add/edit ─────────────────────────────────────────────────────────
  openAddCve(){ ["c-id","c-title","c-desc","c-tags"].forEach(i=>document.getElementById(i).value=""); document.getElementById("c-id").disabled=false;
    document.getElementById("c-advanced").open=false; document.getElementById("c-nvd-hint").style.display="block"; this.show("addcve-modal"); this.closeSidebar(); },
  async editCve(){ const cve=state.cve; document.getElementById("c-id").value=cve.cve_id; document.getElementById("c-id").disabled=true;
    document.getElementById("c-title").value=cve.title||""; document.getElementById("c-desc").value=cve.description||"";
    document.getElementById("c-tags").value=(cve.tags||[]).join(", "); document.getElementById("c-advanced").open=true;
    document.getElementById("c-nvd-hint").style.display="none"; this.show("addcve-modal"); },
  async saveCve(){
    const cve_id=document.getElementById("c-id").value.trim(); if(!cve_id){ toast("CVE id required.","err"); return; }
    const adv=document.getElementById("c-advanced").open;
    const manualT=document.getElementById("c-title").value.trim(), manualD=document.getElementById("c-desc").value.trim();
    const manualTags=document.getElementById("c-tags").value.split(",").map(s=>s.trim()).filter(Boolean);
    const isCve=/^CVE-\d{4}-\d+$/i.test(cve_id);
    const btn=document.getElementById("c-save"); btn.disabled=true; btn.innerHTML='<span class="spinner"></span>'+(isCve?'Enriching from NVD…':'Saving…');
    let body={cve_id, title:manualT, description:manualD, tags:manualTags};
    try {
      // Auto-enrich: pull title/description/tags/affected versions from NVD for a CVE id.
      if(isCve && !adv){
        try { const n=await api.post("/api/nvd/lookup",{cve_id});
          body.title=(n.summary||"").slice(0,90);
          const extra=n.latest_vulnerable_version?`\n\nLatest known vulnerable version: ${n.latest_vulnerable_version}`:"";
          body.description=(n.summary||"")+extra;
          const tags=new Set(["rce"]);
          if(n.cvss&&n.cvss.severity) tags.add(n.cvss.severity.toLowerCase());
          if(n.cwe) tags.add(String(n.cwe).toLowerCase());
          body.tags=[...tags];
        } catch(e){ /* NVD may not know it; save with the id only */ }
      }
      await api.post("/api/cves",body);
      // Store the full NVD record on the entry (gives CVSS badge, affected ranges, latest vulnerable version).
      if(isCve){ try { await api.post(`/api/cves/${encodeURIComponent(cve_id)}/nvd`,{}); } catch(e){} }
      await this.loadCves(); this.closeModal("addcve-modal"); this.selectCve(cve_id);
      toast(isCve?"Saved & enriched from NVD.":"Saved.");
    } catch(e){ toast(e.message,"err"); }
    finally { btn.disabled=false; btn.textContent="Save"; }
  },

  // ── Settings ──────────────────────────────────────────────────────────────
  async openSettings(){
    const sel=document.getElementById("s-provider"); sel.innerHTML=state.providers.map(p=>`<option value="${esc(p.id)}">${esc(p.label)}</option>`).join("");
    const cur=await api.get("/api/settings/llm"); sel.value=cur.provider||"anthropic";
    document.getElementById("s-model").value=cur.model||""; document.getElementById("s-url").value=cur.base_url||"";
    document.getElementById("s-effort").value=cur.effort||"high"; document.getElementById("s-key").value="";
    document.getElementById("s-key-hint").textContent=cur.has_key?`(current: ${cur.key_hint||"set"})`:"(none)";
    this.onProviderChange(); this.show("settings-modal");
  },
  onProviderChange(){ const pid=document.getElementById("s-provider").value; const meta=state.providers.find(p=>p.id===pid)||{};
    document.getElementById("s-url-field").style.display=meta.custom_url?"block":"none";
    document.getElementById("s-model-hint").textContent=meta.default_model?`(default: ${meta.default_model})`:""; },
  async saveSettings(){
    const btn=document.getElementById("s-save"); btn.disabled=true; const key=document.getElementById("s-key").value;
    const body={provider:document.getElementById("s-provider").value, model:document.getElementById("s-model").value.trim(),
      base_url:document.getElementById("s-url").value.trim(), effort:document.getElementById("s-effort").value, api_key:key?key:undefined};
    try { await api.post("/api/settings/llm",body); this.closeModal("settings-modal"); toast("Settings saved.");
      const h=await api.get("/api/health"); this.setLlmPill(h.llm_configured,h.llm_model);
    } catch(e){ toast(e.message,"err"); } finally { btn.disabled=false; }
  },

  // ── Audit ───────────────────────────────────────────────────────────────
  async openAudit(){
    const body=document.getElementById("audit-body"); body.innerHTML='<div class="empty">Loading…</div>'; this.show("audit-modal");
    const q=document.getElementById("audit-q"); q.value=""; this._audit=[];
    document.getElementById("audit-count").textContent="";
    try { const {entries}=await api.get("/api/audit?limit=2000");
      // Keep a lowercased haystack per entry so filtering is instant while typing.
      this._audit=entries.map(e=>{ const {ts,action,...rest}=e; const when=(ts||"").replace("T"," ").slice(0,19);
        const details=JSON.stringify(rest);
        return {when,action:action||"",details,hay:(when+" "+(action||"")+" "+details).toLowerCase()}; });
      this.filterAudit(); q.focus();
    } catch(e){ body.innerHTML=`<div class="empty">${esc(e.message)}</div>`; }
  },
  filterAudit(){
    const body=document.getElementById("audit-body"), all=this._audit||[];
    const terms=document.getElementById("audit-q").value.toLowerCase().split(/\s+/).filter(Boolean);
    const rows=terms.length?all.filter(r=>terms.every(t=>r.hay.includes(t))):all;
    document.getElementById("audit-count").textContent=all.length?(terms.length?`${rows.length} of ${all.length} entries`:`${all.length} entries`):"";
    if(!all.length){ body.innerHTML='<div class="empty">No activity yet.</div>'; return; }
    body.innerHTML=rows.length?rows.map(r=>`<div class="e"><span class="t">${esc(r.when)}</span><span class="a">${esc(r.action)}</span><span class="muted">${esc(r.details)}</span></div>`).join(""):'<div class="empty">No entry matches this filter.</div>';
  },

  show(id){ document.getElementById(id).classList.add("show"); },
  closeModal(id){ document.getElementById(id).classList.remove("show"); },
};

let toastTimer;
function toast(msg,kind){ const t=document.getElementById("toast"); t.textContent=msg; t.className="toast show "+(kind||""); clearTimeout(toastTimer); toastTimer=setTimeout(()=>t.classList.remove("show"),3600); }

document.querySelectorAll(".modal-bg").forEach(m=>m.addEventListener("click",e=>{ if(e.target===m) m.classList.remove("show"); }));
document.addEventListener("click",()=>document.getElementById("theme-menu")?.classList.remove("open"));
window.UI=UI; UI.init();
