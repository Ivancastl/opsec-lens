import { esc, extractIOCs, defang, getSettings, AI_PROVIDERS } from "../lib/util.js";

const $ = (id) => document.getElementById(id);
let tab = "items";
let busy = false;

// Área de almacenamiento: local = persistente en disco (sobrevive cerrar Chrome); session = RAM (se borra)
const memArea = async () => (await getSettings()).persistVault ? chrome.storage.local : chrome.storage.session;
const getVault = async () => ((await (await memArea()).get("vault")).vault) || [];
const setVault = async (v) => (await memArea()).set({ vault: v });
const getChat = async () => ((await (await memArea()).get("chat")).chat) || [];
const setChat = async (c) => (await memArea()).set({ chat: c });
const status = (t) => { $("status").textContent = t || ""; };

// ---------- pestañas ----------
document.querySelectorAll(".tabs button").forEach(b => b.onclick = () => {
  tab = b.dataset.t;
  document.querySelectorAll(".tabs button").forEach(x => x.classList.toggle("on", x === b));
  for (const p of ["items", "mem", "hist", "iocs"]) $(p).hidden = p !== tab;
  $("bSend").textContent = "Guardar";
  render();
});

// ---------- render ----------
let curVault = [];
async function render() {
  const v = await getVault();
  curVault = v;
  $("count").textContent = `(${v.length})`;
  if (tab === "items") renderItems(v);
  if (tab === "mem") renderMem(v);
  if (tab === "hist") renderHist();
  if (tab === "iocs") renderIOCs(v);
}

// ---------- pestaña Historial: cada sitio visitado con hora, proveedor, scan, riesgo ----------
let histFilter = "";
async function renderHist() {
  const { history = [] } = await chrome.runtime.sendMessage({ type: "getHistory" });
  const q = histFilter.trim().toLowerCase();
  const rows = history.filter(h => !q || (h.host + " " + (h.provider || "") + " " + (h.country || "") + " " + (h.ip || "")).toLowerCase().includes(q));
  const lvl = { high: "high", medium: "medium", low: "low", skipped: "muted", pending: "muted" };
  $("hist").innerHTML = `
    <div class="searchbox">
      <input id="hq" placeholder="Filtrar por host, proveedor, país, IP…" value="${esc(histFilter)}" autocomplete="off">
      <button id="hExp">⬇ CSV</button>
      <button id="hClr" title="Vaciar historial">✕</button>
    </div>
    <div class="muted" style="font-size:11px;margin-bottom:6px">${rows.length} de ${history.length} visita(s) · se guarda solo</div>
    ${rows.length ? rows.map(h => `
      <div class="card" style="margin-bottom:6px">
        <div class="row">
          <span class="grow mono" style="font-size:12px;font-weight:600">${esc(h.host)}</span>
          <span class="pill ${lvl[h.level] || "muted"}">${h.level === "skipped" ? "—" : h.score}</span>
        </div>
        <div class="muted" style="font-size:11px">${new Date(h.ts).toLocaleString()} · ${h.proto.toUpperCase()}</div>
        <div class="kv" style="font-size:11px;margin-top:3px">
          <div>IP</div><div class="mono">${esc(h.ip || "—")}</div>
          <div>Proveedor</div><div>${esc(h.provider || "—")}${h.country ? " · " + esc(h.country) : ""}</div>
          ${h.domainAgeDays != null ? `<div>Dominio</div><div>${h.domainAgeDays} días</div>` : ""}
          ${h.vtDomain ? `<div>VT dominio</div><div>${esc(h.vtDomain)}</div>` : ""}
          ${h.vtIP ? `<div>VT IP</div><div>${esc(h.vtIP)}</div>` : ""}
          ${h.abuse != null ? `<div>AbuseIPDB</div><div>${h.abuse}%</div>` : ""}
          ${h.urlscanTotal != null ? `<div>urlscan</div><div>${h.urlscanTotal} escaneo(s)${h.urlscanResult ? ` · <a href="${esc(h.urlscanResult)}" target="_blank">ver</a>` : ""}</div>` : ""}
          ${h.shodanPorts?.length ? `<div>Shodan</div><div>puertos ${esc(h.shodanPorts.join(", "))}${h.shodanVulns?.length ? ` · <span class="high">${h.shodanVulns.length} CVE</span>` : ""}</div>` : ""}
          ${h.fofaTotal != null ? `<div>FOFA</div><div>${h.fofaTotal} host(s)</div>` : ""}
          ${h.patterns ? `<div>Patrones</div><div class="high">${esc(Object.keys(h.patterns).join(", "))}</div>` : ""}
          ${h.exfil ? `<div>Exfiltración</div><div class="high">${h.exfil}</div>` : ""}
        </div>
        ${h.alerts?.length ? `<details><summary>${h.alerts.length} alerta(s)</summary><div style="font-size:11px">${h.alerts.map(esc).join("<br>")}</div></details>` : ""}
      </div>`).join("") : `<p class="muted">Sin visitas registradas todavía. Navega y se irán guardando.</p>`}`;
  $("hq").oninput = (e) => { histFilter = e.target.value; const p = e.target.selectionStart; renderHist().then(() => { const n = $("hq"); if (n) { n.focus(); try { n.setSelectionRange(p, p); } catch (_) {} } }); };
  $("hExp").onclick = () => exportHistCSV(history);
  $("hClr").onclick = async () => { if (confirm("¿Vaciar el historial de sitios?")) { await chrome.runtime.sendMessage({ type: "clearHistory" }); renderHist(); } };
}

function exportHistCSV(history) {
  const cols = ["ts", "host", "url", "proto", "ip", "provider", "country", "domainAgeDays", "vtDomain", "vtIP", "abuse", "urlhaus", "urlscanTotal", "urlscanResult", "shodanPorts", "shodanVulns", "fofaTotal", "patterns", "score", "level", "thirdParties", "cookies", "exfil"];
  const esc2 = (v) => { if (v && typeof v === "object") v = Array.isArray(v) ? v.join(" ") : Object.keys(v).join(" "); v = v == null ? "" : String(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
  const head = "fecha," + cols.slice(1).join(",");
  const lines = history.map(h => [new Date(h.ts).toISOString(), ...cols.slice(1).map(c => esc2(h[c]))].join(","));
  download(`historial-${stamp()}.csv`, [head, ...lines].join("\n"), "text/csv");
}

// ---------- pestaña Memoria: dos campos simples (preguntar / guardar) ----------
let memResultsHTML = "";
async function renderMem(v) {
  $("mem").innerHTML = `
    <h2>Buscar en tus notas</h2>
    <div class="searchbox">
      <input id="mAsk" placeholder="Ej: actor X · qué leaks tiene · país / industria" autocomplete="off">
      <button id="mAskBtn">Buscar</button>
    </div>
    <div class="muted" style="font-size:11px;margin-bottom:8px">Busca en lo que tienes guardado (bóveda).</div>
    <div id="mResults">${memResultsHTML}</div>

    <h2 style="margin-top:16px">Guardar una nota</h2>
    <input id="mTitle" placeholder="Título corto (ej: Actor X — leaks de banca MX)" autocomplete="off" style="width:100%;margin-bottom:6px">
    <textarea id="mBody" placeholder="Qué quieres guardar: actor, leaks que maneja, tipo de data, filtraciones, industria, país…" style="width:100%;min-height:90px"></textarea>
    <div class="row" style="margin-top:6px"><button id="mSaveBtn" class="primary">Guardar</button><span id="mMsg" class="muted"></span></div>`;

  $("mAsk").onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); memAsk(); } };
  $("mAskBtn").onclick = memAsk;
  $("mBody").onkeydown = (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); memSave(); } };
  $("mSaveBtn").onclick = memSave;
}

async function memAsk() {
  const q = $("mAsk").value.trim();
  if (!q) return;
  const box = $("mResults");
  const results = (await getVault()).filter(it => matchItem(it, q)).map(it => ({ title: it.title || it.type, date: it.ts, text: it.text || "" }));
  if (!results.length) { box.innerHTML = `<p class="muted">Sin coincidencias para «${esc(q)}».</p>`; memResultsHTML = box.innerHTML; return; }
  memResultsHTML = `<div class="muted" style="font-size:11px;margin-bottom:4px">${results.length} resultado(s)</div>` +
    results.map(r => `<div class="card" style="margin-bottom:6px">
      <div style="font-weight:600;font-size:12px">${hi(r.title || "(sin título)", q)}</div>
      <div class="muted" style="font-size:11px">${r.date ? esc(new Date(r.date).toLocaleString()) : ""}</div>
      <div class="txt">${hi(r.text || "", q)}</div></div>`).join("");
  box.innerHTML = memResultsHTML;
}

async function memSave() {
  const body = $("mBody").value.trim();
  if (!body) return status("Escribe algo para guardar.");
  const title = ($("mTitle").value.trim()) || body.slice(0, 60);
  const mmsg = $("mMsg");
  mmsg.textContent = "Guardando…";
  await chrome.runtime.sendMessage({ type: "vaultNote", text: (title !== body ? title + "\n" : "") + body });
  $("mTitle").value = ""; $("mBody").value = "";
  mmsg.textContent = "✅ Guardado.";
  setTimeout(() => { mmsg.textContent = ""; }, 2500);
}

let vaultFilter = "";

function matchItem(it, q) {
  if (!q) return true;
  const hay = [it.type, it.title, it.text, it.url, it.note, it.ctx?.host, it.ctx?.ip, it.ctx?.org].filter(Boolean).join(" ").toLowerCase();
  // todas las palabras deben aparecer (búsqueda AND)
  return q.toLowerCase().split(/\s+/).every(w => hay.includes(w));
}
function hi(s, q) {
  s = esc(s);
  if (!q) return s;
  for (const w of [...new Set(q.toLowerCase().split(/\s+/).filter(x => x.length > 1))])
    s = s.replace(new RegExp("(" + w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + ")", "gi"), "<mark>$1</mark>");
  return s;
}

function renderItems(v) {
  const q = vaultFilter.trim();
  const box = `<div class="searchbox"><input id="vq" placeholder="Buscar en la bóveda…" value="${esc(vaultFilter)}" autocomplete="off"></div>`;
  if (!v.length) {
    $("items").innerHTML = box + `<p class="muted">Vacía. Selecciona texto y usa clic derecho → «Guardar selección en la bóveda», Alt+Shift+S, o escribe abajo.</p>
      <p class="warn">Todo vive en RAM: se borra al cerrar Chrome.</p>`;
    wireSearch();
    return;
  }
  const filtered = [...v].reverse().filter(it => matchItem(it, q));
  $("items").innerHTML = box +
    (q ? `<div class="muted" style="font-size:11px;margin:2px 0 6px">${filtered.length} de ${v.length} · <a href="#" id="vqClear">limpiar</a></div>` : "") +
    (filtered.length ? filtered.map(it => `
    <div class="card item" data-id="${it.id}">
      <div class="meta">
        <span class="pill">${esc(it.type)}</span>
        <span class="grow">${new Date(it.ts).toLocaleTimeString()} · ${esc(it.ctx?.host || hostOf(it.url))}${it.ctx?.ip ? " · " + esc(it.ctx.ip) : ""}</span>
        ${it.by ? `<span class="muted" title="Guardado por la IA">IA</span>` : ""}
        <button class="x" data-act="copy" title="Copiar">⧉</button>
        <button class="x" data-act="del" title="Borrar">✕</button>
      </div>
      ${it.title ? `<div style="font-weight:600;font-size:12px;margin-top:2px">${hi(it.title, q)}</div>` : ""}
      ${it.url ? `<div class="mono muted" style="font-size:11px">${hi(it.url, q)}</div>` : ""}
      ${it.text ? `<div class="txt">${hi(it.text, q)}</div>` : ""}
      ${it.image ? `<img src="${it.image}" alt="captura">` : ""}
      <input class="note" data-act="note" placeholder="Nota / etiqueta…" value="${esc(it.note || "")}">
    </div>`).join("") : `<p class="muted">Sin coincidencias en la bóveda para «${esc(q)}».</p>`);
  wireSearch();
}

function wireSearch() {
  const vq = $("vq");
  if (!vq) return;
  vq.oninput = (e) => {
    vaultFilter = e.target.value;
    const pos = e.target.selectionStart;
    renderItems(curVault);
    const nv = $("vq"); if (nv) { nv.focus(); try { nv.setSelectionRange(pos, pos); } catch (_) {} }
  };
  vq.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); openMemSearch(vaultFilter.trim()); } };
  if ($("vqClear")) $("vqClear").onclick = (e) => { e.preventDefault(); vaultFilter = ""; renderItems(curVault); };
}


async function openMemSearch(q) {
  const btn = document.querySelector('.tabs [data-t=mem]');
  if (btn) btn.click();
  await new Promise(r => setTimeout(r, 40));
  const inp = $("mAsk");
  if (inp) { inp.value = q; }
  if (typeof memAsk === "function") await memAsk();
}

function hostOf(u) { try { return new URL(u).hostname; } catch (_) { return ""; } }

$("items").addEventListener("click", async (e) => {
  const act = e.target.dataset.act;
  const id = e.target.closest(".item")?.dataset.id;
  if (!act || !id) return;
  const v = await getVault();
  const it = v.find(x => x.id === id);
  if (act === "del") await setVault(v.filter(x => x.id !== id));
  if (act === "copy") { await navigator.clipboard.writeText([it.title, it.url, it.text, it.note].filter(Boolean).join("\n")); status("Copiado."); }
});
$("items").addEventListener("change", async (e) => {
  if (e.target.dataset.act !== "note") return;
  const id = e.target.closest(".item").dataset.id;
  const v = await getVault();
  const it = v.find(x => x.id === id);
  if (it) { it.note = e.target.value; await setVault(v); status("Nota guardada."); }
});

function allText(v) {
  return v.map(i => [i.text, i.url, i.note, i.ctx?.ip, i.ctx?.host].filter(Boolean).join("\n")).join("\n");
}

function renderIOCs(v) {
  const io = extractIOCs(allText(v));
  const keys = Object.keys(io);
  if (!keys.length) { $("iocs").innerHTML = `<p class="muted">No hay IOCs en la bóveda.</p>`; return; }
  const names = { url: "URLs", onion: "Onion", email: "Correos", telegram: "Telegram", sha256: "SHA-256", sha1: "SHA-1", md5: "MD5",
    cve: "CVE", btc: "Bitcoin", xmr: "Monero", ipv4: "IPv4", domain: "Dominios" };
  $("iocs").innerHTML = `<p class="warn">Extracción local con regex (no usa IA). Valores desactivados para copiar seguro.</p>
    <button id="bCopyIoc">Copiar todos (defanged)</button>` +
    keys.map(k => `<h2>${names[k]} (${io[k].length})</h2><div class="mono">${io[k].map(x => esc(k === "sha256" || k === "sha1" || k === "md5" || k === "cve" || k === "btc" || k === "xmr" ? x : defang(x))).join("<br>")}</div>`).join("");
  $("bCopyIoc").onclick = async () => {
    const txt = keys.map(k => `# ${names[k]}\n` + io[k].map(x => /^(sha|md5|cve|btc|xmr)/.test(k) ? x : defang(x)).join("\n")).join("\n\n");
    await navigator.clipboard.writeText(txt); status("IOCs copiados.");
  };
}

// ---------- entrada: notas, comandos «guarda …», preguntas ----------
async function submit() {
  const t = $("input").value.trim();
  if (!t) return;

  // «memoria: término» → buscar en tus notas
  const eFind = t.match(/^(memoria|busca|buscar)\s*:?\s*(.+)$/is);
  if (eFind) {
    $("input").value = "";
    await openMemSearch(eFind[2].trim());
    return;
  }

  let m = t.match(/^(gu[aá]rda\w*|ll[eé]vate|save)\b[\s:,]*(.*)$/is);
  let r;
  if (m) {
    const rest = m[2].trim().toLowerCase();
    if (!rest || /^(esto|eso|la selecci[oó]n|lo seleccionado)\.?$/.test(rest)) r = await chrome.runtime.sendMessage({ type: "vaultSaveSelection" });
    else if (/^(los |las )?subdominios/.test(rest)) r = await chrome.runtime.sendMessage({ type: "vaultSubs" });
    else if (/^(el |este |la )?(an[aá]lisis|intel|reputaci[oó]n|reporte del sitio|virus ?total)/.test(rest)) r = await chrome.runtime.sendMessage({ type: "vaultIntel" });
    else if (/^(la |esta )?p[aá]gina\.?$/.test(rest)) r = await chrome.runtime.sendMessage({ type: "vaultSavePage" });
    else if (/^(una |la )?captura|pantalla/.test(rest)) r = await chrome.runtime.sendMessage({ type: "vaultShot" });
    else r = await chrome.runtime.sendMessage({ type: "vaultNote", text: m[2].trim() });
  } else {
    r = await chrome.runtime.sendMessage({ type: "vaultNote", text: t });
  }
  if (r?.error) status(r.error);
  else { $("input").value = ""; status(`Guardado en la bóveda (${r.count}).`); }
}
$("bSend").onclick = submit;
$("input").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submit(); } });

const act = async (type) => { const r = await chrome.runtime.sendMessage({ type }); status(r?.error || "Guardado."); };
$("bSel").onclick = () => act("vaultSaveSelection");
$("bPage").onclick = () => act("vaultSavePage");
$("bShot").onclick = () => act("vaultShot");

// ---------- exportar / vaciar ----------
function download(name, text, type) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
const stamp = () => new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-");

async function getAnalyses() {
  const all = await chrome.storage.session.get(null);
  return Object.entries(all).filter(([k]) => k.startsWith("tab:")).map(([, s]) => s).filter(s => s?.host);
}
$("bJson").onclick = async () => {
  const v = await getVault();
  download(`opsec-lens-${stamp()}.json`, JSON.stringify({ exportado: new Date().toISOString(),
    herramienta: "OPSEC Lens " + chrome.runtime.getManifest().version, boveda: v, chat: await getChat(), analisis_sitios: await getAnalyses() }, null, 2), "application/json");
};
$("bMd").onclick = async () => {
  const v = await getVault();
  const io = extractIOCs(allText(v));
  let md = `# Bóveda OSINT — ${new Date().toLocaleString()}\n\n`;
  for (const it of v) {
    md += `## ${it.type} · ${new Date(it.ts).toLocaleString()}\n\n- Fuente: ${it.title || ""} — \`${defang(it.url || "")}\`\n`;
    if (it.ctx) md += `- Host/IP: \`${defang(it.ctx.host || "")}\` · ${it.ctx.ip || "?"} · ${it.ctx.org || ""} ${it.ctx.country || ""}\n`;
    if (it.note) md += `- Nota: ${it.note}\n`;
    if (it.text) md += `\n\`\`\`\n${it.text}\n\`\`\`\n`;
    if (it.image) md += `\n_(captura incluida en el export JSON)_\n`;
    md += "\n";
  }
  if (Object.keys(io).length) {
    md += `## IOCs\n\n`;
    for (const [k, vals] of Object.entries(io)) md += `### ${k}\n\n` + vals.map(x => `- \`${/^(sha|md5|cve|btc|xmr)/.test(k) ? x : defang(x)}\``).join("\n") + "\n\n";
  }
  const an = await getAnalyses();
  if (an.length) {
    md += `## Sitios analizados en la sesión (${an.length})\n\n`;
    for (const s of an) {
      const I = s.intel || {};
      md += `### ${s.host} — riesgo ${s.score}/100 (${s.level})\n\n- IP: ${s.ip || "?"} · ${I.ipinfo?.org || ""} ${I.ipinfo?.country || ""}\n`;
      if (I.vtDomain && !I.vtDomain.error) md += `- VT dominio: ${I.vtDomain.malicious ?? "-"} malicioso / ${I.vtDomain.suspicious ?? "-"} sospechoso\n`;
      if (I.vtIP && !I.vtIP.error) md += `- VT IP: ${I.vtIP.malicious ?? "-"} malicioso / ${I.vtIP.suspicious ?? "-"} sospechoso\n`;
      if (I.abuse && !I.abuse.error) md += `- AbuseIPDB: ${I.abuse.score}% (${I.abuse.reports} reportes)\n`;
      if (I.urlscan && !I.urlscan.error) md += `- urlscan: ${I.urlscan.total} escaneos\n`;
      for (const f of s.findings || []) md += `- [${f.sev}] ${f.msg}\n`;
      if (I.crt?.subdomains?.length) md += `- Subdominios (crt.sh): ${I.crt.subdomains.length}\n`;
      md += "\n";
    }
  }
  const chat = await getChat();
  if (chat.length) md += `## Análisis IA\n\n` + chat.map(m => m.role === "user" ? `**▸ ${m.content}**` : m.content).join("\n\n") + "\n";
  download(`opsec-lens-${stamp()}.md`, md, "text/markdown");
};
$("bClear").onclick = async () => {
  if (!confirm("¿Vaciar la bóveda y el chat? No se puede deshacer.")) return;
  await setVault([]); await setChat([]);
  status("Bóveda vacía.");
};

// ---------- modo investigación y estado de la bóveda ----------
async function syncHeader() {
  const st = await getSettings();
  $("research").checked = !!st.research;
  const disk = !!st.persistVault;
  $("memPill").textContent = disk ? "En disco" : "RAM";
  $("memPill").title = disk ? "La bóveda se guarda en disco (sobrevive cerrar Chrome)" : "La bóveda vive en RAM (se borra al cerrar Chrome). El historial sí se guarda en disco.";
}
$("research").onchange = async (e) => {
  await chrome.runtime.sendMessage({ type: "setResearch", on: e.target.checked });
  status(e.target.checked ? "Modo investigación activo: cada selección se guarda." : "Modo investigación apagado.");
};
chrome.storage.onChanged.addListener((ch, area) => { if (area === "local" && ch.settings) syncHeader(); });
syncHeader();

chrome.storage.onChanged.addListener((ch, area) => { if ((area === "session" || area === "local") && (ch.vault || ch.chat)) render(); });
render();
