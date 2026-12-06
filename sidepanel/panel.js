import { esc, extractIOCs, defang, getSettings } from "../lib/util.js";
import { initI18n, t, getLanguage } from "../lib/i18n.js";

const $ = (id) => document.getElementById(id);
let tab = "items";
let busy = false;

const locale = () => (getLanguage() === "ru" ? "ru-RU" : "en-US");
const typeLabel = (type) => { const v = t("type." + type); return v === "type." + type ? type : v; };
const levelLabel = (level) => { const v = t("level." + level); return v === "level." + level ? level : v; };
const patternLabel = (k) => { const v = t("pattern." + k); return v === "pattern." + k ? k : v; };
const findingText = (f) => (f && f.i18nKey ? t(f.i18nKey, f.i18nParams) : (f?.msg || ""));

// Storage area: local = persistent on disk (survives closing Chrome); session = RAM (erased on close)
const memArea = async () => (await getSettings()).persistVault ? chrome.storage.local : chrome.storage.session;
const getVault = async () => ((await (await memArea()).get("vault")).vault) || [];
const setVault = async (v) => (await memArea()).set({ vault: v });
const getChat = async () => ((await (await memArea()).get("chat")).chat) || [];
const setChat = async (c) => (await memArea()).set({ chat: c });
const status = (msg) => { $("status").textContent = msg || ""; };

await initI18n({ onChange: () => { render(); syncHeader(); } });

// ---------- tabs ----------
document.querySelectorAll(".tabs button").forEach(b => b.onclick = () => {
  tab = b.dataset.t;
  document.querySelectorAll(".tabs button").forEach(x => x.classList.toggle("on", x === b));
  for (const p of ["items", "mem", "hist", "iocs"]) $(p).hidden = p !== tab;
  $("bSend").textContent = t("panel.save");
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

// ---------- History tab: each visited site with time, provider, scan, risk ----------
let histFilter = "";
async function renderHist() {
  const { history = [] } = await chrome.runtime.sendMessage({ type: "getHistory" });
  const q = histFilter.trim().toLowerCase();
  const rows = history.filter(h => !q || (h.host + " " + (h.provider || "") + " " + (h.country || "") + " " + (h.ip || "")).toLowerCase().includes(q));
  const lvl = { high: "high", medium: "medium", low: "low", skipped: "muted", pending: "muted" };
  $("hist").innerHTML = `
    <div class="searchbox">
      <input id="hq" placeholder="${esc(t("panel.filterHistoryPlaceholder"))}" value="${esc(histFilter)}" autocomplete="off">
      <button id="hExp">${t("panel.csv")}</button>
      <button id="hClr" title="${esc(t("panel.clearHistoryTitle"))}">✕</button>
    </div>
    <div class="muted" style="font-size:11px;margin-bottom:6px">${t("panel.historyCount", { rows: rows.length, total: history.length })}</div>
    ${rows.length ? rows.map(h => `
      <div class="card" style="margin-bottom:6px">
        <div class="row">
          <span class="grow mono" style="font-size:12px;font-weight:600">${esc(h.host)}</span>
          <span class="pill ${lvl[h.level] || "muted"}">${h.level === "skipped" ? "—" : h.score}</span>
        </div>
        <div class="muted" style="font-size:11px">${new Date(h.ts).toLocaleString(locale())} · ${h.proto.toUpperCase()}</div>
        <div class="kv" style="font-size:11px;margin-top:3px">
          <div>IP</div><div class="mono">${esc(h.ip || "—")}</div>
          <div>${t("panel.hist.provider")}</div><div>${esc(h.provider || "—")}${h.country ? " · " + esc(h.country) : ""}</div>
          ${h.domainAgeDays != null ? `<div>${t("panel.hist.domain")}</div><div>${t("panel.hist.days", { n: h.domainAgeDays })}</div>` : ""}
          ${h.vtDomain ? `<div>${t("panel.hist.vtDomain")}</div><div>${esc(h.vtDomain)}</div>` : ""}
          ${h.vtIP ? `<div>${t("panel.hist.vtIP")}</div><div>${esc(h.vtIP)}</div>` : ""}
          ${h.abuse != null ? `<div>AbuseIPDB</div><div>${h.abuse}%</div>` : ""}
          ${h.urlscanTotal != null ? `<div>${t("panel.hist.urlscan")}</div><div>${t("panel.hist.scanCount", { n: h.urlscanTotal })}${h.urlscanResult ? ` · <a href="${esc(h.urlscanResult)}" target="_blank">${t("common.view")}</a>` : ""}</div>` : ""}
          ${h.shodanPorts?.length ? `<div>${t("panel.hist.shodan")}</div><div>${t("panel.hist.ports", { list: esc(h.shodanPorts.join(", ")) })}${h.shodanVulns?.length ? ` · <span class="high">${t("panel.hist.cveCount", { n: h.shodanVulns.length })}</span>` : ""}</div>` : ""}
          ${h.fofaTotal != null ? `<div>${t("panel.hist.fofa")}</div><div>${t("panel.hist.hostCount", { n: h.fofaTotal })}</div>` : ""}
          ${h.patterns ? `<div>${t("panel.hist.patterns")}</div><div class="high">${esc(Object.keys(h.patterns).map(patternLabel).join(", "))}</div>` : ""}
          ${h.exfil ? `<div>${t("panel.hist.exfil")}</div><div class="high">${esc(h.exfil)}</div>` : ""}
        </div>
        ${h.alerts?.length ? `<details><summary>${t("panel.hist.alertCount", { n: h.alerts.length })}</summary><div style="font-size:11px">${h.alerts.map(esc).join("<br>")}</div></details>` : ""}
      </div>`).join("") : `<p class="muted">${t("panel.noVisits")}</p>`}`;
  $("hq").oninput = (e) => { histFilter = e.target.value; const p = e.target.selectionStart; renderHist().then(() => { const n = $("hq"); if (n) { n.focus(); try { n.setSelectionRange(p, p); } catch (_) {} } }); };
  $("hExp").onclick = () => exportHistCSV(history);
  $("hClr").onclick = async () => { if (confirm(t("panel.clearHistoryConfirm"))) { await chrome.runtime.sendMessage({ type: "clearHistory" }); renderHist(); } };
}

function exportHistCSV(history) {
  const cols = ["ts", "host", "url", "proto", "ip", "provider", "country", "domainAgeDays", "vtDomain", "vtIP", "abuse", "urlhaus", "urlscanTotal", "urlscanResult", "shodanPorts", "shodanVulns", "fofaTotal", "patterns", "score", "level", "thirdParties", "cookies", "exfil"];
  const esc2 = (v) => { if (v && typeof v === "object") v = Array.isArray(v) ? v.join(" ") : Object.keys(v).join(" "); v = v == null ? "" : String(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
  const head = t("panel.csvDate") + "," + cols.slice(1).join(",");
  const lines = history.map(h => [new Date(h.ts).toISOString(), ...cols.slice(1).map(c => esc2(h[c]))].join(","));
  download(`opsec-lens-history-${stamp()}.csv`, [head, ...lines].join("\n"), "text/csv");
}

// ---------- Memory tab: two simple fields (ask / save) ----------
let memResultsHTML = "";
async function renderMem(v) {
  $("mem").innerHTML = `
    <h2>${t("panel.searchNotes")}</h2>
    <div class="searchbox">
      <input id="mAsk" placeholder="${esc(t("panel.memPlaceholder"))}" autocomplete="off">
      <button id="mAskBtn">${t("common.search")}</button>
    </div>
    <div class="muted" style="font-size:11px;margin-bottom:8px">${t("panel.memHint")}</div>
    <div id="mResults">${memResultsHTML}</div>

    <h2 style="margin-top:16px">${t("panel.saveNote")}</h2>
    <input id="mTitle" placeholder="${esc(t("panel.noteTitlePlaceholder"))}" autocomplete="off" style="width:100%;margin-bottom:6px">
    <textarea id="mBody" placeholder="${esc(t("panel.noteBodyPlaceholder"))}" style="width:100%;min-height:90px"></textarea>
    <div class="row" style="margin-top:6px"><button id="mSaveBtn" class="primary">${t("common.save")}</button><span id="mMsg" class="muted"></span></div>`;

  $("mAsk").onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); memAsk(); } };
  $("mAskBtn").onclick = memAsk;
  $("mBody").onkeydown = (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); memSave(); } };
  $("mSaveBtn").onclick = memSave;
}

async function memAsk() {
  const q = $("mAsk").value.trim();
  if (!q) return;
  const box = $("mResults");
  const results = (await getVault()).filter(it => matchItem(it, q)).map(it => ({ title: it.title || typeLabel(it.type), date: it.ts, text: it.text || "" }));
  if (!results.length) { box.innerHTML = `<p class="muted">${t("panel.noMatches", { q: esc(q) })}</p>`; memResultsHTML = box.innerHTML; return; }
  memResultsHTML = `<div class="muted" style="font-size:11px;margin-bottom:4px">${t("panel.resultCount", { n: results.length })}</div>` +
    results.map(r => `<div class="card" style="margin-bottom:6px">
      <div style="font-weight:600;font-size:12px">${hi(r.title || t("panel.untitled"), q)}</div>
      <div class="muted" style="font-size:11px">${r.date ? esc(new Date(r.date).toLocaleString(locale())) : ""}</div>
      <div class="txt">${hi(r.text || "", q)}</div></div>`).join("");
  box.innerHTML = memResultsHTML;
}

async function memSave() {
  const body = $("mBody").value.trim();
  if (!body) return status(t("panel.writeSomething"));
  const title = ($("mTitle").value.trim()) || body.slice(0, 60);
  const mmsg = $("mMsg");
  mmsg.textContent = t("panel.saving");
  await chrome.runtime.sendMessage({ type: "vaultNote", text: (title !== body ? title + "\n" : "") + body });
  $("mTitle").value = ""; $("mBody").value = "";
  mmsg.textContent = t("panel.savedCheck");
  setTimeout(() => { mmsg.textContent = ""; }, 2500);
}

let vaultFilter = "";

function matchItem(it, q) {
  if (!q) return true;
  const hay = [it.type, it.title, it.text, it.url, it.note, it.ctx?.host, it.ctx?.ip, it.ctx?.org].filter(Boolean).join(" ").toLowerCase();
  // all words must appear (AND search)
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
  const box = `<div class="searchbox"><input id="vq" placeholder="${esc(t("panel.searchVaultPlaceholder"))}" value="${esc(vaultFilter)}" autocomplete="off"></div>`;
  if (!v.length) {
    $("items").innerHTML = box + `<p class="muted">${t("panel.emptyVault")}</p>
      <p class="warn">${t("panel.ramWarning")}</p>`;
    wireSearch();
    return;
  }
  const filtered = [...v].reverse().filter(it => matchItem(it, q));
  $("items").innerHTML = box +
    (q ? `<div class="muted" style="font-size:11px;margin:2px 0 6px">${t("panel.filteredCount", { n: filtered.length, total: v.length })} · <a href="#" id="vqClear">${t("common.clear")}</a></div>` : "") +
    (filtered.length ? filtered.map(it => `
    <div class="card item" data-id="${it.id}">
      <div class="meta">
        <span class="pill">${esc(typeLabel(it.type))}</span>
        <span class="grow">${new Date(it.ts).toLocaleTimeString(locale())} · ${esc(it.ctx?.host || hostOf(it.url))}${it.ctx?.ip ? " · " + esc(it.ctx.ip) : ""}</span>
        ${it.by ? `<span class="muted" title="${esc(t("panel.savedByAi"))}">${t("panel.aiShort")}</span>` : ""}
        <button class="x" data-act="copy" title="${esc(t("panel.copyTitle"))}">⧉</button>
        <button class="x" data-act="del" title="${esc(t("panel.deleteTitle"))}">✕</button>
      </div>
      ${it.title ? `<div style="font-weight:600;font-size:12px;margin-top:2px">${hi(it.title, q)}</div>` : ""}
      ${it.url ? `<div class="mono muted" style="font-size:11px">${hi(it.url, q)}</div>` : ""}
      ${it.text ? `<div class="txt">${hi(it.text, q)}</div>` : ""}
      ${it.image ? `<img src="${it.image}" alt="${esc(t("type.screenshot"))}">` : ""}
      <input class="note" data-act="note" placeholder="${esc(t("panel.notePlaceholder"))}" value="${esc(it.note || "")}">
    </div>`).join("") : `<p class="muted">${t("panel.noVaultMatches", { q: esc(q) })}</p>`);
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
  if (act === "copy") { await navigator.clipboard.writeText([it.title, it.url, it.text, it.note].filter(Boolean).join("\n")); status(t("panel.copied")); }
});
$("items").addEventListener("change", async (e) => {
  if (e.target.dataset.act !== "note") return;
  const id = e.target.closest(".item").dataset.id;
  const v = await getVault();
  const it = v.find(x => x.id === id);
  if (it) { it.note = e.target.value; await setVault(v); status(t("panel.noteSaved")); }
});

function allText(v) {
  return v.map(i => [i.text, i.url, i.note, i.ctx?.ip, i.ctx?.host].filter(Boolean).join("\n")).join("\n");
}

function renderIOCs(v) {
  const io = extractIOCs(allText(v));
  const keys = Object.keys(io);
  if (!keys.length) { $("iocs").innerHTML = `<p class="muted">${t("panel.noIocs")}</p>`; return; }
  const names = {
    url: t("ioc.url"), onion: t("ioc.onion"), email: t("ioc.email"), telegram: t("ioc.telegram"),
    sha256: t("ioc.sha256"), sha1: t("ioc.sha1"), md5: t("ioc.md5"), cve: t("ioc.cve"),
    btc: t("ioc.btc"), xmr: t("ioc.xmr"), ipv4: t("ioc.ipv4"), domain: t("ioc.domain")
  };
  $("iocs").innerHTML = `<p class="warn">${t("panel.iocHint")}</p>
    <button id="bCopyIoc">${t("panel.copyAllDefanged")}</button>` +
    keys.map(k => `<h2>${names[k]} (${io[k].length})</h2><div class="mono">${io[k].map(x => esc(k === "sha256" || k === "sha1" || k === "md5" || k === "cve" || k === "btc" || k === "xmr" ? x : defang(x))).join("<br>")}</div>`).join("");
  $("bCopyIoc").onclick = async () => {
    const txt = keys.map(k => `# ${names[k]}\n` + io[k].map(x => /^(sha|md5|cve|btc|xmr)/.test(k) ? x : defang(x)).join("\n")).join("\n\n");
    await navigator.clipboard.writeText(txt); status(t("panel.iocsCopied"));
  };
}

// ---------- input: notes, "save …" commands, questions ----------
async function submit() {
  const text = $("input").value.trim();
  if (!text) return;

  // "memory: term" → search your notes
  const eFind = text.match(/^(memory|search|find|memoria|busca|buscar|память|поиск|найди|искать)\s*:?\s*(.+)$/is);
  if (eFind) {
    $("input").value = "";
    await openMemSearch(eFind[2].trim());
    return;
  }

  let m = text.match(/^(save|store|guarda\S*|ll[eé]vate|сохрани\S*|запиши\S*)\b[\s:,]*(.*)$/is);
  let r;
  if (m) {
    const rest = m[2].trim().toLowerCase();
    if (!rest || /^(this|that|the selection|selection|selected|it|это|этот|эту|выделение|выделенное|selecci[oó]n|esto|eso|lo seleccionado)\.?$/.test(rest)) r = await chrome.runtime.sendMessage({ type: "vaultSaveSelection" });
    else if (/^(the |these |those )?(subdomains?|поддомен\S*|subdominios)/.test(rest)) r = await chrome.runtime.sendMessage({ type: "vaultSubs" });
    else if (/^(the |this |an |el |este |la )?(analysis|intel|reputation|site report|virustotal|анализ|репутаци\S*|отч[её]т\S*|вирустотал\S*|an[aá]lisis|reputaci[oó]n|reporte del sitio|virus ?total)/.test(rest)) r = await chrome.runtime.sendMessage({ type: "vaultIntel" });
    else if (/^(the |this |la |esta )?(page|страниц\S*|p[aá]gina)\.?$/.test(rest)) r = await chrome.runtime.sendMessage({ type: "vaultSavePage" });
    else if (/^(a |the |una |la )?(screenshot|capture|screen|скриншот\S*|снимок|экран\S*|captura|pantalla)/.test(rest)) r = await chrome.runtime.sendMessage({ type: "vaultShot" });
    else r = await chrome.runtime.sendMessage({ type: "vaultNote", text: m[2].trim() });
  } else {
    r = await chrome.runtime.sendMessage({ type: "vaultNote", text });
  }
  if (r?.error) status(r.error);
  else { $("input").value = ""; status(t("panel.savedVault", { count: r.count })); }
}
$("bSend").onclick = submit;
$("input").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submit(); } });

const act = async (type) => { const r = await chrome.runtime.sendMessage({ type }); status(r?.error || t("panel.saved")); };
$("bSel").onclick = () => act("vaultSaveSelection");
$("bPage").onclick = () => act("vaultSavePage");
$("bShot").onclick = () => act("vaultShot");

// ---------- export / clear ----------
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
  download(`opsec-lens-${stamp()}.json`, JSON.stringify({ exported: new Date().toISOString(),
    tool: "OPSEC Lens " + chrome.runtime.getManifest().version, vault: v, chat: await getChat(), analyses: await getAnalyses() }, null, 2), "application/json");
};
$("bMd").onclick = async () => {
  const v = await getVault();
  const io = extractIOCs(allText(v));
  let md = t("panel.mdTitle", { date: new Date().toLocaleString(locale()) }) + "\n\n";
  for (const it of v) {
    md += `## ${typeLabel(it.type)} · ${new Date(it.ts).toLocaleString(locale())}\n\n- ${t("panel.mdSource")}: ${it.title || ""} — \`${defang(it.url || "")}\`\n`;
    if (it.ctx) md += `- ${t("panel.mdHostIp")}: \`${defang(it.ctx.host || "")}\` · ${it.ctx.ip || "?"} · ${it.ctx.org || ""} ${it.ctx.country || ""}\n`;
    if (it.note) md += `- ${t("panel.mdNote")}: ${it.note}\n`;
    if (it.text) md += `\n\`\`\`\n${it.text}\n\`\`\`\n`;
    if (it.image) md += `\n${t("panel.mdShotIncluded")}\n`;
    md += "\n";
  }
  if (Object.keys(io).length) {
    md += `## ${t("panel.mdIocs")}\n\n`;
    for (const [k, vals] of Object.entries(io)) md += `### ${k}\n\n` + vals.map(x => `- \`${/^(sha|md5|cve|btc|xmr)/.test(k) ? x : defang(x)}\``).join("\n") + "\n\n";
  }
  const an = await getAnalyses();
  if (an.length) {
    md += `## ${t("panel.mdSites", { n: an.length })}\n\n`;
    for (const s of an) {
      const I = s.intel || {};
      md += `### ${s.host} — ${t("panel.mdRisk", { score: s.score, level: levelLabel(s.level) })}\n\n- IP: ${s.ip || "?"} · ${I.ipinfo?.org || ""} ${I.ipinfo?.country || ""}\n`;
      if (I.vtDomain && !I.vtDomain.error) md += `- ${t("panel.mdVtDomain")}: ${I.vtDomain.malicious ?? "-"} / ${I.vtDomain.suspicious ?? "-"}\n`;
      if (I.vtIP && !I.vtIP.error) md += `- ${t("panel.mdVtIP")}: ${I.vtIP.malicious ?? "-"} / ${I.vtIP.suspicious ?? "-"}\n`;
      if (I.abuse && !I.abuse.error) md += `- ${t("panel.mdAbuse")}: ${I.abuse.score}% (${I.abuse.reports} ${t("common.reports")})\n`;
      if (I.urlscan && !I.urlscan.error) md += `- ${t("panel.mdUrlscan")}: ${I.urlscan.total} ${t("common.scans")}\n`;
      for (const f of s.findings || []) md += `- [${levelLabel(f.sev)}] ${findingText(f)}\n`;
      if (I.crt?.subdomains?.length) md += `- ${t("panel.mdSubs")}: ${I.crt.subdomains.length}\n`;
      md += "\n";
    }
  }
  const chat = await getChat();
  if (chat.length) md += `## ${t("panel.mdAi")}\n\n` + chat.map(m => m.role === "user" ? `**▸ ${m.content}**` : m.content).join("\n\n") + "\n";
  download(`opsec-lens-${stamp()}.md`, md, "text/markdown");
};
$("bClear").onclick = async () => {
  if (!confirm(t("panel.clearVaultConfirm"))) return;
  await setVault([]); await setChat([]);
  status(t("panel.vaultEmpty"));
};

// ---------- Research mode and vault status ----------
async function syncHeader() {
  const st = await getSettings();
  $("research").checked = !!st.research;
  const disk = !!st.persistVault;
  $("memPill").textContent = disk ? t("panel.onDisk") : t("panel.ram");
  $("memPill").title = disk ? t("panel.memPillDiskTitle") : t("panel.memPillRamTitle");
}
$("research").onchange = async (e) => {
  await chrome.runtime.sendMessage({ type: "setResearch", on: e.target.checked });
  status(e.target.checked ? t("panel.researchOn") : t("panel.researchOff"));
};
chrome.storage.onChanged.addListener((ch, area) => { if (area === "local" && ch.settings) syncHeader(); });
syncHeader();

chrome.storage.onChanged.addListener((ch, area) => { if ((area === "session" || area === "local") && (ch.vault || ch.chat)) render(); });
render();
