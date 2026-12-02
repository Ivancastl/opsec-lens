import "./lib/presets.js";
import { regDomain, isLocalHost, isPrivateIP, brandMismatch, FREE_HOSTING, getSettings, saveSettings } from "./lib/util.js";
import * as intel from "./lib/intel.js";

const PRESETS = globalThis.OSP_PRESETS;
const CDN = /cloudflare|akamai|fastly|amazon|cloudfront|google|microsoft|azure|incapsula|imperva|sucuri|stackpath|bunny|cdn77|edgecast|limelight|vercel|netlify/i;
const ANALYTICS_CK = /^(_ga|_gid|_gat|_gcl|_fbp|_fbc|_hj|_clck|_clsk|_uet|ajs_|amplitude|mp_|__utm|_pk_|_tt_|_scid)/i;

// ================= Estado por pestaña (RAM: memoria + storage.session) =================
const tabs = new Map();       // tabId -> state
const ckVals = new Map();     // tabId -> [{name, value}]  (solo memoria, nunca a disco)
const saveTimers = new Map();

function safeReg(u){ try { return regDomain(new URL(u).hostname); } catch(_){ return ""; } }
function newState(url, ip) {
  const u = new URL(url);
  return { url, host: u.hostname, reg: regDomain(u.hostname), proto: u.protocol, ip: ip || null,
    ipSource: ip ? "chrome" : null, third: [], cookieReads: {}, exfil: [], signals: null,
    intel: {}, findings: [], score: 0, level: "pending", analyzing: false, analyzedAt: null, skipped: null };
}

async function getTab(id) {
  if (tabs.has(id)) return tabs.get(id);
  const k = "tab:" + id;
  const s = (await chrome.storage.session.get(k))[k];
  if (s) tabs.set(id, s);
  return s || null;
}
function persist(id) {
  clearTimeout(saveTimers.get(id));
  saveTimers.set(id, setTimeout(() => {
    const s = tabs.get(id);
    if (s) chrome.storage.session.set({ ["tab:" + id]: s }).catch(() => {});
  }, 400));
}

// ================= Preset / huella / WebRTC =================
// Presets coherentes aptos para rotación (excluye off, googlebot y los solo-header)
const ROTATION_POOL = Object.keys(PRESETS).filter(k => PRESETS[k].ua && !PRESETS[k].headerOnly);

async function setupRotation(s) {
  await chrome.alarms.clear("osp-rotate");
  if (s.rotate) {
    const mins = Math.max(1, Number(s.rotateMinutes) || 10);
    chrome.alarms.create("osp-rotate", { periodInMinutes: mins, delayInMinutes: mins });
  }
}

async function rotatePreset() {
  const s = await getSettings();
  if (!s.rotate) return;
  if (s.preset === "random") {
    await applyProtections(); // re-randomiza el preset activo
    if (s.rotateNotify) notify("Huella rotada", "Nueva huella aleatoria: " + (PRESETS[ACTIVE_PRESET]?.label || ACTIVE_PRESET) + ". Recarga la pestaña.");
    return;
  }
  const pool = ROTATION_POOL.filter(k => k !== s.preset);
  const next = pool[Math.floor(Math.random() * pool.length)] || s.preset;
  await saveSettings({ preset: next });
  await applyProtections();
  if (s.rotateNotify) notify("Huella rotada", "Ahora: " + (PRESETS[next]?.label || next) + ". Recarga la pestaña para aplicarla del todo.");
}

chrome.alarms.onAlarm.addListener((a) => { if (a.name === "osp-rotate") rotatePreset(); });

let PAUSED = false; // interruptor maestro en memoria (rápido para los listeners)

// El service worker se duerme y despierta; al despertar hay que recordar pausa/auto.
let AUTO = true;
getSettings().then(s => { PAUSED = !!s.paused; AUTO = s.auto !== false; }).catch(() => {});
chrome.storage.onChanged.addListener((ch, area) => {
  if (area === "local" && ch.settings) { PAUSED = !!ch.settings.newValue?.paused; AUTO = ch.settings.newValue?.auto !== false; }
});

async function teardownAll() {
  try { const d = await chrome.declarativeNetRequest.getDynamicRules(); await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: d.map(r => r.id) }); } catch (_) {}
  try { const se = await chrome.declarativeNetRequest.getSessionRules(); await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: se.map(r => r.id) }); } catch (_) {}
  try { const reg = await chrome.scripting.getRegisteredContentScripts(); if (reg.length) await chrome.scripting.unregisterContentScripts({ ids: reg.map(r => r.id) }); } catch (_) {}
  try { await chrome.privacy.network.webRTCIPHandlingPolicy.clear({}); } catch (_) {}
  try { await chrome.alarms.clear("osp-rotate"); } catch (_) {}
  chrome.action.setBadgeText({ text: "off" }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ color: "#999" }).catch(() => {});
  chrome.action.setTitle({ title: "OPSEC Lens (pausada)" }).catch(() => {});
}

let ACTIVE_PRESET = "off"; // preset concreto en uso (resuelve "random")

async function applyProtections() {
  const s = await getSettings();
  PAUSED = !!s.paused;
  if (PAUSED) { await teardownAll(); return; } // en pausa: nada de inspección ni spoofing
  chrome.action.setTitle({ title: "OPSEC Lens" }).catch(() => {});
  await setupRotation(s);
  // "random": elige un preset concreto al azar del pool coherente
  ACTIVE_PRESET = s.preset === "random"
    ? (ROTATION_POOL[Math.floor(Math.random() * ROTATION_POOL.length)] || "off")
    : s.preset;
  const P = PRESETS[ACTIVE_PRESET] || PRESETS.off;

  // Headers HTTP
  const old = await chrome.declarativeNetRequest.getDynamicRules();
  const rules = [];
  if (P.ua) {
    const CH = ["sec-ch-ua-full-version-list","sec-ch-ua-full-version","sec-ch-ua-platform-version",
      "sec-ch-ua-arch","sec-ch-ua-bitness","sec-ch-ua-model","sec-ch-ua-wow64","sec-ch-ua-form-factors"];
    const reqHeaders = [{ header: "user-agent", operation: "set", value: P.ua }];
    if (P.clientHints) {
      const b = P.clientHints.brands.map(([n, v]) => `"${n}";v="${v}"`).join(", ");
      reqHeaders.push({ header: "sec-ch-ua", operation: "set", value: b },
        { header: "sec-ch-ua-mobile", operation: "set", value: P.clientHints.mobile ? "?1" : "?0" },
        { header: "sec-ch-ua-platform", operation: "set", value: `"${P.clientHints.platform}"` });
    } else {
      CH.push("sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform");
    }
    for (const h of CH) reqHeaders.push({ header: h, operation: "remove" });
    rules.push({
      id: 1, priority: 1,
      action: { type: "modifyHeaders", requestHeaders: reqHeaders,
        // evita que el sitio pida más Client Hints
        responseHeaders: [{ header: "accept-ch", operation: "remove" }, { header: "critical-ch", operation: "remove" }] },
      condition: { resourceTypes: ["main_frame","sub_frame","stylesheet","script","image","font","object",
        "xmlhttprequest","ping","csp_report","media","websocket","webtransport","webbundle","other"] }
    });
  }
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: old.map(r => r.id), addRules: rules });

  // Páginas web → localhost/red local: bloqueado. Evita escaneo de puertos locales para huella.
  // Solo afecta a pestañas (tabId ≥ 0); las peticiones de la extensión (tabId -1) pasan.
  const oldS = await chrome.declarativeNetRequest.getSessionRules();
  const sRules = [];
  if (s.blockLocal) {
    sRules.push({
      id: 100, priority: 2, action: { type: "block" },
      condition: {
        regexFilter: "^[a-z]+://(localhost|127\\.\\d+\\.\\d+\\.\\d+|0\\.0\\.0\\.0|\\[::1\\]|10\\.\\d+\\.\\d+\\.\\d+|192\\.168\\.\\d+\\.\\d+|172\\.(1[6-9]|2\\d|3[01])\\.\\d+\\.\\d+)(:\\d+)?/",
        excludedTabIds: [chrome.tabs.TAB_ID_NONE],
        excludedResourceTypes: ["main_frame"],
        excludedInitiatorDomains: ["localhost", "127.0.0.1"]
      }
    });
  }
  await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: oldS.map(r => r.id), addRules: sRules });

  // Scripts en el mundo MAIN
  const reg = await chrome.scripting.getRegisteredContentScripts();
  if (reg.length) await chrome.scripting.unregisterContentScripts({ ids: reg.map(r => r.id) });
  const toRegister = [];
  if (P.ua && !P.headerOnly) {
    toRegister.push({ id: "osp-spoof", js: ["lib/presets.js", `content/sel/${ACTIVE_PRESET}.js`, "content/spoof.js"],
      matches: ["<all_urls>"], runAt: "document_start", world: "MAIN", allFrames: true, matchOriginAsFallback: true });
  }
  if (s.cookieMonitor) {
    toRegister.push({ id: "osp-cookie", js: ["content/cookiehook.js"], matches: ["<all_urls>"],
      runAt: "document_start", world: "MAIN", allFrames: false });
  }
  if (toRegister.length) await chrome.scripting.registerContentScripts(toRegister);

  // WebRTC: que no salga tu IP real por UDP fuera del proxy/VPN
  try {
    await chrome.privacy.network.webRTCIPHandlingPolicy.set({
      value: s.webrtc ? "disable_non_proxied_udp" : "default"
    });
  } catch (e) { console.warn("WebRTC policy", e); }
}

// ================= Bóveda en RAM =================
// Cola: evita que dos guardados simultáneos (selección + captura) se pisen
// Área de la bóveda: local = persistente en disco; session = RAM (se borra al cerrar)
async function memArea() { return (await getSettings()).persistVault ? chrome.storage.local : chrome.storage.session; }
async function vGet() { return ((await (await memArea()).get("vault")).vault) || []; }
async function vSet(v) { return (await memArea()).set({ vault: v }); }

let vaultLock = Promise.resolve();
function withVault(fn) { const p = vaultLock.then(fn, fn); vaultLock = p.catch(() => {}); return p; }

async function vaultAdd(item) {
  item.id = crypto.randomUUID();
  item.ts = Date.now();
  const st = await getSettings();
  // Capturas también a disco (Descargas/opsec-lens/capturas) si hay memoria persistente
  if (item.image && st.shotsToDisk) {
    try {
      const host = (item.ctx?.host || "pagina").replace(/[^a-z0-9.-]/gi, "_");
      const file = `opsec-lens/capturas/${new Date(item.ts).toISOString().replace(/[:.]/g, "-")}_${host}.jpg`;
      await chrome.downloads.download({ url: item.image, filename: file, saveAs: false, conflictAction: "uniquify" });
      item.file = file;
    } catch (e) { console.warn("captura a disco", e); }
  }
  const res = await withVault(async () => {
    const vault = await vGet();
    vault.push(item);
    try {
      await vSet(vault);
      return { ok: true, count: vault.length };
    } catch (e) {
      notify("Bóveda llena", "La memoria de sesión (10 MB) está llena. Exporta y vacía la bóveda.");
      return { error: "Bóveda llena" };
    }
  });
  if (res.ok) {
    badgeFlash(item.tabId);
  }
  return res;
}



// Modo investigación: cada selección se guarda sola
let lastSel = { text: "", t: 0 }, lastShot = 0;
async function autoSelection(tab, text) {
  const st = await getSettings();
  if (!st.research) return;
  text = text.trim();
  if (text.length < 15) return;
  // si solo amplías la selección anterior en pocos segundos, se reemplaza en lugar de duplicar
  if (text === lastSel.text) return;
  const now = Date.now();
  if (now - lastSel.t < 4000 && (text.includes(lastSel.text) || lastSel.text.includes(text))) {
    await withVault(async () => {
      const vault = await vGet();
      const prev = [...vault].reverse().find(x => x.type === "texto" && x.text === lastSel.text);
      if (prev) { prev.text = text; await vSet(vault); }
    });
    lastSel = { text, t: now };
    return;
  }
  lastSel = { text, t: now };
  await saveSelection(tab, text);
  if (st.researchShots && now - lastShot > 5000) { lastShot = now; saveShot(tab); }
}

async function ctxFor(tabId) {
  const s = tabId != null ? await getTab(tabId) : null;
  if (!s) return null;
  const I = s.intel;
  return { host: s.host, ip: s.ip, org: I.ipinfo?.org || null, country: I.ipinfo?.country || null, level: s.level, score: s.score,
    vt: I.vtDomain && !I.vtDomain.error && !I.vtDomain.notFound ? `${I.vtDomain.malicious}/${I.vtDomain.suspicious}` : null,
    abuse: I.abuse && !I.abuse.error ? I.abuse.score : null };
}

const lastSelByTab = new Map(); // tabId -> última selección real del usuario

async function getSelectionText(tab, textHint) {
  let text = textHint;
  if (!text) {
    try {
      const [r] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: () => String(getSelection()) });
      text = r?.result;
    } catch (_) {}
  }
  text = (text || "").trim();
  if (!text) text = (lastSelByTab.get(tab.id) || "").trim(); // respaldo: la última selección recordada
  return text;
}

async function saveSelection(tab, textHint) {
  const text = await getSelectionText(tab, textHint);
  if (!text) return { error: "No hay texto seleccionado" };
  return vaultAdd({ type: "texto", text, url: tab.url, title: tab.title, tabId: tab.id, ctx: await ctxFor(tab.id) });
}


async function savePage(tab) {
  return vaultAdd({ type: "página", text: "", url: tab.url, title: tab.title, tabId: tab.id, ctx: await ctxFor(tab.id) });
}
async function saveShot(tab) {
  try {
    const img = await chrome.tabs.captureVisibleTab(tab.windowId, { format: "jpeg", quality: 60 });
    return vaultAdd({ type: "captura", text: "", image: img, url: tab.url, title: tab.title, tabId: tab.id, ctx: await ctxFor(tab.id) });
  } catch (e) { return { error: "No se pudo capturar: " + e.message }; }
}

function intelText(s) {
  const I = s.intel, L = [];
  const vt = (v) => !v ? "sin consulta" : v.error ? v.error : v.notFound ? "sin reporte" : `${v.malicious} malicioso, ${v.suspicious} sospechoso${v.engines?.length ? " (" + v.engines.join("; ") + ")" : ""}`;
  L.push(`Riesgo: ${s.score}/100 (${s.level})`);
  L.push(`Host: ${s.host} · dominio raíz: ${s.reg} · ${s.proto === "https:" ? "HTTPS" : "HTTP"}`);
  L.push(`IP: ${s.ip || "?"}${s.ipSource && s.ipSource !== "chrome" ? " (" + s.ipSource + ")" : ""} · ${I.ipinfo?.org || "?"} · ${[I.ipinfo?.city, I.ipinfo?.country].filter(Boolean).join(", ")}`);
  if (I.rdap?.created) L.push(`Dominio registrado: ${I.rdap.created.slice(0, 10)} (${I.rdap.ageDays} días) · ${I.rdap.registrar || ""}`);
  L.push(`VirusTotal dominio: ${vt(I.vtDomain)}`);
  L.push(`VirusTotal IP: ${vt(I.vtIP)}`);
  if (I.abuse && !I.abuse.error) L.push(`AbuseIPDB: ${I.abuse.score}% · ${I.abuse.reports} reportes · ${I.abuse.usage || ""}`);
  if (I.urlhaus && !I.urlhaus.error) L.push(`URLhaus: ${I.urlhaus.found ? I.urlhaus.total + " URL(s), " + I.urlhaus.online + " en línea" : "sin registros"}`);
  if (I.ransomware?.found) L.push(`ransomware.live: VÍCTIMA — ${I.ransomware.hits.map(h => `${h.group || "?"} (${(h.date || "").slice(0, 10)})`).join("; ")}`);
  const tfHits = [I.threatfox, I.threatfoxIp].filter(x => x?.found);
  if (tfHits.length) L.push(`ThreatFox: ${tfHits.reduce((a, t) => a + t.total, 0)} IOC(s) · ${[...new Set(tfHits.flatMap(t => t.malwares || []))].join(", ")}`);
  if (I.urlscan && !I.urlscan.error) L.push(`urlscan: ${I.urlscan.total} escaneo(s)${I.urlscan.last ? ", último " + (I.urlscan.last.date || "").slice(0, 10) + " " + I.urlscan.last.result : ""}`);
  if (I.shodan && !I.shodan.error && !I.shodan.notFound) L.push(`Shodan (${I.shodan.source}): puertos ${(I.shodan.ports || []).join(", ") || "—"}${I.shodan.vulns?.length ? " · CVEs: " + I.shodan.vulns.join(", ") : ""}${I.shodan.hostnames?.length ? " · " + I.shodan.hostnames.join(", ") : ""}`);
  if (I.fofa && !I.fofa.error) L.push(`FOFA: ${I.fofa.total} resultado(s) · puertos ${(I.fofa.ports || []).join(", ")}${I.fofa.servers?.length ? " · " + I.fofa.servers.join(", ") : ""}`);
  const allTech = [...(s.signals?.tech || []), ...(s.headerTech || [])];
  if (s.server) L.push(`Server: ${s.server}${s.poweredBy ? " · X-Powered-By: " + s.poweredBy : ""}`);
  if (allTech.length) L.push("Tecnologías: " + allTech.map(t => t.name + (t.version ? " " + t.version : "")).join(", "));
  if (I.cve?.length) L.push("CVEs por tecnología:\n" + I.cve.map(c => `- ${c.name}${c.version ? " " + c.version : ""}: ${c.total} CVE(s)` + (c.cves?.length ? " — " + c.cves.slice(0, 5).map(x => x.id + (x.score ? "(" + x.score + ")" : "")).join(", ") : "")).join("\n"));
  const pat = s.signals?.patterns;
  if (pat && Object.keys(pat).length) L.push("Patrones detectados:\n" + Object.entries(pat).map(([k, v]) => `- ${k}: ${v.slice(0, 8).join(", ")}`).join("\n"));
  if (s.findings?.length) L.push("Alertas:\n" + s.findings.map(f => `- [${f.sev}] ${f.msg}`).join("\n"));
  if (s.cookieFlags) L.push(`Cookies: ${s.cookieFlags.total} total, ${s.cookieFlags.noHttpOnly} sin HttpOnly`);
  const reads = Object.entries(s.cookieReads || {});
  if (reads.length) L.push("Scripts que tocan document.cookie:\n" + reads.map(([k, n]) => `- ${k} x${n}`).join("\n"));
  if (s.third.length) L.push("Terceros: " + s.third.join(", "));
  if (s.exfil.length) L.push("Exfiltración: " + s.exfil.map(e => `${e.cookie} -> ${e.dest}`).join("; "));
  if (I.crt?.current) L.push(`Certificado: ${I.crt.current.issuer} · ${I.crt.current.from} -> ${I.crt.current.to}`);
  if (I.crt?.subdomains?.length) L.push(`Subdominios (crt.sh, ${I.crt.subdomains.length}):\n` + I.crt.subdomains.join("\n"));
  return L.join("\n");
}

function siteMarkdown(s) {
  const I = s.intel;
  const j = (o) => "```json\n" + JSON.stringify(o, null, 2) + "\n```";
  let md = `# Análisis OPSEC Lens · ${s.host}\n\n- URL: \`${s.url}\`\n- Fecha: ${new Date(s.analyzedAt || Date.now()).toLocaleString()}\n\n`;
  md += "## Resumen\n\n```\n" + intelText(s) + "\n```\n\n";
  md += "## Señales de la página\n\n" + j(s.signals || {}) + "\n\n";
  md += "## Cookies\n\n" + j({ banderas: s.cookieFlags || null, lecturas_por_script: s.cookieReads, exfiltracion: s.exfil }) + "\n\n";
  md += `## Terceros (${s.third.length})\n\n` + s.third.map(t => "- " + t).join("\n") + "\n\n";
  md += "## Datos crudos de las fuentes\n\n";
  for (const [k, v] of Object.entries(I)) if (k !== "crt") md += `### ${k}\n\n` + j(v) + "\n\n";
  if (I.crt && !I.crt.error) md += `## Subdominios (CT: certspotter+crt.sh+rapiddns)\n\n` + j({ actual: I.crt.current, primer_cert: I.crt.firstSeen, total_certs: I.crt.total }) +
    `\n\n### Subdominios (${I.crt.subdomains.length})\n\n` + I.crt.subdomains.map(x => "- " + x).join("\n") + "\n";
  return md;
}

function siteHtml(s, shot) {
  const I = s.intel || {};
  const e = (v) => String(v == null ? "" : v).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const lvlColor = { high: "#c0392b", medium: "#b9770e", low: "#1e8449", skipped: "#777", pending: "#777" };
  const vt = (v) => !v ? "—" : v.error ? e(v.error) : v.notFound ? "sin reporte" : `${v.malicious} malicioso / ${v.suspicious} sospechoso (de ${v.malicious + v.suspicious + v.harmless + v.undetected})`;
  const allTech = [...(s.signals?.tech || []), ...(s.headerTech || [])];
  const row = (k, v) => v == null || v === "" ? "" : `<tr><th>${e(k)}</th><td>${v}</td></tr>`;
  const pat = s.signals?.patterns || {};

  let h = `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Informe OPSEC Lens · ${e(s.host)}</title>
<style>
:root{--line:#e2e2e2;--fg:#1b1b1b;--muted:#666;--accent:#0b3d5c}
*{box-sizing:border-box}body{font:14px/1.55 -apple-system,Segoe UI,Roboto,sans-serif;color:var(--fg);background:#eef1f4;margin:0;padding:24px}
.sheet{max-width:880px;margin:0 auto;background:#fff;border:1px solid var(--line);border-radius:10px;overflow:hidden;box-shadow:0 2px 14px rgba(0,0,0,.06)}
.hero{background:linear-gradient(135deg,#0b3d5c,#14688f);color:#fff;padding:22px 32px}
.hero h1{font-size:22px;margin:0 0 3px}.hero .sub{color:#cfe3ef;font-size:12px}
.hero .badge{margin-top:10px;display:inline-block;padding:4px 14px;border-radius:99px;font-weight:700;font-size:13px;color:#fff;border:1px solid rgba(255,255,255,.5)}
.body{padding:24px 32px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--accent);border-bottom:2px solid #eef1f4;padding-bottom:5px;margin:24px 0 10px}
.shot{margin:14px 0}.shot img{width:100%;border:1px solid var(--line);border-radius:8px;display:block}
table{width:100%;border-collapse:collapse;margin:0 0 6px}th,td{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid #f0f0f0;font-size:13px}
th{width:170px;color:var(--muted);font-weight:600}
.pill{display:inline-block;padding:3px 10px;border:1px solid var(--line);border-radius:99px;font-size:12px;margin:2px;background:#f7f9fb}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
ul{margin:4px 0;padding-left:18px}li{margin:2px 0}
.alert{border-left:4px solid var(--line);background:#fafafa;padding:6px 12px;margin:5px 0;border-radius:0 4px 4px 0}
.alert.high{border-color:#c0392b}.alert.medium{border-color:#b9770e}.alert.low{border-color:#1e8449}
.high{color:#c0392b}.medium{color:#b9770e}.low{color:#1e8449}
.cols{columns:2;font-size:12px}.cols a{color:inherit}
.bar{position:sticky;top:0;background:#fff;border-bottom:1px solid var(--line);padding:8px 32px;display:flex;gap:8px;justify-content:flex-end}
.bar button{font:inherit;cursor:pointer;background:var(--accent);color:#fff;border:0;border-radius:6px;padding:6px 14px}
.foot{margin-top:24px;color:var(--muted);font-size:11px;border-top:1px solid var(--line);padding-top:10px}
@media print{body{background:#fff;padding:0}.sheet{border:0;box-shadow:none}.bar{display:none}}
</style></head><body><div class="sheet">
<div class="bar noprint"><button onclick="window.print()">🖨 Guardar como PDF / Imprimir</button></div>
<div class="hero">
  <h1>Informe de reconocimiento</h1>
  <div class="sub">${e(s.host)} · ${e(s.url)}<br>${new Date(s.analyzedAt || Date.now()).toLocaleString()} · OPSEC Lens ${chrome.runtime.getManifest().version}</div>
  <span class="badge" style="background:${lvlColor[s.level] || "#777"}">Riesgo ${s.level === "skipped" || s.level === "pending" ? "—" : s.score + "/100"} · ${e((s.level || "").toUpperCase())}</span>
</div>
<div class="body">`;
  if (shot) h += `<div class="shot"><img src="${shot}" alt="captura de la página"></div>`;

  if (s.findings?.length) h += `<h2>Alertas</h2>` + s.findings.map(f => `<div class="alert ${f.sev}">[${e(f.sev)}] ${e(f.msg)}</div>`).join("");

  h += `<h2>Infraestructura</h2><table>
    ${row("IP", `<span class="mono">${e(s.ip || "—")}</span>${s.ipSource && s.ipSource !== "chrome" ? " (" + e(s.ipSource) + ")" : ""}`)}
    ${row("Proveedor / ASN", e(I.ipinfo?.org || "—"))}
    ${row("Ubicación", e([I.ipinfo?.city, I.ipinfo?.region, I.ipinfo?.country].filter(Boolean).join(", ") || "—"))}
    ${row("rDNS", `<span class="mono">${e(I.ipinfo?.hostname || "—")}</span>`)}
    ${row("Dominio registrado", I.rdap?.created ? `${e(I.rdap.created.slice(0, 10))} (${I.rdap.ageDays} días)` : "—")}
    ${row("Registrar", e(I.rdap?.registrar || "—"))}
    ${row("Server", e(s.server || "—"))}
    ${row("X-Powered-By", e(s.poweredBy || "—"))}
  </table>`;

  const rwGroups = I.ransomware?.found ? e(I.ransomware.hits.map(h => h.group).filter(Boolean).join(", ")) : "";
  const rwTxt = !I.ransomware ? "—" : I.ransomware.found ? `<span class="high">VÍCTIMA · ${rwGroups}</span>` : "sin registros";
  const tfList = [I.threatfox, I.threatfoxIp].filter(x => x && x.found);
  const tfCount = tfList.reduce((a, t) => a + (t.total || 0), 0);
  const tfMw = e([...new Set(tfList.flatMap(t => t.malwares || []))].join(", "));
  const tfTxt = tfList.length ? `<span class="high">${tfCount} IOC · ${tfMw}</span>` : (I.threatfox || I.threatfoxIp ? "sin registros" : "—");
  h += `<h2>Reputación</h2><table>
    ${row("VirusTotal dominio", vt(I.vtDomain))}
    ${row("VirusTotal IP", vt(I.vtIP))}
    ${row("AbuseIPDB", I.abuse && !I.abuse.error ? `${I.abuse.score}% · ${I.abuse.reports} reportes` : "—")}
    ${row("URLhaus", I.urlhaus && !I.urlhaus.error ? (I.urlhaus.found ? `${I.urlhaus.total} URL(s), ${I.urlhaus.online} en línea` : "sin registros") : "—")}
    ${row("urlscan", I.urlscan && !I.urlscan.error ? `${I.urlscan.total} escaneo(s)${I.urlscan.last ? ` · <a href="${e(I.urlscan.last.result)}">último</a>` : ""}` : "—")}
    ${row("Shodan", I.shodan && !I.shodan.error && !I.shodan.notFound ? `puertos ${e((I.shodan.ports || []).join(", "))}${I.shodan.vulns?.length ? ` · ${I.shodan.vulns.length} CVE` : ""}` : "—")}
    ${row("FOFA", I.fofa && !I.fofa.error ? `${I.fofa.total} host(s)` : "—")}
    ${row("ransomware.live", rwTxt)}
    ${row("ThreatFox", tfTxt)}
  </table>`;

  if (allTech.length) {
    h += `<h2>Tecnologías</h2><p>${allTech.map(t => `<span class="pill">${e(t.name)}${t.version ? " " + e(t.version) : ""}</span>`).join("")}</p>`;
    if (I.cve?.length) h += I.cve.map(c => `<p><b>${e(c.name)}${c.version ? " " + e(c.version) : ""}</b> — ${c.total} CVE(s)<ul>${(c.cves || []).slice(0, 10).map(x => `<li><a href="https://nvd.nist.gov/vuln/detail/${e(x.id)}">${e(x.id)}</a> ${x.score != null ? `<b class="${x.score >= 7 ? "high" : x.score >= 4 ? "medium" : "low"}">${x.score}</b>` : ""} ${e((x.desc || "").slice(0, 120))}</li>`).join("")}</ul></p>`).join("");
  }

  if (Object.keys(pat).length) {
    const lb = { telegram: "Telegram", telegramBot: "Bot Telegram", discordWebhook: "Webhook Discord", discordInvite: "Discord", discordCdn: "CDN Discord", tunnel: "Túnel", pastebin: "Pastebin", anonFiles: "Hosting anónimo", onion: "Tor .onion", ipPort: "IP:puerto", base64Blob: "Base64", powershell: "PowerShell/LOLbin", webshell: "Webshell", cookieTheft: "Robo de cookies", jsObfuscation: "JS ofuscado", xssReflect: "XSS reflejado", walletDrainer: "Wallet drainer", crypto: "Cripto" };
    h += `<h2>Patrones en la página</h2><table>` + Object.entries(pat).map(([k, v]) => `<tr><th>${e(lb[k] || k)}</th><td class="mono">${v.slice(0, 10).map(e).join("<br>")}</td></tr>`).join("") + `</table>`;
  }

  const cf = s.cookieFlags;
  h += `<h2>Cookies y terceros</h2><table>
    ${row("Cookies", cf ? `${cf.total} total · ${cf.noHttpOnly} sin HttpOnly${cf.noSecure != null ? ` · ${cf.noSecure} sin Secure` : ""}` : "—")}
    ${row("Exfiltración", s.exfil.length ? `<span class="high">${s.exfil.map(x => e(x.cookie + " → " + x.dest)).join("; ")}</span>` : "ninguna")}
    ${row("Terceros (" + s.third.length + ")", s.third.length ? `<span class="mono">${s.third.map(e).join(", ")}</span>` : "—")}
  </table>`;

  if (I.crt && !I.crt.error && I.crt.subdomains?.length) {
    h += `<h2>Subdominios · CT (${I.crt.subdomains.length})</h2><div class="cols mono">${I.crt.subdomains.map(x => e(x)).join("<br>")}</div>`;
  }

  h += `<div class="foot">Generado por OPSEC Lens · reconocimiento pasivo. Verifica los hallazgos antes de accionar.</div></div></div></body></html>`;
  return h;
}

async function saveIntel(tab, onlySubs = false) {
  const s = await getTab(tab.id);
  if (!s) return { error: "No hay análisis de esta pestaña. Recarga la página." };
  if (onlySubs) {
    if (!s.intel.crt) { s.intel.crt = await intel.crtsh(s.host); persist(tab.id); }
    if (!s.intel.crt?.subdomains?.length) return { error: "crt.sh no devolvió subdominios" };
    return vaultAdd({ type: "subdominios", text: s.intel.crt.subdomains.join("\n"), url: tab.url, title: `Subdominios de ${s.reg} (crt.sh)`, tabId: tab.id, ctx: await ctxFor(tab.id) });
  }
  return vaultAdd({ type: "análisis", text: intelText(s), url: tab.url, title: `Análisis OPSEC Lens · ${s.host}`, tabId: tab.id, ctx: await ctxFor(tab.id) });
}

function badgeFlash(tabId) {
  if (tabId == null) return;
  chrome.action.setBadgeText({ tabId, text: "✓" });
  chrome.action.setBadgeBackgroundColor({ tabId, color: "#444" });
  setTimeout(async () => { const s = await getTab(tabId); if (s) setBadge(tabId, s); else chrome.action.setBadgeText({ tabId, text: "" }); }, 1200);
}

// ================= Análisis =================
function setBadge(tabId, s) {
  const map = { high: ["!", "#c0392b"], medium: ["?", "#d68910"], low: ["ok", "#1e8449"], pending: ["…", "#777"], skipped: ["", "#777"] };
  const [t, c] = map[s.level] || ["", "#777"];
  chrome.action.setBadgeText({ tabId, text: t }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: c }).catch(() => {});
}

function notify(title, message) {
  chrome.notifications.create({ type: "basic", iconUrl: "icons/128.png", title, message, priority: 2 });
}

function score(s) {
  const F = [];
  const add = (sev, pts, msg) => F.push({ sev, pts, msg });
  const I = s.intel;
  const cdn = I.ipinfo?.org && CDN.test(I.ipinfo.org);

  if (s.proto === "http:") add("medium", 10, "Conexión sin cifrar (HTTP).");
  if (/^xn--|\.xn--/.test(s.host)) add("medium", 20, "Dominio con punycode (posible homógrafo): " + s.host);
  const brands = brandMismatch(s.host, s.signals?.pwFields ? s.signals.title : "");
  if (brands.length) add(s.signals?.pwFields ? "high" : "medium", s.signals?.pwFields ? 35 : 20, "Menciona marca(s) que no son el dueño del dominio: " + brands.join(", "));
  const suffix = s.reg.split(".").slice(1).join(".");
  if (FREE_HOSTING.has(suffix)) add(s.signals?.pwFields ? "high" : "low", s.signals?.pwFields ? 25 : 5, `Alojado en plataforma gratuita/túnel (${suffix}).`);
  if (/^\d+\.\d+\.\d+\.\d+$/.test(s.host)) add("medium", 15, "Se accede por IP directa, sin dominio.");
  if ((s.host.match(/-/g) || []).length >= 3 || s.host.length > 50) add("low", 5, "Hostname largo o con muchos guiones.");

  if (I.rdap?.ageDays != null) {
    if (I.rdap.ageDays < 30) add("high", 30, `Dominio registrado hace ${I.rdap.ageDays} días.`);
    else if (I.rdap.ageDays < 180) add("medium", 10, `Dominio reciente (${I.rdap.ageDays} días).`);
  }
  if (I.vtDomain && !I.vtDomain.error && !I.vtDomain.notFound) {
    const m = I.vtDomain.malicious, su = I.vtDomain.suspicious;
    if (m >= 3) add("high", 40, `VirusTotal: ${m} motores marcan el dominio como malicioso.`);
    else if (m >= 1) add("medium", 20, `VirusTotal: ${m} motor(es) marcan el dominio como malicioso.`);
    else if (su >= 1) add("low", 8, `VirusTotal: ${su} detección(es) sospechosas del dominio.`);
  }
  if (I.vtIP && !I.vtIP.error && I.vtIP.malicious >= 1) {
    add(cdn ? "low" : "medium", cdn ? 3 : 15, `VirusTotal: la IP tiene ${I.vtIP.malicious} detección(es)${cdn ? " (IP compartida de CDN, poco significativo)" : ""}.`);
  }
  if (I.abuse && !I.abuse.error) {
    if (I.abuse.score >= 50) add(cdn ? "low" : "high", cdn ? 3 : 25, `AbuseIPDB: confianza de abuso ${I.abuse.score}% (${I.abuse.reports} reportes)${cdn ? " – CDN compartida" : ""}.`);
    else if (I.abuse.score >= 10) add("low", cdn ? 1 : 8, `AbuseIPDB: confianza de abuso ${I.abuse.score}%.`);
    if (I.abuse.tor) add("medium", 10, "La IP del servidor es nodo Tor.");
  }
  if (I.urlhaus?.found) add(I.urlhaus.online ? "high" : "medium", I.urlhaus.online ? 45 : 15, `URLhaus: ${I.urlhaus.total} URL(s) de malware en este host (${I.urlhaus.online} en línea). ${I.urlhaus.threats.join(", ")}`);
  if (I.gsb?.matches?.length) add("high", 50, "Google Safe Browsing: " + I.gsb.matches.join(", "));
  if (I.ransomware?.found) add("high", 40, `ransomware.live: el dominio figura como víctima de ransomware (grupo ${[...new Set(I.ransomware.hits.map(h => h.group).filter(Boolean))].join(", ") || "?"}).`);
  const tfHits = [I.threatfox, I.threatfoxIp].filter(x => x && x.found);
  if (tfHits.length) { const mw = [...new Set(tfHits.flatMap(t => t.malwares || []))].filter(Boolean); add("high", 35, "ThreatFox: dominio/IP asociado a C2 o malware" + (mw.length ? ` (${mw.slice(0, 4).join(", ")})` : "") + "."); }
  if (I.urlscan?.tags?.some(t => /phish|malicious|scam/i.test(t))) add("medium", 15, "urlscan: escaneos previos etiquetados " + I.urlscan.tags.join(", "));
  if (I.shodan && !I.shodan.error && !I.shodan.notFound && I.shodan.vulns?.length) add("medium", 12, `Shodan: ${I.shodan.vulns.length} CVE(s) en el host (${I.shodan.vulns.slice(0, 4).join(", ")}).`);
  if (I.cve?.length) {
    const crit = I.cve.flatMap(c => (c.cves || []).filter(x => x.score >= 9).map(x => x.id));
    const high = I.cve.flatMap(c => (c.cves || []).filter(x => x.score >= 7 && x.score < 9).map(x => x.id));
    const techNames = I.cve.map(c => c.name + (c.version ? " " + c.version : "")).join(", ");
    if (crit.length) add("high", 20, `CVE crítico(s) en tecnología detectada (${techNames}): ${crit.slice(0, 4).join(", ")}`);
    else if (high.length) add("medium", 12, `CVE de severidad alta en tecnología detectada (${techNames}): ${high.slice(0, 4).join(", ")}`);
  }

  const sg = s.signals;
  if (sg) {
    if (sg.pwFields && s.proto === "http:") add("high", 30, "Pide contraseña sobre HTTP.");
    const foreign = (sg.formTargets || []).filter(t => { try { return regDomain(new URL(t).hostname) !== s.reg; } catch (_) { return false; } });
    if (foreign.length) add("high", 30, "Formulario con contraseña/tarjeta envía datos a otro dominio: " + foreign.join(", "));
    if (sg.cardFields) add("low", 5, `Pide datos de tarjeta (${sg.cardFields} campo(s)).`);
    if (sg.mixed) add("low", 5, `${sg.mixed} recurso(s) cargados por HTTP en página HTTPS.`);
    if (sg.hiddenIframes) add("low", 5, `${sg.hiddenIframes} iframe(s) ocultos.`);
    if (sg.metaRefresh) add("low", 5, "Redirección por meta refresh: " + sg.metaRefresh.slice(0, 80));
    const pat = sg.patterns || {};
    if (pat.telegram?.length) add("medium", 12, `Telegram en la página (${pat.telegram.length}): ` + pat.telegram.slice(0, 4).join(", "));
    if (pat.telegramBot?.length) add("high", 20, "Posible bot de Telegram (usado para exfil/C2): " + pat.telegramBot.slice(0, 3).join(", "));
    if (pat.discordWebhook?.length) add("high", 25, "Webhook de Discord (exfiltración de datos típica de stealers).");
    if (pat.discordInvite?.length) add("low", 5, "Invitación de Discord en la página.");
    if (pat.discordCdn?.length) add("medium", 15, "Archivo alojado en CDN de Discord (hosting común de malware): " + pat.discordCdn.slice(0, 2).join(", "));
    if (pat.tunnel?.length) add("medium", 12, "Túnel de exposición (ngrok/cloudflared/serveo…): " + pat.tunnel.slice(0, 3).join(", "));
    if (pat.webshell?.length) add("high", 20, "Indicios de webshell (c99/r57/cmd=/eval($_GET)).");
    if (pat.cookieTheft?.length) add("high", 30, "Robo de cookies: un script lee document.cookie y lo envía en una petición.");
    if (pat.jsObfuscation?.length) add("medium", 12, "JavaScript ofuscado (eval/atob/fromCharCode): posible payload oculto.");
    if (pat.xssReflect?.length) add("medium", 15, "Marcadores de XSS reflejado en la URL (<script>/onerror/javascript:): " + pat.xssReflect[0]);
    if (pat.pastebin?.length) add("medium", 10, "Enlace(s) a Pastebin (payloads/C2): " + pat.pastebin.slice(0, 3).join(", "));
    if (pat.anonFiles?.length) add("medium", 12, "Hosting anónimo de archivos (malware): " + pat.anonFiles.slice(0, 3).join(", "));
    if (pat.onion?.length) add("medium", 12, "Enlace(s) .onion (Tor): " + pat.onion.slice(0, 2).join(", "));
    if (pat.ipPort?.length) add("medium", 10, "IP:puerto embebido (posible C2): " + pat.ipPort.slice(0, 4).join(", "));
    if (pat.powershell?.length) add("high", 25, "Comandos tipo PowerShell/LOLbin en la página (ClickFix/ejecución).");
    if (pat.walletDrainer?.length) add("high", 25, "Posible drenador de wallet (pide seed/clave privada).");
    if (pat.base64Blob?.length) add("low", 5, "Bloque base64 largo embebido (posible payload).");
    if (pat.crypto?.length) add("low", 4, `Direcciones cripto en la página (${pat.crypto.length}).`);
  }
  if (s.exfil.length) add("high", 30, "Valor de cookie enviado a tercero: " + s.exfil.map(e => `${e.cookie} → ${e.dest}`).join("; "));
  if (s.cookieFlags?.weakSession?.length) add("medium", 10, "Cookies de sesión accesibles desde JavaScript (sin HttpOnly): " + s.cookieFlags.weakSession.join(", "));

  const total = Math.min(100, F.reduce((a, f) => a + f.pts, 0));
  s.findings = F.sort((a, b) => b.pts - a.pts);
  s.score = total;
  s.level = total >= 50 ? "high" : total >= 20 ? "medium" : "low";
}

async function cookieAudit(tabId, s) {
  try {
    const cks = await chrome.cookies.getAll({ url: s.url });
    const weak = cks.filter(c => !c.httpOnly && !ANALYTICS_CK.test(c.name) && /sess|sid|token|auth|jwt|login/i.test(c.name)).map(c => c.name);
    s.cookieFlags = {
      total: cks.length,
      noHttpOnly: cks.filter(c => !c.httpOnly).length,
      noSecure: s.proto === "https:" ? cks.filter(c => !c.secure).length : null,
      sameSiteNone: cks.filter(c => c.sameSite === "no_restriction").length,
      weakSession: weak
    };
    ckVals.set(tabId, cks.filter(c => c.value && c.value.length >= 10 && !ANALYTICS_CK.test(c.name)).map(c => ({ name: c.name, value: c.value })));
  } catch (_) {}
}

const notified = new Set();

async function analyze(tabId, force = false) {
  if (PAUSED) return;
  const s = await getTab(tabId);
  if (!s || !/^https?:$/.test(s.proto)) return s;
  const st = await getSettings();
  if (st.paused) { PAUSED = true; return s; } // re-confirma por si el flag quedó viejo tras dormir
  const allow = st.allowlist.split(/\s+/).filter(Boolean).map(d => d.toLowerCase());
  if (!force && allow.some(d => s.host === d || s.host.endsWith("." + d))) {
    s.level = "skipped"; s.skipped = "Dominio en lista de confianza (no se consultan APIs)";
    await cookieAudit(tabId, s); score(s); s.level = s.score >= 20 ? s.level : "skipped";
    setBadge(tabId, s); persist(tabId); return s;
  }
  if (isLocalHost(s.host)) { s.level = "skipped"; s.skipped = "Host local/privado"; setBadge(tabId, s); persist(tabId); return s; }
  if (!force && !st.auto) { s.level = "skipped"; s.skipped = "Análisis automático desactivado — usa «Analizar»"; setBadge(tabId, s); persist(tabId); return s; }

  s.analyzing = true; s.level = "pending"; setBadge(tabId, s); persist(tabId);
  const K = st.keys, S = st.sources;

  if (!s.ip && S.doh) {
    const ips = await intel.doh(s.host).catch(() => []);
    if (ips.length) { s.ip = ips[0]; s.ipSource = "DoH (Cloudflare)"; }
  }
  const ip = s.ip && !isPrivateIP(s.ip) ? s.ip : null;
  const jobs = {
    ipinfo: ip && S.ipinfo ? intel.ipinfo(ip, K.ipinfo) : null,
    rdap: S.rdap && !/^\d/.test(s.reg) ? intel.rdap(s.reg) : null,
    vtDomain: K.vt && S.vt ? intel.vtDomain(s.host, K.vt) : null,
    vtIP: K.vt && S.vt && ip ? intel.vtIP(ip, K.vt) : null,
    abuse: K.abuseipdb && S.abuseipdb && ip ? intel.abuseipdb(ip, K.abuseipdb) : null,
    urlscan: S.urlscan ? intel.urlscanSearch(s.host, K.urlscan) : null,
    urlhaus: K.urlhaus && S.urlhaus ? intel.urlhaus(s.host, K.urlhaus) : null,
    gsb: K.gsb && S.gsb ? intel.safeBrowsing(s.url, K.gsb) : null,
    shodan: ip && S.shodan ? intel.shodan(ip, K.shodan) : null,
    fofa: S.fofa && K.fofaEmail && K.fofaKey ? intel.fofa(ip || s.host, { email: K.fofaEmail, key: K.fofaKey }) : null,
    ransomware: S.ransomware && !/^\d/.test(s.reg) ? intel.ransomwarelive(s.reg) : null,
    threatfox: K.threatfox && S.threatfox ? intel.threatfox(s.reg, K.threatfox) : null,
    threatfoxIp: K.threatfox && S.threatfox && ip ? intel.threatfox(ip, K.threatfox) : null
  };
  // Resultados parciales conforme llegan (VT puede tardar por el límite de 4/min)
  await Promise.all(Object.entries(jobs).filter(([, p]) => p).map(async ([k, p]) => {
    try { s.intel[k] = await p; } catch (e) { s.intel[k] = { error: e.message }; }
    score(s); setBadge(tabId, s); persist(tabId);
  }));
  await cookieAudit(tabId, s);
  s.analyzing = false; s.analyzedAt = Date.now();
  score(s); setBadge(tabId, s); persist(tabId);

  if (s.score >= st.notifyThreshold && !notified.has(s.host)) {
    notified.add(s.host);
    notify(`⚠ Riesgo ${s.score}/100 · ${s.host}`, s.findings.slice(0, 3).map(f => "• " + f.msg).join("\n"));
  }
  if (st.autoCve !== false) await autoCves(tabId, s);
  if (st.historyLog !== false) await addHistory(s);
  return s;
}

// Busca CVEs de las tecnologías detectadas (automático). Cacheado 6 h, máx 8 consultas.
async function autoCves(tabId, s) {
  if (s.cveDone) return;
  const all = [...(s.signals?.tech || []), ...(s.headerTech || [])];
  const seen = new Set(), queries = [];
  for (const t of all) {
    if (!t.vendor || !t.product) continue;
    const key = t.vendor + "/" + t.product;
    if (seen.has(key)) continue;
    seen.add(key); queries.push(t);
  }
  if (!queries.length) return;
  s.cveDone = true;
  const results = [];
  for (const t of queries.slice(0, 8)) {
    try { const r = await intel.cveSearch(t.vendor, t.product);
      if (!r.error && r.total) results.push({ name: t.name, version: t.version, vendor: t.vendor, product: t.product, total: r.total, cves: r.cves }); } catch (_) {}
  }
  s.intel.cve = results;
  score(s); setBadge(tabId, s); persist(tabId);
}

// Historial persistente de sitios visitados (hora, proveedor, scan, riesgo…)
async function addHistory(s) {
  const I = s.intel || {};
  const vt = (v) => v && !v.error && !v.notFound ? `${v.malicious}/${v.suspicious}` : null;
  const rec = {
    ts: s.analyzedAt || Date.now(),
    host: s.host, url: s.url, proto: s.proto === "https:" ? "https" : "http",
    ip: s.ip || null, provider: I.ipinfo?.org || null, country: I.ipinfo?.country || null,
    domainAgeDays: I.rdap?.ageDays ?? null, registrar: I.rdap?.registrar || null,
    vtDomain: vt(I.vtDomain), vtIP: vt(I.vtIP),
    abuse: I.abuse && !I.abuse.error ? I.abuse.score : null,
    urlhaus: I.urlhaus?.found ? I.urlhaus.total : (I.urlhaus && !I.urlhaus.error ? 0 : null),
    urlscanTotal: I.urlscan && !I.urlscan.error ? I.urlscan.total : null,
    urlscanResult: I.urlscan?.last?.result || null,
    shodanPorts: I.shodan && !I.shodan.error && !I.shodan.notFound ? (I.shodan.ports || []) : null,
    shodanVulns: I.shodan?.vulns?.length ? I.shodan.vulns : null,
    fofaTotal: I.fofa && !I.fofa.error ? I.fofa.total : null,
    patterns: s.signals?.patterns && Object.keys(s.signals.patterns).length ? s.signals.patterns : null,
    server: s.server || null,
    tech: [...(s.signals?.tech || []), ...(s.headerTech || [])].map(t => t.name + (t.version ? " " + t.version : "")),
    cves: I.cve?.length ? I.cve.flatMap(c => (c.cves || []).map(x => x.id)) : null,
    score: s.score, level: s.level,
    alerts: (s.findings || []).map(f => f.msg),
    thirdParties: s.third?.length || 0,
    cookies: s.cookieFlags?.total ?? null,
    exfil: s.exfil?.length || 0
  };
  try {
    const { history = [] } = await chrome.storage.local.get("history");
    history.unshift(rec);
    if (history.length > 2000) history.length = 2000; // tope
    await chrome.storage.local.set({ history });
  } catch (e) { console.warn("historial", e); }
}

// ================= Red: IP real, terceros, exfiltración de cookies =================
// Tecnologías desde los headers (Server, X-Powered-By…)
const headerTechByTab = new Map();
function parseHeaderTech(headers) {
  const h = {};
  for (const x of headers || []) h[x.name.toLowerCase()] = x.value || "";
  const tech = [];
  const add = (name, version, vendor, product) => tech.push({ name, version: version || null, vendor, product });
  const server = h["server"] || "";
  let m;
  if ((m = server.match(/nginx\/?([\d.]+)?/i))) add("nginx", m[1], "f5", "nginx");
  if ((m = server.match(/Apache\/?([\d.]+)?/i))) add("Apache httpd", m[1], "apache", "http_server");
  if ((m = server.match(/Microsoft-IIS\/?([\d.]+)?/i))) add("IIS", m[1], "microsoft", "internet_information_services");
  if ((m = server.match(/LiteSpeed/i))) add("LiteSpeed", null, "litespeedtech", "litespeed_web_server");
  if ((m = server.match(/openresty\/?([\d.]+)?/i))) add("OpenResty", m[1], "openresty", "openresty");
  if ((m = server.match(/cloudflare/i))) add("Cloudflare", null, null, null);
  const xp = h["x-powered-by"] || "";
  if ((m = xp.match(/PHP\/?([\d.]+)?/i))) add("PHP", m[1], "php", "php");
  if (/ASP\.NET/i.test(xp)) add("ASP.NET", null, "microsoft", "asp.net");
  if (/Express/i.test(xp)) add("Express", null, "openjsf", "express");
  if ((m = (h["x-aspnet-version"] || "").match(/([\d.]+)/))) add("ASP.NET", m[1], "microsoft", "asp.net");
  if ((m = (h["x-generator"] || "").match(/Drupal\s*([\d.]+)?/i))) add("Drupal", m[1], "drupal", "drupal");
  if (h["x-drupal-cache"] != null || h["x-drupal-dynamic-cache"] != null) add("Drupal", null, "drupal", "drupal");
  if (h["x-shopify-stage"] != null) add("Shopify", null, "shopify", "shopify");
  return { server: server || null, poweredBy: xp || null, tech };
}
chrome.webRequest.onHeadersReceived.addListener((d) => {
  if (PAUSED || d.tabId < 0 || d.type !== "main_frame") return;
  headerTechByTab.set(d.tabId, parseHeaderTech(d.responseHeaders));
}, { urls: ["<all_urls>"], types: ["main_frame"] }, ["responseHeaders"]);

chrome.webRequest.onResponseStarted.addListener((d) => {
  if (PAUSED) return;
  if (d.tabId < 0 || d.type !== "main_frame") return;
  if (!/^https?:/.test(d.url)) return;
  let ip = d.ip;
  // Detrás de un proxy (Burp, Tor, VPN local) Chrome reporta la IP del proxy: se resuelve por DoH.
  if (ip && isPrivateIP(ip) && !isLocalHost(new URL(d.url).hostname)) ip = null;
  const s = newState(d.url, ip);
  if (d.ip && !ip) s.proxyIP = d.ip;
  s.fromCache = !!d.fromCache;
  const ht = headerTechByTab.get(d.tabId);
  if (ht) { s.server = ht.server; s.poweredBy = ht.poweredBy; s.headerTech = ht.tech; }
  if (!AUTO) s.level = "idle";
  tabs.set(d.tabId, s); ckVals.delete(d.tabId);
  if (AUTO) setBadge(d.tabId, s); else chrome.action.setBadgeText({ tabId: d.tabId, text: "" }).catch(() => {});
  persist(d.tabId);
}, { urls: ["<all_urls>"], types: ["main_frame"] });

chrome.webRequest.onCompleted.addListener((d) => {
  if (d.tabId < 0 || d.type !== "main_frame") return;
  analyze(d.tabId);
}, { urls: ["<all_urls>"], types: ["main_frame"] });

const decoder = new TextDecoder();
chrome.webRequest.onBeforeRequest.addListener((d) => {
  if (PAUSED) return;
  if (d.tabId < 0 || d.type === "main_frame") return;
  const s = tabs.get(d.tabId);
  if (!s) return;
  let host; try { host = new URL(d.url).hostname; } catch (_) { return; }
  const r = regDomain(host);
  if (r === s.reg) return;
  if (!s.third.includes(r) && s.third.length < 300) { s.third.push(r); persist(d.tabId); }

  const vals = ckVals.get(d.tabId);
  if (!vals?.length) return;
  let hay = d.url;
  try { hay += " " + decodeURIComponent(d.url); } catch (_) {}
  const rb = d.requestBody;
  if (rb?.formData) hay += " " + JSON.stringify(rb.formData);
  if (rb?.raw) for (const p of rb.raw) if (p.bytes) hay += " " + decoder.decode(p.bytes.slice(0, 65536));
  for (const c of vals) {
    if (hay.includes(c.value) && !s.exfil.some(e => e.cookie === c.name && e.dest === r)) {
      s.exfil.push({ cookie: c.name, dest: r, url: d.url.slice(0, 200) });
      score(s); setBadge(d.tabId, s); persist(d.tabId);
      notify(`Cookie enviada a tercero · ${s.host}`, `«${c.name}» viajó hacia ${r}`);
    }
  }
}, { urls: ["<all_urls>"] }, ["requestBody"]);

chrome.tabs.onRemoved.addListener((id) => {
  tabs.delete(id); ckVals.delete(id); lastSelByTab.delete(id);
  chrome.storage.session.remove("tab:" + id).catch(() => {});
});

// ================= Mensajes =================
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  (async () => {
    const tabId = msg.tabId ?? sender.tab?.id;
    switch (msg.type) {
      case "pageSignals": {
        const s = await getTab(tabId);
        if (!s || sender.frameId !== 0) return reply({});
        if (regDomain(new URL(msg.data.url).hostname) !== s.reg) return reply({});
        s.signals = msg.data;
        if (AUTO || s.analyzedAt) { score(s); setBadge(tabId, s); }
        else { s.level = "idle"; chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {}); }
        persist(tabId);
        // la detección de tecnologías llega aquí (DOM): dispara los CVEs si procede
        const st2 = await getSettings();
        if (st2.autoCve !== false && !PAUSED && s.analyzedAt) autoCves(tabId, s);
        return reply({});
      }
      case "cookieReads": {
        const s = await getTab(tabId);
        if (!s) return reply({});
        s.cookieReads = msg.data;
        await cookieAudit(tabId, s); persist(tabId);
        return reply({});
      }
      case "getState": return reply({ state: await getTab(tabId), settings: await getSettings(), presets: PRESETS, activePreset: ACTIVE_PRESET });
      case "reroll": { await applyProtections(); return reply({ activePreset: ACTIVE_PRESET, label: PRESETS[ACTIVE_PRESET]?.label || ACTIVE_PRESET }); }
      case "analyze": return reply({ state: await analyze(tabId, true) });
      case "crtsh": {
        const s = await getTab(tabId);
        if (!s) return reply({ error: "Sin datos de la pestaña" });
        s.intel.crt = await intel.crtsh(s.host); persist(tabId);
        return reply({ crt: s.intel.crt });
      }
      case "urlscanSubmit": {
        const st = await getSettings();
        if (!st.keys.urlscan) return reply({ error: "Falta API key de urlscan" });
        return reply(await intel.urlscanSubmit(msg.url, st.keys.urlscan));
      }
      case "setPreset": {
        await saveSettings({ preset: msg.preset });
        await applyProtections();
        return reply({ ok: true });
      }
      case "applySettings": { await applyProtections(); return reply({ ok: true }); }
      case "vaultSaveSelection": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        return reply(tab ? await saveSelection(tab) : { error: "Sin pestaña" });
      }
      case "vaultSavePage": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        return reply(tab ? await savePage(tab) : { error: "Sin pestaña" });
      }
      case "vaultShot": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        return reply(tab ? await saveShot(tab) : { error: "Sin pestaña" });
      }
      case "vaultIntel":
      case "vaultSubs": {
        let tab;
        if (msg.tabId != null) tab = await chrome.tabs.get(msg.tabId);
        else [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        return reply(tab ? await saveIntel(tab, msg.type === "vaultSubs") : { error: "Sin pestaña" });
      }
      case "getIntelText": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        const s = tab ? await getTab(tab.id) : null;
        return reply(s ? { text: intelText(s) } : { error: "Sin análisis para la pestaña activa (recárgala)" });
      }
      case "getSubs": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        const s = tab ? await getTab(tab.id) : null;
        if (!s) return reply({ error: "Sin datos de la pestaña activa" });
        if (!s.intel.crt || s.intel.crt.error) { s.intel.crt = await intel.crtsh(s.host); persist(tab.id); }
        return reply(s.intel.crt);
      }
      case "vaultAddItem": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        const it = msg.item || {};
        return reply(await vaultAdd({ type: it.tipo || "nota", text: it.texto || "", title: it.titulo || tab?.title || "",
          note: it.nota || "", by: "IA", url: tab?.url || "", tabId: tab?.id, ctx: tab ? await ctxFor(tab.id) : null }));
      }
      case "exportSite": {
        const s = await getTab(tabId);
        if (!s) return reply({ error: "Sin análisis para exportar" });
        const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-");
        const ext = msg.format === "json" ? "json" : msg.format === "html" ? "html" : "md";
        const name = `opsec-lens/${s.host}-${stamp}.${ext}`;
        let shot = null;
        if (msg.format === "html") {
          const [atab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
          if (atab && safeReg(atab.url) === s.reg) { try { shot = await chrome.tabs.captureVisibleTab(atab.windowId, { format: "jpeg", quality: 60 }); } catch (_) {} }
        }
        const body = msg.format === "json"
          ? JSON.stringify({ exportado: new Date().toISOString(), herramienta: "OPSEC Lens " + chrome.runtime.getManifest().version, sitio: s }, null, 2)
          : msg.format === "html" ? siteHtml(s, shot) : siteMarkdown(s);
        const mime = msg.format === "json" ? "application/json" : msg.format === "html" ? "text/html" : "text/markdown";
        await chrome.downloads.download({ url: `data:${mime};charset=utf-8,` + encodeURIComponent(body), filename: name, saveAs: false });
        return reply({ ok: true, name });
      }
      case "selText": {
        if (sender.tab) lastSelByTab.set(sender.tab.id, msg.text || "");
        return reply({});
      }
      case "autoSel": {
        if (sender.tab && sender.frameId === 0) autoSelection(sender.tab, msg.text || "");
        return reply({});
      }
      case "setResearch": {
        await saveSettings({ research: !!msg.on });
        return reply({ ok: true });
      }
      case "setAuto": {
        await saveSettings({ auto: !!msg.on });
        return reply({ ok: true });
      }
      case "setPersist": {
        const on = !!msg.on;
        const from = on ? chrome.storage.session : chrome.storage.local;
        const to = on ? chrome.storage.local : chrome.storage.session;
        try {
          const cur = await from.get(["vault", "chat"]);
          if (cur.vault || cur.chat) await to.set({ vault: cur.vault || [], chat: cur.chat || [] });
          await from.remove(["vault", "chat"]);
        } catch (e) { console.warn("migración bóveda", e); }
        await saveSettings({ persistVault: on });
        return reply({ ok: true });
      }
      case "getCves": {
        const s = await getTab(tabId);
        if (!s) return reply({ error: "Sin datos de la pestaña" });
        const all = [...(s.signals?.tech || []), ...(s.headerTech || [])];
        const seen = new Set(), queries = [];
        for (const t of all) {
          if (!t.vendor || !t.product) continue;
          const key = t.vendor + "/" + t.product;
          if (seen.has(key)) continue;
          seen.add(key); queries.push(t);
        }
        const results = [];
        for (const t of queries.slice(0, 8)) {
          try {
            const r = await intel.cveSearch(t.vendor, t.product);
            if (!r.error) results.push({ name: t.name, version: t.version, vendor: t.vendor, product: t.product, total: r.total, cves: r.cves });
          } catch (_) {}
        }
        s.intel.cve = results; persist(tabId);
        return reply({ tech: all, results });
      }
      case "getHistory": {
        const { history = [] } = await chrome.storage.local.get("history");
        return reply({ history });
      }
      case "clearHistory": {
        await chrome.storage.local.set({ history: [] });
        return reply({ ok: true });
      }
      case "setHistoryLog": {
        await saveSettings({ historyLog: !!msg.on });
        return reply({ ok: true });
      }
      case "setPaused": {
        await saveSettings({ paused: !!msg.on });
        await applyProtections();
        return reply({ ok: true });
      }
      case "vaultNote": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        return reply(await vaultAdd({ type: "nota", text: msg.text, url: tab?.url || "", title: tab?.title || "", tabId: tab?.id, ctx: tab ? await ctxFor(tab.id) : null }));
      }
      default: return reply({ error: "?" });
    }
  })();
  return true;
});

// ================= Menú contextual y atajos =================
function buildMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: "v-sel", title: "Guardar selección en la bóveda", contexts: ["selection"] });
    chrome.contextMenus.create({ id: "v-link", title: "Guardar enlace en la bóveda", contexts: ["link"] });
    chrome.contextMenus.create({ id: "v-img", title: "Guardar URL de imagen en la bóveda", contexts: ["image"] });
    chrome.contextMenus.create({ id: "v-page", title: "Guardar esta página en la bóveda", contexts: ["page"] });
    chrome.contextMenus.create({ id: "v-shot", title: "Captura de pantalla a la bóveda", contexts: ["page", "selection", "image", "link"] });
  });
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!tab) return;
  const ctx = await ctxFor(tab.id);
  if (info.menuItemId === "v-sel") saveSelection(tab, info.selectionText);
  if (info.menuItemId === "v-link") vaultAdd({ type: "enlace", text: info.linkUrl, url: tab.url, title: tab.title, tabId: tab.id, ctx });
  if (info.menuItemId === "v-img") vaultAdd({ type: "imagen", text: info.srcUrl, url: tab.url, title: tab.title, tabId: tab.id, ctx });
  if (info.menuItemId === "v-page") savePage(tab);
  if (info.menuItemId === "v-shot") saveShot(tab);
});

chrome.commands.onCommand.addListener(async (cmd, tab) => {
  tab = tab || (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))[0];
  if (!tab) return;
  if (cmd === "save-selection") {
    const r = await saveSelection(tab);
    if (r.error) notify("Bóveda", r.error);
  }
  if (cmd === "save-shot") saveShot(tab);
  if (cmd === "open-vault") chrome.sidePanel.open({ windowId: tab.windowId }).catch(() => {});
});

// ================= Arranque =================
chrome.runtime.onInstalled.addListener(async () => {
  const { settings } = await chrome.storage.local.get("settings");
  if (!settings) await saveSettings({});
  buildMenus();
  await applyProtections();
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: false }).catch(() => {});
});
chrome.runtime.onStartup.addListener(() => { buildMenus(); applyProtections(); });
