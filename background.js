import "./lib/presets.js";
import { regDomain, isLocalHost, isPrivateIP, brandMismatch, FREE_HOSTING, getSettings, saveSettings } from "./lib/util.js";
import * as intel from "./lib/intel.js";
import { initI18n, t, getLanguage } from "./lib/i18n.js";

const PRESETS = globalThis.OSP_PRESETS;
const presetName = (k) => { const p = PRESETS[k]; return p?.labelKey ? t(p.labelKey) : (p?.label || k); };
const levelLabel = (lvl) => { const v = t("level." + lvl); return v === "level." + lvl ? lvl : v; };
const patternLabel = (k) => { const v = t("pattern." + k); return v === "pattern." + k ? k : v; };
const findingText = (f) => (f && f.i18nKey ? t(f.i18nKey, f.i18nParams) : (f?.msg || ""));
const locale = () => (getLanguage() === "ru" ? "ru-RU" : "en-US");

initI18n({ onChange: () => { try { buildMenus(); } catch (_) {} } })
  .then(() => { try { buildMenus(); } catch (_) {} });

const CDN = /cloudflare|akamai|fastly|amazon|cloudfront|google|microsoft|azure|incapsula|imperva|sucuri|stackpath|bunny|cdn77|edgecast|limelight|vercel|netlify/i;
const ANALYTICS_CK = /^(_ga|_gid|_gat|_gcl|_fbp|_fbc|_hj|_clck|_clsk|_uet|ajs_|amplitude|mp_|__utm|_pk_|_tt_|_scid)/i;

// ================= Per-tab state (RAM: memory + storage.session) =================
const tabs = new Map();       // tabId -> state
const ckVals = new Map();     // tabId -> [{name, value}]  (solo memoria, nunca a disco)
const saveTimers = new Map();

function safeReg(u){ try { return regDomain(new URL(u).hostname); } catch(_){ return ""; } }
function newState(url, ip) {
  const u = new URL(url);
  return { url, host: u.hostname, reg: regDomain(u.hostname), proto: u.protocol, ip: ip || null,
    ipSource: ip ? "chrome" : null, third: [], cookieReads: {}, exfil: [], signals: null,
    intel: {}, findings: [], score: 0, level: "pending", analyzing: false, analyzedAt: null, skipped: null, skippedKey: null, skippedParams: null };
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

// ================= Preset / fingerprint / WebRTC =================
// Coherent presets suitable for rotation (excludes off, googlebot and header-only)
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
    if (s.rotateNotify) notify(t("bg.rotateTitle"), t("bg.rotateRandom", { name: presetName(ACTIVE_PRESET) }));
    return;
  }
  const pool = ROTATION_POOL.filter(k => k !== s.preset);
  const next = pool[Math.floor(Math.random() * pool.length)] || s.preset;
  await saveSettings({ preset: next });
  await applyProtections();
  if (s.rotateNotify) notify(t("bg.rotateTitle"), t("bg.rotateNow", { name: presetName(next) }));
}

chrome.alarms.onAlarm.addListener((a) => { if (a.name === "osp-rotate") rotatePreset(); });

let PAUSED = false; // in-memory master switch (fast for listeners)

// The service worker sleeps and wakes; on wake it must remember pause/auto.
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
  chrome.action.setTitle({ title: t("bg.pausedTitle") }).catch(() => {});
}

let ACTIVE_PRESET = "off"; // preset concreto en uso (resuelve "random")

async function applyProtections() {
  const s = await getSettings();
  PAUSED = !!s.paused;
  if (PAUSED) { await teardownAll(); return; } // paused: no inspection or spoofing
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
        // prevents the site from requesting more Client Hints
        responseHeaders: [{ header: "accept-ch", operation: "remove" }, { header: "critical-ch", operation: "remove" }] },
      condition: { resourceTypes: ["main_frame","sub_frame","stylesheet","script","image","font","object",
        "xmlhttprequest","ping","csp_report","media","websocket","webtransport","webbundle","other"] }
    });
  }
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: old.map(r => r.id), addRules: rules });

  // Web pages → localhost/local network: blocked. Prevents local port scanning for fingerprinting.
  // Only affects tabs (tabId ≥ 0); extension requests (tabId -1) pass through.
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

  // Scripts in the MAIN world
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

  // WebRTC: prevent your real IP from leaking over UDP outside the proxy/VPN
  try {
    await chrome.privacy.network.webRTCIPHandlingPolicy.set({
      value: s.webrtc ? "disable_non_proxied_udp" : "default"
    });
  } catch (e) { console.warn("WebRTC policy", e); }
}

// ================= In-RAM vault =================
// Queue: prevents two simultaneous saves (selection + screenshot) from clobbering each other
// Vault area: local = persistent on disk; session = RAM (erased on close)
async function memArea() { return (await getSettings()).persistVault ? chrome.storage.local : chrome.storage.session; }
async function vGet() { return ((await (await memArea()).get("vault")).vault) || []; }
async function vSet(v) { return (await memArea()).set({ vault: v }); }

let vaultLock = Promise.resolve();
function withVault(fn) { const p = vaultLock.then(fn, fn); vaultLock = p.catch(() => {}); return p; }

// Map old Spanish vault types to new English ones
const TYPE_MIGRATION = {
  "texto": "text",
  "página": "page",
  "captura": "screenshot",
  "análisis": "analysis",
  "subdominios": "subdomains",
  "nota": "note",
  "enlace": "link",
  "imagen": "image"
};

async function vaultAdd(item) {
  // Migrate old Spanish type values
  if (item.type && TYPE_MIGRATION[item.type]) item.type = TYPE_MIGRATION[item.type];

  item.id = crypto.randomUUID();
  item.ts = Date.now();
  const st = await getSettings();
  // Screenshots also to disk (Downloads/opsec-lens/screenshots) if persistent memory is on
  if (item.image && st.shotsToDisk) {
    try {
      const host = (item.ctx?.host || "page").replace(/[^a-z0-9.-]/gi, "_");
      const file = `opsec-lens/screenshots/${new Date(item.ts).toISOString().replace(/[:.]/g, "-")}_${host}.jpg`;
      await chrome.downloads.download({ url: item.image, filename: file, saveAs: false, conflictAction: "uniquify" });
      item.file = file;
    } catch (e) { console.warn("screenshot to disk", e); }
  }
  const res = await withVault(async () => {
    const vault = await vGet();
    vault.push(item);
    try {
      await vSet(vault);
      return { ok: true, count: vault.length };
    } catch (e) {
      notify(t("bg.vaultFullTitle"), t("bg.vaultFullMsg"));
      return { error: t("bg.vaultFull") };
    }
  });
  if (res.ok) {
    badgeFlash(item.tabId);
  }
  return res;
}



// Research mode: each selection saves itself
let lastSel = { text: "", t: 0 }, lastShot = 0;
async function autoSelection(tab, text) {
  const st = await getSettings();
  if (!st.research) return;
  text = text.trim();
  if (text.length < 15) return;
  // if you only extend the previous selection within seconds, replace instead of duplicating
  if (text === lastSel.text) return;
  const now = Date.now();
  if (now - lastSel.t < 4000 && (text.includes(lastSel.text) || lastSel.text.includes(text))) {
    await withVault(async () => {
      const vault = await vGet();
      const prev = [...vault].reverse().find(x => x.type === "text" && x.text === lastSel.text);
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

const lastSelByTab = new Map(); // tabId -> last real user selection

async function getSelectionText(tab, textHint) {
  let text = textHint;
  if (!text) {
    try {
      const [r] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: () => String(getSelection()) });
      text = r?.result;
    } catch (_) {}
  }
  text = (text || "").trim();
  if (!text) text = (lastSelByTab.get(tab.id) || "").trim(); // fallback: the last remembered selection
  return text;
}

async function saveSelection(tab, textHint) {
  const text = await getSelectionText(tab, textHint);
  if (!text) return { error: t("bg.noSelection") };
  return vaultAdd({ type: "text", text, url: tab.url, title: tab.title, tabId: tab.id, ctx: await ctxFor(tab.id) });
}


async function savePage(tab) {
  return vaultAdd({ type: "page", text: "", url: tab.url, title: tab.title, tabId: tab.id, ctx: await ctxFor(tab.id) });
}
async function saveShot(tab) {
  try {
    const img = await chrome.tabs.captureVisibleTab(tab.windowId, { format: "jpeg", quality: 60 });
    return vaultAdd({ type: "screenshot", text: "", image: img, url: tab.url, title: tab.title, tabId: tab.id, ctx: await ctxFor(tab.id) });
  } catch (e) { return { error: t("bg.captureFailed", { msg: e.message }) }; }
}

function intelText(s) {
  const I = s.intel, L = [];
  const vt = (v) => !v ? t("report.noQuery") : v.error ? v.error : v.notFound ? t("report.noReport") : t("report.vtValue", {
    m: v.malicious, s: v.suspicious, engines: v.engines?.length ? " (" + v.engines.join("; ") + ")" : ""
  });
  L.push(t("report.risk", { score: s.score, level: levelLabel(s.level) }));
  L.push(t("report.host", { host: s.host, reg: s.reg, proto: s.proto === "https:" ? "HTTPS" : "HTTP" }));
  L.push(t("report.ip", {
    ip: s.ip || "?",
    source: s.ipSource && s.ipSource !== "chrome" ? " (" + s.ipSource + ")" : "",
    org: I.ipinfo?.org || "?",
    location: [I.ipinfo?.city, I.ipinfo?.country].filter(Boolean).join(", ")
  }));
  if (I.rdap?.created) L.push(t("report.registered", { date: I.rdap.created.slice(0, 10), days: I.rdap.ageDays, registrar: I.rdap.registrar || "" }));
  L.push(t("report.vtDomain", { value: vt(I.vtDomain) }));
  L.push(t("report.vtIP", { value: vt(I.vtIP) }));
  if (I.abuse && !I.abuse.error) L.push(t("report.abuse", { score: I.abuse.score, reports: I.abuse.reports, usage: I.abuse.usage || "" }));
  if (I.urlhaus && !I.urlhaus.error) L.push(t("report.urlhaus", { value: I.urlhaus.found ? t("report.urlhausFound", { total: I.urlhaus.total, online: I.urlhaus.online }) : t("report.noRecords") }));
  if (I.ransomware?.found) L.push(t("report.ransomware", { groups: I.ransomware.hits.map(h => `${h.group || "?"} (${(h.date || "").slice(0, 10)})`).join("; ") }));
  const tfHits = [I.threatfox, I.threatfoxIp].filter(x => x?.found);
  if (tfHits.length) L.push(t("report.threatfox", { count: tfHits.reduce((a, tf) => a + tf.total, 0), malware: [...new Set(tfHits.flatMap(tf => tf.malwares || []))].join(", ") }));
  if (I.urlscan && !I.urlscan.error) L.push(t("report.urlscan", { total: I.urlscan.total, last: I.urlscan.last ? t("report.urlscanLast", { date: (I.urlscan.last.date || "").slice(0, 10), url: I.urlscan.last.result }) : "" }));
  if (I.shodan && !I.shodan.error && !I.shodan.notFound) L.push(t("report.shodan", {
    source: I.shodan.source,
    ports: (I.shodan.ports || []).join(", ") || "—",
    vulns: I.shodan.vulns?.length ? t("report.shodanVulns", { list: I.shodan.vulns.join(", ") }) : "",
    hostnames: I.shodan.hostnames?.length ? " · " + I.shodan.hostnames.join(", ") : ""
  }));
  if (I.fofa && !I.fofa.error) L.push(t("report.fofa", { total: I.fofa.total, ports: (I.fofa.ports || []).join(", "), servers: I.fofa.servers?.length ? " · " + I.fofa.servers.join(", ") : "" }));
  const allTech = [...(s.signals?.tech || []), ...(s.headerTech || [])];
  if (s.server) L.push(t("report.server", { server: s.server, powered: s.poweredBy ? " · X-Powered-By: " + s.poweredBy : "" }));
  if (allTech.length) L.push(t("report.tech", { list: allTech.map(tc => tc.name + (tc.version ? " " + tc.version : "")).join(", ") }));
  if (I.cve?.length) L.push(t("report.cves", { list: I.cve.map(c => `- ${c.name}${c.version ? " " + c.version : ""}: ${c.total} CVE(s)` + (c.cves?.length ? " — " + c.cves.slice(0, 5).map(x => x.id + (x.score ? "(" + x.score + ")" : "")).join(", ") : "")).join("\n") }));
  const pat = s.signals?.patterns;
  if (pat && Object.keys(pat).length) L.push(t("report.patterns", { list: Object.entries(pat).map(([k, v]) => `- ${patternLabel(k)}: ${v.slice(0, 8).join(", ")}`).join("\n") }));
  if (s.findings?.length) L.push(t("report.alerts", { list: s.findings.map(f => `- [${levelLabel(f.sev)}] ${findingText(f)}`).join("\n") }));
  if (s.cookieFlags) L.push(t("report.cookies", { total: s.cookieFlags.total, noHttpOnly: s.cookieFlags.noHttpOnly }));
  const reads = Object.entries(s.cookieReads || {});
  if (reads.length) L.push(t("report.cookieReads", { list: reads.map(([k, n]) => `- ${k} x${n}`).join("\n") }));
  if (s.third.length) L.push(t("report.third", { list: s.third.join(", ") }));
  if (s.exfil.length) L.push(t("report.exfil", { list: s.exfil.map(e => `${e.cookie} -> ${e.dest}`).join("; ") }));
  if (I.crt?.current) L.push(t("report.cert", { issuer: I.crt.current.issuer, from: I.crt.current.from, to: I.crt.current.to }));
  if (I.crt?.subdomains?.length) L.push(t("report.subs", { n: I.crt.subdomains.length, list: I.crt.subdomains.join("\n") }));
  return L.join("\n");
}

function siteMarkdown(s) {
  const I = s.intel;
  const j = (o) => "```json\n" + JSON.stringify(o, null, 2) + "\n```";
  let md = t("md.title", { host: s.host }) + `\n\n${t("md.url", { url: s.url })}\n${t("md.date", { date: new Date(s.analyzedAt || Date.now()).toLocaleString(locale()) })}\n\n`;
  md += t("md.summary") + "\n\n```\n" + intelText(s) + "\n```\n\n";
  md += t("md.signals") + "\n\n" + j(s.signals || {}) + "\n\n";
  md += t("md.cookies") + "\n\n" + j({ [t("md.flags")]: s.cookieFlags || null, [t("md.readsByScript")]: s.cookieReads, [t("md.exfiltration")]: s.exfil }) + "\n\n";
  md += t("md.third", { n: s.third.length }) + "\n\n" + s.third.map(x => "- " + x).join("\n") + "\n\n";
  md += t("md.raw") + "\n\n";
  for (const [k, v] of Object.entries(I)) if (k !== "crt") md += `### ${k}\n\n` + j(v) + "\n\n";
  if (I.crt && !I.crt.error) md += t("md.subsCT") + "\n\n" + j({ [t("md.current")]: I.crt.current, [t("md.firstCert")]: I.crt.firstSeen, [t("md.totalCerts")]: I.crt.total }) +
    `\n\n${t("md.subsList", { n: I.crt.subdomains.length })}\n\n` + I.crt.subdomains.map(x => "- " + x).join("\n") + "\n";
  return md;
}

function siteHtml(s, shot) {
  const I = s.intel || {};
  const e = (v) => String(v == null ? "" : v).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const lvlColor = { high: "#c0392b", medium: "#b9770e", low: "#1e8449", skipped: "#777", pending: "#777" };
  const vt = (v) => !v ? "—" : v.error ? e(v.error) : v.notFound ? t("report.noReport") : t("html.vtValue", { m: v.malicious, s: v.suspicious, total: v.malicious + v.suspicious + v.harmless + v.undetected });
  const allTech = [...(s.signals?.tech || []), ...(s.headerTech || [])];
  const row = (k, v) => v == null || v === "" ? "" : `<tr><th>${e(k)}</th><td>${v}</td></tr>`;
  const pat = s.signals?.patterns || {};
  const badgeScore = s.level === "skipped" || s.level === "pending" ? "—" : s.score + "/100";

  let h = `<!doctype html><html lang="${getLanguage()}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${t("html.title", { host: e(s.host) })}</title>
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
<div class="bar noprint"><button onclick="window.print()">${t("html.print")}</button></div>
<div class="hero">
  <h1>${t("html.heroTitle")}</h1>
  <div class="sub">${e(s.host)} · ${e(s.url)}<br>${new Date(s.analyzedAt || Date.now()).toLocaleString(locale())} · OPSEC Lens ${chrome.runtime.getManifest().version}</div>
  <span class="badge" style="background:${lvlColor[s.level] || "#777"}">${t("html.badge", { score: badgeScore, level: e(levelLabel(s.level)) })}</span>
</div>
<div class="body">`;
  if (shot) h += `<div class="shot"><img src="${shot}" alt="${e(t("type.screenshot"))}"></div>`;

  if (s.findings?.length) h += `<h2>${t("html.alerts")}</h2>` + s.findings.map(f => `<div class="alert ${f.sev}">[${e(levelLabel(f.sev))}] ${e(findingText(f))}</div>`).join("");

  h += `<h2>${t("html.infra")}</h2><table>
    ${row("IP", `<span class="mono">${e(s.ip || "—")}</span>${s.ipSource && s.ipSource !== "chrome" ? " (" + e(s.ipSource) + ")" : ""}`)}
    ${row(t("html.providerAsn"), e(I.ipinfo?.org || "—"))}
    ${row(t("html.location"), e([I.ipinfo?.city, I.ipinfo?.region, I.ipinfo?.country].filter(Boolean).join(", ") || "—"))}
    ${row("rDNS", `<span class="mono">${e(I.ipinfo?.hostname || "—")}</span>`)}
    ${row(t("html.registered"), I.rdap?.created ? `${e(I.rdap.created.slice(0, 10))} ${t("html.days", { days: I.rdap.ageDays })}` : "—")}
    ${row(t("html.registrar"), e(I.rdap?.registrar || "—"))}
    ${row(t("popup.server"), e(s.server || "—"))}
    ${row("X-Powered-By", e(s.poweredBy || "—"))}
  </table>`;

  const rwGroups = I.ransomware?.found ? e(I.ransomware.hits.map(h => h.group).filter(Boolean).join(", ")) : "";
  const rwTxt = !I.ransomware ? "—" : I.ransomware.found ? `<span class="high">${t("common.victim")} · ${rwGroups}</span>` : t("report.noRecords");
  const tfList = [I.threatfox, I.threatfoxIp].filter(x => x && x.found);
  const tfCount = tfList.reduce((a, tf) => a + (tf.total || 0), 0);
  const tfMw = e([...new Set(tfList.flatMap(tf => tf.malwares || []))].join(", "));
  const tfTxt = tfList.length ? `<span class="high">${t("popup.iocSummary", { count: tfCount, malware: tfMw })}</span>` : (I.threatfox || I.threatfoxIp ? t("report.noRecords") : "—");
  h += `<h2>${t("html.reputation")}</h2><table>
    ${row(t("html.vtDomain"), vt(I.vtDomain))}
    ${row(t("html.vtIP"), vt(I.vtIP))}
    ${row("AbuseIPDB", I.abuse && !I.abuse.error ? `${I.abuse.score}% · ${t("html.reports", { n: I.abuse.reports })}` : "—")}
    ${row("URLhaus", I.urlhaus && !I.urlhaus.error ? (I.urlhaus.found ? `${t("report.urlhausFound", { total: I.urlhaus.total, online: I.urlhaus.online })}` : t("report.noRecords")) : "—")}
    ${row(t("popup.urlscan"), I.urlscan && !I.urlscan.error ? `${t("html.scanCount", { n: I.urlscan.total })}${I.urlscan.last ? ` · <a href="${e(I.urlscan.last.result)}">${t("html.last")}</a>` : ""}` : "—")}
    ${row(t("popup.shodan"), I.shodan && !I.shodan.error && !I.shodan.notFound ? `${t("html.ports", { list: e((I.shodan.ports || []).join(", ")) })}${I.shodan.vulns?.length ? ` · ${t("html.cveCount", { n: I.shodan.vulns.length })}` : ""}` : "—")}
    ${row(t("popup.fofa"), I.fofa && !I.fofa.error ? t("html.hostCount", { n: I.fofa.total }) : "—")}
    ${row(t("popup.ransomware"), rwTxt)}
    ${row(t("popup.threatfox"), tfTxt)}
  </table>`;

  if (allTech.length) {
    h += `<h2>${t("html.tech")}</h2><p>${allTech.map(tc => `<span class="pill">${e(tc.name)}${tc.version ? " " + e(tc.version) : ""}</span>`).join("")}</p>`;
    if (I.cve?.length) h += I.cve.map(c => `<p><b>${e(c.name)}${c.version ? " " + e(c.version) : ""}</b> — ${t("html.cveTotal", { n: c.total })}<ul>${(c.cves || []).slice(0, 10).map(x => `<li><a href="https://nvd.nist.gov/vuln/detail/${e(x.id)}">${e(x.id)}</a> ${x.score != null ? `<b class="${x.score >= 7 ? "high" : x.score >= 4 ? "medium" : "low"}">${x.score}</b>` : ""} ${e((x.desc || "").slice(0, 120))}</li>`).join("")}</ul></p>`).join("");
  }

  if (Object.keys(pat).length) {
    h += `<h2>${t("html.patterns")}</h2><table>` + Object.entries(pat).map(([k, v]) => `<tr><th>${e(patternLabel(k))}</th><td class="mono">${v.slice(0, 10).map(e).join("<br>")}</td></tr>`).join("") + `</table>`;
  }

  const cf = s.cookieFlags;
  const cookieTxt = cf ? t("html.cookiesLine", { total: cf.total, noHttpOnly: cf.noHttpOnly }) + (cf.noSecure != null ? ` · ${t("html.noSecure", { n: cf.noSecure })}` : "") : "—";
  h += `<h2>${t("html.cookiesThird")}</h2><table>
    ${row(t("popup.cookies"), cookieTxt)}
    ${row(t("html.exfil"), s.exfil.length ? `<span class="high">${s.exfil.map(x => e(x.cookie + " → " + x.dest)).join("; ")}</span>` : t("html.none"))}
    ${row(t("html.third", { n: s.third.length }), s.third.length ? `<span class="mono">${s.third.map(e).join(", ")}</span>` : "—")}
  </table>`;

  if (I.crt && !I.crt.error && I.crt.subdomains?.length) {
    h += `<h2>${t("html.subs", { n: I.crt.subdomains.length })}</h2><div class="cols mono">${I.crt.subdomains.map(x => e(x)).join("<br>")}</div>`;
  }

  h += `<div class="foot">${t("html.foot")}</div></div></div></body></html>`;
  return h;
}

async function saveIntel(tab, onlySubs = false) {
  const s = await getTab(tab.id);
  if (!s) return { error: t("bg.noAnalysisTab") };
  if (onlySubs) {
    if (!s.intel.crt) { s.intel.crt = await intel.crtsh(s.host); persist(tab.id); }
    if (!s.intel.crt?.subdomains?.length) return { error: t("bg.noSubsFromCrt") };
    return vaultAdd({ type: "subdominios", text: s.intel.crt.subdomains.join("\n"), url: tab.url, title: t("bg.subsTitle", { reg: s.reg }), tabId: tab.id, ctx: await ctxFor(tab.id) });
  }
  return vaultAdd({ type: "analysis", text: intelText(s), url: tab.url, title: t("bg.analysisTitle", { host: s.host }), tabId: tab.id, ctx: await ctxFor(tab.id) });
}

function badgeFlash(tabId) {
  if (tabId == null) return;
  chrome.action.setBadgeText({ tabId, text: "✓" });
  chrome.action.setBadgeBackgroundColor({ tabId, color: "#444" });
  setTimeout(async () => { const s = await getTab(tabId); if (s) setBadge(tabId, s); else chrome.action.setBadgeText({ tabId, text: "" }); }, 1200);
}

// ================= Analysis =================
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
  const add = (sev, pts, key, params) => F.push({ sev, pts, msg: t(key, params), i18nKey: key, i18nParams: params });
  const I = s.intel;
  const cdn = I.ipinfo?.org && CDN.test(I.ipinfo.org);

  if (s.proto === "http:") add("medium", 10, "finding.http");
  if (/^xn--|\.xn--/.test(s.host)) add("medium", 20, "finding.punycode", { host: s.host });
  const brands = brandMismatch(s.host, s.signals?.pwFields ? s.signals.title : "");
  if (brands.length) add(s.signals?.pwFields ? "high" : "medium", s.signals?.pwFields ? 35 : 20, "finding.brand", { brands: brands.join(", ") });
  const suffix = s.reg.split(".").slice(1).join(".");
  if (FREE_HOSTING.has(suffix)) add(s.signals?.pwFields ? "high" : "low", s.signals?.pwFields ? 25 : 5, "finding.freeHosting", { suffix });
  if (/^\d+\.\d+\.\d+\.\d+$/.test(s.host)) add("medium", 15, "finding.directIp");
  if ((s.host.match(/-/g) || []).length >= 3 || s.host.length > 50) add("low", 5, "finding.longHost");

  if (I.rdap?.ageDays != null) {
    if (I.rdap.ageDays < 30) add("high", 30, "finding.domainAgeNew", { days: I.rdap.ageDays });
    else if (I.rdap.ageDays < 180) add("medium", 10, "finding.domainAgeRecent", { days: I.rdap.ageDays });
  }
  if (I.vtDomain && !I.vtDomain.error && !I.vtDomain.notFound) {
    const m = I.vtDomain.malicious, su = I.vtDomain.suspicious;
    if (m >= 3) add("high", 40, "finding.vtDomainHigh", { n: m });
    else if (m >= 1) add("medium", 20, "finding.vtDomainMedium", { n: m });
    else if (su >= 1) add("low", 8, "finding.vtDomainSuspicious", { n: su });
  }
  if (I.vtIP && !I.vtIP.error && I.vtIP.malicious >= 1) {
    if (cdn) add("low", 3, "finding.vtIpHitsCdn", { n: I.vtIP.malicious });
    else add("medium", 15, "finding.vtIpHits", { n: I.vtIP.malicious, cdn: "" });
  }
  if (I.abuse && !I.abuse.error) {
    if (I.abuse.score >= 50) {
      if (cdn) add("low", 3, "finding.abuseHighCdn", { score: I.abuse.score, reports: I.abuse.reports });
      else add("high", 25, "finding.abuseHigh", { score: I.abuse.score, reports: I.abuse.reports, cdn: "" });
    } else if (I.abuse.score >= 10) add("low", cdn ? 1 : 8, "finding.abuseLow", { score: I.abuse.score });
    if (I.abuse.tor) add("medium", 10, "finding.tor");
  }
  if (I.urlhaus?.found) add(I.urlhaus.online ? "high" : "medium", I.urlhaus.online ? 45 : 15, "finding.urlhaus", { total: I.urlhaus.total, online: I.urlhaus.online, threats: I.urlhaus.threats.join(", ") });
  if (I.gsb?.matches?.length) add("high", 50, "finding.gsb", { matches: I.gsb.matches.join(", ") });
  if (I.ransomware?.found) add("high", 40, "finding.ransomware", { groups: [...new Set(I.ransomware.hits.map(h => h.group).filter(Boolean))].join(", ") || "?" });
  const tfHits = [I.threatfox, I.threatfoxIp].filter(x => x && x.found);
  if (tfHits.length) {
    const mw = [...new Set(tfHits.flatMap(tf => tf.malwares || []))].filter(Boolean);
    if (mw.length) add("high", 35, "finding.threatfoxWith", { list: mw.slice(0, 4).join(", ") });
    else add("high", 35, "finding.threatfox", { malware: "" });
  }
  if (I.urlscan?.tags?.some(tag => /phish|malicious|scam/i.test(tag))) add("medium", 15, "finding.urlscanTags", { tags: I.urlscan.tags.join(", ") });
  if (I.shodan && !I.shodan.error && !I.shodan.notFound && I.shodan.vulns?.length) add("medium", 12, "finding.shodanVulns", { n: I.shodan.vulns.length, list: I.shodan.vulns.slice(0, 4).join(", ") });
  if (I.cve?.length) {
    const crit = I.cve.flatMap(c => (c.cves || []).filter(x => x.score >= 9).map(x => x.id));
    const high = I.cve.flatMap(c => (c.cves || []).filter(x => x.score >= 7 && x.score < 9).map(x => x.id));
    const techNames = I.cve.map(c => c.name + (c.version ? " " + c.version : "")).join(", ");
    if (crit.length) add("high", 20, "finding.cveCritical", { tech: techNames, list: crit.slice(0, 4).join(", ") });
    else if (high.length) add("medium", 12, "finding.cveHigh", { tech: techNames, list: high.slice(0, 4).join(", ") });
  }

  const sg = s.signals;
  if (sg) {
    if (sg.pwFields && s.proto === "http:") add("high", 30, "finding.pwHttp");
    const foreign = (sg.formTargets || []).filter(target => { try { return regDomain(new URL(target).hostname) !== s.reg; } catch (_) { return false; } });
    if (foreign.length) add("high", 30, "finding.foreignForm", { list: foreign.join(", ") });
    if (sg.cardFields) add("low", 5, "finding.cardFields", { n: sg.cardFields });
    if (sg.mixed) add("low", 5, "finding.mixed", { n: sg.mixed });
    if (sg.hiddenIframes) add("low", 5, "finding.hiddenIframes", { n: sg.hiddenIframes });
    if (sg.metaRefresh) add("low", 5, "finding.metaRefresh", { value: sg.metaRefresh.slice(0, 80) });
    const pat = sg.patterns || {};
    if (pat.telegram?.length) add("medium", 12, "finding.telegram", { n: pat.telegram.length, list: pat.telegram.slice(0, 4).join(", ") });
    if (pat.telegramBot?.length) add("high", 20, "finding.telegramBot", { list: pat.telegramBot.slice(0, 3).join(", ") });
    if (pat.discordWebhook?.length) add("high", 25, "finding.discordWebhook");
    if (pat.discordInvite?.length) add("low", 5, "finding.discordInvite");
    if (pat.discordCdn?.length) add("medium", 15, "finding.discordCdn", { list: pat.discordCdn.slice(0, 2).join(", ") });
    if (pat.tunnel?.length) add("medium", 12, "finding.tunnel", { list: pat.tunnel.slice(0, 3).join(", ") });
    if (pat.webshell?.length) add("high", 20, "finding.webshell");
    if (pat.cookieTheft?.length) add("high", 30, "finding.cookieTheft");
    if (pat.jsObfuscation?.length) add("medium", 12, "finding.jsObfuscation");
    if (pat.xssReflect?.length) add("medium", 15, "finding.xssReflect", { value: pat.xssReflect[0] });
    if (pat.pastebin?.length) add("medium", 10, "finding.pastebin", { list: pat.pastebin.slice(0, 3).join(", ") });
    if (pat.anonFiles?.length) add("medium", 12, "finding.anonFiles", { list: pat.anonFiles.slice(0, 3).join(", ") });
    if (pat.onion?.length) add("medium", 12, "finding.onion", { list: pat.onion.slice(0, 2).join(", ") });
    if (pat.ipPort?.length) add("medium", 10, "finding.ipPort", { list: pat.ipPort.slice(0, 4).join(", ") });
    if (pat.powershell?.length) add("high", 25, "finding.powershell");
    if (pat.walletDrainer?.length) add("high", 25, "finding.walletDrainer");
    if (pat.base64Blob?.length) add("low", 5, "finding.base64Blob");
    if (pat.crypto?.length) add("low", 4, "finding.crypto", { n: pat.crypto.length });
  }
  if (s.exfil.length) add("high", 30, "finding.cookieExfil", { list: s.exfil.map(e => `${e.cookie} → ${e.dest}`).join("; ") });
  if (s.cookieFlags?.weakSession?.length) add("medium", 10, "finding.weakSession", { list: s.cookieFlags.weakSession.join(", ") });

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
  if (st.paused) { PAUSED = true; return s; } // re-confirm in case the flag was stale after sleep
  const allow = st.allowlist.split(/\s+/).filter(Boolean).map(d => d.toLowerCase());
  if (!force && allow.some(d => s.host === d || s.host.endsWith("." + d))) {
    s.level = "skipped"; s.skippedKey = "bg.skippedAllowlist"; s.skippedParams = null;
    await cookieAudit(tabId, s); score(s); s.level = s.score >= 20 ? s.level : "skipped";
    setBadge(tabId, s); persist(tabId); return s;
  }
  if (isLocalHost(s.host)) { s.level = "skipped"; s.skippedKey = "bg.skippedLocal"; s.skippedParams = null; setBadge(tabId, s); persist(tabId); return s; }
  if (!force && !st.auto) { s.level = "skipped"; s.skippedKey = "bg.skippedAuto"; s.skippedParams = null; setBadge(tabId, s); persist(tabId); return s; }

  s.skipped = null; s.skippedKey = null; s.skippedParams = null;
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
  // Partial results as they arrive (VT may take time due to 4/min limit)
  await Promise.all(Object.entries(jobs).filter(([, p]) => p).map(async ([k, p]) => {
    try { s.intel[k] = await p; } catch (e) { s.intel[k] = { error: e.message }; }
    score(s); setBadge(tabId, s); persist(tabId);
  }));
  await cookieAudit(tabId, s);
  s.analyzing = false; s.analyzedAt = Date.now();
  score(s); setBadge(tabId, s); persist(tabId);

  if (s.score >= st.notifyThreshold && !notified.has(s.host)) {
    notified.add(s.host);
    notify(t("bg.riskNotify", { score: s.score, host: s.host }), s.findings.slice(0, 3).map(f => "• " + findingText(f)).join("\n"));
  }
  if (st.autoCve !== false) await autoCves(tabId, s);
  if (st.historyLog !== false) await addHistory(s);
  return s;
}

// Finds CVEs for detected technologies (automatic). Cached 6h, max 8 queries.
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

// ================= Network: real IP, third parties, cookie exfiltration =================
// Technologies from headers (Server, X-Powered-By...)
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
  // Behind a proxy (Burp, Tor, local VPN) Chrome reports the proxy IP: resolved via DoH.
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
      notify(t("bg.cookieSentTitle", { host: s.host }), t("bg.cookieSentMsg", { name: c.name, dest: r }));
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
        // technology detection arrives here (DOM): triggers CVEs if applicable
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
      case "reroll": { await applyProtections(); return reply({ activePreset: ACTIVE_PRESET, label: presetName(ACTIVE_PRESET) }); }
      case "analyze": return reply({ state: await analyze(tabId, true) });
      case "crtsh": {
        const s = await getTab(tabId);
        if (!s) return reply({ error: t("bg.noTabData") });
        s.intel.crt = await intel.crtsh(s.host); persist(tabId);
        return reply({ crt: s.intel.crt });
      }
      case "urlscanSubmit": {
        const st = await getSettings();
        if (!st.keys.urlscan) return reply({ error: t("bg.missingUrlscanKey") });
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
        return reply(tab ? await saveSelection(tab) : { error: t("bg.noTab") });
      }
      case "vaultSavePage": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        return reply(tab ? await savePage(tab) : { error: t("bg.noTab") });
      }
      case "vaultShot": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        return reply(tab ? await saveShot(tab) : { error: t("bg.noTab") });
      }
      case "vaultIntel":
      case "vaultSubs": {
        let tab;
        if (msg.tabId != null) tab = await chrome.tabs.get(msg.tabId);
        else [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        return reply(tab ? await saveIntel(tab, msg.type === "vaultSubs") : { error: t("bg.noTab") });
      }
      case "getIntelText": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        const s = tab ? await getTab(tab.id) : null;
        return reply(s ? { text: intelText(s) } : { error: t("bg.noAnalysisActive") });
      }
      case "getSubs": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        const s = tab ? await getTab(tab.id) : null;
        if (!s) return reply({ error: t("bg.noActiveTabData") });
        if (!s.intel.crt || s.intel.crt.error) { s.intel.crt = await intel.crtsh(s.host); persist(tab.id); }
        return reply(s.intel.crt);
      }
      case "vaultAddItem": {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        const it = msg.item || {};
        return reply(await vaultAdd({ type: it.type || "note", text: it.text || "", title: it.title || tab?.title || "",
          note: it.note || "", by: "IA", url: tab?.url || "", tabId: tab?.id, ctx: tab ? await ctxFor(tab.id) : null }));
      }
      case "exportSite": {
        const s = await getTab(tabId);
        if (!s) return reply({ error: t("bg.noAnalysisExport") });
        const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-");
        const ext = msg.format === "json" ? "json" : msg.format === "html" ? "html" : "md";
        const name = `opsec-lens/${s.host}-${stamp}.${ext}`;
        let shot = null;
        if (msg.format === "html") {
          const [atab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
          if (atab && safeReg(atab.url) === s.reg) { try { shot = await chrome.tabs.captureVisibleTab(atab.windowId, { format: "jpeg", quality: 60 }); } catch (_) {} }
        }
        const body = msg.format === "json"
          ? JSON.stringify({ exported: new Date().toISOString(), tool: "OPSEC Lens " + chrome.runtime.getManifest().version, site: s }, null, 2)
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
        } catch (e) { console.warn("vault migration", e); }
        await saveSettings({ persistVault: on });
        return reply({ ok: true });
      }
      case "getCves": {
        const s = await getTab(tabId);
        if (!s) return reply({ error: t("bg.noTabData") });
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

// ================= Context menu and shortcuts =================
function buildMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: "v-sel", title: t("menu.saveSelection"), contexts: ["selection"] });
    chrome.contextMenus.create({ id: "v-link", title: t("menu.saveLink"), contexts: ["link"] });
    chrome.contextMenus.create({ id: "v-img", title: t("menu.saveImage"), contexts: ["image"] });
    chrome.contextMenus.create({ id: "v-page", title: t("menu.savePage"), contexts: ["page"] });
    chrome.contextMenus.create({ id: "v-shot", title: t("menu.saveShot"), contexts: ["page", "selection", "image", "link"] });
  });
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!tab) return;
  const ctx = await ctxFor(tab.id);
  if (info.menuItemId === "v-sel") saveSelection(tab, info.selectionText);
  if (info.menuItemId === "v-link") vaultAdd({ type: "link", text: info.linkUrl, url: tab.url, title: tab.title, tabId: tab.id, ctx });
  if (info.menuItemId === "v-img") vaultAdd({ type: "image", text: info.srcUrl, url: tab.url, title: tab.title, tabId: tab.id, ctx });
  if (info.menuItemId === "v-page") savePage(tab);
  if (info.menuItemId === "v-shot") saveShot(tab);
});

chrome.commands.onCommand.addListener(async (cmd, tab) => {
  tab = tab || (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))[0];
  if (!tab) return;
  if (cmd === "save-selection") {
    const r = await saveSelection(tab);
    if (r.error) notify(t("bg.vaultTitle"), r.error);
  }
  if (cmd === "save-shot") saveShot(tab);
  if (cmd === "open-vault") chrome.sidePanel.open({ windowId: tab.windowId }).catch(() => {});
});

// ================= Startup =================
chrome.runtime.onInstalled.addListener(async () => {
  const { settings } = await chrome.storage.local.get("settings");
  if (!settings) await saveSettings({});
  buildMenus();
  await applyProtections();
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: false }).catch(() => {});
});
chrome.runtime.onStartup.addListener(() => { buildMenus(); applyProtections(); });
