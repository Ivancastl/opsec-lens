import { esc, fmtDate } from "../lib/util.js";
import { initI18n, t, getLanguage } from "../lib/i18n.js";

const $ = (id) => document.getElementById(id);
const qTab = new URLSearchParams(location.search).get("tab");
const tab = qTab ? await chrome.tabs.get(+qTab) : (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
const send = (m) => chrome.runtime.sendMessage({ tabId: tab.id, ...m });

let presetsLoaded = false;
let crtOpen = false;

await initI18n({ onChange: () => { presetsLoaded = false; load(); } });

const presetLabel = (p) => (p && p.labelKey ? t(p.labelKey) : (p?.label || ""));
const findingText = (f) => (f && f.i18nKey ? t(f.i18nKey, f.i18nParams) : (f?.msg || ""));
const locale = () => (getLanguage() === "ru" ? "ru-RU" : "en-US");

function levelInfo(level) {
  const map = {
    high: [t("level.high"), "high"],
    medium: [t("level.medium"), "medium"],
    low: [t("level.low"), "low"],
    pending: [t("level.pending"), "muted"],
    skipped: [t("level.skipped"), "muted"],
    idle: [t("level.idle"), "muted"]
  };
  return map[level] || ["—", "muted"];
}

async function load() {
  const { state: s, settings, presets, activePreset } = await send({ type: "getState" });
  if (!presetsLoaded) {
    $("preset").innerHTML = Object.entries(presets).map(([k, p]) => `<option value="${k}">${esc(presetLabel(p))}</option>`).join("");
    $("preset").value = settings.preset;
    presetsLoaded = true;
  }
  const paused = !!settings.paused;
  $("power").checked = !paused;
  $("pausedNote").hidden = !paused;
  document.getElementById("preset").disabled = paused;
  $("auto").disabled = paused; $("research").disabled = paused;
  $("reroll").hidden = settings.preset !== "random";
  presetNote(settings, activePreset, presets);
  $("research").checked = !!settings.research;
  $("auto").checked = settings.auto !== false;
  render(s, settings);
  if (s?.analyzing) setTimeout(load, 1500);
}

function presetNote(st, activePreset, presets) {
  const p = st.preset;
  const n = [];
  if (p === "random") n.push(t("popup.presetRandomNote", { label: esc(presetLabel(presets?.[activePreset]) || activePreset) }));
  if (st.rotate) n.push(t("popup.presetRotate", { minutes: st.rotateMinutes || 10 }));
  if (p === "off") n.push(t("popup.presetOff"));
  else if (p === "googlebot" || p === "bingbot") n.push(t("popup.presetBot"));
  else n.push(t("popup.presetCoherent"));
  n.push(st.webrtc ? t("popup.webrtcOn") : t("popup.webrtcOff"));
  n.push(t("popup.coverage"));
  $("presetNote").textContent = n.join(" ");
}

$("preset").onchange = async (e) => {
  await send({ type: "setPreset", preset: e.target.value });
  load();
};
$("reroll").onclick = async () => { await send({ type: "reroll" }); load(); };
$("power").onchange = async (e) => { await send({ type: "setPaused", on: !e.target.checked }); load(); };
$("research").onchange = (e) => send({ type: "setResearch", on: e.target.checked });
$("auto").onchange = (e) => send({ type: "setAuto", on: e.target.checked });
$("openOpts").onclick = () => chrome.runtime.openOptionsPage();
$("openVault").onclick = async () => { await chrome.sidePanel.open({ windowId: tab.windowId }); window.close(); };

// ---------- Google Dorks for the current domain ----------
function dorkList(d) {
  return [
    [t("dork.php"), `site:${d} ext:php inurl:?`],
    [t("dork.api"), `site:${d} inurl:api | inurl:rest | inurl:v1 | inurl:v2 | inurl:v3`],
    [t("dork.ext"), `site:${d} ext:log | ext:txt | ext:conf | ext:cnf | ext:ini | ext:env | ext:sh | ext:bak | ext:backup | ext:swp | ext:old | ext:git | ext:svn | ext:htpasswd | ext:htaccess | ext:json`],
    [t("dork.inurl"), `inurl:conf | inurl:env | inurl:cgi | inurl:bin | inurl:etc | inurl:root | inurl:sql | inurl:backup | inurl:admin | inurl:php site:${d}`],
    [t("dork.errors"), `inurl:error | intitle:exception | intitle:failure | intitle:"server at" | inurl:exception | "database error" | "SQL syntax" | "undefined index" | "unhandled exception" | "stack trace" site:${d}`],
    [t("dork.logins"), `site:${d} inurl:login | inurl:signin | inurl:admin | intitle:login | inurl:portal | inurl:dashboard`],
    [t("dork.docs"), `site:${d} ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx | ext:csv | ext:ppt`],
    [t("dork.dirs"), `site:${d} intitle:"index of" | inurl:"/uploads/" | inurl:"/files/" | inurl:"/backup/"`],
    [t("dork.subs"), `site:*.${d} -www`],
    [t("dork.secrets"), `site:${d} "api_key" | "apikey" | "client_secret" | "password" | "BEGIN RSA PRIVATE KEY" | "aws_access_key_id"`],
    [t("dork.leaks"), `site:pastebin.com | site:gist.github.com | site:trello.com | site:jsfiddle.net "${d}"`]
  ];
}
const dorkUrl = (q) => "https://www.google.com/search?q=" + encodeURIComponent(q);
function dorkButtons(d) {
  return dorkList(d).map(([name, q], i) => `<a href="${dorkUrl(q)}" target="_blank" title="${esc(q)}"><button data-dork="${i}">${esc(name)}</button></a>`).join("");
}

const patternLabel = (k) => {
  const v = t("pattern." + k);
  return v === "pattern." + k ? k : v;
};

function vtLine(v) {
  if (!v) return `<span class="muted">${t("popup.noApiKey")}</span>`;
  if (v.error) return `<span class="muted">${esc(v.error)}</span>`;
  if (v.notFound) return `<span class="muted">${t("popup.noReport")}</span>`;
  const cls = v.malicious >= 3 ? "high" : v.malicious ? "medium" : "low";
  return `<span class="${cls}">${t("popup.maliciousSuspicious", { m: v.malicious, s: v.suspicious })}</span> <span class="muted">${t("popup.ofTotal", { total: v.malicious + v.suspicious + v.harmless + v.undetected })}</span>`
    + (v.engines?.length ? `<div class="muted" style="font-size:11px">${esc(v.engines.join(" · "))}</div>` : "");
}

function render(s, st) {
  if (!s) {
    $("main").innerHTML = `<p class="muted" style="margin-top:12px">${t("popup.noData")}</p>`;
    return;
  }
  const I = s.intel || {};
  const [lvTxt, lvCls] = levelInfo(s.level);
  const ip = I.ipinfo;
  const enc = encodeURIComponent;
  let html = `
  <div class="card" style="margin-top:8px">
    <div class="row">
      <div class="grow">
        <div class="mono" style="font-size:13px;font-weight:600">${esc(s.host)}</div>
        <div class="muted" style="font-size:11px">${t("popup.rootDomain")}: ${esc(s.reg)} · ${s.proto === "https:" ? "HTTPS" : '<span class="high">HTTP</span>'}</div>
      </div>
      <div style="text-align:right">
        <div class="score ${lvCls}">${["skipped","pending","idle"].includes(s.level) ? "–" : s.score}</div>
        <div class="${lvCls}" style="font-size:11px;font-weight:600">${lvTxt}</div>
      </div>
    </div>
    ${(s.skippedKey || s.skipped) ? `<div class="muted" style="font-size:11px;margin-top:4px">${esc(s.skippedKey ? t(s.skippedKey, s.skippedParams) : s.skipped)}</div>` : ""}
  </div>`;

  if (s.findings?.length) {
    html += `<h2>${t("popup.alerts")}</h2><ul class="findings">${s.findings.map(f => `<li class="${f.sev}">${esc(findingText(f))}</li>`).join("")}</ul>`;
  }

  html += `<h2>${t("popup.infrastructure")}</h2><div class="kv">
    <div>IP</div><div class="mono">${esc(s.ip || "—")} ${s.ipSource && s.ipSource !== "chrome" ? `<span class="muted">(${esc(s.ipSource)})</span>` : ""}</div>
    <div>${t("popup.provider")}</div><div>${ip?.error ? `<span class="muted">${esc(ip.error)}</span>` : esc(ip?.org || "—")}</div>
    <div>${t("popup.location")}</div><div>${esc([ip?.city, ip?.region, ip?.country].filter(Boolean).join(", ") || "—")}${ip?.anycast ? ' <span class="muted">(anycast)</span>' : ""}</div>
    <div>rDNS</div><div class="mono">${esc(ip?.hostname || "—")}</div>
    <div>${t("popup.registration")}</div><div>${I.rdap?.created ? t("popup.ageDays", { date: fmtDate(I.rdap.created), days: I.rdap.ageDays }) : `<span class="muted">${esc(I.rdap?.error || (I.rdap?.notFound ? t("popup.rdapNoData") : "—"))}</span>`}</div>
    <div>${t("popup.registrar")}</div><div>${esc(I.rdap?.registrar || "—")}</div>
  </div>`;

  const tfL = [I.threatfox, I.threatfoxIp].filter(x => x && x.found);
  const tfAny = I.threatfox || I.threatfoxIp;
  const tfMw = esc([...new Set(tfL.flatMap(tf => tf.malwares || []))].join(", "));
  const tfCount = tfL.reduce((a, tf) => a + (tf.total || 0), 0);
  const tfTxt = !tfAny ? `<span class="muted">${t("popup.noKey")}</span>` : tfAny.error ? `<span class="muted">${esc(tfAny.error)}</span>`
    : tfL.length ? `<span class="high">${t("popup.iocSummary", { count: tfCount, malware: tfMw })}</span>` : `<span class="low">${t("popup.noRecords")}</span>`;
  const rwTxt = !I.ransomware ? '<span class="muted">—</span>' : I.ransomware.error ? `<span class="muted">${esc(I.ransomware.error)}</span>`
    : I.ransomware.found ? `<span class="high">${t("popup.victimGroups", { groups: esc([...new Set(I.ransomware.hits.map(h => h.group).filter(Boolean))].join(", ")) })}</span>` : `<span class="low">${t("popup.noRecords")}</span>`;
  html += `<h2>${t("popup.reputation")}</h2><div class="kv">
    <div>${t("popup.vtDomain")}</div><div>${vtLine(I.vtDomain)}${I.vtDomain?.queried && I.vtDomain.queried !== s.host ? ` <span class="muted">(${esc(I.vtDomain.queried)})</span>` : ""}</div>
    <div>${t("popup.vtIP")}</div><div>${vtLine(I.vtIP)}</div>
    <div>AbuseIPDB</div><div>${!I.abuse ? `<span class="muted">${t("popup.noApiKey")}</span>` : I.abuse.error ? `<span class="muted">${esc(I.abuse.error)}</span>` :
      `<span class="${I.abuse.score >= 50 ? "high" : I.abuse.score >= 10 ? "medium" : "low"}">${I.abuse.score}%</span> · ${I.abuse.reports} ${t("common.reports")}${I.abuse.usage ? ` <span class="muted">· ${esc(I.abuse.usage)}</span>` : ""}`}</div>
    <div>URLhaus</div><div>${!I.urlhaus ? `<span class="muted">${t("popup.noApiKey")}</span>` : I.urlhaus.error ? `<span class="muted">${esc(I.urlhaus.error)}</span>` :
      I.urlhaus.found ? `<span class="high">${t("popup.urlCount", { n: I.urlhaus.total, online: I.urlhaus.online })}</span>` : `<span class="low">${t("popup.noRecords")}</span>`}</div>
    <div>Safe Browsing</div><div>${!I.gsb ? `<span class="muted">${t("popup.disabled")}</span>` : I.gsb.error ? `<span class="muted">${esc(I.gsb.error)}</span>` :
      I.gsb.matches.length ? `<span class="high">${esc(I.gsb.matches.join(", "))}</span>` : `<span class="low">${t("popup.clean")}</span>`}</div>
    <div>${t("popup.urlscan")}</div><div>${!I.urlscan ? "—" : I.urlscan.error ? `<span class="muted">${esc(I.urlscan.error)}</span>` :
      `${t("popup.scanCount", { n: I.urlscan.total })}${I.urlscan.last ? ` · ${t("popup.lastScan", { date: fmtDate(I.urlscan.last.date) })} <a href="${esc(I.urlscan.last.result)}" target="_blank">${t("common.view")}</a>` : ""}`}</div>
    <div>${t("popup.shodan")}</div><div>${!I.shodan ? '<span class="muted">—</span>' : I.shodan.error ? `<span class="muted">${esc(I.shodan.error)}</span>` : I.shodan.notFound ? `<span class="low">${t("popup.noRecords")}</span>` :
      `${(I.shodan.ports || []).length ? t("popup.ports", { list: esc((I.shodan.ports || []).join(", ")) }) : t("popup.noPorts")}${I.shodan.vulns?.length ? ` · <span class="high">${t("popup.cveCount", { n: I.shodan.vulns.length })}</span>` : ""} <span class="muted">(${esc(I.shodan.source || "")})</span>`}</div>
    <div>${t("popup.fofa")}</div><div>${!I.fofa ? `<span class="muted">${t("popup.noKey")}</span>` : I.fofa.error ? `<span class="muted">${esc(I.fofa.error)}</span>` :
      `${t("popup.hostCount", { n: I.fofa.total })}${I.fofa.ports?.length ? " · " + t("popup.ports", { list: esc(I.fofa.ports.join(", ")) }) : ""}`}</div>
    <div>${t("popup.ransomware")}</div><div>${rwTxt}</div>
    <div>${t("popup.threatfox")}</div><div>${tfTxt}</div>
  </div>`;

  // Detected technologies (Wappalyzer style) + CVEs
  const allTech = [...(s.signals?.tech || []), ...(s.headerTech || [])];
  if (allTech.length || s.server) {
    html += `<h2>${t("popup.technologies")}</h2>`;
    if (s.server) html += `<div class="muted" style="font-size:11px;margin-bottom:4px">${t("popup.server")}: ${esc(s.server)}${s.poweredBy ? " · " + esc(s.poweredBy) : ""}</div>`;
    html += `<div class="btns" style="margin-bottom:6px">${allTech.map(tc => `<span class="pill">${esc(tc.name)}${tc.version ? " " + esc(tc.version) : ""}</span>`).join(" ")}</div>
      <button id="bCves">${t("popup.searchCves")}</button>`;
    if (I.cve?.length) {
      html += I.cve.map(c => `<div class="card" style="margin-top:6px">
        <div style="font-weight:600;font-size:12px">${esc(c.name)}${c.version ? " " + esc(c.version) : ""} <span class="muted">· ${t("popup.cveTechCount", { n: c.total })}</span></div>
        ${(c.cves || []).slice(0, 8).map(x => `<div style="font-size:11px"><a href="https://nvd.nist.gov/vuln/detail/${esc(x.id)}" target="_blank">${esc(x.id)}</a> ${x.score != null ? `<span class="${x.score >= 7 ? "high" : x.score >= 4 ? "medium" : "low"}">${x.score}</span>` : ""} <span class="muted">${esc((x.desc || "").slice(0, 70))}</span></div>`).join("")}
      </div>`).join("");
    }
  }

  // Suspicious page patterns (Telegram, C2, exfil…)
  const pat = s.signals?.patterns;
  if (pat && Object.keys(pat).length) {
    html += `<h2>${t("popup.patterns")}</h2><div class="kv">` +
      Object.entries(pat).map(([k, v]) => `<div>${esc(patternLabel(k))}</div><div class="mono" style="font-size:11px">${v.slice(0, 6).map(esc).join("<br>")}</div>`).join("") + `</div>`;
  }

  const cf = s.cookieFlags;
  const reads = Object.entries(s.cookieReads || {}).sort((a, b) => b[1] - a[1]);
  html += `<h2>${t("popup.cookiesThird")}</h2><div class="kv">
    <div>${t("popup.cookies")}</div><div>${cf ? t("popup.cookiesSummary", { total: cf.total, noHttpOnly: cf.noHttpOnly, noSecure: cf.noSecure != null ? cf.noSecure : "—", sameSiteNone: cf.sameSiteNone }) : "—"}</div>
    <div>${t("popup.thirdParties")}</div><div>${t("popup.domainCount", { n: s.third.length })}</div>
    <div>${t("popup.exfiltration")}</div><div>${s.exfil.length ? `<span class="high">${t("popup.eventCount", { n: s.exfil.length })}</span>` : `<span class="low">${t("popup.noneDetected")}</span>`}</div>
  </div>
  ${reads.length ? `<details><summary>${t("popup.scriptsTouchCookie", { n: reads.length })}</summary><div class="mono" style="font-size:11px">${reads.map(([k, n]) => `${esc(k)} ×${n}`).join("<br>")}</div></details>` : ""}
  ${s.third.length ? `<details><summary>${t("popup.thirdPartyDomains")}</summary><div class="mono" style="font-size:11px">${s.third.map(esc).join(", ")}</div></details>` : ""}`;

  if (I.crt || crtOpen) {
    const c = I.crt;
    const srcLine = c?.sources ? `<div class="muted" style="font-size:11px;margin-bottom:4px">${t("popup.sourcesLine", { cs: esc(c.sources.certspotter), crt: esc(c.sources.crtsh), rd: esc(c.sources.rapiddns) })}</div>` : "";
    html += `<h2>${t("popup.subdomainsCT")}</h2>${!c ? `<p class="muted">${t("popup.queryingSubs")}</p>` : c.error ? `<p class="muted">${esc(c.error)}</p>${srcLine}` : `${srcLine}<div class="kv">
      <div>${t("popup.subdomains")}</div><div><b>${c.subdomains.length}</b></div>
      <div>${t("popup.certIssuer")}</div><div>${esc(c.current?.issuer?.replace(/^.*?O=([^,]+).*$/, "$1") || "—")}</div>
      <div>${t("popup.validity")}</div><div>${c.current ? `${fmtDate(c.current.from)} → ${fmtDate(c.current.to)}` : "—"}</div>
    </div><details><summary>${t("popup.viewSubdomains")}</summary><div class="mono" style="font-size:11px">${c.subdomains.map(esc).join("<br>")}</div></details>`}`;
  }

  html += `<h2>${t("popup.actions")}</h2><div class="btns">
    <button id="bAnalyze" class="primary">${s.analyzing ? t("popup.analyzing") : t("popup.analyze")}</button>
    <button id="bCrt">${t("popup.subdomains")}</button>
    <button id="bScan" title="${t("popup.scanTitle")}">${t("popup.scanUrlscan")}</button>
    <button id="bSave">${t("popup.savePage")}</button>
    <button id="bIntel">${t("popup.saveAnalysis")}</button>
    <button id="bExpHtml" class="primary">${t("popup.htmlReport")}</button>
    <button id="bExpMd">.md</button>
    <button id="bExpJson">.json</button>
    ${I.crt?.subdomains?.length ? `<button id="bSubs">${t("popup.saveSubs")}</button>` : ""}
  </div>
  <h2>${t("popup.pivot")}</h2><div class="btns">
    <a href="https://www.virustotal.com/gui/domain/${enc(s.host)}" target="_blank"><button>VT</button></a>
    ${s.ip ? `<a href="https://ipinfo.io/${enc(s.ip)}" target="_blank"><button>ipinfo</button></a>
    <a href="https://www.abuseipdb.com/check/${enc(s.ip)}" target="_blank"><button>AbuseIPDB</button></a>
    <a href="https://www.shodan.io/host/${enc(s.ip)}" target="_blank"><button>Shodan</button></a>` : ""}
    <a href="https://urlscan.io/search/#page.domain:${enc(s.host)}" target="_blank"><button>urlscan</button></a>
    <a href="https://crt.sh/?q=${enc(s.reg)}" target="_blank"><button>crt.sh</button></a>
    <a href="https://web.archive.org/web/*/${enc(s.host)}" target="_blank"><button>Wayback</button></a>
    <a href="https://zone-h.org/archive/domain=${enc(s.reg)}" target="_blank" title="${t("popup.zoneHTitle")}"><button>Zone-H</button></a>
    <a href="https://www.ransomware.live/search?q=${enc(s.reg)}" target="_blank" title="${t("popup.ransomwareTitle")}"><button>ransomware.live</button></a>
  </div>
  <h2>${t("popup.googleDorks", { reg: esc(s.reg) })}</h2><div class="btns">${dorkButtons(s.reg)}
    <button id="bAllDorks" title="${t("popup.openAllTitle")}">${t("popup.openAll")}</button>
    <button id="bCopyDorks">${t("popup.copyQueries")}</button>
  </div>
  <p class="muted" style="font-size:11px">${s.analyzedAt ? t("popup.analyzedAt", { time: new Date(s.analyzedAt).toLocaleTimeString(locale()) }) : ""}</p>
  <div id="msg" class="muted"></div>`;

  $("main").innerHTML = html;
  $("bAllDorks").onclick = () => { for (const [, q] of dorkList(s.reg)) chrome.tabs.create({ url: dorkUrl(q), active: false }); };
  $("bCopyDorks").onclick = async () => { await navigator.clipboard.writeText(dorkList(s.reg).map(([n, q]) => `# ${n}\n${q}`).join("\n\n")); $("msg").textContent = t("popup.dorksCopied"); };
  if ($("bCves")) $("bCves").onclick = async () => {
    $("bCves").disabled = true; $("bCves").textContent = t("popup.searchingCves");
    const r = await send({ type: "getCves" });
    if (r.error) { $("msg").textContent = r.error; $("bCves").disabled = false; $("bCves").textContent = t("popup.searchCves"); return; }
    s.intel.cve = r.results; render(s, st);
  };
  $("bAnalyze").onclick = async () => { $("bAnalyze").disabled = true; send({ type: "analyze" }); setTimeout(load, 400); };
  $("bCrt").onclick = async () => { crtOpen = true; render({ ...s, intel: { ...I, crt: null } }, st); const r = await send({ type: "crtsh" }); s.intel.crt = r.crt || r; render(s, st); };
  $("bScan").onclick = async () => {
    const r = await send({ type: "urlscanSubmit", url: s.url });
    $("msg").innerHTML = r.error ? esc(r.error) : t("popup.urlscanSentOpen", { link: `<a href="${esc(r.result)}" target="_blank">${t("common.view")}</a>` });
  };
  const exp = async (format) => { const r = await send({ type: "exportSite", format }); $("msg").textContent = r.error || t("popup.downloaded", { name: r.name }); };
  $("bExpHtml").onclick = () => exp("html");
  $("bExpMd").onclick = () => exp("md");
  $("bExpJson").onclick = () => exp("json");
  $("bIntel").onclick = async () => { const r = await send({ type: "vaultIntel" }); $("msg").textContent = r.error || t("popup.analysisSaved", { count: r.count }); };
  if ($("bSubs")) $("bSubs").onclick = async () => { const r = await send({ type: "vaultSubs" }); $("msg").textContent = r.error || t("popup.subsSaved", { count: r.count }); };
  $("bSave").onclick = async () => { const r = await send({ type: "vaultSavePage" }); $("msg").textContent = r.error || t("popup.savedCount", { count: r.count }); };
}

load();
