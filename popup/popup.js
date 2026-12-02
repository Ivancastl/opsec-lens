import { esc, fmtDate } from "../lib/util.js";

const $ = (id) => document.getElementById(id);
const qTab = new URLSearchParams(location.search).get("tab");
const tab = qTab ? await chrome.tabs.get(+qTab) : (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
const send = (m) => chrome.runtime.sendMessage({ tabId: tab.id, ...m });

let presetsLoaded = false;
let crtOpen = false;

async function load() {
  const { state: s, settings, presets, activePreset } = await send({ type: "getState" });
  if (!presetsLoaded) {
    $("preset").innerHTML = Object.entries(presets).map(([k, p]) => `<option value="${k}">${esc(p.label)}</option>`).join("");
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
  if (p === "random") n.push(`🎲 Aleatorio: ahora «${esc((presets && presets[activePreset]?.label) || activePreset)}».`);
  if (st.rotate) n.push(`Rotando sola cada ${st.rotateMinutes||10} min.`);
  if (p === "off") n.push("Sin cambios de huella.");
  else if (p === "googlebot" || p === "bingbot") n.push("Solo cambia el header; JS ve tu navegador real.");
  else n.push("UA, Client Hints, pantalla, GPU, núcleos, canvas y audio coherentes. Recarga la pestaña para aplicar.");
  n.push(st.webrtc ? "WebRTC protegido." : "WebRTC SIN protección.");
  n.push("No cubre: TLS/JA4, TCP/IP, workers.");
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

const LV = { high: ["ALTO", "high"], medium: ["MEDIO", "medium"], low: ["BAJO", "low"], pending: ["ANALIZANDO…", "muted"], skipped: ["SIN CONSULTA", "muted"], idle: ["SIN ANALIZAR", "muted"] };

// ---------- Google Dorks para el dominio actual ----------
function dorkList(d) {
  return [
    ["PHP + parámetros", `site:${d} ext:php inurl:?`],
    ["API endpoints", `site:${d} inurl:api | inurl:rest | inurl:v1 | inurl:v2 | inurl:v3`],
    ["Extensiones jugosas", `site:${d} ext:log | ext:txt | ext:conf | ext:cnf | ext:ini | ext:env | ext:sh | ext:bak | ext:backup | ext:swp | ext:old | ext:git | ext:svn | ext:htpasswd | ext:htaccess | ext:json`],
    ["Palabras en inurl", `inurl:conf | inurl:env | inurl:cgi | inurl:bin | inurl:etc | inurl:root | inurl:sql | inurl:backup | inurl:admin | inurl:php site:${d}`],
    ["Errores de servidor", `inurl:error | intitle:exception | intitle:failure | intitle:"server at" | inurl:exception | "database error" | "SQL syntax" | "undefined index" | "unhandled exception" | "stack trace" site:${d}`],
    ["Logins / paneles", `site:${d} inurl:login | inurl:signin | inurl:admin | intitle:login | inurl:portal | inurl:dashboard`],
    ["Documentos", `site:${d} ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx | ext:csv | ext:ppt`],
    ["Directorios abiertos", `site:${d} intitle:"index of" | inurl:"/uploads/" | inurl:"/files/" | inurl:"/backup/"`],
    ["Subdominios (dork)", `site:*.${d} -www`],
    ["Credenciales/secretos", `site:${d} "api_key" | "apikey" | "client_secret" | "password" | "BEGIN RSA PRIVATE KEY" | "aws_access_key_id"`],
    ["Pegados/leaks", `site:pastebin.com | site:gist.github.com | site:trello.com | site:jsfiddle.net "${d}"`]
  ];
}
const dorkUrl = (q) => "https://www.google.com/search?q=" + encodeURIComponent(q);
function dorkButtons(d) {
  return dorkList(d).map(([name, q], i) => `<a href="${dorkUrl(q)}" target="_blank" title="${esc(q)}"><button data-dork="${i}">${esc(name)}</button></a>`).join("");
}

function vtLine(v) {
  if (!v) return '<span class="muted">sin API key</span>';
  if (v.error) return `<span class="muted">${esc(v.error)}</span>`;
  if (v.notFound) return '<span class="muted">sin reporte</span>';
  const cls = v.malicious >= 3 ? "high" : v.malicious ? "medium" : "low";
  return `<span class="${cls}">${v.malicious} malicioso · ${v.suspicious} sospechoso</span> <span class="muted">/ ${v.malicious + v.suspicious + v.harmless + v.undetected}</span>`
    + (v.engines?.length ? `<div class="muted" style="font-size:11px">${esc(v.engines.join(" · "))}</div>` : "");
}

function render(s, st) {
  if (!s) {
    $("main").innerHTML = `<p class="muted" style="margin-top:12px">Sin datos para esta pestaña. Recarga la página (la extensión necesita ver la navegación).</p>`;
    return;
  }
  const I = s.intel || {};
  const [lvTxt, lvCls] = LV[s.level] || ["—", "muted"];
  const ip = I.ipinfo;
  const enc = encodeURIComponent;
  let html = `
  <div class="card" style="margin-top:8px">
    <div class="row">
      <div class="grow">
        <div class="mono" style="font-size:13px;font-weight:600">${esc(s.host)}</div>
        <div class="muted" style="font-size:11px">Dominio raíz: ${esc(s.reg)} · ${s.proto === "https:" ? "HTTPS" : '<span class="high">HTTP</span>'}</div>
      </div>
      <div style="text-align:right">
        <div class="score ${lvCls}">${["skipped","pending","idle"].includes(s.level) ? "–" : s.score}</div>
        <div class="${lvCls}" style="font-size:11px;font-weight:600">${lvTxt}</div>
      </div>
    </div>
    ${s.skipped ? `<div class="muted" style="font-size:11px;margin-top:4px">${esc(s.skipped)}</div>` : ""}
  </div>`;

  if (s.findings?.length) {
    html += `<h2>Alertas</h2><ul class="findings">${s.findings.map(f => `<li class="${f.sev}">${esc(f.msg)}</li>`).join("")}</ul>`;
  }

  html += `<h2>Infraestructura</h2><div class="kv">
    <div>IP</div><div class="mono">${esc(s.ip || "—")} ${s.ipSource && s.ipSource !== "chrome" ? `<span class="muted">(${esc(s.ipSource)})</span>` : ""}</div>
    <div>Proveedor</div><div>${ip?.error ? `<span class="muted">${esc(ip.error)}</span>` : esc(ip?.org || "—")}</div>
    <div>Ubicación</div><div>${esc([ip?.city, ip?.region, ip?.country].filter(Boolean).join(", ") || "—")}${ip?.anycast ? ' <span class="muted">(anycast)</span>' : ""}</div>
    <div>rDNS</div><div class="mono">${esc(ip?.hostname || "—")}</div>
    <div>Registro</div><div>${I.rdap?.created ? `${fmtDate(I.rdap.created)} <span class="muted">(${I.rdap.ageDays} días)</span>` : `<span class="muted">${esc(I.rdap?.error || (I.rdap?.notFound ? "RDAP sin datos" : "—"))}</span>`}</div>
    <div>Registrar</div><div>${esc(I.rdap?.registrar || "—")}</div>
  </div>`;

  const tfL = [I.threatfox, I.threatfoxIp].filter(x => x && x.found);
  const tfAny = I.threatfox || I.threatfoxIp;
  const tfMw = esc([...new Set(tfL.flatMap(t => t.malwares || []))].join(", "));
  const tfCount = tfL.reduce((a, t) => a + (t.total || 0), 0);
  const tfTxt = !tfAny ? '<span class="muted">sin key</span>' : tfAny.error ? `<span class="muted">${esc(tfAny.error)}</span>`
    : tfL.length ? `<span class="high">${tfCount} IOC · ${tfMw}</span>` : '<span class="low">sin registros</span>';
  const rwTxt = !I.ransomware ? '<span class="muted">—</span>' : I.ransomware.error ? `<span class="muted">${esc(I.ransomware.error)}</span>`
    : I.ransomware.found ? `<span class="high">VÍCTIMA · ${esc([...new Set(I.ransomware.hits.map(h => h.group).filter(Boolean))].join(", "))}</span>` : '<span class="low">sin registros</span>';
  html += `<h2>Reputación</h2><div class="kv">
    <div>VT dominio</div><div>${vtLine(I.vtDomain)}${I.vtDomain?.queried && I.vtDomain.queried !== s.host ? ` <span class="muted">(${esc(I.vtDomain.queried)})</span>` : ""}</div>
    <div>VT IP</div><div>${vtLine(I.vtIP)}</div>
    <div>AbuseIPDB</div><div>${!I.abuse ? '<span class="muted">sin API key</span>' : I.abuse.error ? `<span class="muted">${esc(I.abuse.error)}</span>` :
      `<span class="${I.abuse.score >= 50 ? "high" : I.abuse.score >= 10 ? "medium" : "low"}">${I.abuse.score}%</span> · ${I.abuse.reports} reportes${I.abuse.usage ? ` <span class="muted">· ${esc(I.abuse.usage)}</span>` : ""}`}</div>
    <div>URLhaus</div><div>${!I.urlhaus ? '<span class="muted">sin API key</span>' : I.urlhaus.error ? `<span class="muted">${esc(I.urlhaus.error)}</span>` :
      I.urlhaus.found ? `<span class="high">${I.urlhaus.total} URL(s), ${I.urlhaus.online} en línea</span>` : '<span class="low">sin registros</span>'}</div>
    <div>Safe Browsing</div><div>${!I.gsb ? '<span class="muted">desactivado</span>' : I.gsb.error ? `<span class="muted">${esc(I.gsb.error)}</span>` :
      I.gsb.matches.length ? `<span class="high">${esc(I.gsb.matches.join(", "))}</span>` : '<span class="low">limpio</span>'}</div>
    <div>urlscan</div><div>${!I.urlscan ? "—" : I.urlscan.error ? `<span class="muted">${esc(I.urlscan.error)}</span>` :
      `${I.urlscan.total} escaneo(s)${I.urlscan.last ? ` · último ${fmtDate(I.urlscan.last.date)} <a href="${esc(I.urlscan.last.result)}" target="_blank">ver</a>` : ""}`}</div>
    <div>Shodan</div><div>${!I.shodan ? '<span class="muted">—</span>' : I.shodan.error ? `<span class="muted">${esc(I.shodan.error)}</span>` : I.shodan.notFound ? '<span class="low">sin registros</span>' :
      `${(I.shodan.ports || []).length ? "puertos " + esc((I.shodan.ports || []).join(", ")) : "sin puertos"}${I.shodan.vulns?.length ? ` · <span class="high">${I.shodan.vulns.length} CVE</span>` : ""} <span class="muted">(${esc(I.shodan.source || "")})</span>`}</div>
    <div>FOFA</div><div>${!I.fofa ? '<span class="muted">sin key</span>' : I.fofa.error ? `<span class="muted">${esc(I.fofa.error)}</span>` :
      `${I.fofa.total} host(s)${I.fofa.ports?.length ? " · puertos " + esc(I.fofa.ports.join(", ")) : ""}`}</div>
    <div>ransomware.live</div><div>${rwTxt}</div>
    <div>ThreatFox</div><div>${tfTxt}</div>
  </div>`;

  // Tecnologías detectadas (estilo Wappalyzer) + CVEs
  const allTech = [...(s.signals?.tech || []), ...(s.headerTech || [])];
  if (allTech.length || s.server) {
    html += `<h2>Tecnologías</h2>`;
    if (s.server) html += `<div class="muted" style="font-size:11px;margin-bottom:4px">Server: ${esc(s.server)}${s.poweredBy ? " · " + esc(s.poweredBy) : ""}</div>`;
    html += `<div class="btns" style="margin-bottom:6px">${allTech.map(t => `<span class="pill">${esc(t.name)}${t.version ? " " + esc(t.version) : ""}</span>`).join(" ")}</div>
      <button id="bCves">Buscar CVEs de estas tecnologías</button>`;
    if (I.cve?.length) {
      html += I.cve.map(c => `<div class="card" style="margin-top:6px">
        <div style="font-weight:600;font-size:12px">${esc(c.name)}${c.version ? " " + esc(c.version) : ""} <span class="muted">· ${c.total} CVE(s)</span></div>
        ${(c.cves || []).slice(0, 8).map(x => `<div style="font-size:11px"><a href="https://nvd.nist.gov/vuln/detail/${esc(x.id)}" target="_blank">${esc(x.id)}</a> ${x.score != null ? `<span class="${x.score >= 7 ? "high" : x.score >= 4 ? "medium" : "low"}">${x.score}</span>` : ""} <span class="muted">${esc((x.desc || "").slice(0, 70))}</span></div>`).join("")}
      </div>`).join("");
    }
  }

  // Patrones sospechosos de la página (Telegram, C2, exfil…)
  const pat = s.signals?.patterns;
  if (pat && Object.keys(pat).length) {
    const labels = { telegram: "Telegram", telegramBot: "Bot Telegram", discordWebhook: "Webhook Discord", discordInvite: "Discord", discordCdn: "CDN Discord", tunnel: "Túnel", pastebin: "Pastebin", anonFiles: "Hosting anónimo", onion: "Tor .onion", ipPort: "IP:puerto", base64Blob: "Base64", powershell: "PowerShell/LOLbin", webshell: "Webshell", cookieTheft: "Robo de cookies", jsObfuscation: "JS ofuscado", xssReflect: "XSS reflejado", walletDrainer: "Wallet drainer", crypto: "Cripto" };
    html += `<h2>Patrones en la página</h2><div class="kv">` +
      Object.entries(pat).map(([k, v]) => `<div>${esc(labels[k] || k)}</div><div class="mono" style="font-size:11px">${v.slice(0, 6).map(esc).join("<br>")}</div>`).join("") + `</div>`;
  }

  const cf = s.cookieFlags;
  const reads = Object.entries(s.cookieReads || {}).sort((a, b) => b[1] - a[1]);
  html += `<h2>Cookies y terceros</h2><div class="kv">
    <div>Cookies</div><div>${cf ? `${cf.total} total · ${cf.noHttpOnly} sin HttpOnly${cf.noSecure != null ? ` · ${cf.noSecure} sin Secure` : ""} · ${cf.sameSiteNone} SameSite=None` : "—"}</div>
    <div>Terceros</div><div>${s.third.length} dominio(s)</div>
    <div>Exfiltración</div><div>${s.exfil.length ? `<span class="high">${s.exfil.length} evento(s)</span>` : '<span class="low">ninguna detectada</span>'}</div>
  </div>
  ${reads.length ? `<details><summary>Scripts que tocan document.cookie (${reads.length})</summary><div class="mono" style="font-size:11px">${reads.map(([k, n]) => `${esc(k)} ×${n}`).join("<br>")}</div></details>` : ""}
  ${s.third.length ? `<details><summary>Dominios de terceros</summary><div class="mono" style="font-size:11px">${s.third.map(esc).join(", ")}</div></details>` : ""}`;

  if (I.crt || crtOpen) {
    const c = I.crt;
    const srcLine = c?.sources ? `<div class="muted" style="font-size:11px;margin-bottom:4px">Fuentes — certspotter: ${esc(c.sources.certspotter)} · crt.sh: ${esc(c.sources.crtsh)} · rapiddns: ${esc(c.sources.rapiddns)}</div>` : "";
    html += `<h2>Subdominios (CT)</h2>${!c ? '<p class="muted">Consultando certspotter + crt.sh + rapiddns…</p>' : c.error ? `<p class="muted">${esc(c.error)}</p>${srcLine}` : `${srcLine}<div class="kv">
      <div>Subdominios</div><div><b>${c.subdomains.length}</b></div>
      <div>Emisor cert</div><div>${esc(c.current?.issuer?.replace(/^.*?O=([^,]+).*$/, "$1") || "—")}</div>
      <div>Vigencia</div><div>${c.current ? `${fmtDate(c.current.from)} → ${fmtDate(c.current.to)}` : "—"}</div>
    </div><details><summary>Ver subdominios</summary><div class="mono" style="font-size:11px">${c.subdomains.map(esc).join("<br>")}</div></details>`}`;
  }

  html += `<h2>Acciones</h2><div class="btns">
    <button id="bAnalyze" class="primary">${s.analyzing ? "Analizando…" : "Analizar"}</button>
    <button id="bCrt">Subdominios</button>
    <button id="bScan" title="urlscan visita el sitio por ti (visibilidad unlisted)">Escanear en urlscan</button>
    <button id="bSave">Guardar página</button>
    <button id="bIntel">Guardar análisis</button>
    <button id="bExpHtml" class="primary">Informe HTML</button>
    <button id="bExpMd">.md</button>
    <button id="bExpJson">.json</button>
    ${I.crt?.subdomains?.length ? `<button id="bSubs">Guardar subdominios</button>` : ""}
  </div>
  <h2>Pivotar</h2><div class="btns">
    <a href="https://www.virustotal.com/gui/domain/${enc(s.host)}" target="_blank"><button>VT</button></a>
    ${s.ip ? `<a href="https://ipinfo.io/${enc(s.ip)}" target="_blank"><button>ipinfo</button></a>
    <a href="https://www.abuseipdb.com/check/${enc(s.ip)}" target="_blank"><button>AbuseIPDB</button></a>
    <a href="https://www.shodan.io/host/${enc(s.ip)}" target="_blank"><button>Shodan</button></a>` : ""}
    <a href="https://urlscan.io/search/#page.domain:${enc(s.host)}" target="_blank"><button>urlscan</button></a>
    <a href="https://crt.sh/?q=${enc(s.reg)}" target="_blank"><button>crt.sh</button></a>
    <a href="https://web.archive.org/web/*/${enc(s.host)}" target="_blank"><button>Wayback</button></a>
    <a href="https://zone-h.org/archive/domain=${enc(s.reg)}" target="_blank" title="Archivo de defacements (Zone-H)"><button>Zone-H</button></a>
    <a href="https://www.ransomware.live/search?q=${enc(s.reg)}" target="_blank" title="Víctimas de ransomware"><button>ransomware.live</button></a>
  </div>
  <h2>Google Dorks · ${esc(s.reg)}</h2><div class="btns">${dorkButtons(s.reg)}
    <button id="bAllDorks" title="Abrir todos en pestañas">Abrir todos</button>
    <button id="bCopyDorks">Copiar queries</button>
  </div>
  <p class="muted" style="font-size:11px">${s.analyzedAt ? "Analizado " + new Date(s.analyzedAt).toLocaleTimeString() : ""}</p>
  <div id="msg" class="muted"></div>`;

  $("main").innerHTML = html;
  $("bAllDorks").onclick = () => { for (const [, q] of dorkList(s.reg)) chrome.tabs.create({ url: dorkUrl(q), active: false }); };
  $("bCopyDorks").onclick = async () => { await navigator.clipboard.writeText(dorkList(s.reg).map(([n, q]) => `# ${n}\n${q}`).join("\n\n")); $("msg").textContent = "Dorks copiados."; };
  if ($("bCves")) $("bCves").onclick = async () => {
    $("bCves").disabled = true; $("bCves").textContent = "Buscando CVEs…";
    const r = await send({ type: "getCves" });
    if (r.error) { $("msg").textContent = r.error; $("bCves").disabled = false; $("bCves").textContent = "Buscar CVEs de estas tecnologías"; return; }
    s.intel.cve = r.results; render(s, st);
  };
  $("bAnalyze").onclick = async () => { $("bAnalyze").disabled = true; send({ type: "analyze" }); setTimeout(load, 400); };
  $("bCrt").onclick = async () => { crtOpen = true; render({ ...s, intel: { ...I, crt: null } }, st); const r = await send({ type: "crtsh" }); s.intel.crt = r.crt || r; render(s, st); };
  $("bScan").onclick = async () => {
    const r = await send({ type: "urlscanSubmit", url: s.url });
    $("msg").innerHTML = r.error ? esc(r.error) : `Enviado. Resultado en ~30 s: <a href="${esc(r.result)}" target="_blank">abrir</a>`;
  };
  const exp = async (format) => { const r = await send({ type: "exportSite", format }); $("msg").textContent = r.error || `Descargado: ${r.name}`; };
  $("bExpHtml").onclick = () => exp("html");
  $("bExpMd").onclick = () => exp("md");
  $("bExpJson").onclick = () => exp("json");
  $("bIntel").onclick = async () => { const r = await send({ type: "vaultIntel" }); $("msg").textContent = r.error || `Análisis guardado (${r.count} en bóveda).`; };
  if ($("bSubs")) $("bSubs").onclick = async () => { const r = await send({ type: "vaultSubs" }); $("msg").textContent = r.error || `Subdominios guardados (${r.count} en bóveda).`; };
  $("bSave").onclick = async () => { const r = await send({ type: "vaultSavePage" }); $("msg").textContent = r.error || `Guardado (${r.count} en bóveda).`; };
}

load();
