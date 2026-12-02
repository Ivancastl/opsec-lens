// Consultas de inteligencia. Solo LECTURA de reportes existentes (no se envía nada a escanear
// salvo urlscanSubmit, que el usuario dispara a mano).
import { regDomain } from "./util.js";

const TTL = 6 * 3600 * 1000;

async function cached(key, fn) {
  const k = "cache:" + key;
  const hit = (await chrome.storage.session.get(k))[k];
  if (hit && Date.now() - hit.t < TTL) return { ...hit.v, _cache: true };
  const v = await fn();
  if (v && !v.error) {
    try { await chrome.storage.session.set({ [k]: { t: Date.now(), v } }); } catch (_) { /* cuota RAM llena */ }
  }
  return v;
}

async function getJSON(url, opts = {}, timeout = 15000) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeout);
  try {
    const r = await fetch(url, { ...opts, signal: ctl.signal, credentials: "omit", referrerPolicy: "no-referrer" });
    if (r.status === 404) return { notFound: true };
    if (r.status === 429) return { error: "Límite de la API (429)" };
    if (r.status === 401 || r.status === 403) return { error: "API key inválida o sin permiso (" + r.status + ")" };
    if (!r.ok) return { error: "HTTP " + r.status };
    return await r.json();
  } catch (e) {
    return { error: e.name === "AbortError" ? "Timeout" : e.message };
  } finally { clearTimeout(timer); }
}

// ---- VirusTotal: 4 req/min en la API gratuita ----
const vtCalls = [];
async function vtThrottle() {
  for (;;) {
    const now = Date.now();
    while (vtCalls.length && now - vtCalls[0] > 60000) vtCalls.shift();
    if (vtCalls.length < 4) { vtCalls.push(now); return; }
    await new Promise(r => setTimeout(r, 60000 - (now - vtCalls[0]) + 250));
  }
}

function vtSummary(d) {
  if (d.error || d.notFound) return d;
  const a = d.data?.attributes || {};
  const s = a.last_analysis_stats || {};
  const engines = Object.entries(a.last_analysis_results || {})
    .filter(([, r]) => r.category === "malicious" || r.category === "suspicious")
    .map(([n, r]) => `${n}: ${r.result}`).slice(0, 8);
  return {
    malicious: s.malicious || 0, suspicious: s.suspicious || 0, harmless: s.harmless || 0,
    undetected: s.undetected || 0, reputation: a.reputation ?? null,
    categories: [...new Set(Object.values(a.categories || {}))].slice(0, 4),
    engines, asOwner: a.as_owner || null, created: a.creation_date || null,
    lastAnalysis: a.last_analysis_date || null
  };
}

export async function vtDomain(host, key) {
  return cached("vtd:" + host, async () => {
    await vtThrottle();
    let r = await getJSON(`https://www.virustotal.com/api/v3/domains/${host}`, { headers: { "x-apikey": key } });
    const reg = regDomain(host);
    if (r.notFound && reg !== host) {
      await vtThrottle();
      r = await getJSON(`https://www.virustotal.com/api/v3/domains/${reg}`, { headers: { "x-apikey": key } });
      if (!r.error && !r.notFound) { const s = vtSummary(r); s.queried = reg; return s; }
    }
    const s = vtSummary(r); s.queried = host; return s;
  });
}

export async function vtIP(ip, key) {
  return cached("vti:" + ip, async () => {
    await vtThrottle();
    return vtSummary(await getJSON(`https://www.virustotal.com/api/v3/ip_addresses/${ip}`, { headers: { "x-apikey": key } }));
  });
}

// ---- ipinfo ----
export async function ipinfo(ip, token) {
  return cached("ipinfo:" + ip, async () => {
    const d = await getJSON(`https://ipinfo.io/${ip}/json${token ? "?token=" + encodeURIComponent(token) : ""}`);
    if (d.error) return d;
    return { ip: d.ip, hostname: d.hostname || null, org: d.org || null, city: d.city, region: d.region,
      country: d.country, privacy: d.privacy || null, anycast: !!d.anycast };
  });
}

// ---- AbuseIPDB ----
export async function abuseipdb(ip, key) {
  return cached("abuse:" + ip, async () => {
    const d = await getJSON(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
      { headers: { Key: key, Accept: "application/json" } });
    if (d.error) return d;
    const a = d.data || {};
    return { score: a.abuseConfidenceScore ?? 0, reports: a.totalReports ?? 0, usage: a.usageType || null,
      isp: a.isp || null, tor: !!a.isTor, lastReported: a.lastReportedAt || null, whitelisted: !!a.isWhitelisted };
  });
}

// ---- urlscan: búsqueda de escaneos existentes (pasiva) ----
export async function urlscanSearch(host, key) {
  return cached("us:" + host, async () => {
    const q = encodeURIComponent(`page.domain:${host}`);
    const d = await getJSON(`https://urlscan.io/api/v1/search/?q=${q}&size=20`, key ? { headers: { "API-Key": key } } : {});
    if (d.error) return d;
    const res = d.results || [];
    const last = res[0];
    return {
      total: d.total ?? res.length,
      last: last ? { date: last.task?.time, url: last.page?.url, result: last.result?.replace("/api/v1/result/", "/result/"),
        screenshot: last.screenshot, ip: last.page?.ip, server: last.page?.server, tags: last.task?.tags || [] } : null,
      tags: [...new Set(res.flatMap(r => r.task?.tags || []))].slice(0, 10)
    };
  });
}

export async function urlscanSubmit(url, key) {
  const r = await fetch("https://urlscan.io/api/v1/scan/", {
    method: "POST", credentials: "omit",
    headers: { "API-Key": key, "Content-Type": "application/json" },
    body: JSON.stringify({ url, visibility: "unlisted" })
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) return { error: d.message || "HTTP " + r.status };
  return { result: d.result, uuid: d.uuid };
}

// ---- URLhaus (abuse.ch) ----
export async function urlhaus(host, key) {
  return cached("uh:" + host, async () => {
    const d = await getJSON("https://urlhaus-api.abuse.ch/v1/host/", {
      method: "POST", headers: { "Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded" },
      body: "host=" + encodeURIComponent(host)
    });
    if (d.error) return d;
    if (d.query_status !== "ok") return { found: false };
    const urls = d.urls || [];
    return { found: true, total: urls.length, online: urls.filter(u => u.url_status === "online").length,
      threats: [...new Set(urls.map(u => u.threat).filter(Boolean))], ref: d.urlhaus_reference };
  });
}

// ---- Google Safe Browsing v4 (envía la URL completa a Google: desactivado por defecto) ----
export async function safeBrowsing(url, key) {
  return cached("gsb:" + url, async () => {
    const d = await getJSON(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client: { clientId: "opsec-lens", clientVersion: "1.0" },
        threatInfo: { threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
          platformTypes: ["ANY_PLATFORM"], threatEntryTypes: ["URL"], threatEntries: [{ url }] }
      })
    });
    if (d.error) return d;
    return { matches: (d.matches || []).map(m => m.threatType) };
  });
}

// ---- RDAP: fecha de registro del dominio ----
export async function rdap(domain) {
  return cached("rdap:" + domain, async () => {
    const d = await getJSON(`https://rdap.org/domain/${domain}`, { headers: { Accept: "application/rdap+json" } });
    if (d.error || d.notFound) return d;
    const ev = (t) => (d.events || []).find(e => e.eventAction === t)?.eventDate || null;
    const registrar = (d.entities || []).find(e => (e.roles || []).includes("registrar"));
    const rname = registrar?.vcardArray?.[1]?.find(x => x[0] === "fn")?.[3] || null;
    const created = ev("registration");
    return { created, expires: ev("expiration"), updated: ev("last changed"), registrar: rname,
      ageDays: created ? Math.floor((Date.now() - Date.parse(created)) / 86400000) : null,
      status: d.status || [] };
  });
}

// ---- DNS over HTTPS (si Chrome no reportó IP, p. ej. página desde caché) ----
export async function doh(host) {
  const d = await getJSON(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`,
    { headers: { Accept: "application/dns-json" } }, 8000);
  return (d.Answer || []).filter(a => a.type === 1).map(a => a.data);
}

// ---- Subdominios desde VARIAS fuentes gratis (certspotter + crt.sh + rapiddns). ----
// crt.sh se cae seguido (502/timeout), por eso no dependemos de él.

async function srcCertspotter(reg) {
  const d = await getJSON(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(reg)}&include_subdomains=true&expand=dns_names`, {}, 15000);
  if (!Array.isArray(d)) return { names: [], ok: false };
  const names = new Set();
  for (const c of d) for (const n of (c.dns_names || [])) names.add(String(n).toLowerCase());
  return { names: [...names], ok: true };
}

async function srcCrtsh(host, reg) {
  let d = null;
  for (let i = 0; i < 2 && (!d || d.error || d.notFound); i++) {
    d = await getJSON(`https://crt.sh/?q=${encodeURIComponent("%." + reg)}&output=json`, {}, 15000);
  }
  if (!Array.isArray(d)) return { names: [], ok: false };
  const names = new Set();
  const now = Date.now();
  for (const c of d) for (const n of String(c.name_value || "").split("\n")) names.add(n.trim().toLowerCase());
  const matchesHost = (c) => String(c.name_value).split("\n").some(n => {
    n = n.trim().toLowerCase();
    return n === host || (n.startsWith("*.") && host.endsWith(n.slice(1)) && host.split(".").length === n.split(".").length);
  });
  const current = d.filter(c => matchesHost(c) && Date.parse(c.not_after) > now)
    .sort((a, b) => Date.parse(b.not_before) - Date.parse(a.not_before))[0];
  const firstSeen = d.reduce((m, c) => Math.min(m, Date.parse(c.not_before) || m), Infinity);
  return {
    names: [...names], ok: true,
    current: current ? { issuer: current.issuer_name, cn: current.common_name, from: current.not_before,
      to: current.not_after, ageDays: Math.floor((now - Date.parse(current.not_before)) / 86400000) } : null,
    firstSeen: isFinite(firstSeen) ? new Date(firstSeen).toISOString().slice(0, 10) : null
  };
}

async function srcRapiddns(reg) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 15000);
  try {
    const r = await fetch(`https://rapiddns.io/subdomain/${encodeURIComponent(reg)}?full=1`, { signal: ctl.signal, credentials: "omit", referrerPolicy: "no-referrer" });
    if (!r.ok) return { names: [], ok: false };
    const html = await r.text();
    const re = new RegExp("<td>([a-z0-9_.-]+\\." + reg.replace(/[.]/g, "\\.") + ")</td>", "gi");
    const names = new Set(); let m;
    while ((m = re.exec(html))) names.add(m[1].toLowerCase());
    return { names: [...names], ok: true };
  } catch (_) { return { names: [], ok: false }; }
  finally { clearTimeout(t); }
}

export async function crtsh(host) {
  const reg = regDomain(host);
  return cached("subs:" + reg, async () => {
    const [cs, cr, rd] = await Promise.all([
      srcCertspotter(reg).catch(() => ({ names: [], ok: false })),
      srcCrtsh(host, reg).catch(() => ({ names: [], ok: false })),
      srcRapiddns(reg).catch(() => ({ names: [], ok: false }))
    ]);
    const all = new Set();
    for (const src of [cs, cr, rd]) for (const n of src.names) if (n && !n.startsWith("*") && n.endsWith(reg)) all.add(n);
    const subdomains = [...all].sort();
    const sources = { certspotter: cs.ok ? cs.names.length : "falló", crtsh: cr.ok ? cr.names.length : "falló (502/timeout)", rapiddns: rd.ok ? rd.names.length : "falló" };
    if (!subdomains.length && !cs.ok && !cr.ok && !rd.ok) return { error: "Ninguna fuente de subdominios respondió", sources };
    return { total: subdomains.length, subdomains: subdomains.slice(0, 500), current: cr.current || null, firstSeen: cr.firstSeen || null, sources };
  });
}

// ---- Shodan: InternetDB (gratis, sin key) para puertos/CVEs; host API si hay key ----
export async function shodan(ip, key) {
  return cached("shodan:" + ip, async () => {
    if (key) {
      const d = await getJSON(`https://api.shodan.io/shodan/host/${ip}?key=${encodeURIComponent(key)}&minify=true`);
      if (!d.error && !d.notFound) {
        return { source: "shodan", ports: d.ports || [], hostnames: d.hostnames || [], os: d.os || null,
          org: d.org || null, isp: d.isp || null, tags: d.tags || [], vulns: Object.keys(d.vulns || {}),
          country: d.country_name || null };
      }
      if (d.notFound) return { source: "shodan", notFound: true };
      // si la key falla, cae a InternetDB
    }
    const d = await getJSON(`https://internetdb.shodan.io/${ip}`);
    if (d.notFound) return { source: "internetdb", notFound: true };
    if (d.error) return d;
    return { source: "internetdb", ports: d.ports || [], hostnames: d.hostnames || [],
      cpes: d.cpes || [], vulns: d.vulns || [], tags: d.tags || [] };
  });
}

// ---- FOFA: búsqueda por IP o dominio (requiere email + key) ----
export async function fofa(target, cfg) {
  const { email, key } = cfg || {};
  if (!email || !key) return { error: "Faltan email/key de FOFA" };
  const isIP = /^\d{1,3}(\.\d{1,3}){3}$/.test(target);
  const query = isIP ? `ip="${target}"` : `domain="${target}"`;
  const qbase64 = btoa(query);
  return cached("fofa:" + target, async () => {
    const fields = "ip,port,protocol,host,title,server,country_name";
    const d = await getJSON(`https://fofa.info/api/v1/search/all?email=${encodeURIComponent(email)}&key=${encodeURIComponent(key)}&qbase64=${encodeURIComponent(qbase64)}&fields=${fields}&size=20`);
    if (d.error) return { error: typeof d.error === "string" ? d.error : (d.errmsg || "FOFA error") };
    if (d.errmsg) return { error: d.errmsg };
    const rows = (d.results || []).map(r => ({ ip: r[0], port: r[1], proto: r[2], host: r[3], title: r[4], server: r[5], country: r[6] }));
    const ports = [...new Set(rows.map(r => r.port).filter(Boolean))];
    return { total: d.size ?? rows.length, ports, servers: [...new Set(rows.map(r => r.server).filter(Boolean))].slice(0, 6),
      titles: [...new Set(rows.map(r => r.title).filter(Boolean))].slice(0, 6), rows: rows.slice(0, 20) };
  });
}

// ---- CVEs por tecnología (CIRCL cve-search, gratis, sin key) ----
export async function cveSearch(vendor, product) {
  return cached("cve:" + vendor + "/" + product, async () => {
    const d = await getJSON(`https://cve.circl.lu/api/search/${encodeURIComponent(vendor)}/${encodeURIComponent(product)}`, {}, 20000);
    if (d.error) return d;
    const res = d.results || {};
    // El servicio (ahora Vulnerability-Lookup) devuelve los resultados bajo "fkie_nvd"
    // en formato NVD; "cvelistv5"/"nvd" eran los formatos anteriores (fallback).
    const arr = res.fkie_nvd || res.cvelistv5 || res.nvd || [];
    const out = [];
    const seen = new Set();
    for (const e of arr) {
      const cve = Array.isArray(e) ? e[1] : e;
      const id = cve?.cveMetadata?.cveId || cve?.id;
      if (!id || seen.has(id)) continue;
      seen.add(id);
      const cna = cve?.containers?.cna || {};
      let desc = "";
      for (const x of (cna.descriptions || cve.descriptions || [])) if (String(x.lang || "").startsWith("en")) { desc = x.value; break; }
      let score = null;
      for (const m of (cna.metrics || [])) for (const k of ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]) if (m[k]?.baseScore != null) { score = m[k].baseScore; break; }
      // Formato NVD (fkie_nvd): metrics.cvssMetricV3x[].cvssData.baseScore
      if (score == null && cve?.metrics) {
        for (const k of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
          const mm = cve.metrics[k];
          if (mm && mm[0] && mm[0].cvssData && mm[0].cvssData.baseScore != null) { score = mm[0].cvssData.baseScore; break; }
        }
      }
      const year = parseInt((id.match(/CVE-(\d{4})/) || [])[1] || "0", 10);
      out.push({ id, score, year, desc: String(desc).slice(0, 180) });
    }
    out.sort((a, b) => (b.score || 0) - (a.score || 0) || b.year - a.year);
    return { total: out.length, cves: out.slice(0, 25) };
  });
}

// ---- ransomware.live: ¿el dominio aparece como víctima de ransomware? (gratis, sin key) ----
export async function ransomwarelive(domain) {
  return cached("rwlive:" + domain, async () => {
    const d = await getJSON(`https://api.ransomware.live/v2/searchvictims/${encodeURIComponent(domain)}`, {}, 15000);
    if (!Array.isArray(d)) return d.error ? d : { found: false };
    const reg = regDomain(domain);
    const hits = d.filter(v => {
      const vd = String(v.domain || "").toLowerCase();
      return vd && (vd === domain || regDomain(vd) === reg || vd.includes(reg));
    }).map(v => ({ victim: v.victim, group: v.group, date: v.attackdate || v.discovered, country: v.country,
      url: v.url || v.claim_url || null, screenshot: v.screenshot || null, desc: String(v.description || "").slice(0, 300) }));
    hits.sort((a, b) => String(b.date || "").localeCompare(String(a.date || "")));
    return { found: hits.length > 0, total: hits.length, hits: hits.slice(0, 5) };
  });
}

// ---- ThreatFox (abuse.ch): IOCs de C2/malware por dominio o IP (Auth-Key gratuita) ----
export async function threatfox(term, key) {
  return cached("tfox:" + term, async () => {
    const d = await getJSON("https://threatfox-api.abuse.ch/api/v1/", {
      method: "POST", headers: { "Auth-Key": key, "Content-Type": "application/json" },
      body: JSON.stringify({ query: "search_ioc", search_term: term })
    }, 15000);
    if (d.error) return d;
    if (d.query_status === "no_result") return { found: false };
    if (d.query_status !== "ok") return { error: d.query_status || "error" };
    const rows = (d.data || []).map(x => ({ ioc: x.ioc, type: x.ioc_type, threat: x.threat_type,
      malware: x.malware_printable || x.malware, confidence: x.confidence_level, first: x.first_seen, ref: x.reference }));
    return { found: rows.length > 0, total: rows.length, rows: rows.slice(0, 10),
      malwares: [...new Set(rows.map(r => r.malware).filter(Boolean))].slice(0, 6) };
  });
}
