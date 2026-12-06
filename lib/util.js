// Shared utilities (ES module): registrable domain, private IPs, brands, IOCs.
import { t } from "./i18n.js";

// Common 2-level suffixes + free platforms (private PSL entries).
const MULTI_SUFFIX = new Set([
  "com.mx","gob.mx","org.mx","edu.mx","net.mx","co.uk","org.uk","gov.uk","ac.uk",
  "com.br","gov.br","com.ar","gob.ar","com.co","gov.co","com.au","co.jp","co.in",
  "com.cn","com.es","gob.es","co.za","com.pe","gob.pe","com.ve","com.tr","com.ru",
  "github.io","blogspot.com","pages.dev","workers.dev","vercel.app","netlify.app",
  "herokuapp.com","web.app","firebaseapp.com","azurewebsites.net","cloudfront.net",
  "appspot.com","glitch.me","ngrok-free.app","ngrok.io","ngrok.app","trycloudflare.com",
  "r2.dev","onrender.com","replit.app","repl.co","wixsite.com","weebly.com",
  "000webhostapp.com","godaddysites.com","webflow.io","framer.app","translate.goog",
  "duckdns.org","no-ip.org","ddns.net","serveo.net","loca.lt","surge.sh","fly.dev"
]);

export const FREE_HOSTING = new Set([...MULTI_SUFFIX].filter(s => !/^(com|gob|org|edu|net|co|gov|ac)\./.test(s)));

export function isIP(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
}

export function regDomain(host) {
  if (!host) return "";
  host = host.toLowerCase().replace(/\.$/, "");
  if (isIP(host)) return host;
  const p = host.split(".");
  if (p.length <= 2) return host;
  const last3 = p.slice(-3).join("."), last2 = p.slice(-2).join(".");
  // 3-level suffix (e.g. foo.ngrok-free.app) or 2-level (foo.com.mx)
  if (MULTI_SUFFIX.has(last2)) return last3;
  if (p.length >= 4 && MULTI_SUFFIX.has(last3)) return p.slice(-4).join(".");
  return last2;
}

export function publicSuffixOf(host) {
  const r = regDomain(host);
  return r.split(".").slice(1).join(".");
}

export function isPrivateIP(ip) {
  if (!ip) return true;
  if (ip.includes(":")) return /^(::1|fc|fd|fe80)/i.test(ip);
  const [a, b] = ip.split(".").map(Number);
  return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

export function isLocalHost(host) {
  return !host || host === "localhost" || /\.(local|lan|internal|home|corp)$/.test(host) ||
    (isIP(host) && isPrivateIP(host));
}

// Brands that are often spoofed (MX + global). Short ones searched as exact token.
const BRANDS = [
  "paypal","microsoft","office365","outlook","onedrive","sharepoint","apple","icloud",
  "google","gmail","facebook","instagram","whatsapp","netflix","amazon","bbva","banorte",
  "santander","banamex","citibanamex","hsbc","scotiabank","banregio","inbursa","azteca",
  "sat","imss","infonavit","telcel","mercadolibre","mercadopago","coppel","liverpool",
  "binance","coinbase","metamask","dhl","fedex","estafeta","correos","steam","telegram",
  "linkedin","dropbox","docusign","adobe","zoom","spotify","walmart"
];

export function brandMismatch(host, extraText = "") {
  const reg = regDomain(host);
  const regLabel = reg.split(".")[0];
  const tokens = host.toLowerCase().split(/[.\-_]/);
  const hits = [];
  for (const b of BRANDS) {
    const inHost = b.length <= 4 ? tokens.includes(b) : host.toLowerCase().includes(b);
    if (inHost && regLabel !== b) hits.push(b);
  }
  if (extraText) {
    const txt = extraText.toLowerCase();
    for (const b of BRANDS) {
      if (b.length <= 4) continue;
      if (txt.includes(b) && !host.toLowerCase().includes(b) && !hits.includes(b)) hits.push(b + " " + t("brand.titleSuffix"));
    }
  }
  return hits;
}

// ---------- IOCs ----------
const RX = {
  url: /\bhxxps?:\/\/[^\s"'<>]+|\bhttps?:\/\/[^\s"'<>]+/gi,
  ipv4: /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\[?\.\]?(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g,
  email: /\b[\w.+-]+(?:@|\[at\])[\w-]+(?:\[?\.\]?[\w-]+)+\b/gi,
  sha256: /\b[a-f0-9]{64}\b/gi,
  sha1: /\b[a-f0-9]{40}\b/gi,
  md5: /\b[a-f0-9]{32}\b/gi,
  onion: /\b[a-z2-7]{56}\.onion\b/gi,
  btc: /\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g,
  xmr: /\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/g,
  telegram: /\b(?:t\.me|telegram\.me)\/[A-Za-z0-9_+\/-]+/gi,
  cve: /\bCVE-\d{4}-\d{4,7}\b/gi,
  domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\[?\.\]?)+(?:com|net|org|io|ru|cn|mx|info|biz|xyz|top|online|site|club|shop|app|dev|co|me|tk|ml|ga|cf|gq|cc|su|to|ws|pw|onion|gob\.mx|com\.mx)\b/gi
};

export function refang(s) {
  return s.replace(/hxxp/gi, "http").replace(/\[\.\]|\(\.\)/g, ".").replace(/\[at\]/gi, "@").replace(/\[:\]/g, ":");
}
export function defang(s) {
  return s.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
}

export function extractIOCs(text) {
  const out = {};
  const seen = new Set();
  const order = ["url","onion","email","telegram","sha256","sha1","md5","cve","btc","xmr","ipv4","domain"];
  for (const k of order) {
    const m = text.match(RX[k]) || [];
    const vals = [];
    for (let v of m) {
      v = refang(v).replace(/[),.;:]+$/, "");
      const key = v.toLowerCase();
      if (seen.has(key)) continue;
      // evita que un hash corto sea parte de uno largo, o dominios dentro de URLs/correos
      if ([...seen].some(s => s.includes(key))) continue;
      seen.add(key); vals.push(v);
    }
    if (vals.length) out[k] = vals;
  }
  return out;
}

export function fmtDate(ts) {
  if (!ts) return "—";
  const d = new Date(typeof ts === "number" && ts < 1e12 ? ts * 1000 : ts);
  return isNaN(d) ? String(ts) : d.toISOString().slice(0, 10);
}

export function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

export const DEFAULT_SETTINGS = {
  paused: false,
  persistVault: false,
  historyLog: true,
  autoCve: true,
  preset: "off",
  rotate: false,
  rotateMinutes: 10,
  rotateNotify: false,
  webrtc: true,
  cookieMonitor: true,
  auto: true,
  notifyThreshold: 50,
  allowlist: "google.com\ngoogleapis.com\ngstatic.com\nvirustotal.com\nurlscan.io\nipinfo.io\nabuseipdb.com\nanthropic.com\nopenai.com",
  keys: { ipinfo: "", vt: "", urlscan: "", abuseipdb: "", gsb: "", urlhaus: "", shodan: "", fofaEmail: "", fofaKey: "", threatfox: "" },
  sources: { ipinfo: true, vt: true, urlscan: true, abuseipdb: true, urlhaus: true, gsb: false, rdap: true, doh: true, shodan: true, fofa: false, ransomware: true, threatfox: false },
  research: false,
  blockLocal: true,
  researchShots: false,
  shotsToDisk: false,
  ai: { provider: "deepseek", apiKey: "", model: "deepseek-chat", baseUrl: "", sendImages: false, allowPage: true }
};

// AI providers: just pick one and paste your API key; the URL is already set.
export const AI_PROVIDERS = {
  deepseek:   { label: "DeepSeek", base: "https://api.deepseek.com/v1", models: ["deepseek-chat", "deepseek-reasoner"], images: false },
  openai:     { label: "OpenAI", base: "https://api.openai.com/v1", models: [], images: true },
  anthropic:  { label: "Anthropic (Claude)", base: "https://api.anthropic.com/v1", models: [], images: true },
  groq:       { label: "Groq", base: "https://api.groq.com/openai/v1", models: [], images: false },
  openrouter: { label: "OpenRouter", base: "https://openrouter.ai/api/v1", models: [], images: true },
  ollama:     { label: "Ollama (local)", base: "http://localhost:11434/v1", models: [], images: true, noKey: true, editableBase: true },
  custom:     { label: "Other (custom URL)", labelKey: "ai.custom", base: "", models: [], images: true, editableBase: true }
};

export async function getSettings() {
  const { settings } = await chrome.storage.local.get("settings");
  const s = structuredClone(DEFAULT_SETTINGS);
  if (settings) {
    Object.assign(s, settings);
    s.keys = { ...DEFAULT_SETTINGS.keys, ...(settings.keys || {}) };
    s.sources = { ...DEFAULT_SETTINGS.sources, ...(settings.sources || {}) };
  }
  return s;
}

export async function saveSettings(patch) {
  const s = await getSettings();
  const merged = { ...s, ...patch };
  await chrome.storage.local.set({ settings: merged });
  return merged;
}
