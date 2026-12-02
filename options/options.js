import "../lib/presets.js";
import { getSettings, saveSettings, esc } from "../lib/util.js";

const $ = (id) => document.getElementById(id);
const SRC = [
  ["ipinfo", "ipinfo", "Token opcional (sin token: ~1,000 consultas/día por IP)", true],
  ["vt", "VirusTotal", "API v3 · gratis: 4/min, 500/día", true],
  ["abuseipdb", "AbuseIPDB", "API v2 · gratis: 1,000/día", true],
  ["urlscan", "urlscan.io", "Búsqueda de escaneos previos (key opcional; obligatoria para escanear)", true],
  ["urlhaus", "URLhaus (abuse.ch)", "Auth-Key gratuita en auth.abuse.ch", true],
  ["gsb", "Google Safe Browsing", "Envía la URL completa a Google — desactivado por defecto", true],
  ["shodan", "Shodan", "Puertos y CVEs del host. Sin key usa InternetDB (gratis); con key, Shodan completo", true],
  ["rdap", "RDAP (edad del dominio)", "Sin key", false],
  ["doh", "DNS sobre HTTPS", "Solo si Chrome no reporta la IP (Cloudflare)", false],
  ["ransomware", "ransomware.live", "¿El dominio fue víctima de ransomware? Sin key", false],
  ["threatfox", "ThreatFox (abuse.ch)", "IOCs de C2/malware por dominio o IP · Auth-Key gratuita en auth.abuse.ch", true]
];

const s = await getSettings();
$("preset").innerHTML = Object.entries(globalThis.OSP_PRESETS).map(([k, p]) => `<option value="${k}">${esc(p.label)}</option>`).join("");
$("preset").value = s.preset;
$("webrtc").checked = s.webrtc;
$("rotate").checked = !!s.rotate;
$("rotateMinutes").value = s.rotateMinutes || 10;
$("rotateNotify").checked = !!s.rotateNotify;
$("cookieMonitor").checked = s.cookieMonitor;
$("persistVault").checked = !!s.persistVault;
$("historyLog").checked = s.historyLog !== false;
$("autoCve").checked = s.autoCve !== false;
$("auto").checked = s.auto;
$("notifyThreshold").value = s.notifyThreshold;
$("allowlist").value = s.allowlist;
$("research").checked = !!s.research;
$("blockLocal").checked = s.blockLocal !== false;
$("researchShots").checked = !!s.researchShots;
$("shotsToDisk").checked = !!s.shotsToDisk;
$("src_fofa").checked = !!s.sources.fofa;
$("key_fofaEmail").value = s.keys.fofaEmail || "";
$("key_fofaKey").value = s.keys.fofaKey || "";

$("sources").innerHTML = SRC.map(([k, name, hint, hasKey]) => `
  <label class="chk"><input type="checkbox" data-src="${k}" ${s.sources[k] ? "checked" : ""}> ${name}</label>
  <div>${hasKey ? `<input type="password" data-key="${k}" value="${esc(s.keys[k] || "")}" placeholder="API key" autocomplete="off">` : ""}
    <div class="hint">${hint}</div></div>`).join("");


$("save").onclick = async () => {
  const keys = {}, sources = {};
  document.querySelectorAll("[data-key]").forEach(i => keys[i.dataset.key] = i.value.trim());
  document.querySelectorAll("[data-src]").forEach(i => sources[i.dataset.src] = i.checked);
  sources.fofa = $("src_fofa").checked;
  keys.fofaEmail = $("key_fofaEmail").value.trim();
  keys.fofaKey = $("key_fofaKey").value.trim();
  await saveSettings({
    blockLocal: $("blockLocal").checked, historyLog: $("historyLog").checked, autoCve: $("autoCve").checked,
    research: $("research").checked, researchShots: $("researchShots").checked, shotsToDisk: $("shotsToDisk").checked,
    preset: $("preset").value, rotate: $("rotate").checked, rotateMinutes: Math.max(1, Math.min(1440, +$("rotateMinutes").value || 10)), rotateNotify: $("rotateNotify").checked,
    webrtc: $("webrtc").checked, cookieMonitor: $("cookieMonitor").checked,
    auto: $("auto").checked, notifyThreshold: Math.max(10, Math.min(100, +$("notifyThreshold").value || 50)),
    allowlist: $("allowlist").value, keys, sources
  });
  if ($("persistVault").checked !== (s.persistVault === true)) await chrome.runtime.sendMessage({ type: "setPersist", on: $("persistVault").checked });
  await chrome.runtime.sendMessage({ type: "applySettings" });
  $("msg").textContent = "Guardado. Recarga las pestañas abiertas para aplicar la huella.";
};
