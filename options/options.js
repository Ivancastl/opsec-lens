import "../lib/presets.js";
import { getSettings, saveSettings, esc } from "../lib/util.js";
import { initI18n, applyTranslations, t, getLanguage, setLanguagePreference } from "../lib/i18n.js";

const $ = (id) => document.getElementById(id);
const SRC = [
  { k: "ipinfo", name: "ipinfo", hintKey: "options.src.ipinfo.hint", hasKey: true },
  { k: "vt", name: "VirusTotal", hintKey: "options.src.vt.hint", hasKey: true },
  { k: "abuseipdb", name: "AbuseIPDB", hintKey: "options.src.abuseipdb.hint", hasKey: true },
  { k: "urlscan", name: "urlscan.io", hintKey: "options.src.urlscan.hint", hasKey: true },
  { k: "urlhaus", name: "URLhaus (abuse.ch)", hintKey: "options.src.urlhaus.hint", hasKey: true },
  { k: "gsb", name: "Google Safe Browsing", hintKey: "options.src.gsb.hint", hasKey: true },
  { k: "shodan", name: "Shodan", hintKey: "options.src.shodan.hint", hasKey: true },
  { k: "rdap", name: "RDAP", nameKey: "options.src.rdap.name", hintKey: "options.src.rdap.hint", hasKey: false },
  { k: "doh", name: "DNS over HTTPS", nameKey: "options.src.doh.name", hintKey: "options.src.doh.hint", hasKey: false },
  { k: "ransomware", name: "ransomware.live", nameKey: "options.src.ransomware.name", hintKey: "options.src.ransomware.hint", hasKey: false },
  { k: "threatfox", name: "ThreatFox (abuse.ch)", hintKey: "options.src.threatfox.hint", hasKey: true }
];

await initI18n();

const s = await getSettings();

$("language").value = getLanguage();
$("language").onchange = (e) => setLanguagePreference(e.target.value);

$("preset").innerHTML = Object.entries(globalThis.OSP_PRESETS).map(([k, p]) =>
  `<option value="${k}"${p.labelKey ? ` data-i18n="${p.labelKey}"` : ""}>${esc(p.label)}</option>`).join("");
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

$("sources").innerHTML = SRC.map(({ k, name, nameKey, hintKey, hasKey }) => `
  <label class="chk"><input type="checkbox" data-src="${k}" ${s.sources[k] ? "checked" : ""}> <span${nameKey ? ` data-i18n="${nameKey}"` : ""}>${name}</span></label>
  <div>${hasKey ? `<input type="password" data-key="${k}" value="${esc(s.keys[k] || "")}" data-i18n-placeholder="options.apiKeyPlaceholder" placeholder="API key" autocomplete="off">` : ""}
    <div class="hint" data-i18n="${hintKey}">${esc(t(hintKey))}</div></div>`).join("");

// Translate the freshly rendered dynamic markup.
applyTranslations($("sources"));
applyTranslations($("preset"));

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
  $("msg").textContent = t("options.savedMsg");
};
