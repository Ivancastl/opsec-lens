// Mundo aislado. Junta señales de la página y las manda al service worker.
// No lee contenido de la página salvo formularios/título: nada se guarda en la bóveda sin que lo pidas.
(() => {
  if (window.top !== window) return;
  const EVT = "__osp_ck_7f3a";
  document.addEventListener(EVT, (e) => {
    try { chrome.runtime.sendMessage({ type: "cookieReads", data: JSON.parse(e.detail) }); } catch (_) {}
  });

  const abs = (u) => { try { return new URL(u, location.href); } catch (_) { return null; } };

  const collect = () => {
    const pw = document.querySelectorAll('input[type="password"]');
    const formTargets = new Set();
    for (const f of document.forms) {
      const hasSecret = f.querySelector('input[type="password"], input[name*="card" i], input[name*="cvv" i], input[autocomplete="cc-number"]');
      if (!hasSecret) continue;
      const a = abs(f.getAttribute("action") || location.href);
      if (a) formTargets.add(a.protocol + "//" + a.host);
    }
    const card = document.querySelectorAll('input[autocomplete^="cc-"], input[name*="cvv" i], input[name*="tarjeta" i], input[name*="card_number" i]').length;
    let mixed = 0;
    if (location.protocol === "https:") {
      for (const el of document.querySelectorAll("script[src], iframe[src], img[src], link[href]")) {
        const u = el.getAttribute("src") || el.getAttribute("href");
        if (u && u.startsWith("http:")) mixed++;
      }
    }
    const hiddenIframes = [...document.querySelectorAll("iframe")].filter(f => {
      const r = f.getBoundingClientRect();
      return (r.width < 3 || r.height < 3) && f.src && !f.src.startsWith("about:");
    }).length;
    const metaRefresh = document.querySelector('meta[http-equiv="refresh" i]')?.content || null;

    // --- Patrones sospechosos: Telegram, C2, exfil, hosting anónimo ---
    const hrefs = [...document.querySelectorAll("a[href]")].map(a => a.href);
    const bodyText = (document.body?.innerText || "").slice(0, 200000);
    const hay = hrefs.join(" ") + " " + bodyText;
    const grab = (re) => [...new Set((hay.match(re) || []).map(x => x.trim()))].slice(0, 30);
    // Código JS en la página: scripts en línea + manejadores de eventos (onclick/onerror…)
    const scriptText = [...document.querySelectorAll("script:not([src])")].map(n => n.textContent || "").join("\n").slice(0, 300000);
    const handlers = [...document.querySelectorAll("[onclick],[onerror],[onload],[onmouseover]")].map(n => n.outerHTML).join("\n").slice(0, 50000);
    const code = scriptText + "\n" + handlers;
    const urlParams = location.search + " " + decodeURIComponent(location.hash || "");
    const patterns = {
      telegram: grab(/\b(?:t\.me|telegram\.me|tg:\/\/)[^\s"'<>]+/gi),
      telegramBot: grab(/\b[A-Za-z0-9_]{3,}bot\b(?=.{0,40}(?:t\.me|telegram))/gi),
      discordWebhook: grab(/https?:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/[^\s"'<>]+/gi),
      discordInvite: grab(/\b(?:discord\.gg|discord\.com\/invite)\/[^\s"'<>]+/gi),
      discordCdn: grab(/\b(?:cdn|media)\.discord(?:app)?\.(?:com|net)\/attachments\/[^\s"'<>]+/gi),
      tunnel: grab(/\b[\w-]+\.(?:ngrok(?:-free)?\.(?:app|io)|trycloudflare\.com|loca\.lt|serveo\.net|localtunnel\.me|pinggy\.(?:io|link)|localhost\.run|telebit\.io|lhr\.life)\b/gi),
      pastebin: grab(/\bpastebin\.com\/[A-Za-z0-9]+/gi),
      anonFiles: grab(/\b(?:anonfiles\.com|gofile\.io|mega\.nz|mediafire\.com|transfer\.sh|file\.io|bashupload\.com)\/[^\s"'<>]+/gi),
      onion: grab(/\b[a-z2-7]{16,56}\.onion\b/gi),
      ipPort: grab(/\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b/g),
      base64Blob: grab(/\b[A-Za-z0-9+/]{120,}={0,2}\b/g).length ? ["(blob base64 largo en la página)"] : [],
      powershell: /powershell|-enc\s|iex\s*\(|Invoke-Expression|FromBase64String|certutil\s+-urlcache|mshta\s/i.test(bodyText) ? ["(comandos tipo PowerShell/LOLbin)"] : [],
      webshell: /(?:\bc99\b|\br57\b|\bb374k\b|wso\.php|\bshell\.php\b|(?:cmd|command|exec)=[^&\s]{0,40}|eval\(\s*\$_(?:GET|POST|REQUEST))/i.test(hay) ? ["(nombres/parámetros típicos de webshell)"] : [],
      walletDrainer: /seed phrase|frase semilla|connect wallet|walletconnect|private key|clave privada/i.test(bodyText) && /\b(?:bc1|0x[a-f0-9]{40})/i.test(bodyText) ? ["(posible drenador de wallet)"] : [],
      // Robo de cookies: un script lee document.cookie y lo manda en una petición cercana
      cookieTheft: /(?:new\s+Image\s*\(|\.src\s*=|sendBeacon|fetch\s*\(|XMLHttpRequest|\.open\s*\()[^;\n]{0,100}document\.cookie|document\.cookie[^;\n]{0,100}(?:new\s+Image\s*\(|\.src\s*=|sendBeacon|fetch\s*\(|\.open\s*\()/is.test(code) ? ["(un script envía document.cookie a una petición)"] : [],
      // JS ofuscado: eval(atob(...)), fromCharCode en cadena, \x hex, atob de blob largo
      jsObfuscation: /\beval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode|function)|\bFunction\s*\(\s*(?:atob|["']return)|document\.write\s*\(\s*unescape|String\.fromCharCode\(\s*(?:0?x?[0-9a-fA-F]+\s*,\s*){15,}|(?:\\x[0-9a-fA-F]{2}){20,}|atob\s*\(\s*["'][A-Za-z0-9+/]{80,}/i.test(code) ? ["(JavaScript ofuscado: eval/atob/fromCharCode)"] : [],
      // XSS reflejado: marcadores de inyección en la propia URL (query/fragmento)
      xssReflect: /<script|%3cscript|onerror\s*=|onload\s*=|javascript:|<img[^>]+onerror|<svg[^>]+onload|<iframe/i.test(urlParams) ? [urlParams.trim().slice(0, 120)] : [],
      crypto: grab(/\b(?:bc1[a-z0-9]{20,}|0x[a-fA-F0-9]{40}|4[0-9AB][1-9A-HJ-NP-Za-km-z]{90,})\b/g)
    };
    const patternHits = Object.fromEntries(Object.entries(patterns).filter(([, v]) => v.length));

    // --- Tecnologías (estilo Wappalyzer, basado en el DOM) ---
    const tech = [];
    const addTech = (name, version, vendor, product) => {
      if (!tech.some(t => t.name === name)) tech.push({ name, version: version || null, vendor, product });
    };
    const srcs = [...document.querySelectorAll("script[src],link[href]")].map(e => e.src || e.href);
    const V = "([0-9]+(?:\\.[0-9]+){1,3})";
    const libRules = [
      [new RegExp("jquery(?:-ui)[.-]" + V, "i"), "jQuery UI", "jquery", "jquery_ui"],
      [new RegExp("jquery[.-]" + V, "i"), "jQuery", "jquery", "jquery"],
      [new RegExp("bootstrap[.-]" + V, "i"), "Bootstrap", "getbootstrap", "bootstrap"],
      [new RegExp("angular(?:\\.min)?[.-]?" + V, "i"), "AngularJS", "angularjs", "angular.js"],
      [new RegExp("react(?:-dom)?[.@-]" + V, "i"), "React", "facebook", "react"],
      [new RegExp("vue[.@-]" + V, "i"), "Vue.js", "vuejs", "vue"],
      [new RegExp("lodash[.-]" + V, "i"), "Lodash", "lodash", "lodash"],
      [new RegExp("moment[.-]" + V, "i"), "Moment.js", "momentjs", "moment"],
      [new RegExp("d3(?:\\.min)?[.-]?v?" + V, "i"), "D3.js", "d3js", "d3"],
      [new RegExp("swiper[.-]" + V, "i"), "Swiper", "idangero.us", "swiper"],
      [/jquery/i, "jQuery", "jquery", "jquery"],
      [/bootstrap/i, "Bootstrap", "getbootstrap", "bootstrap"],
      [/wp-content|wp-includes/i, "WordPress", "wordpress", "wordpress"],
      [/\/sites\/(all|default)\/|drupal/i, "Drupal", "drupal", "drupal"],
      [/\/media\/jui\/|joomla/i, "Joomla", "joomla", "joomla"],
      [/cloudflare|cdnjs/i, "Cloudflare", null, null],
      [/fontawesome|font-awesome/i, "Font Awesome", null, null],
      [/recaptcha|gstatic.com\/recaptcha/i, "reCAPTCHA", null, null]
    ];
    for (const u of srcs) {
      for (const [re, name, vendor, product] of libRules) {
        const mm = u.match(re);
        if (mm) { addTech(name, mm[1], vendor, product); break; }
      }
    }
    const gen = document.querySelector('meta[name="generator" i]')?.content || "";
    const gm = gen.match(new RegExp("(WordPress|Drupal|Joomla|TYPO3|Shopify|Wix|Ghost|MediaWiki|Magento)\\D*" + V, "i"))
            || gen.match(/(WordPress|Drupal|Joomla|TYPO3|Shopify|Wix|Ghost|MediaWiki|Magento|Hugo|Jekyll)/i);
    if (gm) { const mapv = { wordpress: ["wordpress","wordpress"], drupal: ["drupal","drupal"], joomla: ["joomla","joomla"], magento: ["magento","magento"], typo3: ["typo3","typo3"], mediawiki: ["mediawiki","mediawiki"] };
      const key = gm[1].toLowerCase(); const vp = mapv[key] || [null, null]; addTech(gm[1], gm[2], vp[0], vp[1]); }
    // Pistas por cookies
    const ck = document.cookie;
    if (/wordpress_|wp-settings/.test(ck)) addTech("WordPress", null, "wordpress", "wordpress");
    if (/laravel_session|XSRF-TOKEN/.test(ck)) addTech("Laravel", null, "laravel", "laravel");
    if (/\bci_session\b/.test(ck)) addTech("CodeIgniter", null, "codeigniter", "codeigniter");
    if (/PHPSESSID/.test(ck)) addTech("PHP", null, "php", "php");
    if (/JSESSIONID/.test(ck)) addTech("Java (JSP)", null, null, null);
    if (/ASP\.NET_SessionId|\.ASPXAUTH/.test(ck)) addTech("ASP.NET", null, "microsoft", "asp.net");

    chrome.runtime.sendMessage({
      type: "pageSignals",
      data: {
        url: location.href, title: document.title.slice(0, 200), pwFields: pw.length,
        formTargets: [...formTargets], cardFields: card, mixed, hiddenIframes, metaRefresh,
        patterns: patternHits, tech
      }
    }).catch(() => {});
  };

  // Modo investigación: el service worker decide si guarda (solo si está activado)
  let selTimer = null;
  // Solo eventos reales del usuario (isTrusted): un script del sitio no puede "seleccionar" por ti
  // y meter texto a la bóveda. El texto se toma en el instante del evento, no después.
  const onSel = (e) => {
    if (!e.isTrusted) return;
    const t = String(getSelection() || "").trim();
    clearTimeout(selTimer);
    if (!t) return;
    // Recuerda siempre la última selección real (para «guarda esto» aunque cambies de foco)
    chrome.runtime.sendMessage({ type: "selText", text: t.slice(0, 20000) }).catch(() => {});
    if (t.length < 15) return;
    selTimer = setTimeout(() => {
      chrome.runtime.sendMessage({ type: "autoSel", text: t.slice(0, 20000) }).catch(() => {});
    }, 500);
  };
  document.addEventListener("mouseup", onSel, true);
  document.addEventListener("keyup", (e) => { if (e.shiftKey || e.key === "Shift") onSel(e); }, true);

  const run = () => { collect(); setTimeout(collect, 3000); };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run, { once: true });
  else run();
})();
