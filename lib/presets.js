// Coherent presets: UA + platform + screen + GPU + cores go together.
// Classic script: used by the service worker (import) and the page's MAIN world.
globalThis.OSP_PRESETS = {
  off: { label: "Disabled (real fingerprint)", labelKey: "preset.off" },
  random: { label: "🎲 Random (changes automatically)", labelKey: "preset.random" },

  // ---------- Windows · Chrome ----------
  "win11-chrome131": {
    label: "Windows 11 · Chrome 131",
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    platform: "Win32", vendor: "Google Inc.", mobile: false,
    clientHints: { brands: [["Chromium", "131"], ["Google Chrome", "131"], ["Not_A Brand", "24"]], platform: "Windows", mobile: false },
    screen: [1920, 1080], dpr: 1, cores: 16, memory: 8, touch: 0,
    gl: ["Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"]
  },
  "win10-chrome130": {
    label: "Windows 10 · Chrome 130",
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    platform: "Win32", vendor: "Google Inc.", mobile: false,
    clientHints: { brands: [["Chromium", "130"], ["Google Chrome", "130"], ["Not?A_Brand", "99"]], platform: "Windows", mobile: false },
    screen: [1920, 1080], dpr: 1, cores: 8, memory: 8, touch: 0,
    gl: ["Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)"]
  },
  "win10-chrome129": {
    label: "Windows 10 · Chrome 129",
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36",
    platform: "Win32", vendor: "Google Inc.", mobile: false,
    clientHints: { brands: [["Chromium", "129"], ["Google Chrome", "129"], ["Not=A?Brand", "8"]], platform: "Windows", mobile: false },
    screen: [1366, 768], dpr: 1, cores: 4, memory: 8, touch: 0,
    gl: ["Google Inc. (Intel)", "ANGLE (Intel, Intel(R) HD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)"]
  },

  // ---------- Windows · Edge ----------
  "win11-edge131": {
    label: "Windows 11 · Edge 131",
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    platform: "Win32", vendor: "Google Inc.", mobile: false,
    clientHints: { brands: [["Chromium", "131"], ["Microsoft Edge", "131"], ["Not_A Brand", "24"]], platform: "Windows", mobile: false },
    screen: [2560, 1440], dpr: 1, cores: 12, memory: 8, touch: 0,
    gl: ["Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11 vs_5_0 ps_5_0, D3D11)"]
  },

  // ---------- Windows · Firefox ----------
  "win-firefox133": {
    label: "Windows 10 · Firefox 133",
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    platform: "Win32", vendor: "", mobile: false, clientHints: null,
    screen: [1920, 1080], dpr: 1, cores: 8, memory: null, touch: 0,
    gl: ["Mozilla", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 Direct3D11 vs_5_0 ps_5_0)"]
  },
  "win-firefox128esr": {
    label: "Windows 10 · Firefox ESR 128",
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
    platform: "Win32", vendor: "", mobile: false, clientHints: null,
    screen: [1600, 900], dpr: 1, cores: 4, memory: null, touch: 0,
    gl: ["Mozilla", "ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0)"]
  },

  // ---------- macOS ----------
  "mac-safari18": {
    label: "macOS 14 · Safari 18",
    ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    platform: "MacIntel", vendor: "Apple Computer, Inc.", mobile: false, clientHints: null,
    screen: [1512, 982], dpr: 2, cores: 10, memory: null, touch: 0,
    gl: ["Apple Inc.", "Apple M3"]
  },
  "mac-safari17": {
    label: "macOS 13 · Safari 17",
    ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
    platform: "MacIntel", vendor: "Apple Computer, Inc.", mobile: false, clientHints: null,
    screen: [1440, 900], dpr: 2, cores: 8, memory: null, touch: 0,
    gl: ["Apple Inc.", "Apple M1"]
  },
  "mac-chrome130": {
    label: "macOS · Chrome 130",
    ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    platform: "MacIntel", vendor: "Google Inc.", mobile: false,
    clientHints: { brands: [["Chromium", "130"], ["Google Chrome", "130"], ["Not?A_Brand", "99"]], platform: "macOS", mobile: false },
    screen: [1728, 1117], dpr: 2, cores: 12, memory: 8, touch: 0,
    gl: ["Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)"]
  },

  // ---------- Linux ----------
  "linux-firefox133": {
    label: "Linux · Firefox 133",
    ua: "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    platform: "Linux x86_64", vendor: "", mobile: false, clientHints: null,
    screen: [1920, 1080], dpr: 1, cores: 8, memory: null, touch: 0,
    gl: ["Mozilla", "Mesa Intel(R) UHD Graphics 620 (KBL GT2)"]
  },
  "linux-chrome130": {
    label: "Linux · Chrome 130",
    ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    platform: "Linux x86_64", vendor: "Google Inc.", mobile: false,
    clientHints: { brands: [["Chromium", "130"], ["Google Chrome", "130"], ["Not?A_Brand", "99"]], platform: "Linux", mobile: false },
    screen: [1920, 1080], dpr: 1, cores: 8, memory: 8, touch: 0,
    gl: ["Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6)"]
  },

  // ---------- Android ----------
  "android-pixel8": {
    label: "Android 14 · Chrome (Pixel 8)",
    ua: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
    platform: "Linux armv81", vendor: "Google Inc.", mobile: true,
    clientHints: { brands: [["Chromium", "130"], ["Google Chrome", "130"], ["Not?A_Brand", "99"]], platform: "Android", mobile: true },
    screen: [412, 915], dpr: 2.625, cores: 8, memory: 8, touch: 5,
    gl: ["Qualcomm", "Adreno (TM) 730"]
  },
  "android-samsung": {
    label: "Android 14 · Chrome (Galaxy S23)",
    ua: "Mozilla/5.0 (Linux; Android 14; SM-S911B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
    platform: "Linux armv81", vendor: "Google Inc.", mobile: true,
    clientHints: { brands: [["Chromium", "130"], ["Google Chrome", "130"], ["Not?A_Brand", "99"]], platform: "Android", mobile: true },
    screen: [360, 780], dpr: 3, cores: 8, memory: 8, touch: 5,
    gl: ["Qualcomm", "Adreno (TM) 740"]
  },
  "android-xiaomi": {
    label: "Android 13 · Chrome (Xiaomi)",
    ua: "Mozilla/5.0 (Linux; Android 13; 2201123G) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Mobile Safari/537.36",
    platform: "Linux armv81", vendor: "Google Inc.", mobile: true,
    clientHints: { brands: [["Chromium", "129"], ["Google Chrome", "129"], ["Not=A?Brand", "8"]], platform: "Android", mobile: true },
    screen: [393, 851], dpr: 2.75, cores: 8, memory: 8, touch: 5,
    gl: ["Qualcomm", "Adreno (TM) 730"]
  },

  // ---------- iOS ----------
  "iphone-ios18": {
    label: "iPhone · iOS 18 Safari",
    ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    platform: "iPhone", vendor: "Apple Computer, Inc.", mobile: true, clientHints: null,
    screen: [393, 852], dpr: 3, cores: 6, memory: null, touch: 5,
    gl: ["Apple Inc.", "Apple GPU"]
  },
  "iphone-ios17": {
    label: "iPhone · iOS 17 Safari",
    ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
    platform: "iPhone", vendor: "Apple Computer, Inc.", mobile: true, clientHints: null,
    screen: [390, 844], dpr: 3, cores: 6, memory: null, touch: 5,
    gl: ["Apple Inc.", "Apple GPU"]
  },
  "ipad-ios17": {
    label: "iPad · iPadOS 17 Safari",
    ua: "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
    platform: "iPad", vendor: "Apple Computer, Inc.", mobile: true, clientHints: null,
    screen: [820, 1180], dpr: 2, cores: 8, memory: null, touch: 5,
    gl: ["Apple Inc.", "Apple GPU"]
  },

  // ---------- Bots (solo header) ----------
  googlebot: {
    label: "Googlebot (header only, no JS)", labelKey: "preset.googlebot",
    ua: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    headerOnly: true, clientHints: null
  },
  bingbot: {
    label: "Bingbot (header only)", labelKey: "preset.bingbot",
    ua: "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    headerOnly: true, clientHints: null
  }
};
