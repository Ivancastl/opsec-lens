// Mundo MAIN, document_start. Aplica el preset de forma coherente.
// Requiere que antes se hayan cargado lib/presets.js y content/sel/<id>.js.
(() => {
  const sel = globalThis.__OSP_SEL;
  const P = globalThis.OSP_PRESETS && globalThis.OSP_PRESETS[sel];
  try { delete globalThis.__OSP_SEL; delete globalThis.OSP_PRESETS; } catch (_) {}
  if (!P || !P.ua || P.headerOnly) return;

  // --- toString enmascarado para que las funciones parezcan nativas ---
  const fakes = new WeakMap();
  const nativeTS = Function.prototype.toString;
  const tsProxy = new Proxy(nativeTS, {
    apply(t, self, args) { return fakes.has(self) ? fakes.get(self) : Reflect.apply(t, self, args); }
  });
  fakes.set(tsProxy, "function toString() { [native code] }");
  Object.defineProperty(Function.prototype, "toString", { value: tsProxy, writable: true, configurable: true });

  const getter = (obj, prop, fn) => {
    const d = Object.getOwnPropertyDescriptor(obj, prop);
    if (!d || !d.get) return;
    const g = Object.getOwnPropertyDescriptor({ get [prop]() { return fn.call(this, d.get); } }, prop).get;
    fakes.set(g, `function get ${prop}() { [native code] }`);
    Object.defineProperty(obj, prop, { ...d, get: g });
  };
  const method = (obj, prop, wrap) => {
    const orig = obj[prop];
    if (typeof orig !== "function") return;
    const w = { [prop](...a) { return wrap.call(this, orig, a); } }[prop];
    fakes.set(w, `function ${prop}() { [native code] }`);
    Object.defineProperty(obj, prop, { value: w, writable: true, configurable: true, enumerable: false });
  };
  const remove = (obj, prop) => { try { delete obj[prop]; } catch (_) {} };

  // --- Navigator ---
  const N = Navigator.prototype;
  getter(N, "userAgent", () => P.ua);
  getter(N, "appVersion", () => P.ua.replace(/^Mozilla\//, ""));
  getter(N, "platform", () => P.platform);
  getter(N, "vendor", () => P.vendor);
  getter(N, "hardwareConcurrency", () => P.cores);
  getter(N, "maxTouchPoints", () => P.touch);
  if (P.memory == null) remove(N, "deviceMemory"); else getter(N, "deviceMemory", () => P.memory);

  const isFirefox = /Firefox\//.test(P.ua);
  if (isFirefox) {
    const oscpu = (P.ua.match(/\(([^)]+)\)/) || [])[1]?.replace(/; rv:.*$/, "") || "";
    Object.defineProperty(N, "oscpu", { get: Object.getOwnPropertyDescriptor({ get oscpu() { return oscpu; } }, "oscpu").get, configurable: true, enumerable: true });
  }

  // Client Hints: Safari y Firefox no tienen userAgentData
  if (!P.clientHints) {
    remove(N, "userAgentData");
  } else if (globalThis.NavigatorUAData) {
    const U = NavigatorUAData.prototype;
    const brands = P.clientHints.brands.map(([brand, version]) => ({ brand, version }));
    getter(U, "brands", () => brands.map(b => ({ ...b })));
    getter(U, "mobile", () => P.clientHints.mobile);
    getter(U, "platform", () => P.clientHints.platform);
    method(U, "getHighEntropyValues", function (orig, [hints]) {
      const out = { brands: brands.map(b => ({ ...b })), mobile: P.clientHints.mobile, platform: P.clientHints.platform };
      const map = {
        platformVersion: P.clientHints.platform === "Android" ? "14.0.0" : "10.0.0",
        architecture: P.clientHints.mobile ? "" : "x86", bitness: P.clientHints.mobile ? "" : "64",
        model: P.clientHints.mobile ? "Pixel 7" : "", uaFullVersion: "130.0.0.0", wow64: false,
        fullVersionList: brands.map(b => ({ brand: b.brand, version: b.version + ".0.0.0" })),
        formFactors: [P.clientHints.mobile ? "Mobile" : "Desktop"]
      };
      for (const h of hints || []) if (h in map) out[h] = map[h];
      return Promise.resolve(out);
    });
    method(U, "toJSON", function () {
      return { brands: brands.map(b => ({ ...b })), mobile: P.clientHints.mobile, platform: P.clientHints.platform };
    });
  }

  // --- Pantalla ---
  const S = Screen.prototype;
  const [sw, sh] = P.screen;
  const bar = P.mobile ? 0 : 40;
  getter(S, "width", () => sw);
  getter(S, "height", () => sh);
  getter(S, "availWidth", () => sw);
  getter(S, "availHeight", () => sh - bar);
  getter(S, "colorDepth", () => 24);
  getter(S, "pixelDepth", () => 24);
  getter(window, "devicePixelRatio", () => P.dpr);

  // --- WebGL: vendor/renderer de la GPU ---
  const glPatch = (proto) => {
    if (!proto) return;
    method(proto, "getParameter", function (orig, a) {
      if (a[0] === 37445) return P.gl[0]; // UNMASKED_VENDOR_WEBGL
      if (a[0] === 37446) return P.gl[1]; // UNMASKED_RENDERER_WEBGL
      return orig.apply(this, a);
    });
  };
  glPatch(globalThis.WebGLRenderingContext?.prototype);
  glPatch(globalThis.WebGL2RenderingContext?.prototype);

  // --- Canvas: ruido mínimo (cambia el hash, no la imagen visible) ---
  const seed = (Math.random() * 0xffffffff) >>> 0;
  const noise = (data) => {
    let x = seed;
    for (let i = 0; i < data.length; i += 4) {
      x ^= x << 13; x ^= x >>> 17; x ^= x << 5;
      if ((x & 0x3f) === 0) data[i + (x >>> 8) % 3] ^= 1;
    }
  };
  const C2D = CanvasRenderingContext2D.prototype;
  const origGID = C2D.getImageData;
  method(C2D, "getImageData", function (orig, a) {
    const img = orig.apply(this, a);
    noise(img.data);
    return img;
  });
  const noisyCopy = (canvas) => {
    if (!canvas.width || !canvas.height) return canvas;
    const c = document.createElement("canvas");
    c.width = canvas.width; c.height = canvas.height;
    const ctx = c.getContext("2d");
    ctx.drawImage(canvas, 0, 0);
    const img = origGID.call(ctx, 0, 0, c.width, c.height);
    noise(img.data);
    ctx.putImageData(img, 0, 0);
    return c;
  };
  const HC = HTMLCanvasElement.prototype;
  const origToDataURL = HC.toDataURL, origToBlob = HC.toBlob;
  method(HC, "toDataURL", function (orig, a) {
    try { return origToDataURL.apply(noisyCopy(this), a); } catch (_) { return orig.apply(this, a); }
  });
  method(HC, "toBlob", function (orig, a) {
    try { return origToBlob.apply(noisyCopy(this), a); } catch (_) { return orig.apply(this, a); }
  });

  // --- Audio: ruido mínimo ---
  const touched = new WeakSet();
  if (globalThis.AudioBuffer) {
    method(AudioBuffer.prototype, "getChannelData", function (orig, a) {
      const d = orig.apply(this, a);
      if (!touched.has(d)) {
        touched.add(d);
        for (let i = 0; i < d.length; i += 100) d[i] += (Math.random() - 0.5) * 1e-7;
      }
      return d;
    });
  }
})();
