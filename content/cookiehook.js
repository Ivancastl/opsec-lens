// Mundo MAIN, document_start. Registra qué scripts leen o escriben document.cookie.
(() => {
  const EVT = "__osp_ck_7f3a";
  const d = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
  if (!d || !d.get || !d.set) return;

  const fakes = new WeakMap();
  const nativeTS = Function.prototype.toString;
  const tsProxy = new Proxy(nativeTS, {
    apply(t, self, args) { return fakes.has(self) ? fakes.get(self) : Reflect.apply(t, self, args); }
  });
  fakes.set(tsProxy, "function toString() { [native code] }");
  Object.defineProperty(Function.prototype, "toString", { value: tsProxy, writable: true, configurable: true });

  const counts = {};
  let timer = null;
  const caller = () => {
    const lines = (new Error().stack || "").split("\n");
    for (const l of lines) {
      if (l.includes("chrome-extension://")) continue;
      const m = l.match(/(https?:\/\/[^\s)]+?):\d+:\d+/);
      if (m) return m[1];
    }
    return "inline";
  };
  const rec = (k) => {
    counts[k] = (counts[k] || 0) + 1;
    if (!timer) timer = setTimeout(() => {
      timer = null;
      document.dispatchEvent(new CustomEvent(EVT, { detail: JSON.stringify(counts) }));
    }, 1500);
  };

  const acc = {
    get cookie() { rec("R " + caller()); return d.get.call(this); },
    set cookie(v) { rec("W " + caller()); return d.set.call(this, v); }
  };
  const nd = Object.getOwnPropertyDescriptor(acc, "cookie");
  fakes.set(nd.get, "function get cookie() { [native code] }");
  fakes.set(nd.set, "function set cookie() { [native code] }");
  Object.defineProperty(Document.prototype, "cookie", { ...d, get: nd.get, set: nd.set });
})();
