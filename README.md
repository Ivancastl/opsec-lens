# OPSEC Lens

Extensión de Chrome (Manifest V3) para reconocimiento **OSINT/OPSEC**: huella de navegador coherente, inteligencia del sitio, detección de phishing y patrones maliciosos (C2, robo de cookies, XSS), bóveda e informes. **Todo local** — solo consulta las APIs que tú actives.

## Qué hace

**Huella / anti-rastreo**
- 21 presets coherentes + modo aleatorio (UA, Client Hints, pantalla, GPU/WebGL, núcleos, canvas/audio).
- Rotación automática de huella, bloqueo de fuga de IP por WebRTC y de acceso a red local.

**Inteligencia del sitio**
- IP/ASN/ubicación (ipinfo), edad del dominio (RDAP), VirusTotal, AbuseIPDB, URLhaus, Google Safe Browsing, urlscan, Shodan, FOFA, DNS-over-HTTPS.
- Subdominios por Certificate Transparency (certspotter + crt.sh + rapiddns).
- **ransomware.live** (¿dominio víctima?) y **ThreatFox** (IOCs de C2/malware).

**Tecnologías + CVEs**
- Detección tipo Wappalyzer (scripts, meta, cookies, headers) y búsqueda automática de CVEs (CIRCL).

**Detección en la página**
- Telegram, webhooks/CDN de Discord, túneles (ngrok/cloudflared/serveo), Pastebin, hosting anónimo, .onion, IP:puerto, PowerShell/LOLbin, webshell, wallet drainer.
- **Robo de cookies**, **JS ofuscado**, **XSS reflejado**.

**Phishing / riesgo**
- Puntaje 0–100 con insignia por pestaña: suplantación de marca, punycode, hosting gratuito, HTTP, formularios a otro dominio, iframes ocultos, contenido mixto, etc.

**Cookies**
- Auditoría (HttpOnly/Secure/SameSite), monitor de lecturas de `document.cookie` y detección de exfiltración a terceros con notificación.

**Bóveda / historial / export**
- Bóveda en RAM (o disco opcional): selección, página, análisis, subdominios, capturas. Extractor de IOCs (defanged).
- Historial de visitas con export CSV. Informe **HTML** (con captura + PDF), **.md** y **.json**.

**Pivotes y dorks**
- Un clic a VT, ipinfo, AbuseIPDB, Shodan, urlscan, crt.sh, Wayback, Zone-H, ransomware.live. 11 Google Dorks del dominio.

## Instalación (modo desarrollador)

1. Descarga o clona este repositorio.
2. En Chrome: `chrome://extensions` → activa **Modo de desarrollador**.
3. **Cargar extensión sin empaquetar** → selecciona la carpeta `opsec-lens`.
4. Abre **Opciones** para activar fuentes y pegar tus API keys (se guardan en tu perfil local, nunca en el repo).

## Seguridad

- Datos en RAM aislados de las páginas web.
- Texto de la web escapado antes de pintarse en la interfaz.
- CSP bloqueada (`script-src 'self'`) contra inyección dentro de la extensión.
- Lista de confianza para no consultar APIs de dominios que elijas.

## Atajos

- `Alt+Shift+S` — guardar selección en la bóveda
- `Alt+Shift+X` — captura de pantalla a la bóveda
- `Alt+Shift+V` — abrir la bóveda (panel lateral)

## Aviso

Herramienta de reconocimiento **pasivo** para uso legítimo y autorizado (análisis defensivo, awareness, investigación OSINT). Verifica los hallazgos antes de accionar. Cada consulta a una API externa revela a ese proveedor el dominio que estás viendo.

## Autor

Carlos Iván Lorenzo Castañeda ([@Ivancastl](https://github.com/Ivancastl)) — OSINT / Ciberseguridad.
