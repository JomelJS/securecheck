# SecureCheck 🔒

> Extensión para Chrome/Opera que analiza la seguridad de cualquier página web en tiempo real y muestra un score visible directamente en el icono de la barra de herramientas.

---

## Características

- **Score 0–100** visible en el icono sin necesidad de abrir el popup
- **Google Safe Browsing** — detecta malware, phishing y software no deseado
- **VirusTotal** — reputación del dominio contra +80 motores antivirus
- **Headers de seguridad** — CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- **Análisis de cookies** — flags HttpOnly, Secure y SameSite
- Interfaz dark theme con animación del score

## Tabla de puntuación

| Check | Puntos | Descripción |
|---|---|---|
| HTTPS | 20 | Conexión cifrada con TLS/SSL |
| Google Safe Browsing | 25 | Listas de amenazas de Google |
| VirusTotal | 25 | Reputación en +80 motores |
| Content-Security-Policy | 8 | Protección XSS |
| Strict-Transport-Security | 7 | Prevención downgrade HTTP |
| X-Frame-Options | 5 | Anti-clickjacking |
| X-Content-Type-Options | 5 | MIME-sniffing protection |
| Referrer-Policy | 3 | Control de headers Referer |
| Permissions-Policy | 2 | Restricción de APIs del navegador |
| Cookies | — | Informativo (HttpOnly/Secure/SameSite) |

**Rangos:** 🔴 0-30 Peligroso · 🟠 31-50 Sospechoso · 🟡 51-70 Aceptable · 🟢 71-88 Bueno · 💚 89-100 Excelente

---

## Instalación

### 1. Clonar el repositorio

```bash
git clone https://github.com/TU_USUARIO/securecheck.git
cd securecheck
```

### 2. Configurar las API keys

```bash
cp config.example.js config.js
```

Edita `config.js` con tus claves:

```js
const CONFIG = {
  VIRUSTOTAL_API_KEY:    'tu_key_aqui',
  SAFE_BROWSING_API_KEY: 'tu_key_aqui',
};
```

**Cómo obtenerlas (ambas gratuitas):**
- **VirusTotal:** [virustotal.com](https://www.virustotal.com) → Perfil → API Key *(4 req/min, 500/día)*
- **Google Safe Browsing:** [console.cloud.google.com](https://console.cloud.google.com) → Biblioteca → Safe Browsing API → Crear credencial

### 3. Cargar en el navegador

1. Abre `chrome://extensions/` (o `opera://extensions/`)
2. Activa el **Modo desarrollador**
3. Clic en **"Cargar descomprimida"** → selecciona la carpeta del proyecto
4. Navega a cualquier página — el score aparece en el icono automáticamente

---

## Estructura del proyecto

```
securecheck/
├── manifest.json          # Configuración Manifest V3
├── background.js          # Service worker: headers, APIs externas, cookies
├── config.js              # ⚠️ API keys — en .gitignore, NO subir
├── config.example.js      # Plantilla pública sin keys reales
├── popup/
│   ├── popup.html
│   ├── popup.js           # Lógica, scoring y badge
│   └── popup.css          # Dark theme
└── icons/
    ├── icon16.png
    ├── icon48.png
    └── icon128.png
```

---

## Tecnologías

- Chrome Extensions **Manifest V3**
- **VirusTotal API v3** · **Google Safe Browsing API v4**
- `chrome.webRequest` — interceptación de headers en tiempo real
- `chrome.action.setBadgeText` — score en icono sin abrir popup
- Vanilla JS · CSS · Sin frameworks externos

---

## Notas

- `config.js` está en `.gitignore` — nunca subas las API keys a un repo público
- Free tier VirusTotal: **4 req/min · 500/día**
- Free tier Safe Browsing: **10.000 req/día**
