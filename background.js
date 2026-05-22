// background.js — Service Worker de SecureCheck
// Se encarga de: interceptar headers HTTP, consultar APIs externas y gestionar cookies.

importScripts('../config.js');

// ─── 1. Interceptar headers de respuesta HTTP ────────────────────────────────
// Capturamos los headers de seguridad de cada página principal (main_frame)
// y los guardamos en chrome.storage.session, indexados por tabId.

chrome.webRequest.onHeadersReceived.addListener(
  async (details) => {
    if (details.type !== 'main_frame') return;

    const headers = {};
    for (const h of details.responseHeaders || []) {
      headers[h.name.toLowerCase()] = h.value;
    }

    // storage.session dura mientras el navegador está abierto
    await chrome.storage.session.set({ [`headers_${details.tabId}`]: headers });
  },
  { urls: ['<all_urls>'], types: ['main_frame'] },
  ['responseHeaders', 'extraHeaders']
);

// Limpiar headers cuando se cierra una pestaña (evitar memory leaks)
chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.session.remove(`headers_${tabId}`);
});

// ─── 2. Escuchar mensajes del popup ──────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'ANALYZE_PAGE') {
    analyzePage(message.tabId, message.url)
      .then(sendResponse)
      .catch((err) => sendResponse({ error: err.message }));
    return true; // Necesario para respuesta asíncrona
  }
});

// ─── 3. Orquestador principal ─────────────────────────────────────────────────

async function analyzePage(tabId, url) {
  // Ejecutamos todas las consultas en paralelo para minimizar tiempo de espera
  const [headers, virustotal, safeBrowsing, cookies] = await Promise.all([
    getHeaders(tabId),
    checkVirusTotal(url),
    checkSafeBrowsing(url),
    getCookies(url),
  ]);

  return {
    headers,
    virustotal,
    safeBrowsing,
    cookies,
    isHttps: url.startsWith('https://'),
    url,
  };
}

// ─── 4. Headers almacenados ───────────────────────────────────────────────────

async function getHeaders(tabId) {
  const result = await chrome.storage.session.get(`headers_${tabId}`);
  return result[`headers_${tabId}`] || {};
}

// ─── 5. API de VirusTotal ─────────────────────────────────────────────────────
// Consultamos el dominio directamente (endpoint /domains/{domain})
// Documentación: https://developers.virustotal.com/reference/domain-info

async function checkVirusTotal(url) {
  try {
    const domain = new URL(url).hostname;

    const response = await fetch(
      `https://www.virustotal.com/api/v3/domains/${domain}`,
      {
        headers: { 'x-apikey': CONFIG.VIRUSTOTAL_API_KEY },
      }
    );

    if (!response.ok) {
      const err = await response.json();
      return { error: `VT error ${response.status}: ${err?.error?.message || 'desconocido'}` };
    }

    const data = await response.json();
    const attrs = data.data?.attributes || {};
    const stats = attrs.last_analysis_stats || {};

    return {
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0,
      harmless: stats.harmless || 0,
      undetected: stats.undetected || 0,
      total: Object.values(stats).reduce((a, b) => a + b, 0),
      reputation: attrs.reputation ?? null,
      categories: attrs.categories || {},
      domain,
    };
  } catch (e) {
    return { error: e.message };
  }
}

// ─── 6. Google Safe Browsing v4 ───────────────────────────────────────────────
// Comprueba si la URL está en listas de malware, phishing, etc.
// Documentación: https://developers.google.com/safe-browsing/v4/lookup-api

async function checkSafeBrowsing(url) {
  try {
    const response = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${CONFIG.SAFE_BROWSING_API_KEY}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: {
            clientId: 'securecheck-extension',
            clientVersion: '1.0.0',
          },
          threatInfo: {
            threatTypes: [
              'MALWARE',
              'SOCIAL_ENGINEERING',
              'UNWANTED_SOFTWARE',
              'POTENTIALLY_HARMFUL_APPLICATION',
            ],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }],
          },
        }),
      }
    );

    if (!response.ok) {
      return { error: `GSB error ${response.status}` };
    }

    const data = await response.json();
    const matches = data.matches || [];

    return {
      safe: matches.length === 0,
      threats: matches.map((m) => ({
        type: m.threatType,
        platform: m.platformType,
      })),
    };
  } catch (e) {
    return { error: e.message };
  }
}

// ─── 7. Análisis de cookies ───────────────────────────────────────────────────

async function getCookies(url) {
  try {
    const cookies = await chrome.cookies.getAll({ url });
    return cookies.map((c) => ({
      name: c.name,
      httpOnly: c.httpOnly,
      secure: c.secure,
      sameSite: c.sameSite, // 'no_restriction' | 'lax' | 'strict'
      session: c.session,
    }));
  } catch (e) {
    return [];
  }
}
