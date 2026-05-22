// popup.js — Lógica del popup de SecureCheck

// ─── Constantes del scoring ───────────────────────────────────────────────────
const SCORE_WEIGHTS = {
  HTTPS:         20,   // Conexión cifrada
  SAFE_BROWSING: 25,   // Google Safe Browsing
  VIRUSTOTAL:    25,   // VirusTotal (0 detecciones = full, 1-2 = parcial)
  CSP:            8,   // Content-Security-Policy
  HSTS:           7,   // Strict-Transport-Security
  X_FRAME:        5,   // X-Frame-Options
  X_CONTENT:      5,   // X-Content-Type-Options
  REFERRER:       3,   // Referrer-Policy
  PERMISSIONS:    2,   // Permissions-Policy
  // Cookies: no puntúan pero se muestran como info
};
// Total posible: 100 pts

// ─── Inicialización ───────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

  // Validar que sea una página web normal
  if (!tab?.url || !/^https?:\/\//.test(tab.url)) {
    showError('Solo funciona en páginas web (http/https)');
    return;
  }

  const domain = new URL(tab.url).hostname;
  document.getElementById('currentUrl').textContent = domain;
  document.getElementById('vtLink').href =
    `https://www.virustotal.com/gui/domain/${domain}`;

  try {
    const result = await chrome.runtime.sendMessage({
      type: 'ANALYZE_PAGE',
      tabId: tab.id,
      url: tab.url,
    });

    if (!result || result.error) {
      showError(result?.error || 'No se pudo analizar la página');
      return;
    }

    renderResults(result);
  } catch (e) {
    showError('Error de comunicación: ' + e.message);
  }
});

// ─── Motor de scoring ─────────────────────────────────────────────────────────

function calculateScore(data) {
  const checks = [];
  let score = 0;

  // 1. HTTPS
  if (data.isHttps) {
    score += SCORE_WEIGHTS.HTTPS;
    checks.push({
      status: 'ok',
      label: 'Conexión HTTPS',
      detail: 'Tráfico cifrado con TLS/SSL.',
      badge: '+20',
    });
  } else {
    checks.push({
      status: 'critical',
      label: 'Sin HTTPS',
      detail: 'La página no usa HTTPS. Los datos viajan en texto plano.',
      badge: 'CRÍTICO',
      badgeCritical: true,
    });
  }

  // 2. Google Safe Browsing
  if (data.safeBrowsing?.error) {
    checks.push({
      status: 'unknown',
      label: 'Google Safe Browsing',
      detail: `No se pudo verificar: ${data.safeBrowsing.error}`,
      badge: '?',
    });
  } else if (data.safeBrowsing?.safe) {
    score += SCORE_WEIGHTS.SAFE_BROWSING;
    checks.push({
      status: 'ok',
      label: 'Google Safe Browsing',
      detail: 'No aparece en listas de malware ni phishing de Google.',
      badge: '+25',
    });
  } else {
    const tipos = data.safeBrowsing.threats.map((t) => t.type).join(', ');
    checks.push({
      status: 'critical',
      label: 'Google Safe Browsing',
      detail: `⚠️ Amenaza detectada: ${tipos}`,
      badge: 'CRÍTICO',
      badgeCritical: true,
    });
  }

  // 3. VirusTotal
  if (data.virustotal?.error) {
    checks.push({
      status: 'unknown',
      label: 'VirusTotal',
      detail: `No se pudo verificar: ${data.virustotal.error}`,
      badge: '?',
    });
  } else {
    const { malicious = 0, suspicious = 0, total = 0, reputation } = data.virustotal;
    const repText = reputation !== null ? ` · Reputación: ${reputation}` : '';

    if (malicious === 0 && suspicious === 0) {
      score += SCORE_WEIGHTS.VIRUSTOTAL;
      checks.push({
        status: 'ok',
        label: 'VirusTotal',
        detail: `0/${total} motores lo detectan como amenaza.${repText}`,
        badge: '+25',
      });
    } else if (malicious <= 2) {
      score += Math.round(SCORE_WEIGHTS.VIRUSTOTAL * 0.4);
      checks.push({
        status: 'warn',
        label: 'VirusTotal',
        detail: `${malicious} motor(es) lo marcan como malicioso de ${total}.${repText}`,
        badge: `${malicious}/${total}`,
      });
    } else {
      checks.push({
        status: 'critical',
        label: 'VirusTotal',
        detail: `${malicious} motores lo marcan como malicioso de ${total}.${repText}`,
        badge: 'CRÍTICO',
        badgeCritical: true,
      });
    }
  }

  // 4. Headers de seguridad
  const h = data.headers || {};

  const headerChecks = [
    {
      key: 'content-security-policy',
      weight: SCORE_WEIGHTS.CSP,
      label: 'Content-Security-Policy',
      okDetail: (v) => truncate(v, 70),
      failDetail: 'Ausente — vulnerable a ataques XSS.',
    },
    {
      key: 'strict-transport-security',
      weight: SCORE_WEIGHTS.HSTS,
      label: 'Strict-Transport-Security',
      okDetail: (v) => v,
      failDetail: 'Ausente — posible downgrade de HTTPS a HTTP.',
    },
    {
      key: 'x-frame-options',
      weight: SCORE_WEIGHTS.X_FRAME,
      label: 'X-Frame-Options',
      okDetail: (v) => v,
      failDetail: 'Ausente — vulnerable a clickjacking.',
    },
    {
      key: 'x-content-type-options',
      weight: SCORE_WEIGHTS.X_CONTENT,
      label: 'X-Content-Type-Options',
      okDetail: (v) => v,
      failDetail: 'Ausente — permite MIME-sniffing attacks.',
    },
    {
      key: 'referrer-policy',
      weight: SCORE_WEIGHTS.REFERRER,
      label: 'Referrer-Policy',
      okDetail: (v) => v,
      failDetail: 'Ausente — puede filtrar URLs en cabeceras Referer.',
    },
    {
      key: 'permissions-policy',
      weight: SCORE_WEIGHTS.PERMISSIONS,
      label: 'Permissions-Policy',
      okDetail: (v) => truncate(v, 70),
      failDetail: 'Ausente — no restringe acceso a APIs del navegador.',
      altKey: 'feature-policy',
    },
  ];

  for (const hc of headerChecks) {
    const value = h[hc.key] || (hc.altKey && h[hc.altKey]);
    if (value) {
      score += hc.weight;
      checks.push({
        status: 'ok',
        label: hc.label,
        detail: hc.okDetail(value),
        badge: `+${hc.weight}`,
      });
    } else {
      // Solo warnings (amarillo) para headers — no crítico
      checks.push({
        status: hc.weight >= 7 ? 'warn' : 'info',
        label: hc.label,
        detail: hc.failDetail,
        badge: hc.weight >= 5 ? '⚠' : 'ℹ',
      });
    }
  }

  // 5. Cookies (informativo, sin puntuación)
  const cookies = data.cookies || [];
  if (cookies.length === 0) {
    checks.push({
      status: 'info',
      label: 'Cookies',
      detail: 'No se detectaron cookies en esta página.',
      badge: '0',
    });
  } else {
    const insecure = cookies.filter((c) => !c.httpOnly || !c.secure);
    const noSameSite = cookies.filter((c) => c.sameSite === 'no_restriction');
    const issues = [];
    if (insecure.length > 0)
      issues.push(`${insecure.length} sin HttpOnly/Secure: ${insecure.map((c) => c.name).join(', ')}`);
    if (noSameSite.length > 0)
      issues.push(`${noSameSite.length} sin SameSite`);

    if (issues.length === 0) {
      checks.push({
        status: 'ok',
        label: `Cookies (${cookies.length})`,
        detail: 'Todas tienen flags HttpOnly, Secure y SameSite correctos.',
        badge: `${cookies.length}`,
      });
    } else {
      checks.push({
        status: 'warn',
        label: `Cookies (${cookies.length})`,
        detail: issues.join(' · '),
        badge: '⚠',
      });
    }
  }

  return { score: Math.min(100, Math.max(0, score)), checks };
}

// ─── Info visual según score ──────────────────────────────────────────────────

function getScoreInfo(score) {
  if (score <= 30) return { label: 'PELIGROSO',  color: '#ef4444' };
  if (score <= 50) return { label: 'SOSPECHOSO', color: '#f97316' };
  if (score <= 70) return { label: 'ACEPTABLE',  color: '#f59e0b' };
  if (score <= 88) return { label: 'BUENO',      color: '#22c55e' };
  return              { label: 'EXCELENTE',   color: '#10b981' };
}

// ─── Render ───────────────────────────────────────────────────────────────────

function renderResults(data) {
  document.getElementById('loading').style.display = 'none';
  document.getElementById('resultPanel').style.display = 'block';

  const { score, checks } = calculateScore(data);
  const info = getScoreInfo(score);

  // Animar círculo de score
  const circumference = 2 * Math.PI * 52; // ≈ 326.7
  const offset = circumference - (score / 100) * circumference;
  const circle = document.getElementById('scoreCircle');
  circle.style.strokeDashoffset = offset;
  circle.style.stroke = info.color;

  const scoreVal = document.getElementById('scoreValue');
  scoreVal.textContent = score;
  scoreVal.style.color = info.color;

  const scoreLabel = document.getElementById('scoreLabel');
  scoreLabel.textContent = info.label;
  scoreLabel.style.color = info.color;

  // Actualizar badge en el icono de la barra de herramientas
  // Convierte el color hex (#rrggbb) a array RGBA que necesita Chrome
  const hexToRGBA = (hex) => {
    const r = parseInt(hex.slice(1, 3), 16);
    const g = parseInt(hex.slice(3, 5), 16);
    const b = parseInt(hex.slice(5, 7), 16);
    return [r, g, b, 255];
  };
  chrome.action.setBadgeText({ text: String(score) });
  chrome.action.setBadgeBackgroundColor({ color: hexToRGBA(info.color) });

  // Renderizar checks
  const list = document.getElementById('checksList');
  list.innerHTML = '';

  const ICONS = { ok: '✅', warn: '⚠️', critical: '❌', info: 'ℹ️', unknown: '❓' };

  for (const check of checks) {
    const item = document.createElement('div');
    item.className = `check-item check-${check.status}`;

    const badge = check.badge
      ? `<span class="check-badge${check.badgeCritical ? ' critical' : ''}">${check.badge}</span>`
      : '';

    item.innerHTML = `
      <div class="check-header">
        <span class="check-icon">${ICONS[check.status]}</span>
        <span class="check-label">${check.label}</span>
        ${badge}
      </div>
      <div class="check-detail">${check.detail}</div>
    `;

    list.appendChild(item);
  }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

function showError(msg) {
  document.getElementById('loading').innerHTML =
    `<div class="error-state">❌ ${msg}</div>`;
}

function truncate(str, max) {
  return str.length > max ? str.substring(0, max) + '…' : str;
}
