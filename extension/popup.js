/**
 * popup.js — PhishGuard Pro popup logic
 */

const API_BASE   = 'http://localhost:5000';
const API_KEY    = 'phishguard-dev-key-12345';
const DASH_URL   = 'http://localhost:3000';

let currentTabId  = null;
let currentTabUrl = '';

// ── Helpers ──────────────────────────────────────────────────────────────────

function getBadgeClass(verdict) {
  return `badge badge-${verdict}`;
}

function scoreColor(score) {
  if (score >= 0.7) return '#ef4444';
  if (score >= 0.4) return '#f59e0b';
  return '#10b981';
}

function drawCircle(pct, verdict) {
  const COLOR_MAP = {
    phishing:  '#ef4444',
    suspicious:'#f59e0b',
    safe:      '#10b981',
  };
  const color  = COLOR_MAP[verdict] || '#4f8ef7';
  const r      = 46;
  const circ   = 2 * Math.PI * r;
  const offset = circ - (pct / 100) * circ;

  return `
    <svg class="verdict-svg" viewBox="0 0 110 110">
      <circle cx="55" cy="55" r="${r}" fill="none" stroke="rgba(255,255,255,0.07)" stroke-width="8"/>
      <circle cx="55" cy="55" r="${r}" fill="none"
        stroke="${color}" stroke-width="8"
        stroke-dasharray="${circ}" stroke-dashoffset="${offset}"
        stroke-linecap="round"
        transform="rotate(-90 55 55)"
        style="transition:stroke-dashoffset 0.8s ease"
      />
      <text x="55" y="52" class="verdict-text" fill="${color}" font-size="22" font-weight="800">${pct}%</text>
      <text x="55" y="68" class="verdict-text" fill="rgba(255,255,255,0.4)" font-size="10">confidence</text>
    </svg>
  `;
}

function renderVerdict(result) {
  const ICON = { phishing: '🎣', suspicious: '⚠️', safe: '✅' };
  const pct  = Math.round((result.confidence || 0) * 100);

  document.getElementById('verdict-content').innerHTML = `
    <div class="verdict-circle-wrap">
      ${drawCircle(pct, result.verdict)}
      <div style="display:flex;align-items:center;gap:8px;margin-top:4px">
        <span class="${getBadgeClass(result.verdict)}">
          ${ICON[result.verdict] || ''} ${result.verdict}
        </span>
        <span class="${getBadgeClass(result.risk_level)}">${result.risk_level}</span>
      </div>
    </div>
    <div id="scores-section">
      <div class="score-row">
        <div class="score-row-header"><span>🔗 URL Score</span><span style="color:${scoreColor(result.url_score)};font-weight:700">${Math.round((result.url_score||0)*100)}%</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.round((result.url_score||0)*100)}%;background:${scoreColor(result.url_score)}"></div></div>
      </div>
      <div class="score-row">
        <div class="score-row-header"><span>✉️ Email Score</span><span style="color:${scoreColor(result.email_score)};font-weight:700">${Math.round((result.email_score||0)*100)}%</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.round((result.email_score||0)*100)}%;background:${scoreColor(result.email_score)}"></div></div>
      </div>
      <div class="score-row">
        <div class="score-row-header"><span>🦠 VirusTotal</span><span style="color:${scoreColor(result.vt_score||result.virustotal_score)};font-weight:700">${Math.round((result.vt_score||result.virustotal_score||0)*100)}%</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.round((result.vt_score||result.virustotal_score||0)*100)}%;background:${scoreColor(result.vt_score||result.virustotal_score)}"></div></div>
      </div>
    </div>
  `;

  // Reasons
  const reasons = result.reasons || [];
  const flags   = result.india_specific_flags || [];
  const all     = [...reasons, ...flags.map(f => '🇮🇳 ' + f)];

  if (all.length) {
    document.getElementById('reasons-section').style.display = 'block';
    document.getElementById('reasons-list').innerHTML = all.map(r =>
      `<div class="reason-item"><span class="reason-icon">⚡</span>${r}</div>`
    ).join('');
  }
}

function renderHistory(history) {
  const el = document.getElementById('history-list');
  if (!history?.length) return;

  const ICONS = { phishing: '🎣', suspicious: '⚠️', safe: '✅' };
  el.innerHTML = history.slice(0, 5).map(item => `
    <div class="history-item">
      <span>${ICONS[item.verdict] || '?'}</span>
      <span class="history-url" title="${item.url}">${item.url}</span>
      <span class="${getBadgeClass(item.verdict)}">${item.verdict}</span>
    </div>
  `).join('');
}

// ── Init ─────────────────────────────────────────────────────────────────────

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;

  currentTabId  = tab.id;
  currentTabUrl = tab.url || '';

  const urlEl = document.getElementById('current-url');
  urlEl.textContent = currentTabUrl.length > 52 ? currentTabUrl.slice(0, 52) + '…' : currentTabUrl;

  // Load cached result
  const stored = await chrome.storage.session.get([`tab_${tab.id}`, 'scanHistory']);
  const cached = stored[`tab_${tab.id}`];
  if (cached) renderVerdict(cached);
  renderHistory(stored.scanHistory);
}

// ── Scan button ───────────────────────────────────────────────────────────────

document.getElementById('scan-btn').addEventListener('click', async () => {
  const btn = document.getElementById('scan-btn');
  btn.disabled = true;
  btn.innerHTML = '<div class="spinner"></div> Scanning…';

  document.getElementById('verdict-content').innerHTML = `
    <div class="empty-state">
      <div class="spinner" style="width:28px;height:28px;border-width:3px;margin:0 auto 12px"></div>
      <div>Analysing with ML ensemble…</div>
    </div>
  `;
  document.getElementById('reasons-section').style.display = 'none';

  try {
    const resp = await fetch(`${API_BASE}/api/v1/predict`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': API_KEY },
      body:    JSON.stringify({ url: currentTabUrl }),
    });
    if (!resp.ok) throw new Error(`API ${resp.status}`);
    const result = await resp.json();

    await chrome.storage.session.set({ [`tab_${currentTabId}`]: result });
    renderVerdict(result);

    // Update badge
    const BADGE = { phishing: { text:'!', color:'#ef4444' }, suspicious:{ text:'?', color:'#f59e0b' }, safe:{ text:'', color:'#10b981' } };
    const b = BADGE[result.verdict] || BADGE.safe;
    chrome.action.setBadgeText({ text: b.text, tabId: currentTabId });
    chrome.action.setBadgeBackgroundColor({ color: b.color, tabId: currentTabId });

  } catch (e) {
    document.getElementById('verdict-content').innerHTML = `
      <div class="empty-state">
        <div>❌ Scan failed: ${e.message}</div>
        <div style="margin-top:6px;font-size:11px">Is the Flask API running on port 5000?</div>
      </div>
    `;
  } finally {
    btn.disabled = false;
    btn.innerHTML = '🚀 Scan Now';
  }
});

// ── Dashboard button ──────────────────────────────────────────────────────────

document.getElementById('dashboard-btn').addEventListener('click', () => {
  chrome.tabs.create({ url: DASH_URL });
  window.close();
});

// ── Run ───────────────────────────────────────────────────────────────────────
init();
