/**
 * background.js — PhishGuard Pro Service Worker (Manifest V3)
 * Handles API calls, badge management, notifications, and session storage.
 */

const API_BASE = 'http://localhost:5000';
const API_KEY  = 'phishguard-dev-key-12345';

// ── Badge helpers ────────────────────────────────────────────────────────────

function setBadge(tabId, verdict) {
  const MAP = {
    phishing:  { text: '!', color: '#ef4444' },
    suspicious:{ text: '?', color: '#f59e0b' },
    safe:      { text: '',  color: '#10b981' },
  };
  const b = MAP[verdict] || MAP.safe;
  chrome.action.setBadgeText({ text: b.text, tabId });
  chrome.action.setBadgeBackgroundColor({ color: b.color, tabId });
}

// ── Notification ─────────────────────────────────────────────────────────────

function showPhishingNotification(url, confidence) {
  chrome.notifications.create({
    type:    'basic',
    iconUrl: 'icons/icon128.png',
    title:   '🚨 PhishGuard: Phishing Detected!',
    message: `${(confidence * 100).toFixed(0)}% confidence — ${url.slice(0, 80)}`,
    priority: 2,
  });
}

// ── Listen for scan requests from content.js ─────────────────────────────────

async function performScan(url, emailSubject, emailBody, tabId) {
  const resp = await fetch(`${API_BASE}/api/v1/predict`, {
    method:  'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': API_KEY },
    body:    JSON.stringify({ url, email_subject: emailSubject, email_body: emailBody }),
  });

  if (!resp.ok) throw new Error(`API error ${resp.status}`);
  const result = await resp.json();

  if (tabId) {
    const stored = await chrome.storage.session.get(['scanHistory']) || {};
    const history = stored.scanHistory || [];
    history.unshift({ url, ...result, scannedAt: Date.now() });
    if (history.length > 20) history.length = 20;
    await chrome.storage.session.set({
      [`tab_${tabId}`]: result,
      scanHistory: history,
    });

    setBadge(tabId, result.verdict);

    if (result.verdict === 'phishing' || result.confidence > 0.85) {
      showPhishingNotification(url, result.confidence);
    }

    chrome.tabs.sendMessage(tabId, { type: 'SCAN_RESULT', result });
  }
  return result;
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'SCAN_URL') {
    const tabId = sender.tab?.id;
    performScan(msg.url, msg.emailSubject, msg.emailBody, tabId)
      .then(result => sendResponse({ ok: true, result }))
      .catch(err => {
        console.error('[PhishGuard BG] Scan failed:', err);
        sendResponse({ ok: false, error: err.message });
      });
    return true;
  }
  
  if (msg.type === 'MANUAL_SCAN') {
    (async () => {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      const tab  = tabs[0];
      if (!tab) { sendResponse({ ok: false, error: 'No active tab' }); return; }

      const url = msg.url || tab.url;
      try {
        const result = await performScan(url, undefined, undefined, tab.id);
        sendResponse({ ok: true, result });
      } catch(err) {
        sendResponse({ ok: false, error: err.message });
      }
    })();
    return true;
  }
});

// Clear badge when tab navigates away
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading') {
    chrome.action.setBadgeText({ text: '', tabId });
  }
});

console.log('[PhishGuard] Background service worker started');
