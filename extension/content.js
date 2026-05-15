/**
 * content.js — PhishGuard Pro content script
 * Runs on every page. Detects phishing signals and sends to background.
 * Injects warning banner for phishing verdicts.
 */

(function () {
  'use strict';

  const PHISHING_KEYWORDS = [
    'verify', 'confirm', 'update', 'suspend', 'urgent', 'immediate',
    'login', 'secure', 'account', 'banking', 'password', 'otp',
    'kyc', 'reactivate', 'validate', 'authorize', 'alert', 'blocked',
    'suspended', 'expired', 'click here', 'limited time',
  ];

  const SENSITIVE_PLACEHOLDERS = [
    'otp', 'cvv', 'card number', 'password', 'pin', 'account',
    'aadhaar', 'pan', 'credit', 'debit', 'upi', 'atm',
  ];

  let bannerInjected = false;
  let scanSent       = false;

  // ── Analyse page content ─────────────────────────────────────────────────

  function analysePage() {
    const bodyText = document.body?.innerText?.toLowerCase() || '';
    const url      = window.location.href;

    // Count urgency keywords
    const keywordCount = PHISHING_KEYWORDS.filter(k => bodyText.includes(k)).length;

    // Check for sensitive input fields
    const inputs = Array.from(document.querySelectorAll('input'));
    const hasSensitiveFields = inputs.some(inp => {
      const text = `${inp.placeholder} ${inp.name} ${inp.id} ${inp.type}`.toLowerCase();
      return SENSITIVE_PLACEHOLDERS.some(p => text.includes(p));
    });

    // Check for link mismatch (link text says one thing, href says another)
    const links = Array.from(document.querySelectorAll('a[href]'));
    const mismatchedLinks = links.filter(a => {
      const text = a.innerText?.trim().toLowerCase();
      const href = a.href?.toLowerCase();
      // If text looks like a domain but href domain is different
      if (text && /\.(com|in|org|net)/.test(text) && href) {
        try {
          const textDomain = text.match(/[\w-]+\.(com|in|org|net)/)?.[0];
          const hrefDomain = new URL(href).hostname;
          return textDomain && !hrefDomain.includes(textDomain.split('.')[0]);
        } catch { return false; }
      }
      return false;
    }).length;

    return { keywordCount, hasSensitiveFields, mismatchedLinks, url };
  }

  // ── Extract Gmail / Outlook email ─────────────────────────────────────────

  function extractEmailFromDOM() {
    const host = window.location.hostname;
    let subject = '', body = '';

    // Gmail
    if (host.includes('mail.google.com')) {
      const subjectEl = document.querySelector('h2[data-thread-perm-id], .hP');
      const bodyEl    = document.querySelector('.a3s.aiL, .ii.gt');
      subject = subjectEl?.innerText || '';
      body    = bodyEl?.innerText    || '';
    }

    // Outlook Web
    if (host.includes('outlook') || host.includes('office.com')) {
      const subjectEl = document.querySelector('[class*="subject"]');
      const bodyEl    = document.querySelector('[class*="body"], [class*="readingPane"]');
      subject = subjectEl?.innerText || '';
      body    = bodyEl?.innerText    || '';
    }

    return { subject, body };
  }

  // ── Send scan request ─────────────────────────────────────────────────────

  function sendScanRequest() {
    if (scanSent) return;

    const url = window.location.href;
    if (!url || url.startsWith('chrome://') || url.startsWith('about:')) return;

    const { subject, body } = extractEmailFromDOM();
    scanSent = true;

    chrome.runtime.sendMessage({
      type:         'SCAN_URL',
      url,
      emailSubject: subject,
      emailBody:    body,
    });
  }

  // ── Inject warning banner ─────────────────────────────────────────────────

  function injectWarningBanner(confidence) {
    if (bannerInjected) return;
    bannerInjected = true;

    const banner = document.createElement('div');
    banner.id = 'phishguard-warning-banner';
    banner.style.cssText = `
      position: fixed;
      top: 0; left: 0; right: 0;
      z-index: 2147483647;
      background: linear-gradient(135deg, #7f1d1d, #991b1b);
      color: white;
      padding: 12px 20px;
      font-family: -apple-system, BlinkMacSystemFont, 'Inter', sans-serif;
      font-size: 14px;
      font-weight: 600;
      display: flex;
      align-items: center;
      gap: 12px;
      box-shadow: 0 4px 24px rgba(239,68,68,0.5);
      border-bottom: 2px solid #ef4444;
      animation: phishguard-slide-in 0.3s ease;
    `;

    const style = document.createElement('style');
    style.textContent = `
      @keyframes phishguard-slide-in {
        from { transform: translateY(-100%); opacity: 0; }
        to   { transform: translateY(0);    opacity: 1; }
      }
    `;
    document.head.appendChild(style);

    banner.innerHTML = `
      <span style="font-size:24px">🚨</span>
      <div style="flex:1">
        <strong>PhishGuard Pro — Phishing Alert!</strong>
        <span style="font-weight:400; margin-left:8px; opacity:0.9">
          This page may be a phishing site (Confidence: ${(confidence * 100).toFixed(0)}%)
        </span>
      </div>
      <button onclick="this.parentElement.remove()" style="
        background:rgba(255,255,255,0.15); border:1px solid rgba(255,255,255,0.3);
        color:white; padding:6px 14px; border-radius:6px;
        cursor:pointer; font-size:13px; font-weight:600;
      ">✕ Dismiss</button>
    `;

    document.body?.prepend(banner) || document.documentElement.prepend(banner);

    // Auto-dismiss after 30 seconds
    setTimeout(() => banner.remove(), 30000);
  }

  function removeBanner() {
    document.getElementById('phishguard-warning-banner')?.remove();
    bannerInjected = false;
  }

  // ── Listen for results from background ───────────────────────────────────

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type !== 'SCAN_RESULT') return;
    const { result } = msg;

    if (result.verdict === 'phishing' || result.confidence > 0.85) {
      injectWarningBanner(result.confidence);
    } else {
      removeBanner();
    }
  });

  // ── Init ──────────────────────────────────────────────────────────────────

  // Wait a moment for the page to stabilise before scanning
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => setTimeout(sendScanRequest, 1500));
  } else {
    setTimeout(sendScanRequest, 1500);
  }

})();
