(function () {
  if (window.__CyberSecurWhatsAppLoaded) return;
  window.__CyberSecurWhatsAppLoaded = true;

  const SOURCE = 'whatsapp_web';
  const SOURCE_LABEL = 'WhatsApp Web';
  const completedKeys = new Set();
  const inFlightKeys = new Set();
  const flaggedResponses = new Map();
  const mountedAt = Date.now();
  let scanTimer = null;

  function hashText(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i += 1) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16);
  }

  function extractUrlsFromContainer(el) {
    const urls = [];
    const anchors = el.querySelectorAll('a[href]');
    for (const a of anchors) {
      if (a.closest('.cs-warning-banner')) continue;
      const raw = a.getAttribute('href') || a.href || '';
      if (!raw || raw.startsWith('mailto:') || raw.startsWith('tel:')) continue;
      const unwrapped = window.CyberSecurDomGuard.unwrapRedirectUrl(raw);
      if (unwrapped.includes('web.whatsapp.com')) continue;
      if (!urls.includes(unwrapped)) urls.push(unwrapped);
    }
    return urls;
  }

  function decorateBubble(bubbleEl, response, rawId) {
    window.CyberSecurDomGuard.injectWarningBanner(
      bubbleEl,
      SOURCE_LABEL,
      response,
      `wa_${hashText(rawId)}`
    );
    window.CyberSecurDomGuard.highlightAndBlockLinks(
      bubbleEl,
      response,
      SOURCE_LABEL
    );
  }

  function inspectBubble(bubbleEl, isUnreadPreview) {
    if (!bubbleEl || bubbleEl.closest('.cs-warning-banner')) return;
    if (
      bubbleEl.classList.contains('message-out') ||
      (bubbleEl.getAttribute('data-id') || '').startsWith('true_')
    ) {
      return;
    }

    const textNodes = bubbleEl.querySelectorAll(
      '.selectable-text, .copyable-text, span[dir="ltr"], span[dir="auto"]'
    );
    let text = '';
    if (textNodes.length > 0) {
      const parts = [];
      for (const n of textNodes) {
        if (n.closest('.cs-warning-banner') || n.closest('.cs-inline-risk-tag')) continue;
        const t = (n.innerText || n.textContent || '').trim();
        if (t && !parts.includes(t)) parts.push(t);
      }
      text = parts.join(' ').trim();
    } else {
      text = (bubbleEl.innerText || '').trim();
    }

    const urls = extractUrlsFromContainer(bubbleEl);
    if ((!text || text.length < 4) && urls.length === 0) return;

    const rawId =
      bubbleEl.getAttribute('data-id') ||
      `${isUnreadPreview ? 'preview' : 'msg'}_${hashText(text + '|' + urls.join(','))}`;

    if (flaggedResponses.has(rawId)) {
      decorateBubble(bubbleEl, flaggedResponses.get(rawId), rawId);
      return;
    }

    if (completedKeys.has(rawId) || inFlightKeys.has(rawId)) return;
    inFlightKeys.add(rawId);

    try {
      chrome.runtime.sendMessage(
        {
          type: 'CS_INSPECT_MESSAGE',
          payload: {
            source: SOURCE,
            messageId: rawId,
            text: text.slice(0, 1200),
            urls,
            isUnreadPreview,
          },
        },
        (response) => {
          inFlightKeys.delete(rawId);
          if (chrome.runtime.lastError || !response || !response.ok || !response.guardRunning) {
            return;
          }
          completedKeys.add(rawId);
          if (response.verdict === 'Suspicious' || response.verdict === 'Dangerous') {
            flaggedResponses.set(rawId, response);
            decorateBubble(bubbleEl, response, rawId);
          }
        }
      );
    } catch {
      inFlightKeys.delete(rawId);
    }
  }

  function scanWhatsAppDom() {
    window.CyberSecurDomGuard.installClickBlocker();

    // 1. Inspect unread chat previews in the sidebar (#pane-side) pre-click
    const paneSide = document.getElementById('pane-side');
    if (paneSide) {
      const rows = paneSide.querySelectorAll('[role="listitem"], [data-testid="cell-frame-container"]');
      for (const row of rows) {
        const hasUnread =
          row.querySelector('[aria-label*="unread" i], [data-testid="icon-unread-count"]') !== null;
        if (hasUnread) {
          inspectBubble(row, true);
        }
      }
    }

    // 2. Inspect incoming messages in the active chat (#main)
    const main = document.getElementById('main');
    if (main) {
      const bubbles = Array.from(
        main.querySelectorAll('div.message-in, div[data-id^="false_"]')
      );
      const slice =
        Date.now() - mountedAt < 2500 ? bubbles.slice(-6) : bubbles.slice(-12);
      for (const bubble of slice) {
        inspectBubble(bubble, false);
      }
    }
  }

  function scheduleScan() {
    if (scanTimer) clearTimeout(scanTimer);
    scanTimer = setTimeout(scanWhatsAppDom, 280);
  }

  const observer = new MutationObserver(() => {
    scheduleScan();
  });

  if (document.body) {
    observer.observe(document.body, { childList: true, subtree: true });
    scheduleScan();
  }

  function sendPing(active) {
    try {
      chrome.runtime.sendMessage({ type: 'CS_PAGE_PING', source: SOURCE, active }, () => {
        void chrome.runtime.lastError;
      });
    } catch {
      // ignore
    }
  }

  sendPing(true);
  setInterval(() => {
    sendPing(true);
    scheduleScan();
  }, 15000);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      sendPing(true);
      scheduleScan();
    }
  });
  window.addEventListener('focus', () => {
    sendPing(true);
    scheduleScan();
  });
  window.addEventListener('pagehide', () => sendPing(false));
})();
