(function () {
  if (window.__CyberSecurGmailLoaded) return;
  window.__CyberSecurGmailLoaded = true;

  const SOURCE = 'gmail';
  const SOURCE_LABEL = 'Gmail';
  const completedKeys = new Set();
  const inFlightKeys = new Set();
  const flaggedResponses = new Map();
  let scanTimer = null;

  function logStage(stage, detail, level = 'info') {
    const fn = level === 'error' ? console.error : level === 'warn' ? console.warn : console.info;
    fn(`[CyberSecur][Gmail-DOM][${stage}] ${detail}`);
  }

  function hashText(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i += 1) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16);
  }

  function isElementVisible(el) {
    if (!el) return false;
    if (el.getAttribute && el.getAttribute('aria-hidden') === 'true') return false;
    if (typeof el.getClientRects === 'function') {
      const rects = el.getClientRects();
      if (rects && rects.length === 0) return false;
    }
    return true;
  }

  function extractCleanBodyText(container) {
    if (!container) return '';
    const hasBanner = Boolean(container.querySelector('.cs-warning-banner, .cs-inline-risk-tag'));
    // Live attached innerText in Chromium automatically excludes <style>, <script>, and hidden nodes
    if (!hasBanner) {
      const liveText = (container.innerText || '').trim();
      if (liveText) return liveText;
    } else if (container.childNodes && container.childNodes.length > 0) {
      const parts = [];
      for (const child of container.childNodes) {
        if (child.nodeType === 3) {
          const t = (child.textContent || '').trim();
          if (t) parts.push(t);
          continue;
        }
        const tag = (child.tagName || '').toUpperCase();
        if (tag === 'STYLE' || tag === 'SCRIPT' || tag === 'NOSCRIPT') continue;
        if (
          child.classList &&
          (child.classList.contains('cs-warning-banner') ||
            child.classList.contains('cs-inline-risk-tag'))
        ) {
          continue;
        }
        const t = (child.innerText || child.textContent || '').trim();
        if (t) parts.push(t);
      }
      if (parts.length > 0) return parts.join(' ');
    }
    return (container.innerText || container.textContent || '').trim();
  }

  function isIgnoredGoogleInternalUrl(rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      const host = parsed.hostname.toLowerCase();
      if (host === 'mail.google.com') return true;
      if (host.endsWith('.googleusercontent.com') && parsed.pathname.startsWith('/proxy/')) {
        return true;
      }
      return false;
    } catch {
      return true;
    }
  }

  function extractGmailUrls(container, bodyText) {
    const urls = [];
    const addCandidate = (raw) => {
      if (!raw || typeof raw !== 'string') return;
      const trimmed = raw.trim().replace(/[),.;!?]+$/, '');
      if (!/^https?:\/\//i.test(trimmed)) return;
      const unwrapped = window.CyberSecurDomGuard.unwrapRedirectUrl(trimmed);
      if (isIgnoredGoogleInternalUrl(unwrapped)) return;
      if (!urls.includes(unwrapped)) urls.push(unwrapped);
    };

    const anchors = container.querySelectorAll('a[href]');
    for (const a of anchors) {
      if (a.closest('.cs-warning-banner')) continue;
      const candidate =
        a.getAttribute('data-saferedirecturl') || a.getAttribute('href') || a.href || '';
      if (candidate && !candidate.startsWith('mailto:') && !candidate.startsWith('tel:')) {
        addCandidate(candidate);
      }
      const labelText = (a.textContent || '').trim();
      const textUrlMatch = labelText.match(/https?:\/\/[^\s<>"']+/gi);
      if (textUrlMatch) {
        for (const u of textUrlMatch) addCandidate(u);
      }
    }

    if (bodyText) {
      const plainUrls = bodyText.match(/https?:\/\/[^\s<>"')\]]+/gi);
      if (plainUrls) {
        for (const u of plainUrls) addCandidate(u);
      }
    }

    return urls;
  }

  function decorateOpenedEmail(bodyEl, response, msgId) {
    window.CyberSecurDomGuard.injectWarningBanner(
      bodyEl,
      SOURCE_LABEL,
      response,
      `gm_${hashText(msgId)}`
    );
    window.CyberSecurDomGuard.highlightAndBlockLinks(
      bodyEl,
      response,
      SOURCE_LABEL
    );
  }

  function decorateUnreadRow(rowEl, response) {
    const targetCell =
      rowEl.querySelector('td.a4W span.y6') ||
      rowEl.querySelector('td.a4W span.bog') ||
      rowEl.querySelector('td.a4W, .xT') ||
      rowEl.querySelector('td.xY:not(.oZ-x3)') ||
      rowEl;
    if (!targetCell.querySelector('.cs-inbox-row-tag')) {
      const tag = document.createElement('span');
      tag.className = `cs-inbox-row-tag ${
        response.verdict === 'Dangerous' ? 'cs-danger' : 'cs-warn'
      }`;
      tag.textContent =
        response.verdict === 'Dangerous'
          ? 'CYBERSECUR: DANGEROUS'
          : 'CYBERSECUR: SUSPICIOUS';
      tag.title = (response.reasons || []).join(' | ');
      targetCell.prepend(tag);
    }
  }

  function sendRuntimeInspect(payload, callback) {
    try {
      chrome.runtime.sendMessage(
        {
          type: 'CS_INSPECT_MESSAGE',
          payload,
        },
        (response) => {
          if (chrome.runtime.lastError) {
            logStage('SendError', chrome.runtime.lastError.message, 'warn');
            callback(null);
            return;
          }
          callback(response || null);
        }
      );
    } catch (err) {
      logStage('ContextInvalidated', String(err), 'warn');
      callback(null);
    }
  }

  function inspectOpenedBody(bodyEl) {
    if (!bodyEl || bodyEl.closest('.cs-warning-banner')) return;
    if (bodyEl.parentElement && bodyEl.parentElement.closest('div.a3s')) return;
    if (!isElementVisible(bodyEl)) return;

    const msgContainer =
      bodyEl.closest('div[data-message-id], div.adn, div.h7, div.gs, div[role="listitem"]') ||
      bodyEl.parentElement ||
      bodyEl;

    const headerScope =
      bodyEl.closest('div.adn, div[data-message-id], div.gs, div[role="listitem"]') ||
      msgContainer;
    const senderEl = headerScope.querySelector(
      'span.gD[email], span[email], [data-hovercard-id*="@"]'
    );
    const senderDisplay = senderEl
      ? (senderEl.getAttribute('name') || senderEl.textContent || '').trim()
      : '';
    const senderEmail = senderEl
      ? (
          senderEl.getAttribute('email') ||
          senderEl.getAttribute('data-hovercard-id') ||
          ''
        ).trim()
      : '';

    const mainView = bodyEl.closest('[role="main"]');
    const subjectEl =
      (mainView && mainView.querySelector('h2.hP, h2[data-thread-perm-id]')) ||
      document.querySelector('h2.hP');
    const subject = subjectEl ? (subjectEl.textContent || '').trim() : '';

    const bodyText = extractCleanBodyText(bodyEl);
    const urls = extractGmailUrls(bodyEl, bodyText);
    if (!bodyText && !subject && urls.length === 0) return;

    const stableId =
      msgContainer.getAttribute('data-message-id') ||
      msgContainer.getAttribute('data-legacy-message-id') ||
      bodyEl.getAttribute('data-message-id');
    const contentSig = hashText(
      `${senderEmail}|${subject}|${bodyText.slice(0, 600)}|${urls.join(',')}`
    );
    const msgId = stableId || `gm_open_${contentSig}`;
    const inspectKey = `${msgId}:${contentSig}`;

    if (flaggedResponses.has(inspectKey)) {
      decorateOpenedEmail(bodyEl, flaggedResponses.get(inspectKey), msgId);
      return;
    }

    if (completedKeys.has(inspectKey) || inFlightKeys.has(inspectKey)) return;
    inFlightKeys.add(inspectKey);

    logStage(
      'OpenedEmail',
      `Detected opened Gmail email msgId=${msgId} body=${bodyText.length}ch urls=${urls.length}`
    );

    sendRuntimeInspect(
      {
        source: SOURCE,
        messageId: msgId,
        senderDisplay,
        senderEmail,
        subject,
        text: bodyText.slice(0, 1800),
        urls,
        isUnreadPreview: false,
      },
      (response) => {
        inFlightKeys.delete(inspectKey);
        if (!response || !response.ok || !response.guardRunning) {
          logStage(
            'Deferred',
            `msgId=${msgId} awaiting active guard/token (ok=${Boolean(response?.ok)} guardRunning=${Boolean(response?.guardRunning)} missingToken=${Boolean(response?.missingToken)})`,
            'warn'
          );
          return;
        }
        completedKeys.add(inspectKey);
        logStage(
          'Verdict',
          `msgId=${msgId} verdict=${response.verdict} risk=${response.riskScore || 0} flaggedUrls=${(response.detectedUrls || []).length}`
        );
        if (response.verdict === 'Suspicious' || response.verdict === 'Dangerous') {
          flaggedResponses.set(inspectKey, response);
          decorateOpenedEmail(bodyEl, response, msgId);
        }
      }
    );
  }

  function inspectUnreadInboxRow(rowEl) {
    if (!rowEl || !isElementVisible(rowEl)) return;

    const senderEl = rowEl.querySelector('span.zF[email], span.yP[email], span[email]');
    const senderDisplay = senderEl
      ? (senderEl.getAttribute('name') || senderEl.textContent || '').trim()
      : '';
    const senderEmail = senderEl ? (senderEl.getAttribute('email') || '').trim() : '';
    const subjectEl = rowEl.querySelector('span.bog, span.bqe');
    const snippetEl = rowEl.querySelector('span.y2');
    const subject = subjectEl ? (subjectEl.textContent || '').trim() : '';
    const snippet = snippetEl ? (snippetEl.textContent || '').trim() : '';

    if (!subject && !snippet) return;

    const rowKey = `gm_row_${hashText(`${senderEmail}|${subject}|${snippet}`)}`;
    if (flaggedResponses.has(rowKey)) {
      decorateUnreadRow(rowEl, flaggedResponses.get(rowKey));
      return;
    }

    if (completedKeys.has(rowKey) || inFlightKeys.has(rowKey)) return;
    inFlightKeys.add(rowKey);

    sendRuntimeInspect(
      {
        source: SOURCE,
        messageId: rowKey,
        senderDisplay,
        senderEmail,
        subject,
        text: snippet.slice(0, 600),
        urls: [],
        isUnreadPreview: true,
      },
      (response) => {
        inFlightKeys.delete(rowKey);
        if (!response || !response.ok || !response.guardRunning) {
          return;
        }
        completedKeys.add(rowKey);
        rowEl.setAttribute('data-cs-row-checked', '1');
        if (response.verdict === 'Suspicious' || response.verdict === 'Dangerous') {
          flaggedResponses.set(rowKey, response);
          decorateUnreadRow(rowEl, response);
        }
      }
    );
  }

  function scanGmailDom() {
    window.CyberSecurDomGuard.installClickBlocker();

    // 1. Newly arrived unread rows in Gmail inbox list (pre-open inspection)
    const unreadRows = document.querySelectorAll('tr.zA.zE');
    for (const row of Array.from(unreadRows).slice(0, 20)) {
      inspectUnreadInboxRow(row);
    }

    // 2. Opened/expanded email bodies across standard, split-pane, search & popout views
    const bodies = document.querySelectorAll('div.a3s');
    for (const bodyEl of bodies) {
      inspectOpenedBody(bodyEl);
    }
  }

  function scheduleScan() {
    if (scanTimer) clearTimeout(scanTimer);
    scanTimer = setTimeout(scanGmailDom, 280);
  }

  const observer = new MutationObserver(() => {
    scheduleScan();
  });

  if (document.body) {
    observer.observe(document.body, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['style', 'class', 'aria-expanded', 'aria-hidden'],
    });
    scheduleScan();
  }

  function sendPing(active) {
    try {
      chrome.runtime.sendMessage({ type: 'CS_PAGE_PING', source: SOURCE, active }, () => {
        void chrome.runtime.lastError;
      });
    } catch {
      // ignore if extension context invalidated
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
  window.addEventListener('hashchange', scheduleScan);
  window.addEventListener('popstate', scheduleScan);
  window.addEventListener('pagehide', () => sendPing(false));
})();
