(function () {
  if (window.__CyberSecurGuardLoaded) return;
  window.__CyberSecurGuardLoaded = true;

  const flaggedAnchors = new WeakMap();
  const flaggedUrlRegistry = new Map();

  function unwrapRedirectUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return '';
    try {
      const parsed = new URL(rawUrl);
      const host = parsed.hostname.toLowerCase();
      if (
        (host === 'www.google.com' || host === 'google.com') &&
        parsed.pathname === '/url'
      ) {
        const target =
          parsed.searchParams.get('q') || parsed.searchParams.get('url');
        if (target && /^https?:\/\//i.test(target)) {
          return target;
        }
      }
      if (
        (host === 'l.whatsapp.net' || host === 'l.wl.co') &&
        parsed.searchParams.has('u')
      ) {
        const target = parsed.searchParams.get('u');
        if (target && /^https?:\/\//i.test(target)) {
          return target;
        }
      }
      return rawUrl;
    } catch {
      return rawUrl;
    }
  }

  function normalizeForMatch(url) {
    if (!url) return '';
    return unwrapRedirectUrl(url.trim())
      .replace(/[\u2026.,;!?\])'"]+$/g, '')
      .replace(/\/+$/g, '')
      .toLowerCase();
  }

  function urlMatchesAnyFlagged(candidateUrl, flaggedList) {
    const normCand = normalizeForMatch(candidateUrl);
    if (!normCand) return null;
    for (const flagged of flaggedList) {
      const normFlag = normalizeForMatch(flagged);
      if (!normFlag) continue;
      if (
        normCand === normFlag ||
        normCand.startsWith(normFlag) ||
        normFlag.startsWith(normCand)
      ) {
        return flagged;
      }
      try {
        const cUrl = new URL(normCand);
        const fUrl = new URL(normFlag);
        if (
          cUrl.hostname === fUrl.hostname &&
          (cUrl.pathname === fUrl.pathname ||
            fUrl.pathname === '' ||
            fUrl.pathname === '/' ||
            normFlag.includes('[redacted'))
        ) {
          return flagged;
        }
      } catch {
        // ignore URL parse failure on partial text
      }
    }
    return null;
  }

  function showBlockedModal(info) {
    const existing = document.getElementById('cs-block-modal-overlay');
    if (existing) existing.remove();

    const overlay = document.createElement('div');
    overlay.id = 'cs-block-modal-overlay';
    overlay.className = 'cs-modal-overlay';

    const card = document.createElement('div');
    card.className = 'cs-modal-card';

    const badge = document.createElement('div');
    badge.className = 'cs-modal-badge';
    badge.textContent = `${(info.verdict || 'DANGEROUS').toUpperCase()} LINK BLOCKED BY CYBERSECUR`;

    const title = document.createElement('h3');
    title.className = 'cs-modal-title';
    title.textContent = 'WARNING: DO NOT CLICK THIS LINK';

    const meta = document.createElement('p');
    meta.className = 'cs-modal-meta';
    meta.textContent = `Source: ${info.sourceLabel} · Severity: ${(info.severity || 'high').toUpperCase()} · Pre-Click Protection`;

    const urlBox = document.createElement('div');
    urlBox.className = 'cs-modal-url-box';
    const urlLabel = document.createElement('div');
    urlLabel.className = 'cs-modal-url-label';
    urlLabel.textContent = 'Blocked Destination (Not Opened):';
    const urlCode = document.createElement('code');
    urlCode.className = 'cs-modal-url-code';
    urlCode.textContent = info.url || info.rawHref;
    urlBox.appendChild(urlLabel);
    urlBox.appendChild(urlCode);

    const reason = document.createElement('p');
    reason.className = 'cs-modal-reason';
    reason.textContent = `Reason: ${info.reason || 'Suspicious phishing or impersonation indicators detected.'}`;

    const btnRow = document.createElement('div');
    btnRow.className = 'cs-modal-actions';

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'cs-modal-btn-primary';
    closeBtn.textContent = 'Keep Link Blocked (Recommended)';
    closeBtn.addEventListener('click', () => overlay.remove());

    btnRow.appendChild(closeBtn);
    card.appendChild(badge);
    card.appendChild(title);
    card.appendChild(meta);
    card.appendChild(urlBox);
    card.appendChild(reason);
    card.appendChild(btnRow);
    overlay.appendChild(card);

    overlay.addEventListener('click', (ev) => {
      if (ev.target === overlay) overlay.remove();
    });

    document.body.appendChild(overlay);
  }

  function installClickBlocker() {
    if (window.__CyberSecurClickBlockerInstalled) return;
    window.__CyberSecurClickBlockerInstalled = true;

    const handleNavAttempt = (ev) => {
      const target = ev.target;
      if (!target || typeof target.closest !== 'function') return;
      const anchor = target.closest('a[href]');
      if (!anchor) return;

      let info = flaggedAnchors.get(anchor);
      if (!info) {
        const candidate =
          anchor.getAttribute('data-saferedirecturl') || anchor.href || '';
        const norm = normalizeForMatch(candidate);
        for (const [key, entry] of flaggedUrlRegistry.entries()) {
          if (norm && (norm === key || norm.startsWith(key) || key.startsWith(norm))) {
            info = entry;
            break;
          }
        }
      }

      if (!info) return;

      ev.preventDefault();
      ev.stopPropagation();
      if (typeof ev.stopImmediatePropagation === 'function') {
        ev.stopImmediatePropagation();
      }

      try {
        chrome.runtime.sendMessage({
          type: 'CS_CLICK_BLOCKED',
          url: info.url,
          source: info.sourceLabel,
        });
      } catch {
        // ignore if extension reloaded
      }

      showBlockedModal(info);
    };

    document.addEventListener('click', handleNavAttempt, true);
    document.addEventListener('auxclick', handleNavAttempt, true);
  }

  function highlightAndBlockLinks(container, response, sourceLabel) {
    if (!container || !response) return;
    const flaggedUrls = response.detectedUrls || [];
    if (!flaggedUrls.length) return;

    installClickBlocker();
    const reasonText = (response.reasons || []).join(' | ') || response.alertTitle || 'Suspicious URL detected';

    for (const u of flaggedUrls) {
      flaggedUrlRegistry.set(normalizeForMatch(u), {
        url: u,
        rawHref: u,
        verdict: response.verdict,
        severity: response.severity,
        reason: reasonText,
        sourceLabel,
      });
    }

    const anchors = container.querySelectorAll('a[href]');
    for (const anchor of anchors) {
      const candidate =
        anchor.getAttribute('data-saferedirecturl') || anchor.getAttribute('href') || anchor.href || '';
      const matched = urlMatchesAnyFlagged(candidate, flaggedUrls);
      if (!matched) continue;

      flaggedAnchors.set(anchor, {
        url: matched,
        rawHref: candidate,
        verdict: response.verdict,
        severity: response.severity,
        reason: reasonText,
        sourceLabel,
      });

      if (!anchor.classList.contains('cs-flagged-link')) {
        anchor.classList.add('cs-flagged-link');
        anchor.setAttribute('data-cs-blocked', '1');
        anchor.title = `CYBERSECUR WARNING (${response.verdict}): ${reasonText}`;

        const tag = document.createElement('span');
        tag.className = 'cs-inline-risk-tag';
        tag.textContent =
          response.verdict === 'Dangerous'
            ? 'CYBERSECUR BLOCKED LINK'
            : 'CYBERSECUR SUSPICIOUS LINK';
        anchor.insertAdjacentElement('afterend', tag);
      }
    }
  }

  function injectWarningBanner(container, sourceLabel, response, bannerKey) {
    if (!container || !response) return;
    if (
      container.querySelector(`[data-cs-banner-key="${bannerKey}"]`) ||
      container.getAttribute('data-cs-banner-attached') === bannerKey
    ) {
      return;
    }
    container.setAttribute('data-cs-banner-attached', bannerKey);

    const isDanger = response.verdict === 'Dangerous';
    const banner = document.createElement('div');
    banner.className = `cs-warning-banner ${isDanger ? 'cs-danger' : 'cs-warn'}`;
    banner.setAttribute('data-cs-banner-key', bannerKey);

    const head = document.createElement('div');
    head.className = 'cs-banner-head';
    head.textContent = isDanger
      ? 'DANGEROUS MESSAGE DETECTED'
      : 'SUSPICIOUS MESSAGE DETECTED';

    const meta = document.createElement('div');
    meta.className = 'cs-banner-meta';
    meta.textContent = `Source: ${sourceLabel} · Threat Severity: ${(response.severity || 'medium').toUpperCase()} · Pre-Click Detection Active`;

    const reason = document.createElement('div');
    reason.className = 'cs-banner-reason';
    reason.textContent = `Reason: ${(response.reasons || []).join(' | ') || response.alertTitle || 'Suspicious indicators found'}`;

    banner.appendChild(head);
    banner.appendChild(meta);
    banner.appendChild(reason);

    if (response.detectedUrls && response.detectedUrls.length > 0) {
      const warn = document.createElement('div');
      warn.className = 'cs-banner-url-warn';
      warn.textContent = `WARNING: DO NOT CLICK THIS LINK (${response.detectedUrls.join(', ')})`;
      banner.appendChild(warn);
    }

    container.prepend(banner);
  }

  window.CyberSecurDomGuard = {
    unwrapRedirectUrl,
    highlightAndBlockLinks,
    injectWarningBanner,
    installClickBlocker,
  };
})();
