const BRIDGE_BASE = 'http://127.0.0.1:47821';
const EXT_VERSION = chrome.runtime.getManifest().version;
const ACTIVE_PAGE_TTL_MS = 95000;
const HEARTBEAT_ALARM = 'cs_heartbeat_alarm';
const MAX_DIAG_LOGS = 40;

function detectBrowserName() {
  const ua = navigator.userAgent || '';
  if (ua.includes('Edg/')) return 'Microsoft Edge';
  if (ua.includes('Chrome/')) return 'Google Chrome';
  return 'Chromium Browser';
}

function sessionArea() {
  return chrome.storage.session || chrome.storage.local;
}

async function appendDiagLog(stage, detail, level = 'info') {
  const prefix = `[CyberSecur][SW][${stage}] ${detail}`;
  if (level === 'error') console.error(prefix);
  else if (level === 'warn') console.warn(prefix);
  else console.info(prefix);

  try {
    const data = await chrome.storage.local.get(['diagnosticLogs']);
    const list = Array.isArray(data.diagnosticLogs) ? data.diagnosticLogs : [];
    list.unshift({
      timestamp: new Date().toISOString(),
      stage,
      level,
      detail: String(detail).slice(0, 260),
    });
    await chrome.storage.local.set({
      diagnosticLogs: list.slice(0, MAX_DIAG_LOGS),
    });
  } catch {
    // ignore storage quota errors
  }
}

async function getSessionState() {
  const store = sessionArea();
  const data = await store.get(['activeTabs', 'pendingBlockedClicksDelta']);
  const activeTabs = data.activeTabs || { whatsapp_web: {}, gmail: {} };
  if (!activeTabs.whatsapp_web) activeTabs.whatsapp_web = {};
  if (!activeTabs.gmail) activeTabs.gmail = {};
  return {
    activeTabs,
    pendingBlockedClicksDelta: Number(data.pendingBlockedClicksDelta || 0),
  };
}

async function saveSessionState(activeTabs, pendingBlockedClicksDelta) {
  const store = sessionArea();
  await store.set({ activeTabs, pendingBlockedClicksDelta });
}

function pruneAndCheckActive(tabMap, now) {
  let anyActive = false;
  for (const [tabId, ts] of Object.entries(tabMap || {})) {
    if (typeof ts === 'number' && now - ts < ACTIVE_PAGE_TTL_MS) {
      anyActive = true;
    } else {
      delete tabMap[tabId];
    }
  }
  return anyActive;
}

async function touchSourceTab(source, tabId, active) {
  if (source !== 'whatsapp_web' && source !== 'gmail') return;
  const key = tabId != null ? String(tabId) : 'default';
  const sess = await getSessionState();
  if (active) {
    sess.activeTabs[source][key] = Date.now();
  } else {
    delete sess.activeTabs[source][key];
  }
  await saveSessionState(sess.activeTabs, sess.pendingBlockedClicksDelta);
}

async function getConfig() {
  const data = await chrome.storage.local.get([
    'bridgeToken',
    'enabled',
    'stats',
    'diagnosticLogs',
  ]);
  return {
    bridgeToken: (data.bridgeToken || '').trim(),
    enabled: data.enabled !== false,
    diagnosticLogs: Array.isArray(data.diagnosticLogs) ? data.diagnosticLogs : [],
    stats: data.stats || {
      inspectedCount: 0,
      threatsCount: 0,
      blockedClicksCount: 0,
      lastInspectedAt: null,
      lastConnectedAt: null,
      lastError: null,
      guardRunning: false,
      connected: false,
    },
  };
}

async function saveStats(patch) {
  const { stats } = await getConfig();
  const next = { ...stats, ...patch };
  await chrome.storage.local.set({ stats: next });
  return next;
}

async function sendHeartbeat() {
  const cfg = await getConfig();
  const sess = await getSessionState();
  const now = Date.now();
  const waActive = cfg.enabled && pruneAndCheckActive(sess.activeTabs.whatsapp_web, now);
  const gmActive = cfg.enabled && pruneAndCheckActive(sess.activeTabs.gmail, now);
  await saveSessionState(sess.activeTabs, sess.pendingBlockedClicksDelta);

  if (!cfg.bridgeToken) {
    await saveStats({
      connected: false,
      guardRunning: false,
      lastError: 'Pairing token not set. Copy it from CyberSecur -> Sources & Live Guard.',
    });
    return {
      ok: false,
      reason: 'missing_token',
      whatsappWebActive: waActive,
      gmailActive: gmActive,
    };
  }

  const delta = sess.pendingBlockedClicksDelta;
  if (delta > 0) {
    await saveSessionState(sess.activeTabs, 0);
  }

  try {
    const res = await fetch(`${BRIDGE_BASE}/api/v1/heartbeat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CyberSecur-Token': cfg.bridgeToken,
      },
      body: JSON.stringify({
        browser: detectBrowserName(),
        extensionVersion: EXT_VERSION,
        whatsappWebActive: waActive,
        gmailActive: gmActive,
        blockedClicksDelta: delta,
      }),
    });

    if (res.status === 401) {
      if (delta > 0) {
        const cur = await getSessionState();
        await saveSessionState(cur.activeTabs, cur.pendingBlockedClicksDelta + delta);
      }
      await appendDiagLog('Heartbeat', '401 Unauthorized (token mismatch)', 'warn');
      await saveStats({
        connected: false,
        guardRunning: false,
        lastError: 'Invalid pairing token. Copy the current token from CyberSecur Live Guard.',
      });
      return { ok: false, reason: 'unauthorized', whatsappWebActive: waActive, gmailActive: gmActive };
    }

    if (!res.ok) {
      if (delta > 0) {
        const cur = await getSessionState();
        await saveSessionState(cur.activeTabs, cur.pendingBlockedClicksDelta + delta);
      }
      await appendDiagLog('Heartbeat', `Bridge returned HTTP ${res.status}`, 'error');
      await saveStats({
        connected: false,
        lastError: `Bridge HTTP ${res.status}`,
      });
      return { ok: false, reason: 'http_error', whatsappWebActive: waActive, gmailActive: gmActive };
    }

    const data = await res.json();
    await saveStats({
      connected: true,
      guardRunning: Boolean(data.guardRunning),
      lastConnectedAt: new Date().toISOString(),
      lastError: null,
    });
    return {
      ok: true,
      guardRunning: Boolean(data.guardRunning),
      status: data.status,
      whatsappWebActive: waActive,
      gmailActive: gmActive,
    };
  } catch (err) {
    if (delta > 0) {
      const cur = await getSessionState();
      await saveSessionState(cur.activeTabs, cur.pendingBlockedClicksDelta + delta);
    }
    if (cfg.stats.connected || !cfg.stats.lastError) {
      await appendDiagLog('Heartbeat', `Desktop bridge unreachable on ${BRIDGE_BASE}: ${String(err)}`, 'warn');
    }
    await saveStats({
      connected: false,
      guardRunning: false,
      lastError: 'CyberSecur desktop app is not reachable on 127.0.0.1:47821.',
    });
    return {
      ok: false,
      reason: String(err),
      whatsappWebActive: waActive,
      gmailActive: gmActive,
    };
  }
}

async function inspectMessage(payload, tabId) {
  const cfg = await getConfig();
  if (!cfg.enabled) {
    return { ok: false, disabled: true, guardRunning: false, verdict: 'Safe', detectedUrls: [], reasons: [] };
  }

  await touchSourceTab(payload.source, tabId, true);

  if (!cfg.bridgeToken) {
    await appendDiagLog('Inspect', `Skipped ${payload.source}: missing pairing token`, 'warn');
    await saveStats({
      connected: false,
      guardRunning: false,
      lastError: 'Pairing token not set. Copy it from CyberSecur -> Sources & Live Guard.',
    });
    return { ok: false, missingToken: true, guardRunning: false, verdict: 'Safe', detectedUrls: [], reasons: [] };
  }

  const urlsCount = Array.isArray(payload.urls) ? payload.urls.length : 0;
  const textLen = (payload.text || '').length;

  try {
    const res = await fetch(`${BRIDGE_BASE}/api/v1/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CyberSecur-Token': cfg.bridgeToken,
      },
      body: JSON.stringify({
        source: payload.source,
        messageId: payload.messageId || null,
        browser: detectBrowserName(),
        senderDisplay: payload.senderDisplay || null,
        senderEmail: payload.senderEmail || null,
        subject: payload.subject || null,
        text: (payload.text || '').slice(0, 1800),
        urls: Array.isArray(payload.urls) ? payload.urls.slice(0, 30) : [],
        isUnreadPreview: Boolean(payload.isUnreadPreview),
      }),
    });

    if (!res.ok) {
      const msg =
        res.status === 401
          ? 'Invalid pairing token. Copy the current token from CyberSecur Live Guard.'
          : `Inspection error HTTP ${res.status}`;
      await appendDiagLog('Inspect', `${payload.source} HTTP ${res.status}: ${msg}`, 'error');
      await saveStats({
        connected: res.status !== 401,
        lastError: msg,
      });
      return { ok: false, guardRunning: false, verdict: 'Safe', detectedUrls: [], reasons: [] };
    }

    const data = await res.json();
    const { stats } = await getConfig();
    const guardRunning = Boolean(data.guardRunning);
    const isThreat = data.verdict === 'Suspicious' || data.verdict === 'Dangerous';

    await appendDiagLog(
      'Inspect',
      `source=${payload.source} body=${textLen}ch urls=${urlsCount} -> guardRunning=${guardRunning} verdict=${data.verdict} risk=${data.riskScore || 0}${data.deduplicated ? ' (deduped)' : ''}`,
      isThreat ? 'warn' : 'info'
    );

    await saveStats({
      connected: true,
      guardRunning,
      lastConnectedAt: new Date().toISOString(),
      lastInspectedAt: guardRunning ? new Date().toISOString() : stats.lastInspectedAt,
      inspectedCount: (stats.inspectedCount || 0) + (guardRunning ? 1 : 0),
      threatsCount:
        (stats.threatsCount || 0) + (guardRunning && isThreat && !data.deduplicated ? 1 : 0),
      lastError: null,
    });
    return data;
  } catch (err) {
    await appendDiagLog('Inspect', `Failed contacting ${BRIDGE_BASE} for ${payload.source}: ${String(err)}`, 'error');
    await saveStats({
      connected: false,
      guardRunning: false,
      lastError: 'CyberSecur desktop app is not reachable on 127.0.0.1:47821.',
    });
    return { ok: false, guardRunning: false, reason: String(err), verdict: 'Safe', detectedUrls: [], reasons: [] };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg !== 'object') return false;
  const tabId = sender?.tab?.id;

  if (msg.type === 'CS_PAGE_PING') {
    touchSourceTab(msg.source, tabId, Boolean(msg.active))
      .then(() => sendHeartbeat())
      .then(sendResponse);
    return true;
  }

  if (msg.type === 'CS_INSPECT_MESSAGE') {
    inspectMessage(msg.payload || {}, tabId).then(sendResponse);
    return true;
  }

  if (msg.type === 'CS_CLICK_BLOCKED') {
    (async () => {
      const sess = await getSessionState();
      await saveSessionState(sess.activeTabs, sess.pendingBlockedClicksDelta + 1);
      const { stats } = await getConfig();
      await saveStats({
        blockedClicksCount: (stats.blockedClicksCount || 0) + 1,
      });
      await appendDiagLog('ClickBlocked', `Prevented navigation in ${msg.source || 'browser'}`, 'warn');
      await sendHeartbeat();
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (msg.type === 'CS_POPUP_REFRESH') {
    sendHeartbeat().then(async (hb) => {
      const cfg = await getConfig();
      sendResponse({
        ...cfg,
        heartbeat: hb,
        whatsappWebActive: Boolean(hb.whatsappWebActive),
        gmailActive: Boolean(hb.gmailActive),
      });
    });
    return true;
  }

  if (msg.type === 'CS_SET_TOKEN') {
    chrome.storage.local
      .set({ bridgeToken: (msg.token || '').trim() })
      .then(() => appendDiagLog('Pairing', 'Saved pairing token and verified bridge connection'))
      .then(() => sendHeartbeat())
      .then(async (hb) => {
        const cfg = await getConfig();
        sendResponse({
          ...cfg,
          heartbeat: hb,
          whatsappWebActive: Boolean(hb.whatsappWebActive),
          gmailActive: Boolean(hb.gmailActive),
        });
      });
    return true;
  }

  if (msg.type === 'CS_CLEAR_DIAG') {
    chrome.storage.local.set({ diagnosticLogs: [] }).then(() => {
      sendResponse({ ok: true });
    });
    return true;
  }

  return false;
});

if (chrome.tabs?.onRemoved) {
  chrome.tabs.onRemoved.addListener(async (tabId) => {
    const key = String(tabId);
    const sess = await getSessionState();
    let changed = false;
    if (key in sess.activeTabs.whatsapp_web) {
      delete sess.activeTabs.whatsapp_web[key];
      changed = true;
    }
    if (key in sess.activeTabs.gmail) {
      delete sess.activeTabs.gmail[key];
      changed = true;
    }
    if (changed) {
      await saveSessionState(sess.activeTabs, sess.pendingBlockedClicksDelta);
      await sendHeartbeat();
    }
  });
}

if (chrome.alarms) {
  chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 0.5 });
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === HEARTBEAT_ALARM) {
      sendHeartbeat();
    }
  });
}

if (chrome.runtime?.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    appendDiagLog('Lifecycle', `Extension installed/reloaded v${EXT_VERSION}`);
    sendHeartbeat();
  });
}

if (chrome.runtime?.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    sendHeartbeat();
  });
}

sendHeartbeat();
