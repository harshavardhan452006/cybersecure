function formatTimestamp(iso) {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function renderPopupState(res) {
  const stats = res.stats || {};
  const enabled = res.enabled !== false;
  const connected = Boolean(stats.connected);
  const guardRunning = Boolean(stats.guardRunning);

  const connBadge = document.getElementById('connBadge');
  const guardEngineText = document.getElementById('guardEngineText');
  const waState = document.getElementById('waState');
  const gmState = document.getElementById('gmState');
  const enabledToggle = document.getElementById('enabledToggle');
  const tokenInput = document.getElementById('tokenInput');
  const errorBox = document.getElementById('errorBox');
  const diagList = document.getElementById('diagList');

  enabledToggle.checked = enabled;
  if (res.bridgeToken && !tokenInput.value) {
    tokenInput.value = res.bridgeToken;
  }

  if (!enabled) {
    connBadge.className = 'status-pill pill-warn';
    connBadge.textContent = 'Paused';
    guardEngineText.textContent = 'Extension monitoring is paused by user';
  } else if (connected && guardRunning) {
    connBadge.className = 'status-pill pill-on';
    connBadge.textContent = 'Connected';
    guardEngineText.textContent = 'Desktop Live Guard active on 127.0.0.1:47821';
  } else if (connected) {
    connBadge.className = 'status-pill pill-warn';
    connBadge.textContent = 'Bridge Ready';
    guardEngineText.textContent = 'Connected (Start Live Guard in CyberSecur to scan emails)';
  } else {
    connBadge.className = 'status-pill pill-off';
    connBadge.textContent = 'Disconnected';
    guardEngineText.textContent = 'Waiting for CyberSecur desktop app';
  }

  const waActive = enabled && Boolean(res.whatsappWebActive);
  const gmActive = enabled && Boolean(res.gmailActive);
  waState.textContent = waActive ? 'Monitoring' : 'Standby';
  waState.className = `mini-pill ${waActive ? 'active' : ''}`;
  gmState.textContent = gmActive ? 'Monitoring' : 'Standby';
  gmState.className = `mini-pill ${gmActive ? 'active' : ''}`;

  document.getElementById('inspectedCount').textContent = String(stats.inspectedCount || 0);
  document.getElementById('threatsCount').textContent = String(stats.threatsCount || 0);
  document.getElementById('blockedCount').textContent = String(stats.blockedClicksCount || 0);
  document.getElementById('lastInspectText').textContent = `Last inspection: ${formatTimestamp(
    stats.lastInspectedAt
  )}`;

  if (stats.lastError) {
    errorBox.textContent = stats.lastError;
    errorBox.classList.remove('hidden');
  } else {
    errorBox.textContent = '';
    errorBox.classList.add('hidden');
  }

  const logs = Array.isArray(res.diagnosticLogs) ? res.diagnosticLogs : [];
  diagList.textContent = '';
  if (logs.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'diag-empty';
    empty.textContent = 'No extension events recorded yet.';
    diagList.appendChild(empty);
  } else {
    for (const item of logs.slice(0, 12)) {
      const row = document.createElement('div');
      row.className = `diag-item ${item.level === 'error' ? 'error' : item.level === 'warn' ? 'warn' : ''}`;
      row.textContent = `[${formatTimestamp(item.timestamp)}] [${item.stage}] ${item.detail}`;
      diagList.appendChild(row);
    }
  }
}

function refreshPopup() {
  chrome.runtime.sendMessage({ type: 'CS_POPUP_REFRESH' }, (res) => {
    if (chrome.runtime.lastError || !res) return;
    renderPopupState(res);
  });
}

document.addEventListener('DOMContentLoaded', () => {
  refreshPopup();

  document.getElementById('refreshBtn').addEventListener('click', () => {
    refreshPopup();
  });

  document.getElementById('saveTokenBtn').addEventListener('click', () => {
    const token = (document.getElementById('tokenInput').value || '').trim();
    chrome.runtime.sendMessage({ type: 'CS_SET_TOKEN', token }, (res) => {
      if (chrome.runtime.lastError || !res) return;
      renderPopupState(res);
    });
  });

  document.getElementById('clearDiagBtn').addEventListener('click', () => {
    chrome.runtime.sendMessage({ type: 'CS_CLEAR_DIAG' }, () => {
      refreshPopup();
    });
  });

  document.getElementById('enabledToggle').addEventListener('change', (ev) => {
    const enabled = Boolean(ev.target.checked);
    chrome.storage.local.set({ enabled }, () => {
      refreshPopup();
    });
  });
});
