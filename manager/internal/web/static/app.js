for (const button of document.querySelectorAll('[data-open]')) {
  button.addEventListener('click', () => {
    const dialog = document.getElementById(button.dataset.open);
    const form = dialog.querySelector('form');
    form.reset();
    if (button.dataset.account) {
      dialog.querySelector('[data-account-label]').textContent = button.dataset.account;
      form.elements.username.value = button.dataset.account;
    }
    for (const [field, key] of Object.entries({
      max_sessions: 'maxSessions', upload_mbps: 'uploadMbps',
      download_mbps: 'downloadMbps', preferred_ip: 'preferredIp',
      pptp_preferred_ip: 'pptpPreferredIp',
    })) {
      if (button.dataset[key] !== undefined && form.elements[field]) form.elements[field].value = button.dataset[key];
    }
    dialog.showModal();
  });
}

for (const button of document.querySelectorAll('[data-close]')) {
  button.addEventListener('click', () => button.closest('dialog').close());
}

for (const form of document.querySelectorAll('form[data-auto-submit]')) {
  form.addEventListener('change', () => form.submit());
}

const restartButton = document.getElementById('restart-settings');
if (restartButton) {
  const status = document.getElementById('restart-status');
  restartButton.addEventListener('click', async () => {
    if (!window.confirm('重启会短暂断开所有 VPN 连接。现在重启？')) return;
    restartButton.disabled = true;
    status.textContent = '正在请求重启…';
    try {
      const response = await fetch('/settings/restart', { method: 'POST', redirect: 'manual' });
      if (response.type === 'opaqueredirect') {
        window.location.assign('/login');
        return;
      }
      if (response.status !== 202) {
        status.textContent = (await response.text()).trim();
        restartButton.disabled = false;
        return;
      }
    } catch {
      status.textContent = '未收到重启回执，请刷新页面确认服务状态。';
      restartButton.disabled = false;
      return;
    }

    status.textContent = '正在重启…';
    const deadline = Date.now() + 45000;
    while (Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 1500));
      try {
        const response = await fetch('/login', { redirect: 'manual', signal: AbortSignal.timeout(2000) });
        if (response.ok || response.type === 'opaqueredirect') {
          window.location.assign(response.type === 'opaqueredirect' ? '/settings' : '/login');
          return;
        }
      } catch {
        // The listener is temporarily unavailable during restart.
      }
    }
    status.textContent = '等待服务恢复超时，请查看容器日志。';
  });
}

function formatSpeed(bitsPerSecond) {
  if (bitsPerSecond >= 1e9) return (bitsPerSecond / 1e9).toFixed(2) + ' Gbps';
  if (bitsPerSecond >= 1e6) return (bitsPerSecond / 1e6).toFixed(2) + ' Mbps';
  if (bitsPerSecond >= 1e3) return (bitsPerSecond / 1e3).toFixed(1) + ' Kbps';
  return Math.round(bitsPerSecond) + ' bps';
}

function showSpeeds(row, current, previous, seconds) {
  let upload = 0;
  let download = 0;
  let measured = false;
  for (const [child, counter] of Object.entries(current || {})) {
    const before = previous?.[child];
    if (!before || counter.upload < before.upload || counter.download < before.download) continue;
    upload += counter.upload - before.upload;
    download += counter.download - before.download;
    measured = true;
  }
  row.querySelector('[data-upload]').textContent = measured ? formatSpeed(upload * 8 / seconds) : '—';
  row.querySelector('[data-download]').textContent = measured ? formatSpeed(download * 8 / seconds) : '—';
}

function pollWhileVisible(refresh, onVisibilityChange) {
  let timer;
  let refreshing = false;

  async function poll() {
    if (document.hidden || refreshing) return;
    refreshing = true;
    try {
      await refresh();
    } finally {
      refreshing = false;
      if (!document.hidden) timer = setTimeout(poll, 2000);
    }
  }

  document.addEventListener('visibilitychange', () => {
    clearTimeout(timer);
    onVisibilityChange?.();
    poll();
  });
  if (!document.hidden) timer = setTimeout(poll, 2000);
}

const sessionList = document.getElementById('session-list');
if (sessionList) {
  const rowTemplate = document.getElementById('session-row-template');
  const empty = document.getElementById('session-empty');
  const count = document.getElementById('session-count');
  const error = document.getElementById('session-error');
  const rows = new Map(Array.from(sessionList.querySelectorAll('[data-traffic-session]'),
    row => [row.dataset.trafficSession, row]));
  let previous = new Map();
  let sampledAt = 0;

  pollWhileVisible(async () => {
    try {
      const response = await fetch('/sessions/traffic', { redirect: 'error' });
      if (!response.ok) throw new Error('Traffic request failed');
      const sessions = await response.json();
      if (document.hidden) return;
      const now = performance.now();
      const current = new Map();
      for (const session of sessions) {
        const proto = session.protocol || 'ikev2';
        const sessionKey = proto + ':' + session.id;
        let row = rows.get(sessionKey);
        if (!row) {
          row = rowTemplate.content.firstElementChild.cloneNode(true);
          row.dataset.trafficSession = sessionKey;
          sessionList.insertBefore(row, empty);
          rows.set(sessionKey, row);
        }
        row.querySelector('[data-session-account]').textContent = session.account;
        const protoCell = row.querySelector('[data-session-protocol]');
        if (protoCell) protoCell.textContent = proto === 'pptp' ? 'PPTP' : 'IKEv2';
        row.querySelector('[data-session-address]').textContent = session.address;
        row.querySelector('[data-session-peer]').textContent = session.peer;
        showSpeeds(row, session.traffic, previous.get(sessionKey), (now - sampledAt) / 1000);
        current.set(sessionKey, session.traffic);
      }
      for (const [id, row] of rows) {
        if (current.has(id)) continue;
        row.remove();
        rows.delete(id);
      }
      empty.hidden = sessions.length > 0;
      empty.firstElementChild.textContent = '当前没有在线连接。';
      count.textContent = sessions.length;
      error.hidden = true;
      previous = current;
      sampledAt = now;
    } catch {
      previous.clear();
      for (const row of rows.values()) showSpeeds(row, null, null, 1);
      empty.firstElementChild.textContent = '在线会话暂不可用。';
      count.textContent = '—';
      error.hidden = false;
    }
  }, () => previous.clear());
} else if (document.getElementById('session-count')) {
  const count = document.getElementById('session-count');
  const error = document.getElementById('session-error');
  const cells = Array.from(document.querySelectorAll('[data-connection-account]'),
    cell => [cell.dataset.connectionAccount.toLowerCase(), cell]);

  pollWhileVisible(async () => {
    try {
      const response = await fetch('/accounts/connections', { redirect: 'error' });
      if (!response.ok) throw new Error('Connection count request failed');
      const { total, counts } = await response.json();
      if (document.hidden) return;
      count.textContent = total;
      for (const [name, cell] of cells) {
        cell.textContent = Object.hasOwn(counts, name) ? counts[name] : 0;
      }
      error.hidden = true;
    } catch {
      if (document.hidden) return;
      count.textContent = '—';
      for (const [, cell] of cells) cell.textContent = '—';
      error.hidden = false;
    }
  });
}
const vpnMode = document.querySelector('select[name="VPN_MODE"]');
if (vpnMode) {
  const modeSections = document.querySelectorAll('[data-vpn-mode]');
  function showSelectedMode() {
    for (const section of modeSections) {
      section.hidden = section.dataset.vpnMode !== vpnMode.value;
    }
  }
  vpnMode.addEventListener('change', showSelectedMode);
  showSelectedMode();
}
const dnsRows = document.getElementById('dns-rows');
if (dnsRows) {
  const dnsTemplate = document.getElementById('dns-row-template');
  document.getElementById('add-dns').addEventListener('click', () => {
    const row = dnsTemplate.content.cloneNode(true);
    const input = row.querySelector('input');
    dnsRows.append(row);
    input.focus();
  });
  dnsRows.addEventListener('click', event => {
    const button = event.target.closest('[data-remove-dns]');
    if (!button) return;
    const row = button.closest('.dns-row');
    const next = row.nextElementSibling || row.previousElementSibling;
    if (next) {
      row.remove();
      next.querySelector('input').focus();
    } else {
      const input = row.querySelector('input');
      input.value = '';
      input.focus();
    }
  });
}

const trafficView = document.getElementById('traffic-view');
if (trafficView) {
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const rangeButtons = Array.from(trafficView.querySelectorAll('[data-traffic-range]'));
  const refreshButton = document.getElementById('traffic-refresh');
  const errorBox = document.getElementById('traffic-error');
  const totalLabel = document.getElementById('traffic-total-label');
  const totalEl = document.getElementById('traffic-total');
  const splitEl = document.getElementById('traffic-split');
  const avgEl = document.getElementById('traffic-avg');
  const peakEl = document.getElementById('traffic-peak');
  const activeEl = document.getElementById('traffic-active');
  const topEl = document.getElementById('traffic-top');
  const chip = document.getElementById('traffic-account-chip');
  const chipName = document.getElementById('traffic-chip-name');
  const chipClear = document.getElementById('traffic-chip-clear');
  const chart = document.getElementById('traffic-chart');
  const tooltip = document.getElementById('traffic-tooltip');
  const tbody = document.getElementById('traffic-accounts');
  const rangeTitles = { today: '今日流量', '7d': '近 7 天流量', month: '本月流量', all: '累计流量' };
  let currentRange = 'month';
  let selectedAccount = '';
  let requestSeq = 0;

  function formatBytes(bytes) {
    if (!bytes) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    let value = bytes;
    while (value >= 1024 && i < units.length - 1) {
      value /= 1024;
      i++;
    }
    const fixed = value >= 100 ? value.toFixed(0) : value >= 10 ? value.toFixed(1) : value.toFixed(2);
    return fixed + ' ' + units[i];
  }

  function svgEl(tag, attrs) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
    return el;
  }

  function renderChart(series) {
    chart.replaceChildren();
    tooltip.classList.remove('show');
    const W = 840, H = 210, padL = 58, padR = 12, padT = 14, padB = 30;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const list = series && series.length ? series : [{ label: '今日', upload: 0, download: 0 }];
    const maxVal = Math.max(1, ...list.map(pt => pt.upload + pt.download)) * 1.12;

    for (let i = 0; i <= 3; i++) {
      const y = padT + (plotH * i) / 3;
      chart.append(svgEl('line', { x1: padL, y1: y, x2: W - padR, y2: y, stroke: '#e9eee8', 'stroke-width': 1 }));
      const txt = svgEl('text', { x: padL - 8, y: y + 4, 'text-anchor': 'end', fill: '#56645d', 'font-size': 11 });
      txt.textContent = formatBytes(maxVal * (1 - i / 3));
      chart.append(txt);
    }

    const slotW = plotW / list.length;
    const barW = Math.min(34, Math.max(8, slotW * 0.48));
    const hoverW = Math.min(slotW, barW + 24);
    const labelStep = list.length > 16 ? Math.ceil(list.length / 10) : 1;

    list.forEach((pt, idx) => {
      const cx = padL + slotW * (idx + 0.5);
      const x = cx - barW / 2;
      const downH = (pt.download / maxVal) * plotH;
      const upH = (pt.upload / maxVal) * plotH;
      const downY = padT + plotH - downH;
      const upY = downY - upH;
      const g = svgEl('g', { class: 'bar-group' });
      g.append(svgEl('rect', { class: 'bar-hover-bg', x: cx - hoverW / 2, y: padT, width: hoverW, height: plotH, rx: 6 }));
      if (downH > 0) g.append(svgEl('rect', { x, y: downY, width: barW, height: downH, fill: '#235743', rx: 2 }));
      if (upH > 0) g.append(svgEl('rect', { x, y: upY, width: barW, height: upH, fill: '#8bb8a2', rx: 2 }));
      if (idx % labelStep === 0 || idx === list.length - 1) {
        const label = svgEl('text', { x: cx, y: H - 8, 'text-anchor': 'middle', fill: '#56645d', 'font-size': 11 });
        label.textContent = pt.label;
        g.append(label);
      }
      g.addEventListener('mouseenter', () => {
        const rect = g.getBoundingClientRect();
        const wrap = chart.parentElement.getBoundingClientRect();
        tooltip.replaceChildren();
        const title = document.createElement('strong');
        title.textContent = pt.label;
        tooltip.append(title, document.createElement('br'),
          `下载 ${formatBytes(pt.download)}`, document.createElement('br'),
          `上传 ${formatBytes(pt.upload)}`, document.createElement('br'),
          `合计 ${formatBytes(pt.upload + pt.download)}`);
        tooltip.style.left = `${rect.left - wrap.left + rect.width / 2}px`;
        tooltip.classList.add('show');
      });
      g.addEventListener('mouseleave', () => tooltip.classList.remove('show'));
      chart.append(g);
    });
  }

  function renderAccounts(items) {
    tbody.replaceChildren();
    if (!items || !items.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 5;
      td.className = 'empty';
      td.textContent = '暂无流量记录。';
      tr.append(td);
      tbody.append(tr);
      return;
    }
    const grandTotal = items.reduce((sum, item) => sum + item.total, 0);
    for (const item of items) {
      const tr = document.createElement('tr');
      if (selectedAccount && selectedAccount.toLowerCase() === item.name.toLowerCase()) tr.className = 'selected';
      tr.addEventListener('click', () => {
        selectedAccount = selectedAccount.toLowerCase() === item.name.toLowerCase() ? '' : item.name;
        loadTraffic();
      });

      const nameTd = document.createElement('td');
      const strong = document.createElement('strong');
      strong.textContent = item.name;
      nameTd.append(strong);
      if (item.online) {
        const pill = document.createElement('span');
        pill.className = 'pill active online-pill';
        pill.append(document.createElement('i'), '在线');
        nameTd.append(pill);
      }

      const upTd = document.createElement('td');
      upTd.className = 'num';
      upTd.dataset.label = '上传';
      upTd.textContent = formatBytes(item.upload);

      const downTd = document.createElement('td');
      downTd.className = 'num';
      downTd.dataset.label = '下载';
      downTd.textContent = formatBytes(item.download);

      const sumTd = document.createElement('td');
      sumTd.className = 'num';
      sumTd.dataset.label = '合计';
      const sumStrong = document.createElement('strong');
      sumStrong.textContent = formatBytes(item.total);
      sumTd.append(sumStrong);

      const pct = grandTotal > 0 ? Math.round((item.total / grandTotal) * 100) : 0;
      const barTd = document.createElement('td');
      barTd.className = 'bar-cell';
      barTd.dataset.label = '占比';
      const wrap = document.createElement('div');
      wrap.className = 'share-wrap';
      const track = document.createElement('div');
      track.className = 'share-track';
      const fill = document.createElement('div');
      fill.className = 'share-fill';
      fill.style.width = `${pct}%`;
      track.append(fill);
      const pctSpan = document.createElement('span');
      pctSpan.className = 'share-pct';
      pctSpan.textContent = `${pct}%`;
      wrap.append(track, pctSpan);
      barTd.append(wrap);

      tr.append(nameTd, upTd, downTd, sumTd, barTd);
      tbody.append(tr);
    }
  }

  async function loadTraffic() {
    const seq = ++requestSeq;
    const params = new URLSearchParams({ range: currentRange });
    if (selectedAccount) params.set('account', selectedAccount);
    try {
      const response = await fetch(`/traffic/data?${params}`, { redirect: 'error' });
      if (!response.ok) throw new Error('Traffic data request failed');
      const data = await response.json();
      if (seq !== requestSeq) return;
      errorBox.hidden = true;
      const total = data.total_upload + data.total_download;
      const baseTitle = rangeTitles[data.range] || '总流量';
      totalLabel.textContent = data.account ? `${data.account} · ${baseTitle}` : baseTitle;
      totalEl.textContent = formatBytes(total);
      splitEl.textContent = `上传 ${formatBytes(data.total_upload)} · 下载 ${formatBytes(data.total_download)}`;
      avgEl.textContent = formatBytes(data.average);
      peakEl.textContent = data.peak_total > 0 ? `峰值 ${formatBytes(data.peak_total)}（${data.peak_label}）` : '峰值 —';
      activeEl.textContent = `${data.active_accounts} / ${data.total_accounts}`;
      topEl.textContent = data.top_account ? `最高 ${data.top_account}` : '—';
      chip.hidden = !data.account;
      chipName.textContent = data.account || '';
      renderChart(data.series);
      renderAccounts(data.accounts);
    } catch {
      if (seq !== requestSeq) return;
      errorBox.hidden = false;
    }
  }

  for (const button of rangeButtons) {
    button.addEventListener('click', () => {
      currentRange = button.dataset.trafficRange;
      for (const b of rangeButtons) b.classList.toggle('active', b === button);
      loadTraffic();
    });
  }
  chipClear.addEventListener('click', () => {
    selectedAccount = '';
    loadTraffic();
  });
  refreshButton.addEventListener('click', loadTraffic);
  loadTraffic();
}
