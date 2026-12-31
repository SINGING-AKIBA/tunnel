/* ============================================================
   Tunnel 客户端控制台 · 交互逻辑
   遵循 Aurora DS 状态规范：骨架屏首屏、细进度条后台刷新、
   分级错误（页面级 / 区块级 / 字段级 / Toast）、离线降级、同步状态芯片
   ============================================================ */
(function () {
  'use strict';
  const A = window.Aurora;
  if (location.hash.startsWith('#launch=')) history.replaceState(null, '', location.pathname);

  /* ---------- 图标注入 ---------- */
  document.querySelectorAll('[data-icon]').forEach((el) => {
    el.innerHTML = A.svg(el.dataset.icon, el.dataset.size ? +el.dataset.size : 18);
  });
  const tt = document.querySelector('[data-theme-toggle]');
  if (tt) tt.innerHTML = A.svg('settings', 18);

  A.initTheme();
  A.initModals();
  A.initOffline();

  /* ---------- 视图切换 ---------- */
  const navItems = document.querySelectorAll('.nav__item[data-view]');
  const panels = document.querySelectorAll('[data-view-panel]');
  let currentView = '';
  let statusRequest = 0;

  function switchView(name) {
    const initial = !currentView;
    const changed = currentView !== name;
    if (currentView === 'wireguard' && changed) closeWireGuardQRScanner();
    if (currentView === 'proxies' && changed) document.getElementById('shareToken').value = '';
    guide.closeMenu();
    currentView = name;
    navItems.forEach((n) => {
      n.classList.toggle('is-active', n.dataset.view === name);
      if (n.dataset.view === name) n.setAttribute('aria-current', 'page');
      else n.removeAttribute('aria-current');
    });
    panels.forEach((p) => {
      const on = p.dataset.viewPanel === name;
      p.classList.toggle('hidden', !on);
      if (on && changed) {
        p.classList.remove('fade-in'); void p.offsetWidth; p.classList.add('fade-in');
        const heading = p.querySelector('h1, .topbar__title');
        heading.tabIndex = -1;
        if (!initial) heading.focus({ preventScroll: true });
        window.scrollTo(0, 0);
      }
    });
    if (name === 'overview') loadOverview();
    if (name === 'proxies') loadProxies();
    if (name === 'config' || !configLoaded) loadConfig().then(refreshGuide);
    else if (name !== 'overview') refreshGuide();
    if (name === 'diagnostics') refreshDiagnostics();
    else clearPairing();
    if (name === 'logs') loadLogs();
  }
  navItems.forEach((n) => n.addEventListener('click', () => switchView(n.dataset.view)));
  document.querySelectorAll('[data-refresh]').forEach((b) => {
    b.addEventListener('click', () => switchView(b.dataset.refresh));
  });

  const diag = (suffix) => document.getElementById('diag' + suffix);
  let pairing = null;
  let diagRequest = 0;
  let diagBusy = false;
  let diagState = {};
  const diagTokens = new Set();
  const maintenance = window.createMaintenance(diag, renderDiagnosticMode);

  function showTokenCount(message) {
    diag('Count').textContent = '已添加 ' + diagTokens.size + ' 台' + (message ? ' · ' + message : '');
    diag('CopyGroup').disabled = diagTokens.size < 2 || !!diag('Part').value;
    diag('AddPart').disabled = diagTokens.size >= 32;
  }

  function clearTokens() {
    diagTokens.clear();
    diag('Part').value = '';
    showTokenCount();
  }

  function addToken() {
    const value = diag('Part').value.trim();
    if (!/^[a-f0-9]{16}\.[a-f0-9]{64}$/.test(value)) {
      showTokenCount('请粘贴一份完整的本机令牌');
      return;
    }
    diag('Part').value = '';
    if (diagTokens.has(value)) return showTokenCount('这份令牌已添加');
    if (diagTokens.size === 32) return showTokenCount('已达到上限');
    diagTokens.add(value);
    showTokenCount();
    diag('Part').focus();
  }

  function clearPairing() {
    pairing = null;
    maintenance.clear();
    clearTokens();
    diag('Group').open = false;
    diag('Password').value = '';
    diag('ApprovePassword').value = '';
    diag('ConfirmPermanent').checked = false;
    diag('AllowDNS').checked = false;
    diag('Pair').classList.add('hidden');
    diag('Remote').classList.add('hidden');
  }

  function renderDiagnosticMode() {
    const remote = diag('Mode').value === 'startPublic';
    const active = !!diagState.address;
    const permanent = remote && diag('Duration').value === 'permanent';
    diag('Local').classList.toggle('hidden', remote);
    diag('Public').classList.toggle('hidden', !remote);
    diag('PermanentOption').classList.toggle('hidden', !permanent);
    diag('RequestOption').classList.toggle('hidden', permanent);
    diag('ConfirmPermanent').required = permanent;
    if (!permanent) diag('ConfirmPermanent').checked = false;
    if (!remote || permanent) diag('AllowDNS').checked = false;
    diag('Name').placeholder = diagState.defaultName || '默认使用本机名称';
    diag('Port').disabled = remote;
    for (const id of ['Mode', 'Name', 'Duration', 'AllowDNS', 'ConfirmPermanent', 'Deny', 'Approve']) diag(id).disabled = diagBusy;
    const planReady = maintenance.render(diagState, remote && !permanent && !active, diagBusy);
    diag('Start').disabled = diagBusy || (remote && !diagState.mcpURL) || (permanent && !diag('ConfirmPermanent').checked) || !planReady;
    diag('Start').textContent = !remote ? '授权 1 小时' : permanent ? '确认永久只读授权' : '授权 ' + diag('Duration').selectedOptions[0].textContent;
    diag('Stop').disabled = diagBusy;
    diag('URL').value = diagState.mcpURL || '';
    diag('Endpoint').classList.toggle('hidden', !diagState.mcpURL || !(active ? diagState.public : remote));
    diag('Hint').textContent = remote
      ? (diagState.unavailable || (permanent ? '仅在同一台电脑、同一服务端身份和公网地址下恢复。' : '控制连接断开或达到所选时限后，本次授权自动失效。'))
      : '下载本机配对文件后，可用 tunnel-mcp 调用只读命令。';
  }

  async function refreshDiagnostics(action) {
    if (diagBusy) return;
    if (action === 'startPublic' && !maintenance.valid()) return;
    const request = ++diagRequest;
    diagBusy = !!action;
    const opts = action ? { method: 'POST', body: { action } } : {};
    if (action === 'start' || action === 'startPublic') {
      if (action === 'start') opts.body.port = Number(diag('Port').value);
      else Object.assign(opts.body, {
        displayName: diag('Name').value.trim(),
        duration: diag('Duration').value,
        allowDNSRequest: diag('AllowDNS').checked,
        confirmPermanent: diag('ConfirmPermanent').checked,
        ...maintenance.payload(),
      });
      opts.body.password = diag('Password').value;
      diag('Password').value = '';
    }
    if (action === 'approveDNS' || action === 'denyDNS') {
      opts.body.requestId = diagState.pendingDNS?.id;
      if (action === 'approveDNS') opts.body.password = diag('ApprovePassword').value;
      diag('ApprovePassword').value = '';
    }
    if (action) renderDiagnosticMode();
    try {
      const data = await A.api('/api/diagnostics', opts);
      if (request !== diagRequest) return;
      const state = data.status || data;
      if (diagState.pendingDNS?.id !== state.pendingDNS?.id) diag('ApprovePassword').value = '';
      diagState = state;
      const active = !!state.address;
      const permanent = state.duration === 'permanent';
      const pending = !!state.pendingDNS;
      const saved = state.remembered && !active;
      if ((data.device || data.bearer) && currentView === 'diagnostics') {
        pairing = { device: data.device, bearer: data.bearer, sessionId: state.sessionId };
      }
      if (action === 'stop' || (pairing && (!active || pairing.sessionId !== state.sessionId))) clearPairing();
      diag('Live').classList.toggle('hidden', !active && !saved);
      diag('Live').classList.toggle('badge--warning', pending || !!saved);
      diag('Live').textContent = pending ? '待确认' : saved ? '已暂停' : '已授权';
      diag('Stop').classList.toggle('hidden', !active && !saved);
      diag('Form').classList.toggle('hidden', active || !!saved);
      diag('Decision').classList.toggle('hidden', !pending);
      if (pending) {
        diag('DecisionHint').textContent = '确认后系统将重新查询域名，可能短暂影响解析。' +
          new Date(state.pendingDNS.expires).toLocaleTimeString() + ' 前未处理将自动失效。';
      }
      diag('Pair').classList.toggle('hidden', !pairing?.device);
      diag('Remote').classList.toggle('hidden', !pairing?.bearer);
      const expires = new Date(state.expires);
      const minutes = Math.max(0, Math.ceil((expires - Date.now()) / 60000));
      const name = state.displayName ? state.displayName + ' · ' : '';
      const scope = permanent ? '永久只读' : '剩余 ' + minutes + ' 分钟';
      diag('State').textContent = active
        ? name + (state.public && !state.confirmed ? '等待服务端确认' : (state.public ? '公网' : '本机') + '已授权 · ' + scope)
        : saved ? name + '永久只读授权已暂停' : '未授权';
      const expiry = permanent ? '重连或重启后自动恢复，只能在本机撤销。' : expires.toLocaleString() + ' 自动关闭。';
      diag('Detail').textContent = state.consentWarning || (active
        ? (state.public ? '' : state.address + ' · ') + expiry + (state.allowDNSRequest ? '允许申请刷新 DNS 缓存，须逐次确认。' : '') +
          (pairing ? '' : '需要新凭据时，请先撤销再授权。')
        : '授权仅对这台电脑生效，可随时撤销。');
      diag('History').textContent = (state.events || []).reverse().map((e) =>
        new Date(e.time).toLocaleTimeString() + '  ' + e.task + '  ' + e.status
      ).join('\n') || '暂无调用记录';
      if (action) diag('Error').textContent = '';
      if (action === 'approveDNS') A.toast('已向系统提交 DNS 缓存刷新请求', 'success');
      if (action === 'denyDNS') A.toast('已拒绝刷新请求', 'success');
      if (action === 'stop') queueMicrotask(() => refreshDiagnostics());
    } catch (err) {
      if (err.code === 401) clearPairing();
      if (request === diagRequest && !handleAuthError(err)) diag('Error').textContent = err.message;
    } finally {
      if (request === diagRequest) {
        diagBusy = false;
        renderDiagnosticMode();
      }
    }
  }

  diag('Mode').addEventListener('change', renderDiagnosticMode);
  diag('Duration').addEventListener('change', renderDiagnosticMode);
  diag('ConfirmPermanent').addEventListener('change', renderDiagnosticMode);
  diag('Decision').addEventListener('submit', (e) => { e.preventDefault(); refreshDiagnostics('approveDNS'); });
  diag('Deny').addEventListener('click', () => refreshDiagnostics('denyDNS'));
  diag('AddPart').addEventListener('click', addToken);
  diag('ClearGroup').addEventListener('click', clearTokens);
  diag('Group').addEventListener('toggle', () => { if (!diag('Group').open) clearTokens(); });
  diag('Part').addEventListener('input', () => showTokenCount());
  diag('Part').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); addToken(); } });
  diag('CopyGroup').addEventListener('click', async () => {
    if (diagTokens.size < 2 || diag('Part').value) return;
    try {
      await navigator.clipboard.writeText([...diagTokens].join('~'));
      clearTokens();
      showTokenCount('合并令牌已复制，页面暂存已清空');
    } catch {
      showTokenCount('复制失败，请允许本机面板写入剪贴板后重试');
    }
  });
  diag('CopyURL').addEventListener('click', () => A.copyText(diag('URL').value));
  diag('CopyToken').addEventListener('click', () => {
    if (pairing?.bearer && (diagState.duration === 'permanent' || Date.parse(diagState.expires) > Date.now())) A.copyText(pairing.bearer);
    else clearPairing();
  });
  diag('Form').addEventListener('submit', (e) => { e.preventDefault(); refreshDiagnostics(diag('Mode').value); });
  diag('Stop').addEventListener('click', () => refreshDiagnostics('stop'));
  diag('Download').addEventListener('click', () => {
    if (!pairing?.device) return;
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([JSON.stringify({ local: pairing.device }, null, 2)], { type: 'application/json' }));
    link.download = 'tunnel-mcp.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  });
  window.addEventListener('pagehide', clearPairing);

  function handleAuthError(err) {
    if (err && err.code === 401) {
      A.toast('登录已过期，正在跳转登录页', 'warning');
      setTimeout(() => { window.location.href = '/'; }, 900);
      return true;
    }
    return false;
  }

  /* ============================================================
     连接状态芯片
     ============================================================ */
  const STATUS_META = {
    unconfigured: { label: '等待设置', dot: 'sync-dot--pending' },
    online:       { label: '服务器在线', dot: '' },
    connecting:   { label: '正在连服务器', dot: 'sync-dot--pending' },
    retrying:     { label: '服务器重连中', dot: 'sync-dot--pending' },
    disconnected: { label: '服务器离线', dot: 'sync-dot--error' },
  };

  function renderStatusChip(status) {
    const reload = document.getElementById('reloadConnBtn');
    if (!reload.hasAttribute('aria-busy')) reload.disabled = status === 'unconfigured';
    const meta = STATUS_META[status] || { label: status || '未知', cls: '', dot: 'sync-dot--error' };
    document.querySelectorAll('[data-sync-chip]').forEach((chip) => {
      const dot = chip.querySelector('.sync-dot');
      if (dot) {
        dot.className = 'sync-dot' + (meta.dot ? ' ' + meta.dot : '');
      }
      const label = chip.querySelector('[data-sync-label]');
      if (label) label.textContent = meta.label;
    });
  }

  function statusBadge(status) {
    const map = {
      unconfigured: '<span class="badge badge--neutral">等待设置</span>',
      online:       '<span class="badge badge--success"><span class="badge__dot"></span>已连接</span>',
      connecting:   '<span class="badge badge--warning"><span class="badge__dot"></span>连接中</span>',
      retrying:     '<span class="badge badge--warning"><span class="badge__dot"></span>重连中</span>',
      disconnected: '<span class="badge badge--error"><span class="badge__dot"></span>已断开</span>',
    };
    return map[status] || '<span class="badge badge--neutral">' + A.escapeHtml(status || '未知') + '</span>';
  }

  /* ============================================================
     概览
     ============================================================ */
  const statGrid = document.getElementById('statGrid');
  const statusBody = document.getElementById('statusBody');
  let overviewFirst = true;

  async function loadOverview() {
    if (overviewFirst) {
      statGrid.innerHTML = A.skeletonStats(4);
      statusBody.innerHTML = '<div style="padding:var(--space-4)">' + A.skeletonRows(1) + '</div>';
    } else {
      A.progressStart();
    }
    try {
      const s = await A.api('/api/status');
      overviewFirst = false;
      renderOverview(s);
    } catch (err) {
      overviewFirst = false;
      if (handleAuthError(err)) return;
      renderStatusChip('disconnected');
      statGrid.innerHTML = '';
      const card = document.createElement('div');
      card.style.gridColumn = '1/-1';
      card.innerHTML = A.errorState({
        title: '无法获取客户端状态',
        desc: '客户端本地服务未响应，请确认 tunnel-client 进程正在运行',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message,
      });
      card.querySelector('[data-retry]').addEventListener('click', loadOverview);
      statGrid.appendChild(card);
      statusBody.innerHTML = '';
    } finally {
      A.progressEnd();
    }
  }

  function renderOverview(s) {
    if (s.needsSetup) s.status = 'unconfigured';
    document.getElementById('versionTag').textContent = 'v' + s.version;
    renderStatusChip(s.status);

    const stats = [
      { icon: 'link', label: '连接状态', html: statusBadge(s.status), hint: s.runId ? '会话 ' + s.runId.slice(0, 12) : '未建立会话' },
      { icon: 'tunnel', label: '端口映射', value: s.proxyOnline + ' / ' + s.proxyTotal, hint: '已建立 / 已配置' },
      { icon: 'download', label: '下行流量', value: A.formatBytes(s.trafficOut), hint: '内网 → 访客', mono: true },
      { icon: 'activity', label: '上行流量', value: A.formatBytes(s.trafficIn), hint: '访客 → 内网', mono: true },
    ];

    statGrid.innerHTML = stats.map((x) =>
      '<div class="stat">' +
      '<div class="stat__row">' +
      '<div class="stat__icon">' + A.svg(x.icon, 19) + '</div>' +
      '<div style="flex:1;min-width:0">' +
      '<div class="stat__label">' + x.label + '</div>' +
      (x.html
        ? '<div style="margin-top:4px">' + x.html + '</div>'
        : '<div class="stat__value' + (x.mono ? ' stat__value--mono' : '') + '">' + A.escapeHtml(x.value) + '</div>') +
      '</div></div>' +
      '<div class="stat__hint">' + A.escapeHtml(x.hint) + '</div>' +
      '</div>'
    ).join('');

    // 连接详情
    let html = '<table class="ui-table"><tbody>' +
      '<tr><td style="width:140px">服务端地址</td><td><span class="mono">' + A.escapeHtml(s.serverAddr) + '</span></td></tr>' +
      '<tr><td>本机名称</td><td>' + A.escapeHtml(s.hostname) + '</td></tr>' +
      '<tr><td>会话 ID</td><td><span class="mono">' + A.escapeHtml(s.runId || '—') + '</span></td></tr>' +
      '<tr><td>客户端版本</td><td>' + A.escapeHtml(s.version) + '</td></tr>' +
      '</tbody></table>';

    if (s.needsSetup) {
      html += '<p class="guide-tip">请回到首页选择「让应用走代理」或「分享本机服务」。</p>';
    } else if (s.status !== 'online' && s.lastError) {
      html += '<div style="margin-top:var(--space-4)">' +
        A.inlineError('连接未建立', s.lastError) + '</div>';
    }
    statusBody.innerHTML = html;

    // 拓扑
    const srv = document.getElementById('topoServer');
    srv.className = 'topo__node ' + (s.status === 'online' ? 'topo__node--ok' : 'topo__node--err');
    srv.innerHTML = '服务端<small>' + A.escapeHtml(s.serverAddr) + '</small>';

    const cli = document.getElementById('topoClient');
    cli.className = 'topo__node ' + (s.status === 'online' ? 'topo__node--active' : 'topo__node--err');
    cli.innerHTML = '本客户端<small>' + (s.status === 'online' ? '已连接' : '未连接') + '</small>';

    document.getElementById('topoLocal').innerHTML = '内网服务<small>' + s.proxyOnline + ' 条生效</small>';
    document.getElementById('navProxies').textContent = String(s.proxyTotal);
  }

  /* ============================================================
     端口映射
     ============================================================ */
  const proxiesBody = document.getElementById('proxiesBody');
  let proxiesFirst = true;
  let proxyRequest = 0;

  async function loadProxies() {
    const request = ++proxyRequest;
    if (proxiesFirst) {
      proxiesBody.innerHTML = '<div class="table-wrap">' + A.skeletonRows(3) + '</div>';
    } else {
      A.progressStart();
    }
    try {
      const d = await A.api('/api/proxy/list');
      if (request !== proxyRequest) return;
      proxiesFirst = false;
      const list = d.proxies || [];
      if (configBaseline) configBaseline.proxies = list;
      guide.updateList(list);
      renderProxies(list);
    } catch (err) {
      if (request !== proxyRequest) return;
      proxiesFirst = false;
      if (handleAuthError(err)) return;
      document.getElementById('shareList').hidden = false;
      proxiesBody.innerHTML = A.errorState({
        title: '端口映射加载失败',
        desc: '无法读取映射配置，请确认客户端服务正在运行',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message,
      });
      const r = proxiesBody.querySelector('[data-retry]');
      if (r) r.addEventListener('click', loadProxies);
    } finally {
      A.progressEnd();
    }
  }

  function typeBadge(t) {
    const map = { tcp: 'badge--info', udp: 'badge--purple', http: 'badge--brand', https: 'badge--success' };
    return '<span class="badge ' + (map[t] || 'badge--neutral') + '">' + A.escapeHtml(t || '-') + '</span>';
  }

  let lastProxyRows = '';
  function renderProxies(list) {
    const snapshot = JSON.stringify(list);
    if (lastProxyRows === snapshot && proxiesBody.querySelector('table')) return;
    lastProxyRows = snapshot;
    if (!list.length) {
      proxiesBody.innerHTML = A.emptyState({
        icon: 'tunnel',
        title: '还没有配置端口映射',
        desc: '添加第一条映射，把内网服务（SSH、Web、数据库等）暴露到服务端，之后就能从公网访问。',
        action: '<button class="btn btn--primary btn--sm" id="emptyAddBtn">' + A.svg('plus', 15) + '添加映射</button>',
      });
      const b = document.getElementById('emptyAddBtn');
      if (b) b.addEventListener('click', () => openProxyModal('add'));
      return;
    }

    const rows = list.map((p) => {
      const address = guide.accessAddress(p);
      const access = address
        ? '<span class="mono">' + A.escapeHtml(address) + '</span>' +
          '<button class="btn btn--tertiary btn--sm" aria-label="复制访问地址" data-copy="' + A.escapeHtml(address) + '">' + A.svg('copy', 16) + '复制</button>'
        : '<span class="muted">' + (p.online ? '请管理员在服务端查看地址' : p.remotePort ? '端口 ' + Number(p.remotePort) : '—') + '</span>';

      let state;
      if (!p.enabled) {
        state = '<span class="badge badge--neutral"><span class="badge__dot"></span>已停用</span>';
      } else if (p.online) {
        state = '<span class="badge badge--success"><span class="badge__dot"></span>已建立</span>';
      } else if (p.error) {
        state = '<span class="badge badge--error" title="' + A.escapeHtml(p.error) + '"><span class="badge__dot"></span>失败</span>';
      } else {
        state = '<span class="badge badge--warning"><span class="badge__dot"></span>待建立</span>';
      }

      const errRow = p.error
        ? '<div class="muted" style="color:var(--color-error);font-size:11px;margin-top:3px;max-width:260px">' + A.escapeHtml(p.error) + '</div>'
        : '';

      return '<tr>' +
        '<td><div class="strong">' + A.escapeHtml(p.name) + '</div>' + errRow + '</td>' +
        '<td>' + typeBadge(p.type) + '</td>' +
        '<td><span class="mono">' + A.escapeHtml((p.localIp || '127.0.0.1') + ':' + p.localPort) + '</span></td>' +
        '<td>' + access + '</td>' +
        '<td>' + state + '</td>' +
        '<td class="num">' + A.formatBytes(p.trafficIn) + '</td>' +
        '<td class="num">' + A.formatBytes(p.trafficOut) + '</td>' +
        '<td class="num">' + p.conns + '</td>' +
        '<td><label class="switch-row">' +
        '<input type="checkbox" class="switch" data-toggle="' + A.escapeHtml(p.name) + '"' + (p.enabled ? ' checked' : '') + ' aria-label="启用 ' + A.escapeHtml(p.name) + '">' +
        '</label></td>' +
        '<td style="white-space:nowrap">' +
        '<button class="btn btn--secondary btn--sm btn--icon" data-edit="' + A.escapeHtml(p.name) + '" aria-label="编辑">' + A.svg('edit', 14) + '</button> ' +
        '<button class="btn btn--ghost-danger btn--sm btn--icon" data-del="' + A.escapeHtml(p.name) + '" aria-label="删除">' + A.svg('trash', 14) + '</button>' +
        '</td></tr>';
    }).join('');

    proxiesBody.innerHTML =
      '<div class="table-wrap"><table class="ui-table"><thead><tr>' +
      '<th>映射名称</th><th>类型</th><th>内网地址</th><th>公网访问</th><th>状态</th>' +
      '<th class="num">上行</th><th class="num">下行</th><th class="num">连接</th><th>启用</th><th>操作</th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table></div>';

    const headers = proxiesBody.querySelectorAll('th');
    proxiesBody.querySelectorAll('td').forEach((cell) => {
      cell.dataset.label = headers[cell.cellIndex].textContent;
    });
    bindProxyActions(list);
  }

  function bindProxyActions(list) {
    const byName = Object.create(null);
    list.forEach((p) => { byName[p.name] = p; });

    proxiesBody.querySelectorAll('[data-copy]').forEach((b) => {
      b.addEventListener('click', () => A.copyText(b.dataset.copy));
    });
    proxiesBody.querySelectorAll('[data-edit]').forEach((b) => {
      b.addEventListener('click', () => openProxyModal('edit', byName[b.dataset.edit]));
    });
    proxiesBody.querySelectorAll('[data-del]').forEach((b) => {
      b.addEventListener('click', () => deleteProxy(b.dataset.del, b));
    });
    proxiesBody.querySelectorAll('[data-toggle]').forEach((sw) => {
      sw.addEventListener('change', () => toggleProxy(sw.dataset.toggle, sw.checked, sw));
    });
  }

  async function deleteProxy(name, btn) {
    if (!confirm('确定要删除映射「' + name + '」吗？\n删除后该隧道会立即关闭，配置不可恢复。')) return;
    A.btnLoading(btn, true);
    try {
      await A.api('/api/proxy/delete?name=' + encodeURIComponent(name), { method: 'POST' });
      A.toast('已删除映射 ' + name, 'success');
      loadProxies();
    } catch (err) {
      A.btnLoading(btn, false);
      if (handleAuthError(err)) return;
      A.toast('删除失败：' + err.message, 'error');
    }
  }

  async function toggleProxy(name, enabled, sw) {
    sw.disabled = true;
    try {
      await A.api('/api/proxy/toggle', { method: 'POST', body: { name, enabled } });
      A.toast('映射 ' + name + ' 已' + (enabled ? '启用' : '停用'), 'success');
      setTimeout(loadProxies, 300);
    } catch (err) {
      sw.checked = !enabled; // 回滚
      sw.disabled = false;
      if (handleAuthError(err)) return;
      A.toast('操作失败：' + err.message, 'error');
      return;
    }
    sw.disabled = false;
  }

  /* ---------- 隧道编辑弹窗 ---------- */
  const proxyModal = document.getElementById('proxyModal');
  const proxyForm = document.getElementById('proxyForm');
  const pType = document.getElementById('pType');
  const pTemplate = document.getElementById('pTemplate');
  const ftpFields = document.getElementById('ftpFields');
  let proxyTemplates = [];
  const portFields = document.getElementById('portFields');
  const domainFields = document.getElementById('domainFields');

  // 类型切换：TCP/UDP 显示端口字段，HTTP(S) 显示域名字段
  pType.addEventListener('change', () => {
    const isDomain = pType.value === 'http' || pType.value === 'https';
    portFields.classList.toggle('hidden', isDomain);
    domainFields.classList.toggle('hidden', !isDomain);
    ftpFields.classList.toggle('hidden', pTemplate.value !== 'ftp-control');
  });

  function setProxyFieldError(id, msg) {
    const el = document.getElementById(id);
    const f = el.closest('.field');
    if (msg) { f.classList.add('is-invalid'); const s = f.querySelector('.field__error span'); if (s) s.textContent = msg; }
    else f.classList.remove('is-invalid');
  }

  async function loadProxyTemplates() {
    try {
      const data = await A.api('/api/proxy/templates');
      proxyTemplates = data.templates || [];
      pTemplate.innerHTML = '<option value="">自定义 TCP / UDP / HTTP / HTTPS</option>' +
        proxyTemplates.map((x) => '<option value="' + A.escapeHtml(x.id) + '">' +
          A.escapeHtml(x.name) + ' · ' + x.type.toUpperCase() + ' ' + x.port + '</option>').join('');
    } catch (err) {
      if (!handleAuthError(err)) A.toast('协议模板加载失败：' + err.message, 'warning');
    }
  }

  pTemplate.addEventListener('change', () => {
    const template = proxyTemplates.find((x) => x.id === pTemplate.value);
    if (!template) {
      ftpFields.classList.add('hidden');
      document.getElementById('pTemplateHint').textContent = '自定义传输类型与端口。';
      return;
    }
    pType.value = template.type;
    pType.dispatchEvent(new Event('change'));
    ftpFields.classList.toggle('hidden', template.id !== 'ftp-control');
    document.getElementById('pLocalPort').value = template.port;
    if (!document.getElementById('pName').value.trim()) document.getElementById('pName').value = template.id;
    document.getElementById('pTemplateHint').textContent = template.description;
  });

  async function openProxyModal(mode, p) {
    if (!proxyTemplates.length) await loadProxyTemplates();
    if (currentView !== 'proxies') return;
    if (p?.appProtocol && !proxyTemplates.length) return;
    document.getElementById('proxyMode').value = mode;
    document.getElementById('proxyModalTitle').textContent = mode === 'add' ? '添加端口映射' : '编辑端口映射';
    document.getElementById('proxyFormMsg').classList.add('hidden');
    ['pName', 'pLocalPort', 'pRemotePort'].forEach((id) => setProxyFieldError(id, ''));

    p = p || {};
    document.getElementById('pName').value = p.name || '';
    document.getElementById('pName').readOnly = mode === 'edit';
    document.getElementById('pName').style.opacity = mode === 'edit' ? '.7' : '';
    pType.value = p.type || 'tcp';
    pType.dispatchEvent(new Event('change'));
    pTemplate.value = p.appProtocol || '';
    ftpFields.classList.toggle('hidden', pTemplate.value !== 'ftp-control');
    const selectedTemplate = proxyTemplates.find((x) => x.id === pTemplate.value);
    document.getElementById('pTemplateHint').textContent = selectedTemplate ? selectedTemplate.description : '选择常见服务可自动填充传输类型与内网端口；模板不代表 Tunnel 实现了应用层协议。';
    document.getElementById('pLocalIP').value = p.localIp || '';
    document.getElementById('pLocalPort').value = p.localPort || '';
    document.getElementById('pRemotePort').value = p.remotePort || '';
    document.getElementById('pFtpPassiveStart').value = p.passivePortStart || 50000;
    document.getElementById('pFtpPassiveEnd').value = p.passivePortEnd || 50100;
    document.getElementById('pCustomDomain').value = p.customDomain || '';
    document.getElementById('pSubDomain').value = p.subDomain || '';
    document.getElementById('pEnabled').checked = p.enabled !== false;

    A.openModal('proxyModal');
    setTimeout(() => document.getElementById('pName').focus(), 60);
  }

  document.getElementById('addProxyBtn').addEventListener('click', () => openProxyModal('add'));

  document.getElementById('autoPortBtn').addEventListener('click', () => {
    document.getElementById('pRemotePort').value = '0';
    setProxyFieldError('pRemotePort', '');
    A.toast('已设为自动分配，由服务端选择可用端口', 'info');
  });

  proxyForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const msgBox = document.getElementById('proxyFormMsg');
    msgBox.classList.add('hidden');
    ['pName', 'pLocalPort', 'pRemotePort'].forEach((id) => setProxyFieldError(id, ''));

    const mode = document.getElementById('proxyMode').value;
    const type = pType.value;
    const isDomain = type === 'http' || type === 'https';

    const name = document.getElementById('pName').value.trim();
    const localPort = +document.getElementById('pLocalPort').value;
    const remotePortRaw = document.getElementById('pRemotePort').value.trim();
    const customDomain = document.getElementById('pCustomDomain').value.trim();
    const subDomain = document.getElementById('pSubDomain').value.trim();

    // 字段级校验
    let bad = false;
    if (!name) { setProxyFieldError('pName', '请填写映射名称'); bad = true; }
    else if (!/^[A-Za-z0-9._-]{1,64}$/.test(name)) { setProxyFieldError('pName', '仅支持字母、数字、点、下划线与短横线，最长 64 字符'); bad = true; }
    if (!(localPort >= 1 && localPort <= 65535)) { setProxyFieldError('pLocalPort', '请输入 1-65535 之间的内网端口'); bad = true; }
    if (!isDomain && remotePortRaw !== '') {
      const rp = +remotePortRaw;
      if (!(rp >= 0 && rp <= 65535)) { setProxyFieldError('pRemotePort', '远端端口需在 0-65535 之间，0 表示自动分配'); bad = true; }
    }
    if (isDomain && !customDomain && !subDomain) {
      msgBox.innerHTML = A.inlineError('缺少访问域名', 'HTTP(S) 映射需要填写自定义域名，或填写子域名前缀（服务端需配置 subDomainHost）。');
      msgBox.classList.remove('hidden');
      bad = true;
    }
    if (bad) return;

    const payload = {
      appProtocol: pTemplate.value,
      name,
      type,
      localIp: document.getElementById('pLocalIP').value.trim() || '127.0.0.1',
      localPort,
      remotePort: isDomain ? 0 : (remotePortRaw === '' ? 0 : +remotePortRaw),
      customDomain: isDomain ? customDomain : '',
      subDomain: isDomain ? subDomain : '',
      enabled: document.getElementById('pEnabled').checked,
    };

    const btn = document.getElementById('proxySubmitBtn');
    A.btnLoading(btn, true);
    try {
      if (pTemplate.value === 'ftp-control') {
        const passiveStart = +document.getElementById('pFtpPassiveStart').value;
        const passiveEnd = +document.getElementById('pFtpPassiveEnd').value;
        if (!(passiveStart >= 1024 && passiveEnd <= 65535 && passiveEnd >= passiveStart && passiveEnd - passiveStart < 128)) {
          msgBox.innerHTML = A.inlineError('FTP 被动端口范围无效', '范围必须在 1024-65535，且最多包含 128 个端口。');
          msgBox.classList.remove('hidden');
          A.btnLoading(btn, false);
          return;
        }
        await A.api('/api/proxy/save-ftp?mode=' + mode, {
          method: 'POST',
          body: { name, localIp: payload.localIp, controlPort: localPort, passivePortStart: passiveStart, passivePortEnd: passiveEnd, enabled: payload.enabled }
        });
      } else {
        await A.api('/api/proxy/save?mode=' + mode, { method: 'POST', body: payload });
      }
      A.btnLoading(btn, false);
      A.closeModal('proxyModal');
      A.toast('配置已保存，请在映射列表确认建立结果', 'info');
      loadProxies();
    } catch (err) {
      A.btnLoading(btn, false);
      if (handleAuthError(err)) return;
      if (err.code === 409) {
        setProxyFieldError('pName', err.message);
      } else {
        msgBox.innerHTML = A.inlineError('保存失败', err.message);
        msgBox.classList.remove('hidden');
      }
    }
  });

  /* ============================================================
     配置
     ============================================================ */
  const configForm = document.getElementById('configForm');
  const configMsg = document.getElementById('configMsg');
  let configLoaded = false;
  let configBaseline = null;

  let configRequest = null;
  let capabilities = {};
  let vpnBusy = false;

  function loadConfig() {
    if (!configRequest) {
      configRequest = readConfig().finally(() => { configRequest = null; });
    }
    return configRequest;
  }

  async function saveConnection(changes) {
    if (!configLoaded) throw new Error('尚未读取到客户端配置，请刷新后重试。');
    const { proxies, ...baseline } = configBaseline;
    const result = await A.api('/api/config', {
      method: 'POST', body: { baseline, config: { ...baseline, ...changes } },
    });
    await loadConfig();
    return result;
  }

  async function readConfig() {
    if (!configLoaded) A.progressStart();
    try {
      const c = await A.api('/api/config');
      configLoaded = true;
      configBaseline = Object.assign({}, c);
      document.getElementById('startError').hidden = true;
      guide.populate(c);
      document.getElementById('cfgServerAddr').value = c.serverAddr || '';
      document.getElementById('cfgServerPort').value = c.serverPort || '';
      document.getElementById('cfgToken').value = c.token || '';
      document.getElementById('cfgControlPin').value = c.wireguardServerFingerprint || '';
      document.getElementById('cfgControlPin').readOnly = !!c.wireguardEnrollmentToken;
      document.getElementById('controlPinHint').textContent = c.wireguardEnrollmentToken
        ? '注册中的指纹由邀请码绑定。证书变更后，请取消未完成的注册并使用新邀请码。'
        : c.wireguardDeviceTokenPresent
          ? '仅用于同一服务器换证。请从可信服务端「客户端接入 → 查看连接指纹」复制新指纹，单独保存。换服务器时请勿沿用原设备身份。'
          : '从服务端「客户端接入」复制。未绑定时传统令牌连接为明文。使用邀请码的设备会自动验证。';
      document.getElementById('cfgToken').closest('.field').hidden = !!c.wireguardOnly;
      document.getElementById('cfgDashboardPort').value = c.dashboardPort || '';
      document.getElementById('cfgDashboardUser').value = c.dashboardUser || '';
      document.getElementById('cfgDashboardPwd').value = c.dashboardPwd || '';
      document.getElementById('cfgLogLevel').value = c.logLevel || 'info';
      document.getElementById('cfgWireGuardEnabled').checked = !!c.wireguardEnabled;
      document.getElementById('cfgWireGuardMode').value = c.wireguardMode || 'app-proxy';
      const policy = c.wireguardProxyPolicy || {};
      systemProxy.value = policy.system || '';
      document.getElementById('vpnSocksPort').value = (c.wireguardProxySocks5Addr || '127.0.0.1:10808').split(':').pop();
      document.getElementById('vpnHTTPPort').value = (c.wireguardProxyHttpAddr || '127.0.0.1:10809').split(':').pop();
      document.getElementById('vpnLAN').checked = !!policy.bypassLAN;
      document.getElementById('vpnGlobalLAN').checked = !!policy.globalLAN;
      document.getElementById('vpnDirect').value = policy.direct || '';
      showRegion(policy.cnIPv4 || '');
      updateWireGuardModeHint();
      document.getElementById('cfgWireGuardUserID').value = c.wireguardUserId || '';
      document.getElementById('cfgWireGuardDeviceID').value = c.wireguardDeviceId || '';
      document.getElementById('cfgWireGuardEnrollmentToken').value = '';
      document.getElementById('cfgWireGuardInterface').value = c.wireguardInterface || '';
      document.getElementById('cfgWireGuardServerKey').value = c.wireguardServerKey || '';
      document.getElementById('cfgWireGuardEndpoint').value = c.wireguardEndpoint || '';
      document.getElementById('cfgWireGuardAllowedIPs').value = (c.wireguardAllowedIps || []).join(', ');
      document.getElementById('cfgWireGuardDNSServers').value = (c.wireguardDnsServers || []).join(', ');
      document.getElementById('cfgWireGuardAddress4').value = c.wireguardAddress4 || '';
      document.getElementById('cfgWireGuardAddress6').value = c.wireguardAddress6 || '';
      document.getElementById('cfgWireGuardPrivateKeyPath').value = c.wireguardPrivateKeyPath || 'wireguard-client.key';
      document.getElementById('cfgWireGuardKeepalive').value = c.wireguardKeepaliveSeconds || 25;
      await loadWireGuardCapabilities();
    } catch (err) {
      if (handleAuthError(err)) return;
      configLoaded = false;
      const issue = document.getElementById('startError');
      issue.textContent = '无法读取本机配置，请刷新页面重试。' + err.message;
      issue.hidden = false;
      guide.feedback('wireguardConnectHint', issue.textContent, 'error');
      document.getElementById('shareLocked').textContent = issue.textContent;
      configMsg.innerHTML = A.inlineError('配置加载失败', err.message);
      configMsg.classList.remove('hidden');
    } finally {
      A.progressEnd();
    }
  }

  document.getElementById('reloadConfigBtn').addEventListener('click', () => {
    configMsg.classList.add('hidden');
    configLoaded = false;
    loadConfig();
  });

  function setCfgError(id, msg) {
    const f = document.getElementById(id).closest('.field');
    if (msg) { f.classList.add('is-invalid'); f.querySelector('.field__error span').textContent = msg; }
    else f.classList.remove('is-invalid');
  }

  configForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    configMsg.classList.add('hidden');
    ['cfgServerAddr', 'cfgServerPort', 'cfgDashboardPort', 'cfgControlPin'].forEach((id) => setCfgError(id, ''));

    const serverAddr = document.getElementById('cfgServerAddr').value.trim();
    const serverPort = +document.getElementById('cfgServerPort').value;
    const dashPort = +document.getElementById('cfgDashboardPort').value;
    const pin = document.getElementById('cfgControlPin').value.trim().toLowerCase();

    let bad = false;
    if (!serverAddr) { setCfgError('cfgServerAddr', '请填写服务端地址'); bad = true; }
    if ((pin || configBaseline?.wireguardServerFingerprint) && !/^[0-9a-f]{64}$/.test(pin)) {
      setCfgError('cfgControlPin', '请输入 64 位十六进制指纹，已绑定的指纹不能清空'); bad = true;
    }
    if (!(serverPort >= 1 && serverPort <= 65535)) { setCfgError('cfgServerPort', '请输入 1-65535 之间的端口'); bad = true; }
    if (!(dashPort >= 1 && dashPort <= 65535)) { setCfgError('cfgDashboardPort', '请输入 1-65535 之间的端口'); bad = true; }
    if (bad) return;

    const payload = {
      serverAddr,
      serverPort,
      token: document.getElementById('cfgToken').value,
      wireguardServerFingerprint: pin,
      dashboardPort: dashPort,
      dashboardUser: document.getElementById('cfgDashboardUser').value.trim(),
      dashboardPwd: document.getElementById('cfgDashboardPwd').value,
      logLevel: document.getElementById('cfgLogLevel').value,
    };

    const current = configBaseline;
    const publisherRotation = current?.token && current.wireguardServerFingerprint &&
      serverAddr === current.serverAddr && serverPort === current.serverPort && payload.token === current.token;
    const rotate = (current?.wireguardDeviceTokenPresent || publisherRotation) &&
      pin !== (current.wireguardServerFingerprint || '').toLowerCase();
    if (rotate) {
      const otherEdits = Object.keys(payload).some(key =>
        key !== 'wireguardServerFingerprint' && payload[key] !== (current[key] ?? ''));
      if (otherEdits) {
        setCfgError('cfgControlPin', '请单独更新指纹，保持服务器地址、端口和其他设置不变。');
        return;
      }
      const credentials = [current.wireguardDeviceTokenPresent && '设备凭据', current.token && '发布令牌'].filter(Boolean).join('和');
      if (!window.confirm('是否确认是同一台服务器换证，并已通过可信管理面板核对新指纹？\n' +
        serverAddr + ':' + serverPort + '\n原指纹 ' + current.wireguardServerFingerprint +
        '\n新指纹 ' + pin + '\n验证后将向该服务器发送原' + credentials +
        '，恢复已启用的映射。更换服务器请取消。原 MCP 授权需重新确认。')) return;
    }
    const btn = document.getElementById('saveConfigBtn');
    A.btnLoading(btn, true);
    try {
      let res;
      if (rotate) {
        res = await A.api('/api/control/rotate-pin', { method: 'POST', body: {
          serverAddr, serverPort, deviceId: current.wireguardDeviceId || '',
          oldPin: current.wireguardServerFingerprint || '', newPin: pin, confirmed: true,
        } });
        await loadConfig();
      } else {
        res = await saveConnection(payload);
      }
      A.btnLoading(btn, false);
      if (res.needRestart) {
        configMsg.innerHTML = '<div class="inline-error" style="background:var(--color-warning-bg);border-color:color-mix(in srgb,var(--color-warning) 30%,transparent)">' +
          '<span class="inline-error__icon" style="color:#B45309">' + A.svg('warn', 16) + '</span>' +
          '<div class="inline-error__body"><div class="inline-error__title" style="color:#B45309">配置已保存，需重启客户端</div>' +
          '<div class="inline-error__desc">面板端口已变更，需重启 tunnel-client 进程后生效。其余配置已即时应用并重连。</div></div></div>';
      } else {
        configMsg.innerHTML = '<div class="inline-error" style="background:var(--color-success-bg);border-color:color-mix(in srgb,var(--color-success) 25%,transparent)">' +
          '<span class="inline-error__icon" style="color:var(--color-success)">' + A.svg('check', 16) + '</span>' +
          '<div class="inline-error__body"><div class="inline-error__title" style="color:#15803D">配置已保存</div>' +
          '<div class="inline-error__desc">请到连接概览查看服务器状态，或回到首页继续设置。</div></div></div>';
      }
      configMsg.classList.remove('hidden');
      A.toast(rotate ? '指纹已验证并保存，正在重连' : '配置已保存', 'success');
      setTimeout(loadOverview, 600);
    } catch (err) {
      A.btnLoading(btn, false);
      if (handleAuthError(err)) return;
      configMsg.innerHTML = A.inlineError('保存失败', err.message);
      configMsg.classList.remove('hidden');
      A.toast('保存失败：' + err.message, 'error');
    }
  });

  /* ============================================================
     WireGuard
     ============================================================ */
  const wireguardStatusBody = document.getElementById('wireguardStatusBody');
  const connectBtn = document.getElementById('connectWireGuardBtn');
  const disconnectBtn = document.getElementById('disconnectWireGuardBtn');
  const modeSelect = document.getElementById('cfgWireGuardMode');
  const systemProxy = document.getElementById('vpnSystemProxy');
  let cnRanges = '';
  const regionStatus = document.getElementById('vpnCNStatus');
  const importCN = document.getElementById('vpnImportCN');
  const removeCN = document.getElementById('vpnRemoveCN');
  function showRegion(value) {
    cnRanges = value;
    regionStatus.textContent = value ? '已选 ' + value.trim().split(/\s+/).length + ' 个 CN 网段' : '未选择地区直连';
    removeCN.hidden = !value;
    importCN.textContent = value ? '更新地区规则' : '导入中国大陆 IPv4 直连规则';
  }
  removeCN.addEventListener('click', () => showRegion(''));
  importCN.addEventListener('click', async () => {
    const baseline = configBaseline;
    importCN.disabled = removeCN.disabled = true;
    regionStatus.textContent = '正在读取 APNIC 分配表…';
    try {
      const result = await A.api('/api/wireguard/region', {method:'POST', headers:{'X-Tunnel-Region':'CN'}});
      if (configBaseline !== baseline) return;
      const ranges = result.ranges;
      if (window.confirm('将 ' + ranges.length + ' 个 CN 网段加入直连列表。匹配的连接将绕过 VPN，自定义规则保持不变。确认加入？')) {
        showRegion(ranges.join('\n'));
      } else showRegion(cnRanges);
    } catch (err) {
      if (!handleAuthError(err) && configBaseline === baseline) regionStatus.textContent = err.message;
    } finally {
      importCN.disabled = removeCN.disabled = false;
    }
  });
  const inviteField = document.getElementById('cfgWireGuardEnrollmentToken');
  const addressField = document.getElementById('cfgQuickServerAddr');
  const portField = document.getElementById('cfgQuickServerPort');
  const editVPN = document.getElementById('editVPN');
  const cancelEnrollment = document.getElementById('cancelEnrollment');
  let editingVPN = false;
  function showVPNFields(show) {
    document.getElementById('vpnServerFields').hidden = !show;
    document.getElementById('vpnInviteFields').hidden = !show;
    document.getElementById('wireguardModeHint').hidden = !show;
    document.getElementById('vpnProxySettings').hidden = !show;
    document.getElementById('vpnSubtitle').hidden = !show;
    connectBtn.hidden = !show;
    editVPN.setAttribute('aria-expanded', String(show));
    editVPN.textContent = show ? '收起连接设置' : '修改连接设置';
  }
  editVPN.addEventListener('click', () => {
    editingVPN = !editingVPN;
    showVPNFields(editingVPN);
    if (editingVPN) addressField.focus();
  });
  const guide = window.createOnboarding({
    navigate: switchView, getConfig: () => configLoaded ? configBaseline : null,
    saveConnection, refresh: refreshGuide, reloadList: loadProxies, authError: handleAuthError,
  });

  function confirmWindowsGlobal() {
    const lan = document.getElementById('vpnGlobalLAN').checked ? '已允许直连局域网 IPv4。' : '';
    return window.confirm('开启全局代理会影响整台电脑，可能中断远程桌面和局域网连接。' + lan + '握手后会阻止隧道外的普通流量和 IPv6。启用自动连接后，下次启动客户端会再次尝试连接。确认开启？');
  }

  function proxyChanges(enabled) {
    const global = modeSelect.value === 'global';
    const policy = { ...(configBaseline.wireguardProxyPolicy || {}) };
    if (global) {
      policy.globalLAN = document.getElementById('vpnGlobalLAN').checked;
      return { wireguardProxyPolicy: policy };
    }
    const address = id => {
      const field = document.getElementById(id);
      const port = Number(field.value);
      if (!Number.isInteger(port) || port < 1 || port > 65535 || port === configBaseline.dashboardPort) {
        document.getElementById('vpnProxyAdvanced').open = true;
        guide.ensure(field, false, '请填写 1 到 65535 的代理端口，并避开面板端口。');
      }
      return '127.0.0.1:' + port;
    };
    const socks = address('vpnSocksPort'), http = address('vpnHTTPPort');
    policy.system = systemProxy.value;
    policy.bypassLAN = document.getElementById('vpnLAN').checked;
    policy.direct = document.getElementById('vpnDirect').value.trim();
    policy.cnIPv4 = cnRanges;
    const replace = !!(enabled && policy.system && capabilities.systemProxy?.active);
    if (replace && !window.confirm('检测到当前系统已启用代理或自动检测。允许 Tunnel 在本次连接期间临时接管吗？断开时将恢复原设置。若其他程序已修改代理，将保留新的设置。')) return null;
    return { wireguardProxySocks5Addr: socks, wireguardProxyHttpAddr: http,
      wireguardProxyPolicy: policy, confirmReplaceProxy: replace };
  }

  function wireGuardDNSServers() {
    const value = document.getElementById('cfgWireGuardDNSServers').value.trim();
    return value ? value.split(/[,，\s]+/) : [];
  }

  document.getElementById('saveWireGuardBtn').addEventListener('click', async (event) => {
    const btn = event.currentTarget;
    const value = (name) => document.getElementById('cfgWireGuard' + name).value.trim();
    const enabled = document.getElementById('cfgWireGuardEnabled').checked;
    const global = enabled && modeSelect.value === 'global' && capabilities.platform === 'windows';
    if (global && !confirmWindowsGlobal()) return;
    A.btnLoading(btn, true);
    try {
      const proxy = proxyChanges(enabled && configBaseline.wireguardAutoConnect);
      if (!proxy) return;
      await saveConnection({
        ...proxy, wireguardEnabled: enabled, wireguardMode: modeSelect.value, confirmWindowsGlobal: global,
        wireguardAutoConnect: enabled && configBaseline.wireguardAutoConnect,
        wireguardInterface: value('Interface'), wireguardPrivateKeyPath: value('PrivateKeyPath'),
        wireguardServerKey: value('ServerKey'), wireguardEndpoint: value('Endpoint'),
        wireguardAllowedIps: value('AllowedIPs').split(',').map((x) => x.trim()).filter(Boolean),
        wireguardDnsServers: wireGuardDNSServers(),
        wireguardAddress4: value('Address4'), wireguardAddress6: value('Address6'),
        wireguardKeepaliveSeconds: Number(value('Keepalive')),
      });
      A.toast('高级配置已保存', 'success');
      await refreshGuide();
    } catch (err) {
      if (!handleAuthError(err)) A.toast('保存失败：' + err.message, 'error');
    } finally {
      A.btnLoading(btn, false);
    }
  });

  /* ---------- WireGuard 邀请二维码扫描 ---------- */
  const qrScanner = document.getElementById('wireguardQRScanner');
  const qrVideo = document.getElementById('wireguardQRVideo');
  const qrCanvas = document.getElementById('wireguardQRCanvas');
  const qrHint = document.getElementById('wireguardQRScannerHint');
  const qrImageInput = document.getElementById('wireguardQRImageInput');
  let qrStream = null;
  let qrFrame = 0;
  let qrScanning = false;
  let qrRequestID = 0;

  function stopWireGuardQRScanner() {
    qrScanning = false;
    if (qrFrame) cancelAnimationFrame(qrFrame);
    qrFrame = 0;
    if (qrStream) {
      qrStream.getTracks().forEach((track) => track.stop());
      qrStream = null;
    }
    if (qrVideo) qrVideo.srcObject = null;
  }

  function closeWireGuardQRScanner() {
    qrRequestID++;
    stopWireGuardQRScanner();
    if (qrScanner) {
      qrScanner.classList.add('hidden');
      qrScanner.style.display = 'none';
    }
  }

  function applyScannedEnrollment(value) {
    let invitation = String(value || '').trim();
    if (!invitation) return false;
    // 兼容将来通过分享链接承载邀请码的二维码；目前服务端二维码直接编码 wg1 邀请码。
    try {
      const parsed = new URL(invitation);
      if (parsed.protocol === 'tunnel:') {
        invitation = parsed.searchParams.get('invite') || parsed.searchParams.get('code') || invitation;
      } else if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        invitation = parsed.searchParams.get('invite') || parsed.searchParams.get('code') || invitation;
      }
    } catch (_) { /* 普通邀请码不是 URL */ }
    if (!/^wg1\.[0-9a-f]{64}\.[a-zA-Z0-9_-]{43}$/i.test(invitation)) {
      qrHint.textContent = '二维码中没有可识别的邀请码，请使用服务端面板生成的 WireGuard 邀请二维码。';
      return false;
    }
    inviteField.value = invitation;
    inviteField.dispatchEvent(new Event('input', { bubbles: true }));
    closeWireGuardQRScanner();
    A.toast('邀请码已从二维码读取，请确认服务端地址和控制端口后连接', 'success');
    return true;
  }

  function scanWireGuardQRFrame() {
    if (!qrScanning || !qrVideo || !qrCanvas) return;
    if (qrVideo.readyState >= 2 && qrVideo.videoWidth > 0 && window.jsQR) {
      const scale = Math.min(1, 1280 / qrVideo.videoWidth);
      const width = Math.max(1, Math.round(qrVideo.videoWidth * scale));
      const height = Math.max(1, Math.round(qrVideo.videoHeight * scale));
      qrCanvas.width = width;
      qrCanvas.height = height;
      const context = qrCanvas.getContext('2d', { willReadFrequently: true });
      context.drawImage(qrVideo, 0, 0, width, height);
      const image = context.getImageData(0, 0, width, height);
      const result = window.jsQR(image.data, width, height, { inversionAttempts: 'attemptBoth' });
      if (result && applyScannedEnrollment(result.data)) return;
    }
    qrFrame = requestAnimationFrame(scanWireGuardQRFrame);
  }

  async function openWireGuardQRScanner() {
    if (!qrScanner) return;
    const requestID = ++qrRequestID;
    stopWireGuardQRScanner();
    qrScanner.classList.remove('hidden');
    qrScanner.style.display = 'flex';
    qrHint.textContent = '正在请求摄像头权限…';
    if (!window.jsQR) {
      qrHint.textContent = '二维码识别组件未加载，请刷新客户端后重试。';
      return;
    }
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      qrHint.textContent = '当前运行环境不支持摄像头访问，请点击“从图片识别二维码”。';
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } },
      });
      if (requestID !== qrRequestID || qrScanner.classList.contains('hidden')) {
        stream.getTracks().forEach((track) => track.stop());
        return;
      }
      qrStream = stream;
      qrVideo.srcObject = qrStream;
      await qrVideo.play();
      qrHint.textContent = '摄像头已启动，请将邀请码二维码放入取景框。';
      qrScanning = true;
      qrFrame = requestAnimationFrame(scanWireGuardQRFrame);
    } catch (err) {
      if (requestID !== qrRequestID) return;
      qrHint.textContent = '无法启动摄像头：' + (err.message || err.name || '权限被拒绝') + '。仍可从图片识别二维码。';
      stopWireGuardQRScanner();
    }
  }

  document.getElementById('scanWireGuardQRBtn').addEventListener('click', openWireGuardQRScanner);
  document.getElementById('closeWireGuardQRScannerBtn').addEventListener('click', closeWireGuardQRScanner);
  document.getElementById('wireguardQRImageBtn').addEventListener('click', () => qrImageInput.click());
  qrScanner.addEventListener('click', (event) => {
    if (event.target === qrScanner) closeWireGuardQRScanner();
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !qrScanner.classList.contains('hidden')) closeWireGuardQRScanner();
  });
  qrImageInput.addEventListener('change', async () => {
    const file = qrImageInput.files && qrImageInput.files[0];
    qrImageInput.value = '';
    if (!file) return;
    try {
      if (!window.createImageBitmap) throw new Error('当前环境不支持图片解码，请使用摄像头扫描');
      const bitmap = await createImageBitmap(file);
      const scale = Math.min(1, 1800 / Math.max(bitmap.width, bitmap.height));
      qrCanvas.width = Math.max(1, Math.round(bitmap.width * scale));
      qrCanvas.height = Math.max(1, Math.round(bitmap.height * scale));
      const context = qrCanvas.getContext('2d', { willReadFrequently: true });
      context.drawImage(bitmap, 0, 0, qrCanvas.width, qrCanvas.height);
      bitmap.close();
      const image = context.getImageData(0, 0, qrCanvas.width, qrCanvas.height);
      const result = window.jsQR(image.data, qrCanvas.width, qrCanvas.height, { inversionAttempts: 'attemptBoth' });
      if (!result || !applyScannedEnrollment(result.data)) {
        qrHint.textContent = '图片中没有识别到有效二维码，请换一张清晰、完整的二维码图片。';
      }
    } catch (err) {
      qrHint.textContent = '图片识别失败：' + err.message;
    }
  });

  function renderWireGuardStatus(status) {
    if (!wireguardStatusBody) return;
    const state = status.state === 'connected' && !status.hasHandshake ? 'connecting' : status.state || 'disconnected';
    const meta = {
      connected: ['已连接', 'badge--success'],
      connecting: ['连接中', 'badge--warning'],
      reconnecting: ['等待新握手', 'badge--warning'],
      pending: ['待管理员批准', 'badge--warning'],
      error: ['错误', 'badge--error'],
      disconnected: ['未连接', 'badge--neutral'],
    }[state] || [state, 'badge--neutral'];
    wireguardStatusBody.innerHTML =
      '<table class="ui-table"><tbody>' +
      '<tr><td>状态</td><td><span class="badge ' + meta[1] + '">' + meta[0] + '</span></td></tr>' +
      '<tr><td>接口</td><td class="mono">' + (status.userspace ? '用户态 WireGuard' : A.escapeHtml(status.interface || '—')) + '</td></tr>' +
      '<tr><td>代理模式</td><td>' + (status.mode === 'global' ? '全局代理' : '应用代理') + '</td></tr>' +
      (status.mode === 'app-proxy' && state === 'connected' ? '<tr><td>SOCKS5</td><td class="mono">' + A.escapeHtml(status.proxySocks5 || '127.0.0.1:10808') + '</td></tr><tr><td>HTTP CONNECT</td><td class="mono">' + A.escapeHtml(status.proxyHttp || '127.0.0.1:10809') + '</td></tr>' : '') +
      '<tr><td>服务端 endpoint</td><td class="mono">' + A.escapeHtml(status.endpoint || '—') + '</td></tr>' +
      '<tr><td>本机公钥</td><td><span class="mono">' + A.escapeHtml(status.publicKey || '连接后自动生成') + '</span></td></tr>' +
      '<tr><td>最近握手</td><td>' + (Date.parse(status.lastHandshake) > 0 ? A.escapeHtml(new Date(status.lastHandshake).toLocaleString()) : '等待服务端响应') + '</td></tr>' +
      '<tr><td>接收 / 发送</td><td class="mono">' + Number(status.receiveBytes || 0).toLocaleString() + ' B / ' + Number(status.transmitBytes || 0).toLocaleString() + ' B</td></tr>' +
      (status.lastError ? '<tr><td>最近错误</td><td class="error-text">' + A.escapeHtml(status.lastError) + '</td></tr>' : '') +
      '</tbody></table>';
  }

  function needsVPNAdmin() {
    return modeSelect.value === 'global' && !!capabilities.globalNeedsElevation;
  }

  function updateWireGuardModeHint() {
    const mode = document.getElementById('cfgWireGuardMode')?.value || 'app-proxy';
    const hint = document.getElementById('wireguardModeHint');
    if (!hint) return;
    document.getElementById('appProxySettings').hidden = mode === 'global';
    document.getElementById('globalProxySettings').hidden = mode !== 'global';
    const note = document.getElementById('vpnPlatform');
    const admin = needsVPNAdmin();
    document.getElementById('elevateVPN').hidden = !(admin && capabilities.canElevate);
    note.hidden = !admin;
    if (admin) note.textContent = capabilities.platform === 'windows'
      ? capabilities.canElevate ? '全局模式需要 Windows 管理员权限。重启会暂时中断服务分享，未保存的输入会丢失。'
        : '全局模式需要 Windows 管理员权限，请双击完整安装包中的 run-client-as-admin.cmd。'
      : '全局模式需要管理员或 root 权限。应用代理可直接使用。';
    connectBtn.disabled = vpnBusy || admin || !configLoaded;
    const desktop = capabilities.systemProxy;
    for (const opt of systemProxy.options) opt.disabled = !!opt.value && !desktop?.supported;
    const proxyHint = document.getElementById('vpnProxyHint');
    proxyHint.textContent = !desktop?.supported ? '当前桌面无法自动设置系统代理，可手动指定应用代理。'
      : (desktop.active ? '已检测到系统代理或自动检测。' : '') +
        (systemProxy.value ? '握手和本地监听成功后启用，断开时恢复。仅影响遵循系统代理的应用。'
        : '保留系统现有设置，例如 v2rayN。');
    hint.textContent = mode === 'global'
      ? capabilities.platform === 'windows'
        ? 'Windows 全局模式为试用功能。IPv4 和 DNS 通过 VPN，阻止 IPv6 和隧道外的普通流量，局域网服务可能中断。断开 VPN 或退出客户端后恢复原网络。'
        : '全局代理会把电脑的 IPv4 流量经 VPN 转发，并启用 Kill Switch。切换网络前请先断开 VPN。'
      : '应用代理无需管理员权限或虚拟网卡。可设置系统代理，也可在应用中单独配置。';
  }

  async function loadWireGuardCapabilities() {
    const option = document.getElementById('cfgWireGuardModeGlobal');
    if (!option) return;
    try {
      capabilities = await A.api('/api/wireguard/capabilities');
      const supported = (capabilities.supportedModes || []).includes('global');
      option.disabled = !supported;
      option.textContent = !supported ? '全局代理（当前平台暂不支持）'
        : capabilities.platform === 'windows' ? '全局代理（IPv4 试用）' : '全局代理（IPv4）';
      if (!supported && document.getElementById('cfgWireGuardMode').value === 'global') {
        document.getElementById('cfgWireGuardMode').value = 'app-proxy';
      }
    } catch (_) {
      option.disabled = true;
      modeSelect.value = 'app-proxy';
      option.textContent = '全局代理（当前平台暂不支持）';
    }
    updateWireGuardModeHint();
  }

  document.getElementById('cfgWireGuardMode').addEventListener('change', updateWireGuardModeHint);
  systemProxy.addEventListener('change', updateWireGuardModeHint);
  document.getElementById('elevateVPN').addEventListener('click', async (event) => {
    if (!capabilities.canElevate || !window.confirm('重启会短暂中断当前服务分享，未保存的输入会丢失。确认以管理员身份重启？')) return;
    const button = event.currentTarget;
    const note = document.getElementById('vpnPlatform');
    button.disabled = true;
    try {
      await A.api('/api/wireguard/elevate', { method: 'POST' });
      note.textContent = '正在重启。请在新打开的面板中连接 VPN，已注册的设备无需重新扫码。';
    } catch (err) {
      button.disabled = false;
      if (!handleAuthError(err)) note.textContent = err.message;
    }
  });

  const checkBtn = document.getElementById('vpnCheckBtn');
  const checkResult = document.getElementById('vpnCheckResult');
  const checkBox = document.getElementById('vpnCheck');
  let checkRequest = 0;
  let checkedMode = '';
  function renderVPNTitle(ready) {
    const title = document.getElementById('vpnTitle');
    if (!ready) title.textContent = '1　连接服务器';
    else if (checkBox.hidden) title.textContent = '1　VPN 已握手';
    else if (checkResult.dataset.done !== 'true') title.textContent = '1　VPN 已握手，网页访问待验证';
    else title.textContent = checkResult.dataset.tone === 'success'
      ? '1　VPN 已握手，HTTPS 检测通过' : '1　VPN 已握手，HTTPS 检测未通过';
  }
  checkBtn.addEventListener('click', async () => {
    const request = ++checkRequest;
    checkBtn.disabled = true;
    checkResult.dataset.done = 'false';
    renderVPNTitle(true);
    guide.feedback('vpnCheckResult', '正在通过 VPN 访问微软 HTTPS 站点…');
    try {
      const result = await A.api('/api/wireguard/check', { method: 'POST' });
      if (request === checkRequest) guide.feedback('vpnCheckResult', result.message, result.ok ? 'success' : 'error');
    } catch (err) {
      if (request === checkRequest && !handleAuthError(err)) guide.feedback('vpnCheckResult', err.message, 'error');
    } finally {
      if (request === checkRequest) {
        checkBtn.disabled = false;
        checkResult.dataset.done = 'true';
        renderVPNTitle(true);
      }
    }
  });

  function renderVPN(server, vpn) {
    renderWireGuardStatus(vpn);
    const ready = vpn.state === 'connected' && vpn.hasHandshake;
    const global = vpn.mode === 'global';
    const pending = vpn.state === 'pending';
    const showAddresses = ready && !global;
    checkBox.hidden = !ready;
    if ((checkBox.hidden || checkedMode !== vpn.mode) && checkResult.textContent) {
      ++checkRequest;
      checkBtn.disabled = false;
      delete checkResult.dataset.done;
      guide.feedback('vpnCheckResult', '');
    }
    checkedMode = vpn.mode;
    cancelEnrollment.hidden = !configBaseline.wireguardEnrollmentToken || server.enrolled || pending || ready;
    const next = document.getElementById('vpnNextHint');
    document.getElementById('proxyAddresses').hidden = !showAddresses;
    document.getElementById('socksAddress').textContent = showAddresses ? vpn.proxySocks5 : '';
    document.getElementById('httpAddress').textContent = showAddresses ? vpn.proxyHttp : '';
    document.getElementById('vpnNextTitle').textContent = ready && global ? '2　验证全局代理'
      : ready && vpn.systemProxy ? '2　验证系统代理' : '2　在应用里设置代理';
    next.textContent = !ready ? '连接成功后，这里会显示下一步。'
      : global ? 'IPv4 全局代理已开启。请验证网页访问，并检查系统和浏览器是否仍在使用其他代理。切换网络前先断开 VPN。'
      : vpn.systemProxy ? '已设置' + (vpn.systemProxy === 'pac' ? ' PAC 自动分流' : '系统代理') + '。可使用遵循系统代理的浏览器验证。其他应用可手动使用以下端口。'
      : '打开应用的「网络」或「代理」设置，选择手动代理。下面两种任选一种。若地址和端口分开填写，冒号后面的数字就是端口。';
    const autoConnect = vpn.autoConnect ?? configBaseline.wireguardAutoConnect;
    const canStopRetry = autoConnect && (server.enrolled || vpn.state === 'error');
    disconnectBtn.hidden = !vpn.cleanupPending && !canStopRetry && !['connecting', 'reconnecting', 'connected'].includes(vpn.state);
    connectBtn.disabled = needsVPNAdmin() || vpnBusy || !configLoaded;
    if (vpnBusy) return;
    if (!ready) editingVPN = false;
    editVPN.hidden = !ready;
    showVPNFields(!ready || editingVPN);
    renderVPNTitle(ready);
    const waiting = autoConnect && !ready;
    const reason = ['retrying', 'disconnected'].includes(server.status) && server.lastError;
    const failedChange = ready && vpn.lastError;
    let text = '';
    if (vpn.cleanupPending) text = 'VPN 网络设置尚未恢复，请再次点击「断开 VPN」重试。';
    else if (pending && !autoConnect) text = '等待管理员批准。VPN 自动连接已关闭，批准后请手动连接。';
    else if (pending) text = server.wireguardOnly
      ? '已注册，等待管理员批准。客户端每 30 秒自动重试，无需再次扫码。'
      : '已注册，等待管理员批准。为保持服务分享在线，批准后请再次点击连接。';
    else if (failedChange) text = '当前仍使用' + (global ? '全局代理' : '应用代理') + '。' + vpn.lastError;
    else if (ready) text = global ? 'VPN 已握手，全局 IPv4 代理已开启。' : vpn.systemProxy
      ? 'VPN 已握手，系统代理已设置。' : 'VPN 已握手。请继续设置应用，其他应用的网络不会改变。';
    else if (vpn.state === 'reconnecting') text = vpn.lastError || '正在等待 VPN 重新握手。';
    else if (waiting && reason) text = guide.connectionIssue(reason);
    else if (vpn.state === 'error' && vpn.lastError) text = guide.connectionIssue(vpn.lastError);
    else if (vpn.state === 'connecting') text = '正在建立 VPN 连接，请等待握手完成。';
    else if (waiting) text = server.status === 'online'
      ? '服务器已连接，正在等待 VPN 握手…' : '正在验证服务器和设备身份…';
    else if (server.enrolled) text = '代理已断开。下次使用时直接连接即可。';
    const failed = failedChange || vpn.state === 'reconnecting' || vpn.state === 'error' || (waiting && reason);
    guide.feedback('wireguardConnectHint', text, !pending && failed ? 'error' : ready ? 'success' : '');
  }

  async function refreshGuide() {
    if (!configLoaded) return;
    const request = ++statusRequest;
    const wantVPN = currentView === 'wireguard' || currentView === 'home';
    try {
      const [server, vpn] = await Promise.all([
        A.api('/api/status'), wantVPN ? A.api('/api/wireguard/status') : null,
      ]);
      if (request !== statusRequest) return;
      if (server.enrolled && !configBaseline.wireguardDeviceTokenPresent) await loadConfig();
      if (request !== statusRequest || !configLoaded) return;
      document.getElementById('startError').hidden = true;
      document.getElementById('versionTag').textContent = 'v' + server.version;
      renderStatusChip(server.needsSetup ? 'unconfigured' : server.status);
      guide.render(server, vpn);
      if (vpn) renderVPN(server, vpn);
    } catch (err) {
      if (request !== statusRequest || handleAuthError(err)) return;
      renderStatusChip('disconnected');
      const message = '无法读取本机状态，请确认客户端仍在运行并刷新页面。';
      document.getElementById('startError').textContent = message;
      document.getElementById('startError').hidden = false;
      document.getElementById('proxyAddresses').hidden = true;
      document.getElementById('shareCreate').hidden = true;
      document.getElementById('shareLocked').hidden = false;
      document.getElementById('shareLocked').textContent = message;
      guide.feedback('wireguardConnectHint', message, 'error');
    }
  }

  document.getElementById('generateWireGuardKeyBtn').addEventListener('click', async () => {
    if (!window.confirm('生成新密钥会使当前公钥失效，需要重新在服务端登记。确认继续吗？')) return;
    const btn = document.getElementById('generateWireGuardKeyBtn');
    A.btnLoading(btn, true);
    try {
      const result = await A.api('/api/wireguard/keygen', { method: 'POST' });
      A.toast('密钥已生成，请复制公钥到服务端设备页面', 'success');
      await refreshGuide();
      if (result.publicKey && navigator.clipboard) {
        await navigator.clipboard.writeText(result.publicKey);
        A.toast('公钥已复制到剪贴板', 'success');
      }
    } catch (err) {
      if (!handleAuthError(err)) A.toast('密钥生成失败：' + err.message, 'error');
    } finally {
      A.btnLoading(btn, false);
    }
  });

  document.getElementById('wireguardForm').addEventListener('input', () => guide.feedback('vpnFormIssue', ''));
  document.getElementById('wireguardForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (vpnBusy || connectBtn.disabled || connectBtn.hidden || !configLoaded) return;
    const invitation = inviteField.value.trim();
    const mode = modeSelect.value;
    guide.feedback('vpnFormIssue', '');
    try {
      const address = guide.readServer(addressField, portField);
      const changedServer = address.serverAddr !== configBaseline.serverAddr ||
        address.serverPort !== configBaseline.serverPort;
      const registered = configBaseline.wireguardDeviceTokenPresent ||
        (configBaseline.token && configBaseline.wireguardServerKey);
      const existingInvitation = !changedServer && configBaseline.wireguardEnrollmentToken;
      guide.ensure(inviteField, invitation || existingInvitation || (registered && !changedServer),
        '首次连接或更换服务器时，请粘贴管理员提供的一次性邀请码。');
      if (invitation) {
        guide.ensure(inviteField, /^wg1\.[0-9a-fA-F]{64}\.[a-zA-Z0-9_-]{43}$/.test(invitation),
          '请粘贴完整的 wg1. 邀请码，或选择管理员发来的二维码图片。');
        if (configBaseline.wireguardDeviceTokenPresent &&
            (!changedServer || configBaseline.wireguardServerFingerprint === invitation.split('.')[1].toLowerCase())) {
          throw new Error('本机已在这台服务器注册。请留空邀请码，使用现有设备身份重新连接。');
        }
        if (configBaseline.token && (changedServer ||
            configBaseline.wireguardServerFingerprint !== invitation.split('.')[1].toLowerCase())) {
          throw new Error('本机还保存了服务分享令牌。请先在「客户端配置」核对并绑定同一台服务器的连接指纹。');
        }
        if (registered && !window.confirm('该设备已有连接身份，使用新邀请码将替换原来的设备凭据。确认继续吗？')) return;
      }
      const global = mode === 'global' && capabilities.platform === 'windows';
      if (global && !confirmWindowsGlobal()) return;
      const proxy = proxyChanges(true);
      if (!proxy) return;
      vpnBusy = true;
      A.btnLoading(connectBtn, true);
      guide.feedback('wireguardConnectHint', '正在提交连接设置…');
      const changes = {
        ...address, ...proxy, wireguardMode: mode, wireguardEnabled: true, wireguardAutoConnect: true,
        confirmWindowsGlobal: global, wireguardDnsServers: wireGuardDNSServers(),
      };
      if (invitation) {
        changes.wireguardEnrollmentToken = invitation;
        changes.wireguardUserId = '';
        changes.wireguardDeviceId = '';
      }
      const result = await saveConnection(changes);
      editingVPN = false;
      if (!result.reconnecting) await A.api('/api/reload', { method: 'POST' });
    } catch (err) {
      if (!handleAuthError(err)) guide.feedback('vpnFormIssue', err.message, 'error');
    } finally {
      if (vpnBusy) {
        vpnBusy = false;
        A.btnLoading(connectBtn, false);
        await refreshGuide();
      }
    }
  });

  cancelEnrollment.addEventListener('click', async () => {
    if (vpnBusy || !configBaseline.wireguardEnrollmentToken) return;
    const reset = !configBaseline.token && !configBaseline.proxies?.length && !configBaseline.wireguardServerKey;
    const effect = reset ? '本次填写的服务器地址和邀请码会被清除。' : '保留已有的发布服务器和服务分享配置。';
    if (!window.confirm('取消未完成的注册并停止自动连接 VPN？' + effect)) return;
    vpnBusy = true;
    A.btnLoading(cancelEnrollment, true);
    try {
      await A.api('/api/wireguard/cancel-enrollment', { method: 'POST' });
      await loadConfig();
      guide.feedback('vpnFormIssue', '');
      switchView('home');
      A.toast('已取消本次注册', 'success');
    } catch (err) {
      if (!handleAuthError(err)) guide.feedback('vpnFormIssue', err.message, 'error');
    } finally {
      vpnBusy = false;
      A.btnLoading(cancelEnrollment, false);
      await refreshGuide();
    }
  });

  disconnectBtn.addEventListener('click', async () => {
    if (vpnBusy) return;
    vpnBusy = true;
    connectBtn.disabled = true;
    A.btnLoading(disconnectBtn, true);
    try {
      await A.api('/api/wireguard/disconnect', { method: 'POST' });
      await loadConfig();
      A.toast('代理已断开，请恢复应用原来的代理设置', 'info');
    } catch (err) {
      if (!handleAuthError(err)) guide.feedback('vpnFormIssue', '断开失败。' + err.message, 'error');
    } finally {
      vpnBusy = false;
      A.btnLoading(disconnectBtn, false);
      await refreshGuide();
    }
  });

  /* ============================================================
     日志
     ============================================================ */
  const logViewer = document.getElementById('logViewer');
  let logsFirst = true;

  async function loadLogs() {
    if (logsFirst) {
      logViewer.innerHTML = '<div class="skeleton sk-line" style="height:12px"></div>'.repeat(12);
    } else {
      A.progressStart();
    }
    try {
      const d = await A.api('/api/logs?n=500');
      logsFirst = false;
      renderLogs(d.logs || []);
    } catch (err) {
      logsFirst = false;
      if (handleAuthError(err)) return;
      logViewer.innerHTML = '<div style="color:#FCA5A5;padding:12px">日志加载失败：' + A.escapeHtml(err.message) + '</div>';
    } finally {
      A.progressEnd();
    }
  }

  function renderLogs(list) {
    if (!list.length) {
      logViewer.innerHTML = '<div style="color:#64748B;padding:12px">暂无日志输出</div>';
      return;
    }
    logViewer.innerHTML = list.map((l) => {
      const t = new Date(l.time);
      const ts = String(t.getHours()).padStart(2, '0') + ':' +
        String(t.getMinutes()).padStart(2, '0') + ':' +
        String(t.getSeconds()).padStart(2, '0');
      return '<div class="log-line log-line--' + A.escapeHtml(l.level) + '">' +
        '<span class="log-line__time">' + ts + '</span>' +
        '<span class="log-line__level">' + A.escapeHtml(l.level) + '</span>' +
        '<span class="log-line__msg">' + A.escapeHtml(l.msg) + '</span></div>';
    }).join('');
    if (document.getElementById('autoScrollLogs').checked) logViewer.scrollTop = logViewer.scrollHeight;
  }

  /* ============================================================
     重连 / 自动刷新 / 退出
     ============================================================ */
  document.getElementById('reloadConnBtn').addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    A.btnLoading(btn, true);
    try {
      await A.api('/api/reload', { method: 'POST' });
      A.toast('已触发重连，正在重新上报映射', 'success');
      setTimeout(() => { A.btnLoading(btn, false); loadOverview(); }, 1200);
    } catch (err) {
      A.btnLoading(btn, false);
      if (handleAuthError(err)) return;
      A.toast('重连失败：' + err.message, 'error');
    }
  });

  document.getElementById('logoutBtn').addEventListener('click', async () => {
    try { await A.api('/api/logout', { method: 'POST' }); } catch (e) { /* 忽略 */ }
    window.location.href = '/';
  });

  /* 桌面模式没有控制台窗口，这里是唯一的退出入口 */
  document.getElementById('quitBtn').addEventListener('click', async (e) => {
    if (!window.confirm('退出客户端将断开代理和全部服务分享。请先恢复应用原来的代理设置。确定退出吗？')) return;
    const btn = e.currentTarget;
    A.btnLoading(btn, true);
    try {
      await A.api('/api/quit', { method: 'POST' });
      document.body.innerHTML =
        '<div style="padding:48px;text-align:center;font:15px/1.8 system-ui">' +
        '客户端已退出，可以关闭此页面。</div>';
    } catch (err) {
      A.btnLoading(btn, false);
      if (handleAuthError(err)) return;
      A.toast('退出失败：' + err.message, 'error');
    }
  });

  setInterval(() => {
    if (document.hidden || !navigator.onLine) return;
    if (currentView === 'diagnostics' || !diag('Live').classList.contains('hidden')) refreshDiagnostics();
    if (currentView === 'overview') loadOverview();
    else refreshGuide();
    if (currentView === 'proxies') loadProxies();
    if (currentView === 'logs') loadLogs();
  }, 5000);

  window.addEventListener('online', () => setTimeout(refreshGuide, 400));
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) {
      refreshGuide();
      if (currentView === 'proxies') loadProxies();
    }
  });

  switchView('home');
  refreshDiagnostics();
})();
