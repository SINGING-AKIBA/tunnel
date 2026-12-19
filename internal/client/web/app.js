/* ============================================================
   Tunnel 客户端控制台 · 交互逻辑
   遵循 Aurora DS 状态规范：骨架屏首屏、细进度条后台刷新、
   分级错误（页面级 / 区块级 / 字段级 / Toast）、离线降级、同步状态芯片
   ============================================================ */
(function () {
  'use strict';
  const A = window.Aurora;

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
  let currentView = 'overview';

  function switchView(name) {
    currentView = name;
    navItems.forEach((n) => n.classList.toggle('is-active', n.dataset.view === name));
    panels.forEach((p) => {
      const on = p.dataset.viewPanel === name;
      p.classList.toggle('hidden', !on);
      if (on) { p.classList.remove('fade-in'); void p.offsetWidth; p.classList.add('fade-in'); }
    });
    if (name === 'overview') loadOverview();
    if (name === 'proxies') loadProxies();
    if (name === 'wireguard') loadWireGuard();
    if (name === 'config') loadConfig();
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

  function clearPairing() {
    pairing = null;
    diag('Password').value = '';
    diag('Pair').classList.add('hidden');
    diag('Remote').classList.add('hidden');
  }

  function renderDiagnosticMode() {
    const remote = diag('Mode').value === 'startPublic';
    const active = !!diagState.address;
    diag('Local').classList.toggle('hidden', remote);
    diag('Port').disabled = remote;
    diag('Mode').disabled = diagBusy;
    diag('Start').disabled = diagBusy || (remote && !diagState.mcpURL);
    diag('Stop').disabled = diagBusy;
    diag('URL').value = diagState.mcpURL || '';
    diag('Endpoint').classList.toggle('hidden', !diagState.mcpURL || !(active ? diagState.public : remote));
    diag('Hint').textContent = remote
      ? (diagState.unavailable || '持有临时令牌的 AI 可通过服务端读取本机诊断信息。控制连接断开时授权自动失效。')
      : '下载本机配对文件后，可用 tunnel-mcp 调用只读命令。';
  }

  async function refreshDiagnostics(action) {
    if (diagBusy) return;
    const request = ++diagRequest;
    diagBusy = !!action;
    const opts = action ? { method: 'POST', body: { action } } : {};
    if (action === 'start' || action === 'startPublic') {
      if (action === 'start') opts.body.port = Number(diag('Port').value);
      opts.body.password = diag('Password').value;
      diag('Password').value = '';
    }
    if (action) renderDiagnosticMode();
    try {
      const data = await A.api('/api/diagnostics', opts);
      if (request !== diagRequest) return;
      const state = data.status || data;
      diagState = state;
      const active = !!state.address;
      if ((data.device || data.bearer) && currentView === 'diagnostics') {
        pairing = { device: data.device, bearer: data.bearer, expires: state.expires };
      }
      if (pairing && (!active || pairing.expires !== state.expires)) clearPairing();
      diag('Live').classList.toggle('hidden', !active);
      diag('Stop').classList.toggle('hidden', !active);
      diag('Form').classList.toggle('hidden', active);
      diag('Pair').classList.toggle('hidden', !pairing?.device);
      diag('Remote').classList.toggle('hidden', !pairing?.bearer);
      const expires = new Date(state.expires);
      const minutes = Math.max(0, Math.ceil((expires - Date.now()) / 60000));
      diag('State').textContent = active ? (state.public ? '公网' : '本机') + '已授权 · 剩余 ' + minutes + ' 分钟' : '未授权';
      diag('Detail').textContent = active
        ? (state.public ? '' : state.address + ' · ') + expires.toLocaleTimeString() + ' 自动关闭' + (pairing ? '' : '。需要新凭据时，请先撤销再授权。')
        : '授权仅对这台电脑生效，可随时撤销。';
      diag('History').textContent = (state.events || []).reverse().map((e) =>
        new Date(e.time).toLocaleTimeString() + '  ' + e.task + '  ' + e.status
      ).join('\n') || '暂无调用记录';
      if (action) diag('Error').textContent = '';
    } catch (err) {
      if (request === diagRequest && !handleAuthError(err)) diag('Error').textContent = err.message;
    } finally {
      if (request === diagRequest) {
        diagBusy = false;
        renderDiagnosticMode();
      }
    }
  }

  diag('Mode').addEventListener('change', renderDiagnosticMode);
  diag('CopyURL').addEventListener('click', () => A.copyText(diag('URL').value));
  diag('CopyToken').addEventListener('click', () => {
    if (pairing?.bearer && Date.parse(pairing.expires) > Date.now()) A.copyText(pairing.bearer);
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
    online:       { label: '已连接', cls: '', dot: '' },
    connecting:   { label: '连接中', cls: '', dot: 'sync-dot--pending' },
    retrying:     { label: '重连中', cls: '', dot: 'sync-dot--pending' },
    disconnected: { label: '已断开', cls: '', dot: 'sync-dot--error' },
  };

  function renderStatusChip(status) {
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

    if (s.status !== 'online' && s.lastError) {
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

  async function loadProxies() {
    if (proxiesFirst) {
      proxiesBody.innerHTML = '<div class="table-wrap">' + A.skeletonRows(3) + '</div>';
    } else {
      A.progressStart();
    }
    try {
      const d = await A.api('/api/proxy/list');
      proxiesFirst = false;
      renderProxies(d.proxies || []);
    } catch (err) {
      proxiesFirst = false;
      if (handleAuthError(err)) return;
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

  function renderProxies(list) {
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
      const isDomain = p.type === 'http' || p.type === 'https';
      let access;
      if (isDomain) {
        access = p.domain || p.customDomain
          ? '<span class="mono">' + A.escapeHtml(p.domain || p.customDomain) + '</span>'
          : '<span class="muted">未配置域名</span>';
      } else {
        access = p.remoteAddr
          ? '<span class="mono">' + A.escapeHtml(p.remoteAddr) + '</span>' +
            '<button class="btn btn--tertiary btn--sm" style="height:24px;padding:0 6px;margin-left:4px" data-copy="' + A.escapeHtml(p.remoteAddr) + '">' + A.svg('copy', 13) + '</button>'
          : (p.remotePort
            ? '<span class="mono">:' + p.remotePort + '</span> <span class="muted">待建立</span>'
            : '<span class="muted">自动分配</span>');
      }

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
        '<td><label class="checkbox-row" style="margin:0;justify-content:center">' +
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

    bindProxyActions(list);
  }

  function bindProxyActions(list) {
    const byName = {};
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
  loadProxyTemplates();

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

  function openProxyModal(mode, p) {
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
      A.toast(mode === 'add' ? '映射已添加并应用' : '映射已更新并应用', 'success');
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

  function applyClientPermissions(config) {
    const wireGuardOnly = !!config.wireguardOnly;
    const proxyNav = document.querySelector('[data-view="proxies"]');
    if (proxyNav) proxyNav.hidden = wireGuardOnly;
    const proxyPanel = document.querySelector('[data-view-panel="proxies"]');
    if (proxyPanel) proxyPanel.hidden = wireGuardOnly;
    const tokenField = document.getElementById('cfgToken')?.closest('.field');
    if (tokenField) tokenField.hidden = wireGuardOnly;
    if (wireGuardOnly) {
      const hint = document.getElementById('wireguardConnectHint');
      if (hint && !hint.textContent) {
        hint.textContent = '当前设备为 VPN 专用接入，不包含反向端口映射权限。';
      }
      if (document.querySelector('[data-view].is-active')?.dataset.view === 'proxies') {
        document.querySelector('[data-view="overview"]')?.click();
      }
    }
  }

  async function loadConfig() {
    if (!configLoaded) A.progressStart();
    try {
      const c = await A.api('/api/config');
      configLoaded = true;
      configBaseline = Object.assign({}, c);
      document.getElementById('cfgServerAddr').value = c.serverAddr || '';
      document.getElementById('cfgServerPort').value = c.serverPort || '';
      document.getElementById('cfgToken').value = c.token || '';
      document.getElementById('cfgControlPin').value = c.wireguardServerFingerprint || '';
      document.getElementById('cfgControlPin').readOnly = !!(c.wireguardDeviceTokenPresent || c.wireguardEnrollmentToken);
      document.getElementById('cfgQuickServerAddr').value = c.serverAddr || '';
      document.getElementById('cfgQuickServerPort').value = c.serverPort || '';
      applyClientPermissions(c);
      document.getElementById('cfgDashboardPort').value = c.dashboardPort || '';
      document.getElementById('cfgDashboardUser').value = c.dashboardUser || '';
      document.getElementById('cfgDashboardPwd').value = c.dashboardPwd || '';
      document.getElementById('cfgLogLevel').value = c.logLevel || 'info';
      document.getElementById('cfgWireGuardEnabled').checked = !!c.wireguardEnabled;
      document.getElementById('cfgWireGuardMode').value = c.wireguardMode || 'app-proxy';
      updateWireGuardModeHint();
      await loadWireGuardCapabilities();
      document.getElementById('cfgWireGuardUserID').value = c.wireguardUserId || '';
      document.getElementById('cfgWireGuardDeviceID').value = c.wireguardDeviceId || '';
      document.getElementById('cfgWireGuardEnrollmentToken').value = c.wireguardEnrollmentToken || '';
      document.getElementById('cfgWireGuardInterface').value = c.wireguardInterface || '';
      document.getElementById('cfgWireGuardServerKey').value = c.wireguardServerKey || '';
      document.getElementById('cfgWireGuardEndpoint').value = c.wireguardEndpoint || '';
      document.getElementById('cfgWireGuardAllowedIPs').value = (c.wireguardAllowedIps || []).join(', ');
      document.getElementById('cfgWireGuardAddress4').value = c.wireguardAddress4 || '';
      document.getElementById('cfgWireGuardAddress6').value = c.wireguardAddress6 || '';
      document.getElementById('cfgWireGuardPrivateKeyPath').value = c.wireguardPrivateKeyPath || 'wireguard-client.key';
      document.getElementById('cfgWireGuardKeepalive').value = c.wireguardKeepaliveSeconds || 25;
    } catch (err) {
      if (handleAuthError(err)) return;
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

    const curDashPort = +document.getElementById('cfgDashboardPort').dataset.orig || dashPort;

    const payload = {
      serverAddr,
      serverPort,
      token: document.getElementById('cfgToken').value,
      wireguardServerFingerprint: pin,
      dashboardPort: dashPort,
      dashboardUser: document.getElementById('cfgDashboardUser').value.trim(),
      dashboardPwd: document.getElementById('cfgDashboardPwd').value,
      logLevel: document.getElementById('cfgLogLevel').value,
      wireguardEnabled: document.getElementById('cfgWireGuardEnabled').checked,
      wireguardMode: document.getElementById('cfgWireGuardMode').value,
      wireguardUserId: document.getElementById('cfgWireGuardUserID').value.trim(),
      wireguardDeviceId: document.getElementById('cfgWireGuardDeviceID').value.trim(),
      wireguardEnrollmentToken: document.getElementById('cfgWireGuardEnrollmentToken').value.trim(),
      wireguardAutoConnect: !!(configBaseline && configBaseline.wireguardAutoConnect),
      wireguardInterface: document.getElementById('cfgWireGuardInterface').value.trim(),
      wireguardPrivateKeyPath: document.getElementById('cfgWireGuardPrivateKeyPath').value.trim(),
      wireguardServerKey: document.getElementById('cfgWireGuardServerKey').value.trim(),
      wireguardEndpoint: document.getElementById('cfgWireGuardEndpoint').value.trim(),
      wireguardAllowedIps: document.getElementById('cfgWireGuardAllowedIPs').value.split(',').map((x) => x.trim()).filter(Boolean),
      wireguardAddress4: document.getElementById('cfgWireGuardAddress4').value.trim(),
      wireguardAddress6: document.getElementById('cfgWireGuardAddress6').value.trim(),
      wireguardKeepaliveSeconds: +document.getElementById('cfgWireGuardKeepalive').value || 0,
      proxies: [], // 隧道由专用接口维护，此处不覆盖
    };

    const btn = document.getElementById('saveConfigBtn');
    A.btnLoading(btn, true);
    try {
      const res = await A.api('/api/config', {
        method: 'POST',
        body: { baseline: configBaseline || null, config: payload },
      });
      configBaseline = Object.assign({}, configBaseline || null, payload);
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
          '<div class="inline-error__desc">已按新配置重新连接服务端并重新上报端口映射。</div></div></div>';
      }
      configMsg.classList.remove('hidden');
      A.toast('配置已保存', 'success');
      setTimeout(loadOverview, 600);
    } catch (err) {
      A.btnLoading(btn, false);
      if (handleAuthError(err)) return;
      configMsg.innerHTML = A.inlineError('保存失败', err.message);
      configMsg.classList.remove('hidden');
      A.toast('保存失败：' + err.message, 'error');
    }
    void curDashPort;
  });

  /* ============================================================
     WireGuard
     ============================================================ */
  const wireguardStatusBody = document.getElementById('wireguardStatusBody');
  document.getElementById('wireguardForm').addEventListener('submit', (e) => e.preventDefault());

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
    if (!invitation || invitation === String(value || '').trim() && /^(https?:|tunnel:)/i.test(invitation)) {
      qrHint.textContent = '二维码中没有可识别的邀请码，请使用服务端面板生成的 WireGuard 邀请二维码。';
      return false;
    }
    document.getElementById('cfgWireGuardEnrollmentToken').value = invitation;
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
    const state = status.state || 'disconnected';
    const meta = {
      connected: ['已连接', 'badge--success'],
      connecting: ['连接中', 'badge--warning'],
      pending: ['待管理员批准', 'badge--warning'],
      error: ['错误', 'badge--error'],
      disconnected: ['未连接', 'badge--neutral'],
    }[state] || [state, 'badge--neutral'];
    wireguardStatusBody.innerHTML =
      '<table class="ui-table"><tbody>' +
      '<tr><td style="width:150px">状态</td><td><span class="badge ' + meta[1] + '">' + meta[0] + '</span></td></tr>' +
      '<tr><td>接口</td><td class="mono">' + A.escapeHtml(status.interface || '—') + '</td></tr>' +
      '<tr><td>代理模式</td><td>' + (status.mode === 'global' ? '全局代理' : '应用代理') + '</td></tr>' +
      (status.mode === 'app-proxy' && status.state === 'connected' ? '<tr><td>SOCKS5</td><td class="mono">' + A.escapeHtml(status.proxySocks5 || '127.0.0.1:10808') + '</td></tr><tr><td>HTTP CONNECT</td><td class="mono">' + A.escapeHtml(status.proxyHttp || '127.0.0.1:10809') + '</td></tr>' : '') +
      '<tr><td>服务端 endpoint</td><td class="mono">' + A.escapeHtml(status.endpoint || '—') + '</td></tr>' +
      '<tr><td>本机公钥</td><td><span class="mono">' + A.escapeHtml(status.publicKey || '连接后自动生成') + '</span></td></tr>' +
      '<tr><td>首次握手</td><td>' + (status.hasHandshake ? A.escapeHtml(new Date(status.lastHandshake).toLocaleString()) : '等待服务端响应') + '</td></tr>' +
      '<tr><td>接收 / 发送</td><td class="mono">' + Number(status.receiveBytes || 0).toLocaleString() + ' B / ' + Number(status.transmitBytes || 0).toLocaleString() + ' B</td></tr>' +
      (status.lastError ? '<tr><td>最近错误</td><td class="error-text">' + A.escapeHtml(status.lastError) + '</td></tr>' : '') +
      '</tbody></table>';
  }

  function updateWireGuardModeHint() {
    const mode = document.getElementById('cfgWireGuardMode')?.value || 'app-proxy';
    const hint = document.getElementById('wireguardModeHint');
    if (!hint) return;
    hint.textContent = mode === 'global'
      ? '全局代理会把电脑的 IPv4 流量经 VPN 转发，并启用 Kill Switch。切换网络前请先断开 VPN。'
      : '应用代理会提供本机 SOCKS5 127.0.0.1:10808 和 HTTP CONNECT 127.0.0.1:10809；只需在需要走 VPN 的应用中配置代理，不影响其他应用。';
  }

  async function loadWireGuardCapabilities() {
    const option = document.getElementById('cfgWireGuardModeGlobal');
    if (!option) return;
    try {
      const capabilities = await A.api('/api/wireguard/capabilities');
      const supported = (capabilities.supportedModes || []).includes('global');
      option.disabled = !supported;
      option.textContent = supported ? '全局代理（整机流量经 VPN）' : '全局代理（当前平台暂不支持）';
      if (!supported && document.getElementById('cfgWireGuardMode').value === 'global') {
        document.getElementById('cfgWireGuardMode').value = 'app-proxy';
      }
      updateWireGuardModeHint();
    } catch (_) {
      option.disabled = true;
      option.textContent = '全局代理（当前平台暂不支持）';
    }
  }

  document.getElementById('cfgWireGuardMode').addEventListener('change', updateWireGuardModeHint);

  async function loadWireGuard() {
    if (!wireguardStatusBody) return;
    try {
      const status = await A.api('/api/wireguard/status');
      renderWireGuardStatus(status);
    } catch (err) {
      if (handleAuthError(err)) return;
      wireguardStatusBody.innerHTML = A.inlineError('WireGuard 状态加载失败', err.message);
    }
  }

  document.getElementById('generateWireGuardKeyBtn').addEventListener('click', async () => {
    if (!window.confirm('生成新密钥会使当前公钥失效，需要重新在服务端登记。确认继续吗？')) return;
    const btn = document.getElementById('generateWireGuardKeyBtn');
    A.btnLoading(btn, true);
    try {
      const result = await A.api('/api/wireguard/keygen', { method: 'POST' });
      A.toast('密钥已生成，请复制公钥到服务端设备页面', 'success');
      await loadWireGuard();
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

  document.getElementById('connectWireGuardBtn').addEventListener('click', async () => {
    const btn = document.getElementById('connectWireGuardBtn');
    const hint = document.getElementById('wireguardConnectHint');
    A.btnLoading(btn, true);
    try {
      const addressInput = document.getElementById('cfgQuickServerAddr');
      const portInput = document.getElementById('cfgQuickServerPort');
      const invitationInput = document.getElementById('cfgWireGuardEnrollmentToken');
      const enteredAddress = addressInput.value.trim();
      const enteredPort = portInput.value;
      const scannedInvitation = invitationInput.value.trim();
      if (!configLoaded) {
        // 首次从 VPN 页连接时载入基线。不能让默认配置覆盖用户刚填写的地址、端口和邀请码。
        await loadConfig();
        if (enteredAddress) addressInput.value = enteredAddress;
        if (enteredPort) portInput.value = enteredPort;
        if (scannedInvitation) invitationInput.value = scannedInvitation;
      }
      if (!configLoaded || !configBaseline) throw new Error('无法读取客户端配置，请刷新页面后重试');

      const serverAddr = addressInput.value.trim();
      const serverPort = +portInput.value;
      const invitation = invitationInput.value.trim();
      const serverChanged = serverAddr !== (configBaseline.serverAddr || '') ||
        serverPort !== (+configBaseline.serverPort || 0);
      const needsEnrollment = (!configBaseline.wireguardDeviceTokenPresent && !configBaseline.token) || !configBaseline.wireguardServerKey || serverChanged;

      if (!serverAddr) throw new Error('请填写服务端地址');
      if (!(serverPort >= 1 && serverPort <= 65535)) throw new Error('控制端口必须在 1-65535 之间');
      if (needsEnrollment && !invitation) {
        throw new Error('首次连接或更换服务端时，需要管理员提供一次性设备邀请码');
      }

      const nextConfig = {
        ...configBaseline,
        serverAddr,
        serverPort,
        wireguardEnabled: true,
        wireguardAutoConnect: true,
        wireguardEnrollmentToken: invitation || configBaseline.wireguardEnrollmentToken || '',
        // 邀请码已绑定用户和设备，普通用户无需重复输入 ID。
        wireguardUserId: '',
        wireguardDeviceId: '',
      };
      const result = await A.api('/api/config', {
        method: 'POST',
        body: { config: nextConfig, baseline: configBaseline },
      });
      if (!result.reconnecting) {
        // 配置未变化也允许用户主动重试之前失败的 VPN 握手。
        await A.api('/api/reload', { method: 'POST' });
      }
      await loadConfig();

      hint.textContent = result.reconnecting
        ? '连接请求已提交。正在连接服务端、验证邀请码并自动配置 VPN…'
        : '配置已保存。正在检查 WireGuard 状态…';
      A.toast('连接请求已提交，正在自动配置 VPN', 'success');

      let connected = false;
      for (let attempt = 0; attempt < 20; attempt++) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        const status = await A.api('/api/wireguard/status');
        renderWireGuardStatus(status);
        if (status.state === 'connected') {
          connected = true;
          hint.textContent = status.mode === 'global'
            ? '全局 VPN 已连接，IPv4 流量正在通过隧道转发。'
            : 'VPN 已连接。请在需要代理的应用中配置 SOCKS5 ' + (status.proxySocks5 || '127.0.0.1:10808') + ' 或 HTTP CONNECT ' + (status.proxyHttp || '127.0.0.1:10809') + '。';
          break;
        }
        if (status.state === 'pending') {
          hint.textContent = '设备已完成注册，等待服务端管理员批准；批准后客户端下次重新连接时会自动接入，如同时使用反向隧道，请点击上方“连接并自动配置”重新连接。';
          break;
        }
        if (status.state === 'error' && status.lastError) {
          hint.textContent = 'VPN 连接失败：' + status.lastError;
          A.toast('VPN 连接失败：' + status.lastError, 'error');
          break;
        }
      }
      if (connected) {
        await loadConfig();
        A.toast('WireGuard 隧道已连接并完成握手', 'success');
      } else if (!hint.textContent.startsWith('VPN 连接失败') && !hint.textContent.startsWith('设备已完成注册')) {
        hint.textContent = '请求仍在处理。请检查服务端地址、令牌和邀请码，或稍后刷新状态。';
      }
      await loadWireGuard();
    } catch (err) {
      if (!handleAuthError(err)) {
        hint.textContent = '连接失败：' + err.message;
        A.toast('连接失败：' + err.message, 'error');
      }
      await loadWireGuard();
    } finally {
      A.btnLoading(btn, false);
    }
  });

  document.getElementById('disconnectWireGuardBtn').addEventListener('click', async () => {
    const btn = document.getElementById('disconnectWireGuardBtn');
    A.btnLoading(btn, true);
    try {
      await A.api('/api/wireguard/disconnect', { method: 'POST' });
      A.toast('WireGuard 已断开', 'success');
      await loadWireGuard();
    } catch (err) {
      if (!handleAuthError(err)) A.toast('WireGuard 断开失败：' + err.message, 'error');
    } finally {
      A.btnLoading(btn, false);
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
    if (!window.confirm('退出客户端后所有端口映射都会断开，确定退出吗？')) return;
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
    else if (currentView === 'proxies') loadProxies();
    else if (currentView === 'wireguard') loadWireGuard();
    else if (currentView === 'logs') loadLogs();
  }, 5000);

  window.addEventListener('online', () => setTimeout(() => switchView(currentView), 400));

  switchView('overview');
  refreshDiagnostics();
})();
