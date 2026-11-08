/* ============================================================
   Tunnel 服务端控制台 · 交互逻辑
   严格遵循 Aurora DS 状态规范：
   - 首屏骨架屏（结构已知）
   - 后台刷新用顶部细进度条（Stale-While-Revalidate）
   - 空状态区分「首次无客户端」与「筛选无结果」
   - 错误按层级：页面级 error-state / 区块级 inline-error / 操作级 toast
   - 离线自动检测，恢复后自动刷新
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
      if (on) p.classList.add('fade-in');
    });
    // 切换时拉取该视图数据
    if (name === 'overview') loadOverview();
    if (name === 'clients') loadClients();
    if (name === 'proxies') loadProxies();
    if (name === 'vless') loadVLESS();
    if (name === 'wireguard') loadWireGuard();
    if (name === 'config') loadConfig();
    if (name === 'logs') loadLogs();
  }
  navItems.forEach((n) => n.addEventListener('click', () => switchView(n.dataset.view)));

  document.querySelectorAll('[data-refresh]').forEach((b) => {
    b.addEventListener('click', () => switchView(b.dataset.refresh));
  });

  /* ---------- 401 处理 ---------- */
  function handleAuthError(err) {
    if (err && err.code === 401) {
      A.toast('登录已过期，正在跳转登录页', 'warning');
      setTimeout(() => { window.location.href = '/'; }, 900);
      return true;
    }
    return false;
  }

  /* ============================================================
     概览
     ============================================================ */
  const statGrid = document.getElementById('statGrid');
  let overviewFirst = true;

  async function loadOverview() {
    if (overviewFirst) {
      statGrid.innerHTML = A.skeletonStats(4);
    } else {
      A.progressStart();
    }
    try {
      const s = await A.api('/api/stats');
      overviewFirst = false;
      renderOverview(s);
    } catch (err) {
      overviewFirst = false;
      if (handleAuthError(err)) return;
      statGrid.innerHTML = '';
      const card = document.createElement('div');
      card.style.gridColumn = '1/-1';
      card.innerHTML = A.errorState({
        title: '统计数据加载失败',
        desc: '无法连接服务端接口，请确认服务正在运行',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message,
      });
      card.querySelector('[data-retry]').addEventListener('click', loadOverview);
      statGrid.appendChild(card);
    } finally {
      A.progressEnd();
    }
  }

  function renderOverview(s) {
    document.getElementById('versionTag').textContent = 'v' + s.version;

    const stats = [
      { icon: 'users', label: '在线客户端', value: String(s.clients), hint: '已建立控制连接', color: 'var(--action-primary)' },
      { icon: 'tunnel', label: '活动隧道', value: String(s.proxies), hint: 'TCP / UDP / HTTP 映射', color: 'var(--color-brand-secondary)' },
      { icon: 'download', label: '下行流量', value: A.formatBytes(s.trafficOut), hint: '服务端 → 访客', mono: true },
      { icon: 'activity', label: '累计连接', value: String(s.conns), hint: '运行 ' + s.uptime, color: 'var(--color-success)' },
    ];

    statGrid.innerHTML = stats.map((x) =>
      '<div class="stat">' +
      '<div class="stat__row">' +
      '<div class="stat__icon" style="background:color-mix(in srgb,' + (x.color || 'var(--action-primary)') + ' 12%,transparent);color:' + (x.color || 'var(--action-primary)') + '">' + A.svg(x.icon, 19) + '</div>' +
      '<div style="flex:1;min-width:0">' +
      '<div class="stat__label">' + x.label + '</div>' +
      '<div class="stat__value' + (x.mono ? ' stat__value--mono' : '') + '">' + A.escapeHtml(x.value) + '</div>' +
      '</div></div>' +
      '<div class="stat__hint">' + A.escapeHtml(x.hint) + '</div>' +
      '</div>'
    ).join('');

    // Hero 徽章
    document.getElementById('heroBadges').innerHTML =
      '<span class="hero__badge">接入端口 ' + A.escapeHtml(s.bindAddr) + '</span>' +
      '<span class="hero__badge">运行 ' + A.escapeHtml(s.uptime) + '</span>' +
      '<span class="hero__badge">上行 ' + A.escapeHtml(s.trafficInFmt) + '</span>' +
      '<span class="hero__badge">下行 ' + A.escapeHtml(s.trafficOutFmt) + '</span>';

    // 拓扑
    document.getElementById('topoServer').innerHTML = '服务端<small>' + A.escapeHtml(s.bindAddr) + '</small>';
    const cls = s.clients > 0 ? 'topo__node topo__node--ok' : 'topo__node topo__node--err';
    document.getElementById('topoClients').className = cls;
    document.getElementById('topoClients').innerHTML = '客户端<small>' + s.clients + ' 在线</small>';
    document.getElementById('topoProxies').innerHTML = '内网服务<small>' + s.proxies + ' 隧道</small>';

    document.getElementById('navClients').textContent = String(s.clients);
    document.getElementById('navProxies').textContent = String(s.proxies);
  }

  /* ============================================================
     客户端
     ============================================================ */
  const clientsBody = document.getElementById('clientsBody');
  let clientsFirst = true;

  async function loadClients() {
    if (clientsFirst) {
      clientsBody.innerHTML = '<div class="table-wrap">' + A.skeletonRows(3) + '</div>';
    } else {
      A.progressStart();
    }
    try {
      const d = await A.api('/api/clients');
      clientsFirst = false;
      renderClients(d.clients || []);
    } catch (err) {
      clientsFirst = false;
      if (handleAuthError(err)) return;
      clientsBody.innerHTML = A.errorState({
        title: '客户端列表加载失败',
        desc: '无法获取在线客户端数据',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message,
      });
      const r = clientsBody.querySelector('[data-retry]');
      if (r) r.addEventListener('click', loadClients);
    } finally {
      A.progressEnd();
    }
  }

  function renderClients(list) {
    if (!list.length) {
      clientsBody.innerHTML = A.emptyState({
        icon: 'users',
        title: '还没有客户端接入',
        desc: '在内网机器上运行 tunnel-client，并填入本服务端的地址、接入端口与令牌，客户端上线后会出现在这里。',
        action: '<button class="btn btn--secondary btn--sm" onclick="location.reload()"><span>查看接入指引</span></button>',
      });
      return;
    }

    const rows = list.map((c) => {
      const badge = c.proxies > 0
        ? '<span class="badge badge--success"><span class="badge__dot"></span>在线</span>'
        : '<span class="badge badge--info"><span class="badge__dot"></span>已连接</span>';
      return '<tr>' +
        '<td><div class="strong">' + A.escapeHtml(c.hostname) + '</div>' +
        '<div class="muted mono" style="font-size:11px">' + A.escapeHtml(c.runId) + '</div></td>' +
        '<td>' + A.escapeHtml(c.ip) + '</td>' +
        '<td><span class="badge badge--neutral">' + A.escapeHtml(c.os || '-') + ' / ' + A.escapeHtml(c.arch || '-') + '</span></td>' +
        '<td class="num">' + c.proxies + '</td>' +
        '<td class="num">' + A.formatBytes(c.trafficIn) + '</td>' +
        '<td class="num">' + A.formatBytes(c.trafficOut) + '</td>' +
        '<td>' + A.escapeHtml(c.onlineDur) + '</td>' +
        '<td>' + badge + '</td>' +
        '<td style="white-space:nowrap">' +
        '<button class="btn btn--ghost-danger btn--sm" data-kick="' + A.escapeHtml(c.runId) + '" data-host="' + A.escapeHtml(c.hostname) + '">' +
        A.svg('power', 14) + '断开</button>' +
        '</td></tr>';
    }).join('');

    clientsBody.innerHTML =
      '<div class="table-wrap"><table class="ui-table"><thead><tr>' +
      '<th>客户端</th><th>公网 IP</th><th>系统</th><th class="num">隧道</th>' +
      '<th class="num">上行</th><th class="num">下行</th><th>在线时长</th><th>状态</th><th>操作</th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table></div>';

    clientsBody.querySelectorAll('[data-kick]').forEach((btn) => {
      btn.addEventListener('click', () => kickClient(btn.dataset.kick, btn.dataset.host, btn));
    });
  }

  async function kickClient(runId, host, btn) {
    if (!confirm('确定要断开客户端「' + host + '」吗？\n该客户端的所有隧道将立即关闭。')) return;
    A.btnLoading(btn, true);
    try {
      await A.api('/api/kick?runId=' + encodeURIComponent(runId), { method: 'POST' });
      A.toast('已断开客户端 ' + host, 'success');
      loadClients();
    } catch (err) {
      A.btnLoading(btn, false);
      if (handleAuthError(err)) return;
      A.toast('操作失败：' + err.message, 'error');
    }
  }

  /* ============================================================
     隧道
     ============================================================ */
  const proxiesBody = document.getElementById('proxiesBody');
  let proxiesFirst = true;

  async function loadProxies() {
    if (proxiesFirst) {
      proxiesBody.innerHTML = '<div class="table-wrap">' + A.skeletonRows(4) + '</div>';
    } else {
      A.progressStart();
    }
    try {
      const d = await A.api('/api/proxies');
      proxiesFirst = false;
      renderProxies(d.proxies || []);
    } catch (err) {
      proxiesFirst = false;
      if (handleAuthError(err)) return;
      proxiesBody.innerHTML = A.errorState({
        title: '隧道列表加载失败',
        desc: '无法获取隧道映射数据',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message,
      });
      const r = proxiesBody.querySelector('[data-retry]');
      if (r) r.addEventListener('click', loadProxies);
    } finally {
      A.progressEnd();
    }
  }

  function typeBadge(t) {
    const map = {
      tcp: 'badge--info', udp: 'badge--purple',
      http: 'badge--brand', https: 'badge--success',
    };
    return '<span class="badge ' + (map[t] || 'badge--neutral') + '">' + A.escapeHtml(t || '-') + '</span>';
  }

  function renderProxies(list) {
    if (!list.length) {
      proxiesBody.innerHTML = A.emptyState({
        icon: 'tunnel',
        title: '还没有建立任何隧道',
        desc: '隧道由客户端发起。请在客户端面板中添加端口映射（TCP / UDP / HTTP），建立成功后会显示在这里。',
      });
      return;
    }

    const rows = list.map((p) => {
      const remote = p.domain
        ? '<span class="mono">' + A.escapeHtml(p.domain) + '</span>'
        : '<span class="mono">' + A.escapeHtml(p.remoteAddr) + '</span>' +
          (p.remotePort ? '<button class="btn btn--tertiary btn--sm" style="height:24px;padding:0 6px;margin-left:4px" data-copy="' + A.escapeHtml(p.remoteAddr) + '">' + A.svg('copy', 13) + '</button>' : '');
      return '<tr>' +
        '<td><div class="strong">' + A.escapeHtml(p.name) + '</div>' +
        '<div class="muted" style="font-size:11px">来自 ' + A.escapeHtml(p.clientHost) + '</div></td>' +
        '<td>' + typeBadge(p.type) + '</td>' +
        '<td><span class="mono">' + A.escapeHtml(p.localAddr) + '</span></td>' +
        '<td>' + remote + '</td>' +
        '<td class="num">' + A.formatBytes(p.trafficIn) + '</td>' +
        '<td class="num">' + A.formatBytes(p.trafficOut) + '</td>' +
        '<td class="num">' + p.conns + '</td>' +
        '<td>' + A.escapeHtml(p.onlineDur) + '</td>' +
        '</tr>';
    }).join('');

    proxiesBody.innerHTML =
      '<div class="table-wrap"><table class="ui-table"><thead><tr>' +
      '<th>隧道名称</th><th>类型</th><th>内网地址</th><th>公网访问地址</th>' +
      '<th class="num">上行</th><th class="num">下行</th><th class="num">连接数</th><th>存活</th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table></div>';

    proxiesBody.querySelectorAll('[data-copy]').forEach((b) => {
      b.addEventListener('click', () => A.copyText(b.dataset.copy));
    });
  }

  /* ============================================================
     VLESS + REALITY 订阅
     ============================================================ */
  const vlessNodesBody = document.getElementById('vlessNodesBody');
  const vlessNodeForm = document.getElementById('vlessNodeForm');
  const vlessFormMsg = document.getElementById('vlessFormMsg');
  let vlessNodes = [];
  let vlessProxies = [];
  let vlessLoaded = false;

  function updateVLESSRemotePortState() {
    const select = document.getElementById('vlessRemotePort');
    const hint = document.getElementById('vlessRemotePortHint');
    const saveBtn = document.getElementById('saveVlessNodeBtn');
    const port = Number(select.value);
    const selectedAvailable = Number.isInteger(port) && port >= 1 && port <= 65535 &&
      vlessProxies.some((p) => p.remotePort === port);

    select.disabled = vlessProxies.length === 0;
    saveBtn.disabled = !selectedAvailable;
    if (!vlessProxies.length) {
      hint.textContent = '当前没有在线且使用固定远端端口的 VLESS + REALITY TCP 隧道。请先在客户端面板创建并启动隧道，设置 1-65535 的固定远端端口，然后刷新本页。';
    } else if (!selectedAvailable) {
      hint.textContent = '当前选择的隧道不可用，请重新选择一条在线且使用固定远端端口的 VLESS + REALITY TCP 隧道。';
    } else {
      hint.textContent = '已选择在线 VLESS + REALITY TCP 固定端口隧道。';
    }
  }

  function renderVLESSProxyOptions(selectedPort) {
    const select = document.getElementById('vlessRemotePort');
    const selected = String(selectedPort ?? '').trim();
    const selectedIsValid = vlessProxies.some((p) => String(p.remotePort) === selected);
    let options = vlessProxies.map((p) =>
      '<option value="' + p.remotePort + '">' +
      A.escapeHtml(p.name) + ' · ' + A.escapeHtml(p.clientHost || '-') +
      ' · ' + A.escapeHtml(p.remoteAddr || ('TCP ' + p.remotePort)) + '</option>'
    ).join('');
    if (selected && !selectedIsValid && /^\d+$/.test(selected) &&
        Number(selected) >= 1 && Number(selected) <= 65535) {
      options = '<option value="' + A.escapeHtml(selected) + '" disabled selected>TCP ' +
        A.escapeHtml(selected) + '（当前不可用，请重新选择在线隧道）</option>' + options;
    }
    if (!options) {
      options = '<option value="" disabled selected>暂无在线 VLESS + REALITY 固定端口隧道</option>';
    }
    select.innerHTML = options;
    if (selectedIsValid) select.value = selected;
    else if (selected && /^\d+$/.test(selected) && Number(selected) >= 1 && Number(selected) <= 65535) select.value = selected;
    else select.value = vlessProxies.length ? String(vlessProxies[0].remotePort) : '';
    updateVLESSRemotePortState();
  }

  function resetVLESSForm() {
    vlessNodeForm.reset();
    document.getElementById('vlessOriginalName').value = '';
    document.getElementById('vlessFormTitle').textContent = '添加 VLESS + REALITY 节点';
    document.getElementById('vlessServerAddress').value = window.location.hostname || '';
    document.getElementById('vlessFlow').value = 'xtls-rprx-vision';
    document.getElementById('vlessFingerprint').value = 'chrome';
    document.getElementById('vlessSpiderX').value = '/';
    document.getElementById('vlessEnabled').checked = true;
    vlessFormMsg.classList.add('hidden');
    renderVLESSProxyOptions('');
  }

  function renderVLESSNodes(list) {
    if (!list.length) {
      vlessNodesBody.innerHTML = A.emptyState({
        icon: 'link',
        title: '还没有 VLESS 订阅节点',
        desc: '先在客户端面板添加 VLESS + REALITY (TCP) 固定端口映射，再填写 UUID、SNI 和 Public Key。',
      });
      return;
    }
    const rows = list.map((node) => {
      const status = node.enabled
        ? '<span class="badge badge--success">订阅启用</span>'
        : '<span class="badge badge--neutral">未加入订阅</span>';
      return '<tr>' +
        '<td><div class="strong">' + A.escapeHtml(node.name) + '</div><div class="muted mono" style="font-size:11px">' + A.escapeHtml(node.serverAddress) + ':' + node.remotePort + '</div></td>' +
        '<td><span class="mono">' + A.escapeHtml(node.serverName) + '</span></td>' +
        '<td>' + status + '</td>' +
        '<td style="white-space:nowrap">' +
        '<button class="btn btn--tertiary btn--sm" data-vless-copy="' + A.escapeHtml(node.shareLink || '') + '">复制分享链接</button> ' +
        '<button class="btn btn--secondary btn--sm" data-vless-edit="' + A.escapeHtml(node.name) + '">编辑</button> ' +
        '<button class="btn btn--ghost-danger btn--sm" data-vless-delete="' + A.escapeHtml(node.name) + '">删除</button>' +
        '</td></tr>';
    }).join('');
    vlessNodesBody.innerHTML =
      '<div class="table-wrap"><table class="ui-table"><thead><tr>' +
      '<th>节点</th><th>REALITY SNI</th><th>订阅状态</th><th>操作</th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table></div>';

    vlessNodesBody.querySelectorAll('[data-vless-copy]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (btn.dataset.vlessCopy) A.copyText(btn.dataset.vlessCopy);
      });
    });
    vlessNodesBody.querySelectorAll('[data-vless-edit]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const node = vlessNodes.find((item) => item.name === btn.dataset.vlessEdit);
        if (!node) return;
        document.getElementById('vlessOriginalName').value = node.name;
        document.getElementById('vlessFormTitle').textContent = '编辑 VLESS + REALITY 节点';
        document.getElementById('vlessName').value = node.name || '';
        document.getElementById('vlessServerAddress').value = node.serverAddress || '';
        renderVLESSProxyOptions(node.remotePort);
        document.getElementById('vlessUUID').value = node.uuid || '';
        document.getElementById('vlessFlow').value = node.flow || '';
        document.getElementById('vlessServerName').value = node.serverName || '';
        document.getElementById('vlessPublicKey').value = node.publicKey || '';
        document.getElementById('vlessShortID').value = node.shortId || '';
        document.getElementById('vlessFingerprint').value = node.fingerprint || 'chrome';
        document.getElementById('vlessSpiderX').value = node.spiderX || '';
        document.getElementById('vlessEnabled').checked = node.enabled !== false;
        vlessFormMsg.classList.add('hidden');
        document.getElementById('vlessName').focus();
      });
    });
    vlessNodesBody.querySelectorAll('[data-vless-delete]').forEach((btn) => {
      btn.addEventListener('click', () => deleteVLESSNode(btn.dataset.vlessDelete, btn));
    });
  }

  /* ============================================================
     WireGuard 设备
     ============================================================ */
  const wireguardBody = document.getElementById('wireguardBody');
  const wireguardForm = document.getElementById('wireguardDeviceForm');
  let wireguardFirst = true;

  function wgField(device, upper, lower) {
    return device[upper] !== undefined ? device[upper] : (device[lower] !== undefined ? device[lower] : '');
  }

  async function loadWireGuard() {
    if (!wireguardBody) return;
    if (wireguardFirst) {
      wireguardBody.innerHTML = '<div class="table-wrap">' + A.skeletonRows(3) + '</div>';
    } else {
      A.progressStart();
    }
    try {
      const list = await A.api('/api/wireguard/devices');
      wireguardFirst = false;
      renderWireGuard(list || []);
    } catch (err) {
      wireguardFirst = false;
      if (handleAuthError(err)) return;
      wireguardBody.innerHTML = A.errorState({
        title: 'WireGuard 设备加载失败',
        desc: '无法读取设备注册表，请确认服务端 WireGuard 控制面已启用',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message,
      });
      const retry = wireguardBody.querySelector('[data-retry]');
      if (retry) retry.addEventListener('click', loadWireGuard);
    } finally {
      A.progressEnd();
    }
  }

  function renderWireGuard(list) {
    const navCount = document.getElementById('navWireGuard');
    if (navCount) navCount.textContent = String(list.length);
    if (!list.length) {
      wireguardBody.innerHTML = A.emptyState({
        icon: 'link',
        title: '还没有 WireGuard 设备',
        desc: '在客户端生成密钥后，提交公钥登记第一台设备。',
      });
      return;
    }
    const rows = list.map((device) => {
      const id = String(wgField(device, 'ID', 'id'));
      const user = String(wgField(device, 'UserID', 'userId'));
      const publicKey = String(wgField(device, 'PublicKey', 'publicKey'));
      const address4 = String(wgField(device, 'Address4', 'address4') || '—');
      const address6 = String(wgField(device, 'Address6', 'address6') || '—');
      const enabled = Boolean(wgField(device, 'Enabled', 'enabled'));
      const revoked = Boolean(wgField(device, 'RevokedAt', 'revokedAt'));
      const status = revoked
        ? '<span class="badge badge--error"><span class="badge__dot"></span>已撤销</span>'
        : enabled
          ? '<span class="badge badge--success"><span class="badge__dot"></span>启用</span>'
          : '<span class="badge badge--warning"><span class="badge__dot"></span>已停用</span>';
      const actionDisabled = revoked ? ' disabled' : '';
      return '<tr>' +
        '<td><div class="strong">' + A.escapeHtml(id) + '</div><div class="muted">' + A.escapeHtml(user) + '</div></td>' +
        '<td><div class="mono" style="font-size:11px;max-width:260px;overflow:hidden;text-overflow:ellipsis">' + A.escapeHtml(publicKey) + '</div></td>' +
        '<td><div class="mono">' + A.escapeHtml(address4) + '</div><div class="mono muted">' + A.escapeHtml(address6) + '</div></td>' +
        '<td>' + status + '</td>' +
        '<td style="white-space:nowrap">' +
          '<button class="btn btn--secondary btn--sm" data-wg-action="toggle" data-wg-id="' + A.escapeHtml(id) + '"' + actionDisabled + '>' + (enabled ? '停用' : '启用') + '</button> ' +
          '<button class="btn btn--secondary btn--sm" data-wg-action="rotate" data-wg-id="' + A.escapeHtml(id) + '"' + actionDisabled + '>轮换公钥</button> ' +
          '<button class="btn btn--ghost-danger btn--sm" data-wg-action="revoke" data-wg-id="' + A.escapeHtml(id) + '"' + (revoked ? ' disabled' : '') + '>撤销</button>' +
        '</td>' +
      '</tr>';
    }).join('');
    wireguardBody.innerHTML = '<div class="table-wrap"><table class="ui-table"><thead><tr><th>设备</th><th>公钥</th><th>隧道地址</th><th>状态</th><th>操作</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
  }

  async function mutateWireGuardDevice(deviceID, method, body, successMessage) {
    try {
      await A.api('/api/wireguard/devices/' + encodeURIComponent(deviceID), {
        method,
        body,
      });
      A.toast(successMessage, 'success');
      await loadWireGuard();
    } catch (err) {
      if (!handleAuthError(err)) A.toast('WireGuard 操作失败：' + err.message, 'error');
    }
  }

  if (wireguardBody) {
    wireguardBody.addEventListener('click', (event) => {
      const button = event.target.closest('[data-wg-action]');
      if (!button || button.disabled) return;
      const deviceID = button.dataset.wgId;
      const action = button.dataset.wgAction;
      if (action === 'toggle') {
        const enable = button.textContent.trim() === '启用';
        mutateWireGuardDevice(deviceID, 'PATCH', { enabled: enable }, enable ? '设备已启用' : '设备已停用');
      } else if (action === 'rotate') {
        const publicKey = window.prompt('输入新的 WireGuard 公钥（Base64）');
        if (publicKey && publicKey.trim()) {
          mutateWireGuardDevice(deviceID, 'PATCH', { publicKey: publicKey.trim() }, '公钥已轮换');
        }
      } else if (action === 'revoke' && window.confirm('撤销后该设备将无法重新建立隧道，确认继续吗？')) {
        mutateWireGuardDevice(deviceID, 'DELETE', undefined, '设备已撤销');
      }
    });
  }

  if (wireguardForm) {
    wireguardForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const userID = document.getElementById('wireguardUserID').value.trim();
      const deviceID = document.getElementById('wireguardDeviceID').value.trim();
      const publicKey = document.getElementById('wireguardPublicKey').value.trim();
      if (!userID || !deviceID || !publicKey) {
        A.toast('用户 ID、设备 ID 和公钥不能为空', 'warning');
        return;
      }
      const button = document.getElementById('wireguardCreateBtn');
      A.btnLoading(button, true);
      try {
        await A.api('/api/wireguard/devices', {
          method: 'POST',
          body: { userID, deviceID, publicKey },
        });
        A.toast('WireGuard 设备已登记', 'success');
        wireguardForm.reset();
        await loadWireGuard();
      } catch (err) {
        if (!handleAuthError(err)) A.toast('设备登记失败：' + err.message, 'error');
      } finally {
        A.btnLoading(button, false);
      }
    });
    document.getElementById('wireguardClearBtn').addEventListener('click', () => wireguardForm.reset());
  }

  async function loadVLESS() {
    if (!vlessLoaded) vlessNodesBody.innerHTML = '<div class="table-wrap">' + A.skeletonRows(2) + '</div>';
    else A.progressStart();
    try {
      const data = await A.api('/api/vless/nodes');
      vlessLoaded = true;
      vlessNodes = data.nodes || [];
      vlessProxies = (data.proxies || []).filter((p) =>
        Number.isInteger(p.remotePort) && p.remotePort >= 1 && p.remotePort <= 65535
      );
      document.getElementById('vlessSubscriptionURL').value = data.subscriptionUrl || '';
      document.getElementById('copyVlessSubscriptionBtn').disabled = !data.subscriptionUrl;
      document.getElementById('rotateVlessSubscriptionBtn').disabled = !data.subscriptionUrl;
      renderVLESSProxyOptions(document.getElementById('vlessRemotePort').value);
      renderVLESSNodes(vlessNodes);
    } catch (err) {
      vlessLoaded = true;
      if (handleAuthError(err)) return;
      vlessNodesBody.innerHTML = A.errorState({
        title: 'VLESS 订阅加载失败',
        desc: '无法读取节点和订阅配置',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message,
      });
      const retry = vlessNodesBody.querySelector('[data-retry]');
      if (retry) retry.addEventListener('click', loadVLESS);
    } finally {
      A.progressEnd();
    }
  }

  document.getElementById('vlessRemotePort').addEventListener('change', updateVLESSRemotePortState);

  vlessNodeForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    vlessFormMsg.classList.add('hidden');
    const remotePort = Number(document.getElementById('vlessRemotePort').value);
    if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535 ||
        !vlessProxies.some((p) => p.remotePort === remotePort)) {
      const message = '请先选择一条在线且使用固定远端端口（1-65535）的 VLESS + REALITY TCP 隧道。';
      vlessFormMsg.innerHTML = A.inlineError('无法保存节点', message);
      vlessFormMsg.classList.remove('hidden');
      A.toast(message, 'error');
      updateVLESSRemotePortState();
      return;
    }
    const node = {
      name: document.getElementById('vlessName').value.trim(),
      serverAddress: document.getElementById('vlessServerAddress').value.trim(),
      remotePort,
      uuid: document.getElementById('vlessUUID').value.trim(),
      flow: document.getElementById('vlessFlow').value,
      serverName: document.getElementById('vlessServerName').value.trim(),
      publicKey: document.getElementById('vlessPublicKey').value.trim(),
      shortId: document.getElementById('vlessShortID').value.trim(),
      fingerprint: document.getElementById('vlessFingerprint').value,
      spiderX: document.getElementById('vlessSpiderX').value.trim(),
      enabled: document.getElementById('vlessEnabled').checked,
    };
    const btn = document.getElementById('saveVlessNodeBtn');
    A.btnLoading(btn, true);
    try {
      await A.api('/api/vless/nodes/save', {
        method: 'POST',
        body: { originalName: document.getElementById('vlessOriginalName').value, node },
      });
      A.btnLoading(btn, false);
      A.toast('VLESS 节点已保存', 'success');
      resetVLESSForm();
      await loadVLESS();
    } catch (err) {
      A.btnLoading(btn, false);
      if (handleAuthError(err)) return;
      vlessFormMsg.innerHTML = A.inlineError('保存失败', err.message);
      vlessFormMsg.classList.remove('hidden');
      A.toast('保存失败：' + err.message, 'error');
    }
  });

  async function deleteVLESSNode(name, btn) {
    if (!confirm('确定删除 VLESS 节点「' + name + '」吗？' +
      '\n如果这是最后一个节点，原订阅链接也会同时失效。')) return;
    A.btnLoading(btn, true);
    try {
      await A.api('/api/vless/nodes/delete?name=' + encodeURIComponent(name), { method: 'POST' });
      A.toast('VLESS 节点已删除', 'success');
      resetVLESSForm();
      await loadVLESS();
    } catch (err) {
      A.btnLoading(btn, false);
      if (handleAuthError(err)) return;
      A.toast('删除失败：' + err.message, 'error');
    }
  }

  document.getElementById('generateVlessUUIDBtn').addEventListener('click', async () => {
    const btn = document.getElementById('generateVlessUUIDBtn');
    A.btnLoading(btn, true);
    try {
      const data = await A.api('/api/vless/uuid', { method: 'POST' });
      document.getElementById('vlessUUID').value = data.uuid;
    } catch (err) {
      if (!handleAuthError(err)) A.toast('UUID 生成失败：' + err.message, 'error');
    } finally {
      A.btnLoading(btn, false);
    }
  });

  document.getElementById('copyVlessSubscriptionBtn').addEventListener('click', () => {
    const value = document.getElementById('vlessSubscriptionURL').value;
    if (value) A.copyText(value);
  });

  document.getElementById('rotateVlessSubscriptionBtn').addEventListener('click', async () => {
    if (!confirm('轮换后旧订阅链接立即失效，确定继续吗？')) return;
    const btn = document.getElementById('rotateVlessSubscriptionBtn');
    A.btnLoading(btn, true);
    try {
      await A.api('/api/vless/subscription/rotate', { method: 'POST' });
      A.toast('订阅令牌已轮换，旧链接已失效', 'success');
      await loadVLESS();
    } catch (err) {
      if (!handleAuthError(err)) A.toast('令牌轮换失败：' + err.message, 'error');
    } finally {
      A.btnLoading(btn, false);
    }
  });

  document.getElementById('resetVlessNodeBtn').addEventListener('click', resetVLESSForm);
  resetVLESSForm();

  /* ============================================================
     配置
     ============================================================ */
  const configForm = document.getElementById('configForm');
  const configMsg = document.getElementById('configMsg');
  let configLoaded = false;
  let configBaseline = null;

  async function loadConfig() {
    const btn = document.getElementById('saveConfigBtn');
    if (!configLoaded) A.progressStart();
    try {
      const c = await A.api('/api/config');
      configLoaded = true;
      configBaseline = Object.assign({}, c);
      document.getElementById('cfgBindAddr').value = c.bindAddr || '';
      document.getElementById('cfgBindPort').value = c.bindPort || '';
      document.getElementById('cfgDashboardPort').value = c.dashboardPort || '';
      document.getElementById('cfgDashboardUser').value = c.dashboardUser || '';
      document.getElementById('cfgDashboardPwd').value = c.dashboardPwd || '';
      document.getElementById('cfgToken').value = c.token || '';
      document.getElementById('cfgSubDomainHost').value = c.subDomainHost || '';
      document.getElementById('cfgVhostHttpPort').value = c.vhostHttpPort || 0;
      document.getElementById('cfgVhostHttpsPort').value = c.vhostHttpsPort || 0;
      document.getElementById('cfgAllowPorts').value = c.allowPorts || '';
      document.getElementById('cfgMaxPorts').value = c.maxPortsPerClient || 0;
      document.getElementById('cfgLogLevel').value = c.logLevel || 'info';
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
    setCfgError('cfgBindPort', '');
    setCfgError('cfgDashboardPort', '');

    const bindPort = +document.getElementById('cfgBindPort').value;
    const dashPort = +document.getElementById('cfgDashboardPort').value;
    let bad = false;
    if (!(bindPort >= 1 && bindPort <= 65535)) { setCfgError('cfgBindPort', '请输入 1-65535 之间的端口'); bad = true; }
    if (!(dashPort >= 1 && dashPort <= 65535)) { setCfgError('cfgDashboardPort', '请输入 1-65535 之间的端口'); bad = true; }
    if (bad) return;

    const payload = {
      bindAddr: document.getElementById('cfgBindAddr').value.trim() || '0.0.0.0',
      bindPort,
      dashboardPort: dashPort,
      dashboardUser: document.getElementById('cfgDashboardUser').value.trim(),
      dashboardPwd: document.getElementById('cfgDashboardPwd').value,
      token: document.getElementById('cfgToken').value,
      subDomainHost: document.getElementById('cfgSubDomainHost').value.trim(),
      vhostHttpPort: +document.getElementById('cfgVhostHttpPort').value || 0,
      vhostHttpsPort: +document.getElementById('cfgVhostHttpsPort').value || 0,
      allowPorts: document.getElementById('cfgAllowPorts').value.trim(),
      maxPortsPerClient: +document.getElementById('cfgMaxPorts').value || 0,
      logLevel: document.getElementById('cfgLogLevel').value,
      // 这两个监听地址暂未提供表单控件，随基线原样回传，避免被空值覆盖。
      dashboardAddr: configBaseline ? configBaseline.dashboardAddr : '127.0.0.1',
      vhostBindAddr: configBaseline ? configBaseline.vhostBindAddr : '127.0.0.1',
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
      configMsg.innerHTML = '<div class="inline-error" style="background:var(--color-success-bg);border-color:color-mix(in srgb,var(--color-success) 25%,transparent)">' +
        '<span class="inline-error__icon" style="color:var(--color-success)">' + A.svg('check', 16) + '</span>' +
        '<div class="inline-error__body"><div class="inline-error__title" style="color:#15803D">配置已保存</div>' +
        '<div class="inline-error__desc">' + (res.needRestart
          ? '接入端口、面板端口或域名路由端口已变更，需重启服务端进程后生效。其余配置已即时生效。'
          : '配置已即时生效，无需重启。') + '</div></div></div>';
      configMsg.classList.remove('hidden');
      A.toast('配置已保存', 'success');
      if (res.needRestart) A.toast('端口变更需重启服务端生效', 'warning');
    } catch (err) {
      A.btnLoading(btn, false);
      if (handleAuthError(err)) return;
      configMsg.innerHTML = A.inlineError('保存失败', err.message);
      configMsg.classList.remove('hidden');
      A.toast('保存失败：' + err.message, 'error');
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
    const html = list.map((l) => {
      const t = new Date(l.time);
      const ts = String(t.getHours()).padStart(2, '0') + ':' +
        String(t.getMinutes()).padStart(2, '0') + ':' +
        String(t.getSeconds()).padStart(2, '0');
      return '<div class="log-line log-line--' + A.escapeHtml(l.level) + '">' +
        '<span class="log-line__time">' + ts + '</span>' +
        '<span class="log-line__level">' + A.escapeHtml(l.level) + '</span>' +
        '<span class="log-line__msg">' + A.escapeHtml(l.msg) + '</span></div>';
    }).join('');
    const autoScroll = document.getElementById('autoScrollLogs').checked;
    logViewer.innerHTML = html;
    if (autoScroll) logViewer.scrollTop = logViewer.scrollHeight;
  }

  /* ============================================================
     自动刷新
     ============================================================ */
  setInterval(() => {
    if (document.hidden) return;
    if (!navigator.onLine) return;
    if (currentView === 'overview') loadOverview();
    else if (currentView === 'clients' && document.getElementById('autoRefreshClients').checked) loadClients();
    else if (currentView === 'proxies') loadProxies();
    else if (currentView === 'vless') loadVLESS();
    else if (currentView === 'wireguard') loadWireGuard();
    else if (currentView === 'logs') loadLogs();
  }, 5000);

  // 网络恢复后自动刷新当前视图（无需用户操作）
  window.addEventListener('online', () => {
    setTimeout(() => switchView(currentView), 400);
  });

  /* ---------- 退出登录 ---------- */
  document.getElementById('logoutBtn').addEventListener('click', async () => {
    try { await A.api('/api/logout', { method: 'POST' }); } catch (e) { /* 忽略 */ }
    window.location.href = '/';
  });

  /* ---------- 启动 ---------- */
  switchView('overview');
})();
