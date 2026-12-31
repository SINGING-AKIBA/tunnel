/* ============================================================
   Tunnel 服务端控制台 · 交互逻辑
   严格遵循 Aurora DS 状态规范：
   - 首屏骨架屏（结构已知）
   - 自动轮询保留现有内容，手动刷新时显示进度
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
    if (name === 'wireguard') loadWireGuard();
    if (name === 'config') {
      loadConfig();
      loadMCP();
    }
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

  // 只对轮询读取设置超时。取消未完成的读取也能释放连接，避免后续轮询一直排队。
  async function readDashboard(path) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      return await A.api(path, { signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  }

  // 慢请求未完成时跳过轮询。手动刷新或写入后的刷新合并为一次，避免旧数据覆盖新状态。
  function refreshable(load, showProgress = true) {
    let first = true;
    let pending = null;
    let queued = false;
    async function run() {
      do {
        queued = false;
        await load(first);
        first = false;
      } while (queued);
    }
    return function refresh({ background = false } = {}) {
      if (pending) {
        if (!background) queued = true;
        return pending;
      }
      const progress = showProgress && !first && !background;
      if (progress) A.progressStart();
      pending = run().finally(() => {
        pending = null;
        if (progress) A.progressEnd();
      });
      return pending;
    };
  }

  function setText(node, value) {
    if (node.textContent !== value) node.textContent = value;
  }

  // 写入期间保留同一条记录的禁用状态，即使刷新替换了按钮或重建了整张表。
  const pendingRows = new Map();
  function setRowBusy(row, busy) {
    const buttons = row.querySelectorAll('button');
    if (buttons.length === 1) A.btnLoading(buttons[0], busy);
    else buttons.forEach(button => { button.disabled = busy; });
  }

  function beginRowAction(button) {
    const row = button.closest('tr');
    const key = row.dataset.key;
    pendingRows.set(key, row);
    setRowBusy(row, true);
    return () => {
      setRowBusy(pendingRows.get(key), false);
      pendingRows.delete(key);
    };
  }

  function rowStart(...key) {
    return '<tr data-key="' + A.escapeHtml(JSON.stringify(key)) + '">';
  }

  // 交互表格按记录标识复用行，纯展示的审计表按位置更新。增删其他行不会打断复制或键盘操作。
  function renderTable(host, headings, rows) {
    let body = host.querySelector('tbody');
    if (!body) {
      host.innerHTML = '<div class="table-wrap"><table class="ui-table"><thead><tr>' +
        headings + '</tr></thead><tbody></tbody></table></div>';
      body = host.querySelector('tbody');
    }
    const next = document.createElement('tbody');
    next.innerHTML = rows;
    const existing = new Map(Array.from(body.rows, (row, i) => [row.dataset.key ?? i, row]));
    const incoming = Array.from(next.rows, (row, index) => {
      const key = row.dataset.key ?? index;
      const current = existing.get(key);
      if (pendingRows.has(key)) {
        setRowBusy(row, true);
        pendingRows.set(key, current || row);
      }
      if (!current) return row;
      existing.delete(key);
      Array.from(row.cells).forEach((cell, i) => {
        const old = current.cells[i];
        if (!old.isEqualNode(cell)) old.replaceWith(cell);
      });
      return current;
    });
    existing.forEach(row => row.remove());
    incoming.forEach((row, i) => {
      if (row !== body.rows[i]) body.insertBefore(row, body.rows[i] || null);
    });
  }

  /* ============================================================
     概览
     ============================================================ */
  const statGrid = document.getElementById('statGrid');
  const loadOverview = refreshable(async first => {
    if (first) statGrid.innerHTML = A.skeletonStats(4);
    try {
      const s = await readDashboard('/api/stats');
      renderOverview(s);
    } catch (err) {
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
    }
  });

  function renderOverview(s) {
    setText(document.getElementById('versionTag'), 'v' + s.version);

    const stats = [
      { icon: 'users', label: '在线客户端', value: String(s.clients), hint: '已建立控制连接', color: 'var(--action-primary)' },
      { icon: 'tunnel', label: '活动隧道', value: String(s.proxies), hint: 'TCP / UDP / HTTP 映射', color: 'var(--color-brand-secondary)' },
      { icon: 'download', label: '下行流量', value: A.formatBytes(s.trafficOut), hint: '服务端 → 访客', mono: true },
      { icon: 'activity', label: '累计连接', value: String(s.conns), hint: '运行 ' + s.uptime, color: 'var(--color-success)' },
    ];

    if (!statGrid.querySelector('.stat__value')) {
      statGrid.innerHTML = stats.map((x) =>
        '<div class="stat">' +
        '<div class="stat__row">' +
        '<div class="stat__icon" style="background:color-mix(in srgb,' + (x.color || 'var(--action-primary)') + ' 12%,transparent);color:' + (x.color || 'var(--action-primary)') + '">' + A.svg(x.icon, 19) + '</div>' +
        '<div style="flex:1;min-width:0">' +
        '<div class="stat__label">' + x.label + '</div>' +
        '<div class="stat__value' + (x.mono ? ' stat__value--mono' : '') + '"></div>' +
        '</div></div>' +
        '<div class="stat__hint"></div>' +
        '</div>'
      ).join('');
    }

    stats.forEach((x, i) => {
      const card = statGrid.children[i];
      setText(card.querySelector('.stat__value'), x.value);
      setText(card.querySelector('.stat__hint'), x.hint);
    });
    const badges = document.getElementById('heroBadges');
    const labels = ['接入端口 ' + s.bindAddr, '运行 ' + s.uptime, '上行 ' + s.trafficInFmt, '下行 ' + s.trafficOutFmt];
    if (!badges.children.length) badges.innerHTML = '<span class="hero__badge"></span>'.repeat(labels.length);
    labels.forEach((label, i) => setText(badges.children[i], label));

    // 拓扑
    setText(document.querySelector('#topoServer small'), s.bindAddr);
    const clients = document.getElementById('topoClients');
    clients.classList.toggle('topo__node--ok', s.clients > 0);
    clients.classList.toggle('topo__node--err', !s.clients);
    setText(clients.querySelector('small'), s.clients + ' 在线');
    setText(document.querySelector('#topoProxies small'), s.proxies + ' 隧道');
    setText(document.getElementById('navClients'), String(s.clients));
    setText(document.getElementById('navProxies'), String(s.proxies));
  }

  /* ============================================================
     客户端
     ============================================================ */
  const clientsBody = document.getElementById('clientsBody');
  const loadClients = refreshable(async first => {
    if (first) clientsBody.innerHTML = '<div class="table-wrap">' + A.skeletonRows(3) + '</div>';
    try {
      const d = await readDashboard('/api/clients');
      renderClients(d.clients || []);
    } catch (err) {
      if (handleAuthError(err)) return;
      clientsBody.innerHTML = A.errorState({
        title: '客户端列表加载失败',
        desc: '无法获取在线客户端数据',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message,
      });
      const r = clientsBody.querySelector('[data-retry]');
      if (r) r.addEventListener('click', loadClients);
    }
  });

  function renderClients(list) {
    if (!list.length) {
      if (clientsBody.querySelector('.empty')) return;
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
      return rowStart('client', c.runId) +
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

    renderTable(clientsBody,
      '<th>客户端</th><th>公网 IP</th><th>系统</th><th class="num">隧道</th>' +
      '<th class="num">上行</th><th class="num">下行</th><th>在线时长</th><th>状态</th><th>操作</th>', rows);
  }

  clientsBody.addEventListener('click', event => {
    const btn = event.target.closest('[data-kick]');
    if (btn && !btn.disabled) kickClient(btn.dataset.kick, btn.dataset.host, btn);
  });

  async function kickClient(runId, host, btn) {
    if (!confirm('确定要断开客户端「' + host + '」吗？\n该客户端的所有隧道将立即关闭。')) return;
    const finish = beginRowAction(btn);
    try {
      await A.api('/api/kick?runId=' + encodeURIComponent(runId), { method: 'POST' });
      A.toast('已断开客户端 ' + host, 'success');
      await loadClients();
    } catch (err) {
      if (handleAuthError(err)) return;
      A.toast('操作失败：' + err.message, 'error');
    } finally {
      finish();
    }
  }

  /* ============================================================
     隧道
     ============================================================ */
  const proxiesBody = document.getElementById('proxiesBody');
  const loadProxies = refreshable(async first => {
    if (first) proxiesBody.innerHTML = '<div class="table-wrap">' + A.skeletonRows(4) + '</div>';
    try {
      const d = await readDashboard('/api/proxies');
      renderProxies(d.proxies || []);
    } catch (err) {
      if (handleAuthError(err)) return;
      proxiesBody.innerHTML = A.errorState({
        title: '隧道列表加载失败',
        desc: '无法获取隧道映射数据',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message,
      });
      const r = proxiesBody.querySelector('[data-retry]');
      if (r) r.addEventListener('click', loadProxies);
    }
  });

  function typeBadge(t) {
    const map = {
      tcp: 'badge--info', udp: 'badge--purple',
      http: 'badge--brand', https: 'badge--success',
    };
    return '<span class="badge ' + (map[t] || 'badge--neutral') + '">' + A.escapeHtml(t || '-') + '</span>';
  }

  function renderProxies(list) {
    if (!list.length) {
      if (proxiesBody.querySelector('.empty')) return;
      proxiesBody.innerHTML = A.emptyState({
        icon: 'tunnel',
        title: '还没有建立任何隧道',
        desc: '隧道由客户端发起。请在客户端面板中添加端口映射（TCP / UDP / HTTP），建立成功后会显示在这里。',
      });
      return;
    }

    // 同一客户端的隧道来自 Go map，遍历顺序不固定。
    list.sort((a, b) => String(a.clientRunId).localeCompare(b.clientRunId) || String(a.name).localeCompare(b.name));
    const rows = list.map((p) => {
      const remote = p.domain
        ? '<span class="mono">' + A.escapeHtml(p.domain) + '</span>'
        : '<span class="mono">' + A.escapeHtml(p.remoteAddr) + '</span>' +
          (p.remotePort ? '<button class="btn btn--tertiary btn--sm" style="height:24px;padding:0 6px;margin-left:4px" data-copy="' + A.escapeHtml(p.remoteAddr) + '">' + A.svg('copy', 13) + '</button>' : '');
      return rowStart('proxy', p.clientRunId, p.name) +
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

    renderTable(proxiesBody,
      '<th>隧道名称</th><th>类型</th><th>内网地址</th><th>公网访问地址</th>' +
      '<th class="num">上行</th><th class="num">下行</th><th class="num">连接数</th><th>存活</th>', rows);
  }

  proxiesBody.addEventListener('click', event => {
    const button = event.target.closest('[data-copy]');
    if (button) A.copyText(button.dataset.copy);
  });

  /* ============================================================
     WireGuard 设备
     ============================================================ */
  const wireguardBody = document.getElementById('wireguardBody');
  const wireguardForm = document.getElementById('wireguardDeviceForm');
  const wireguardAuditBody = document.getElementById('wireguardAuditBody');
  const wireguardEnrollmentsBody = document.getElementById('wireguardEnrollmentsBody');

  function wgField(device, upper, lower) {
    return device[upper] !== undefined ? device[upper] : (device[lower] !== undefined ? device[lower] : '');
  }

  const loadWireGuardDiagnostics = refreshable(async () => {
    const body = document.getElementById('wireguardDiagnosticsBody');
    if (!body) return;
    try {
      const report = await readDashboard('/api/wireguard/diagnostics');
      const list = document.createElement('ul');
      const labels = { ok: '通过', warning: '需检查', unknown: '未核实', skipped: '跳过' };
      for (const check of report.checks || []) {
        const entry = document.createElement('li');
        entry.textContent = (labels[check.state] || '未核实') + '：' + check.message;
        list.appendChild(entry);
      }
      if (!body.querySelector('ul')) {
        const stamp = document.createElement('div');
        stamp.className = 'field__hint';
        body.replaceChildren(list, stamp);
      } else if (!body.firstElementChild.isEqualNode(list)) {
        body.firstElementChild.replaceWith(list);
      }
      setText(body.lastElementChild, '检查时间：' + new Date(report.checkedAt).toLocaleString());
    } catch (err) {
      if (!handleAuthError(err)) body.textContent = '无法读取服务端诊断；请确认已更新服务端并刷新。';
    }
  }, false);

  const webPorts = { 80: 'HTTP', 443: 'HTTPS' };
  const splitPorts = value => value.trim().split(/[,，\s]+/).filter(Boolean);
  let egressRevoked = false;

  function fillWebEgress(form) {
    const { tcp, dns } = form.elements;
    tcp.value = [...new Set([...splitPorts(tcp.value), ...Object.keys(webPorts)])].join(',');
    if (!dns.value.trim()) dns.value = form.dataset.defaultDns;
  }

  function showMissingWebSettings(form) {
    const ports = splitPorts(form.elements.tcp.value);
    const missing = Object.entries(webPorts)
      .filter(([port]) => !ports.includes(port))
      .map(([port, protocol]) => protocol + '（TCP ' + port + '）');
    if (!form.elements.dns.value.trim()) missing.push('DNS');
    const note = missing.length === 1 && !ports.includes('80') ? '仅使用 HTTPS 时可忽略。' : '';
    document.getElementById('wgEgressMissing').textContent = missing.length ?
      '缺少 ' + missing.join('、') + '。' + note : '';
    document.getElementById('wgEgressWarning').classList.toggle('hidden', !missing.length);
  }

  const loadWireGuardEgress = refreshable(async () => {
    const form = document.getElementById('wgEgressForm');
    if (!form || form.dataset.loaded) return;
    const status = document.getElementById('wgEgressStatus');
    try {
      const { policy, linux, defaultDNS, lastApplied, backend, detail, pool } = await readDashboard('/api/wireguard/egress-ports');
      document.getElementById('wgEgressBackend').textContent = !linux ? '仅 Linux' :
        backend === 'unknown' ? '防火墙未识别' : backend || 'iptables';
      document.getElementById('wgEgressScope').textContent = [
        pool ? '覆盖 ' + pool + ' 内所有已授权 VPN 设备，含新增设备' : '', detail,
      ].filter(Boolean).join(' · ');
      form.elements.tcp.value = policy.tcp || '';
      form.elements.udp.value = policy.udp || '';
      form.elements.dns.value = policy.dns || '';
      form.dataset.defaultDns = (defaultDNS || []).join(',');
      form.dataset.loaded = '1';
      form.elements.ports.disabled = form.querySelector('[type=submit]').disabled = !linux;
      document.getElementById('wgEgressWeb').disabled = !linux || !form.dataset.defaultDns;
      document.getElementById('wgEgressRevoke').disabled = !linux || !policy.wireguard;
      if (!linux) {
        status.textContent = '仅 Linux 服务端支持此操作。';
        return;
      }
      // 只为新配置准备草稿。已有策略可能仅允许指定业务，撤销后也应明确显示空表单。
      if (policy.wireguard || policy.tcp || policy.udp || policy.dns) {
        status.textContent = lastApplied ? '当前策略已保存并应用。请从客户端验证实际连接。' :
          '策略已保存，本次启动后尚未确认应用。请重新预览并检查防火墙。';
      } else if (egressRevoked) {
        status.textContent = '已撤销托管放行。';
      } else if (form.dataset.defaultDns) {
        fillWebEgress(form);
        status.textContent = '已预填网页访问设置，尚未修改防火墙。核对后点击「预览并放行」并确认。';
      } else {
        status.textContent = '未读取到默认 DNS。请核对客户端的隧道 DNS 后手动填写。';
      }
      showMissingWebSettings(form);
    } catch (err) {
      if (!handleAuthError(err)) status.textContent = '读取放行设置失败：' + err.message;
    }
  }, false);

  async function submitWireGuardEgress(revoke) {
    const form = document.getElementById('wgEgressForm');
    const status = document.getElementById('wgEgressStatus');
    const apply = form.querySelector('[type=submit]');
    const cancel = document.getElementById('wgEgressRevoke');
    const web = document.getElementById('wgEgressWeb');
    const recovery = cancel.disabled;
    form.elements.ports.disabled = apply.disabled = cancel.disabled = web.disabled = true;
    let changed = false;
    const call = (body) => A.api('/api/wireguard/egress-ports', {
      method: 'POST', headers: { 'X-Tunnel-Firewall-Action': '1' }, body: body,
    });
    try {
      const ports = { tcp: form.elements.tcp.value, udp: form.elements.udp.value,
        dns: form.elements.dns.value.trim().replace(/[,，\s]+/g, ',') };
      const plan = await call(Object.assign({ action: revoke ? 'preview-revoke' : 'preview' }, ports));
      const p = plan.policy;
      const label = revoke ? '撤销 Tunnel 托管放行' : '应用以下公网出站放行';
      const native = plan.backend === 'firewalld';
      const summary = [label, p.wireguard + ' → ' + p.wan, '覆盖整个 VPN 地址池 ' + p.pool + '，含新增设备',
        native ? 'firewalld 策略 ' + plan.parent + '（' + p.firewalldIn + ' → ' + p.firewalldOut + '）' :
          '转发链：' + (plan.parent || 'DOCKER-USER'),
        'TCP：' + (p.tcp || '无'), 'UDP：' + (p.udp || '无'),
        'DNS（UDP 和 TCP 53）：' + (p.dns || '无'),
        native && p.firewalldOwnZone ? (revoke ? '删除' : '使用或创建') + '专用区域 ' + p.firewalldIn : '',
        native ? '写入永久配置并重载 firewalld，可能影响临时规则。保留手工策略和已有 NAT。' :
          '保留防火墙默认策略，私网流量仍由原有规则处理。',
        native && !revoke ? '此策略拒绝地址池访问出口侧的私网和保留网段。' : '',
      ].filter(Boolean).join('\n');
      if (!window.confirm(summary)) return;
      const body = { action: revoke ? 'revoke' : 'apply', tcp: p.tcp, udp: p.udp, dns: p.dns || '', confirmation: plan.confirmation };
      await call(body);
      changed = true;
      egressRevoked = revoke;
      delete form.dataset.loaded;
      await loadWireGuardEgress();
      loadWireGuardDiagnostics();
    } catch (err) {
      if (!handleAuthError(err)) status.textContent = '未完成操作：' + err.message;
    } finally {
      if (!changed || !form.dataset.loaded) {
        form.elements.ports.disabled = apply.disabled = !form.dataset.loaded;
        web.disabled = !form.dataset.loaded || !form.dataset.defaultDns;
        cancel.disabled = recovery || !form.dataset.loaded;
      }
    }
  }

  const egressForm = document.getElementById('wgEgressForm');
  if (egressForm) {
    egressForm.addEventListener('input', () => {
      if (egressForm.querySelector('[type=submit]').disabled) return;
      showMissingWebSettings(egressForm);
      document.getElementById('wgEgressStatus').textContent = '已编辑，尚未修改防火墙。请预览并确认。';
    });
    document.getElementById('wgEgressWeb').addEventListener('click', () => {
      fillWebEgress(egressForm);
      showMissingWebSettings(egressForm);
      document.getElementById('wgEgressStatus').textContent = '已补齐网页访问设置，尚未修改防火墙。请核对端口和 DNS 后预览并确认。';
    });
    egressForm.addEventListener('submit', (event) => {
      event.preventDefault();
      void submitWireGuardEgress(false);
    });
    document.getElementById('wgEgressRevoke').addEventListener('click', () => void submitWireGuardEgress(true));
  }

  // 分区轮询，慢诊断不阻塞设备表。写入成功后只需等待相关表格，不等待主机诊断。
  function loadWireGuard(options) {
    if (!wireguardBody) return;
    loadWireGuardDiagnostics(options);
    loadWireGuardEgress(options);
    loadWireGuardAudit(options);
    return Promise.all([loadWireGuardDevices(options), loadWireGuardEnrollments(options)]);
  }

  const loadWireGuardDevices = refreshable(async first => {
    if (first) wireguardBody.innerHTML = '<div class="table-wrap">' + A.skeletonRows(3) + '</div>';
    try {
      const list = await readDashboard('/api/wireguard/devices');
      renderWireGuard(list || []);
    } catch (err) {
      if (handleAuthError(err)) return;
      wireguardBody.innerHTML = A.errorState({
        title: 'WireGuard 设备加载失败',
        desc: '无法读取设备注册表，请确认服务端 WireGuard 控制面已启用',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message,
      });
      const retry = wireguardBody.querySelector('[data-retry]');
      if (retry) retry.addEventListener('click', loadWireGuard);
    }
  });

  const loadWireGuardEnrollments = refreshable(async first => {
    if (!wireguardEnrollmentsBody) return;
    if (first) wireguardEnrollmentsBody.innerHTML = '<div style="padding:var(--space-4)">' + A.skeletonRows(2) + '</div>';
    try {
      const enrollments = await readDashboard('/api/wireguard/enrollments');
      renderWireGuardEnrollments(enrollments || []);
    } catch (err) {
      if (handleAuthError(err)) return;
      wireguardEnrollmentsBody.innerHTML = A.inlineError('邀请码记录加载失败', err.message);
    }
  }, false);

  const loadWireGuardAudit = refreshable(async () => {
    if (!wireguardAuditBody) return;
    try {
      const audit = await readDashboard('/api/wireguard/audit?limit=50');
      renderWireGuardAudit(audit || []);
    } catch (err) {
      if (handleAuthError(err)) return;
      wireguardAuditBody.innerHTML = A.inlineError('审计记录加载失败', err.message);
    }
  }, false);

  function renderWireGuard(list) {
    const navCount = document.getElementById('navWireGuard');
    if (navCount) setText(navCount, String(list.length));
    if (!list.length) {
      if (wireguardBody.querySelector('.empty')) return;
      wireguardBody.innerHTML = A.emptyState({
        icon: 'link',
        title: '还没有 WireGuard 设备',
        desc: '创建连接邀请后，客户端首次连接会自动生成密钥并完成设备登记。',
      });
      return;
    }
    const idOf = device => String(wgField(device, 'ID', 'id'));
    list.sort((a, b) => idOf(a).localeCompare(idOf(b)));
    const rows = list.map((device) => {
      const id = idOf(device);
      const user = String(wgField(device, 'UserID', 'userId'));
      const name = String(wgField(device, 'Name', 'name') || id);
      const publicKey = String(wgField(device, 'PublicKey', 'publicKey'));
      const address4 = String(wgField(device, 'Address4', 'address4') || '—');
      const address6 = String(wgField(device, 'Address6', 'address6') || '—');
      const enabled = Boolean(wgField(device, 'Enabled', 'enabled'));
      const revoked = Boolean(wgField(device, 'RevokedAt', 'revokedAt'));
      const approval = String(wgField(device, 'ApprovalStatus', 'approvalStatus') || 'approved');
      const pending = approval === 'pending';
      const rejected = approval === 'rejected';
      const status = pending
        ? '<span class="badge badge--warning"><span class="badge__dot"></span>待批准</span>'
        : rejected
          ? '<span class="badge badge--error"><span class="badge__dot"></span>已拒绝</span>'
          : revoked
            ? '<span class="badge badge--error"><span class="badge__dot"></span>已撤销</span>'
            : enabled
              ? '<span class="badge badge--success"><span class="badge__dot"></span>启用</span>'
              : '<span class="badge badge--warning"><span class="badge__dot"></span>已停用</span>';
      const actionDisabled = revoked ? ' disabled' : '';
      const actions = pending
        ? '<button class="btn btn--primary btn--sm" data-wg-action="approve" data-wg-id="' + A.escapeHtml(id) + '">批准</button> ' +
          '<button class="btn btn--ghost-danger btn--sm" data-wg-action="reject" data-wg-id="' + A.escapeHtml(id) + '">拒绝</button>'
        : revoked
          ? '<span class="muted">—</span>'
          : '<button class="btn btn--secondary btn--sm" data-wg-action="toggle" data-wg-id="' + A.escapeHtml(id) + '"' + actionDisabled + '>' + (enabled ? '停用' : '启用') + '</button> ' +
            '<button class="btn btn--secondary btn--sm" data-wg-action="rotate" data-wg-id="' + A.escapeHtml(id) + '"' + actionDisabled + '>轮换公钥</button> ' +
            '<button class="btn btn--ghost-danger btn--sm" data-wg-action="revoke" data-wg-id="' + A.escapeHtml(id) + '">撤销</button>';
      return rowStart('device', id) +
        '<td><div class="strong">' + A.escapeHtml(name) + '</div><div class="muted mono">' + A.escapeHtml(id) + '</div><div class="muted">' + A.escapeHtml(user) + '</div></td>' +
        '<td><div class="mono" style="font-size:11px;max-width:260px;overflow:hidden;text-overflow:ellipsis">' + A.escapeHtml(publicKey) + '</div></td>' +
        '<td><div class="mono">' + A.escapeHtml(address4) + '</div><div class="mono muted">' + A.escapeHtml(address6) + '</div></td>' +
        '<td>' + status + '</td>' +
        '<td style="white-space:nowrap">' + actions + '</td>' +
      '</tr>';
    }).join('');
    renderTable(wireguardBody, '<th>设备</th><th>公钥</th><th>隧道地址</th><th>状态</th><th>操作</th>', rows);
  }

  function renderWireGuardEnrollments(items) {
    if (!wireguardEnrollmentsBody) return;
    if (!items.length) {
      if (wireguardEnrollmentsBody.querySelector('.empty')) return;
      wireguardEnrollmentsBody.innerHTML = A.emptyState({
        icon: 'ticket',
        title: '暂无邀请码记录',
        desc: '生成连接邀请后，会在这里查看使用状态并撤销尚未消费的邀请码。',
      });
      return;
    }
    const rows = items.map((item) => {
      const value = (upper, lower) => item[upper] !== undefined ? item[upper] : item[lower];
      const id = String(value('ID', 'id') || '');
      const deviceName = String(value('DeviceName', 'deviceName') || '新设备');
      const userID = String(value('UserID', 'userId') || '—');
      const deviceID = String(value('DeviceID', 'deviceId') || '—');
      const createdAt = value('CreatedAt', 'createdAt');
      const expiresAt = value('ExpiresAt', 'expiresAt');
      const usedAt = value('UsedAt', 'usedAt');
      const revokedAt = value('RevokedAt', 'revokedAt');
      const expired = !!expiresAt && Date.now() >= new Date(expiresAt).getTime();
      const status = usedAt
        ? '<span class="badge badge--success">已使用</span>'
        : revokedAt
          ? '<span class="badge badge--neutral">' + (expired ? '已过期（已清理）' : '已撤销') + '</span>'
          : expired
            ? '<span class="badge badge--warning">已过期，待清理</span>'
            : '<span class="badge badge--info">待使用</span>';
      const canRevoke = !usedAt && !revokedAt;
      return rowStart('enrollment', id) +
        '<td><div class="strong">' + A.escapeHtml(deviceName) + '</div><div class="muted mono">' + A.escapeHtml(deviceID) + '</div></td>' +
        '<td><div class="muted">用户</div><div class="mono">' + A.escapeHtml(userID) + '</div></td>' +
        '<td><div>' + A.escapeHtml(createdAt ? new Date(createdAt).toLocaleString() : '—') + '</div><div class="muted">到期：' + A.escapeHtml(expiresAt ? new Date(expiresAt).toLocaleString() : '—') + '</div></td>' +
        '<td>' + status + '</td>' +
        '<td>' + (canRevoke
          ? '<button class="btn btn--ghost-danger btn--sm" data-wg-enrollment-revoke="' + A.escapeHtml(id) + '">撤销</button>'
          : '<span class="muted">—</span>') + '</td>' +
      '</tr>';
    }).join('');
    renderTable(wireguardEnrollmentsBody, '<th>设备</th><th>归属用户</th><th>创建 / 到期时间</th><th>状态</th><th>操作</th>', rows);
  }

  function renderWireGuardAudit(events) {
    if (!wireguardAuditBody) return;
    if (!events.length) {
      if (wireguardAuditBody.querySelector('.empty')) return;
      wireguardAuditBody.innerHTML = A.emptyState({
        icon: 'activity',
        title: '暂无审计记录',
        desc: '设备、邀请码或配额发生变更后会显示在这里。',
      });
      return;
    }
    const rows = events.map((item) => {
      const value = (upper, lower) => item[upper] !== undefined ? item[upper] : item[lower];
      const time = value('Time', 'time');
      const action = String(value('Action', 'action') || '');
      const user = String(value('UserID', 'userId') || '—');
      const device = String(value('DeviceID', 'deviceId') || '—');
      const success = Boolean(value('Success', 'success'));
      const reason = String(value('Reason', 'reason') || '');
      return '<tr>' +
        '<td class="muted">' + A.escapeHtml(time ? new Date(time).toLocaleString() : '—') + '</td>' +
        '<td><span class="strong">' + A.escapeHtml(action) + '</span></td>' +
        '<td>' + A.escapeHtml(user) + '</td>' +
        '<td class="mono">' + A.escapeHtml(device) + '</td>' +
        '<td>' + (success ? '<span class="badge badge--success">成功</span>' : '<span class="badge badge--error">失败</span>') +
          (reason ? '<div class="muted">' + A.escapeHtml(reason) + '</div>' : '') + '</td>' +
      '</tr>';
    }).join('');
    renderTable(wireguardAuditBody, '<th>时间</th><th>操作</th><th>用户</th><th>设备</th><th>结果</th>', rows);
  }

  async function mutateWireGuardDevice(button, method, body, successMessage) {
    const finish = beginRowAction(button);
    try {
      await A.api('/api/wireguard/devices/' + encodeURIComponent(button.dataset.wgId), {
        method,
        body,
      });
      A.toast(successMessage, 'success');
      await loadWireGuard();
    } catch (err) {
      if (!handleAuthError(err)) A.toast('WireGuard 操作失败：' + err.message, 'error');
    } finally {
      finish();
    }
  }

  if (wireguardBody) {
    wireguardBody.addEventListener('click', (event) => {
      const button = event.target.closest('[data-wg-action]');
      if (!button || button.disabled) return;
      const action = button.dataset.wgAction;
      if (action === 'approve') {
        mutateWireGuardDevice(button, 'PATCH', { approved: true }, '设备已批准，客户端将在下次重连时自动接入');
      } else if (action === 'reject' && window.confirm('拒绝后该设备凭证将失效，确认继续吗？')) {
        mutateWireGuardDevice(button, 'PATCH', { approved: false }, '设备注册已拒绝');
      } else if (action === 'toggle') {
        const enable = button.textContent.trim() === '启用';
        mutateWireGuardDevice(button, 'PATCH', { enabled: enable }, enable ? '设备已启用' : '设备已停用');
      } else if (action === 'rotate') {
        const publicKey = window.prompt('输入新的 WireGuard 公钥（Base64）');
        if (publicKey && publicKey.trim()) {
          mutateWireGuardDevice(button, 'PATCH', { publicKey: publicKey.trim() }, '公钥已轮换');
        }
      } else if (action === 'revoke' && window.confirm('撤销后该设备将无法重新建立隧道，确认继续吗？')) {
        mutateWireGuardDevice(button, 'DELETE', undefined, '设备已撤销');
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

  if (wireguardEnrollmentsBody) {
    wireguardEnrollmentsBody.addEventListener('click', async (event) => {
      const button = event.target.closest('[data-wg-enrollment-revoke]');
      if (!button || button.disabled) return;
      const id = button.dataset.wgEnrollmentRevoke;
      if (!window.confirm('确定撤销这个尚未使用的邀请码吗？撤销后无法恢复。')) return;
      const finish = beginRowAction(button);
      try {
        await A.api('/api/wireguard/enrollments/' + encodeURIComponent(id), { method: 'DELETE' });
        A.toast('邀请码已撤销', 'success');
        await loadWireGuard();
      } catch (err) {
        if (!handleAuthError(err)) A.toast('撤销邀请码失败：' + err.message, 'error');
      } finally {
        finish();
      }
    });
  }

  const cleanupEnrollmentsButton = document.getElementById('cleanupWireGuardEnrollmentsBtn');
  if (cleanupEnrollmentsButton) {
    cleanupEnrollmentsButton.addEventListener('click', async () => {
      A.btnLoading(cleanupEnrollmentsButton, true);
      try {
        const result = await A.api('/api/wireguard/enrollments/cleanup', { method: 'POST' });
        A.toast('已清理 ' + Number(result.cleaned || 0) + ' 个过期邀请码', 'success');
        await loadWireGuard();
      } catch (err) {
        if (!handleAuthError(err)) A.toast('清理过期邀请码失败：' + err.message, 'error');
      } finally {
        A.btnLoading(cleanupEnrollmentsButton, false);
      }
    });
  }

  const wireguardEnrollmentForm = document.getElementById('wireguardEnrollmentForm');
  if (wireguardEnrollmentForm) {
    const copyEnrollmentValue = (inputID) => {
      const input = document.getElementById(inputID);
      if (input && input.value) A.copyText(input.value);
    };
    document.getElementById('copyWireguardEnrollmentCodeBtn').addEventListener('click', () => copyEnrollmentValue('wireguardEnrollmentCode'));
    document.getElementById('copyWireguardEnrollmentUserIDBtn').addEventListener('click', () => copyEnrollmentValue('wireguardEnrollmentUserIDResult'));
    document.getElementById('copyWireguardEnrollmentDeviceIDBtn').addEventListener('click', () => copyEnrollmentValue('wireguardEnrollmentDeviceIDResult'));

    wireguardEnrollmentForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const userId = document.getElementById('wireguardEnrollmentUserID').value.trim();
      const deviceName = document.getElementById('wireguardEnrollmentDeviceName').value.trim();
      const ttlSeconds = Number(document.getElementById('wireguardEnrollmentTTL').value) || 600;
      if (ttlSeconds < 60 || ttlSeconds > 86400) {
        A.toast('有效期必须在 60 到 86400 秒之间', 'warning');
        return;
      }
      const button = document.getElementById('wireguardEnrollmentCreateBtn');
      const resultPanel = document.getElementById('wireguardEnrollmentResult');
      resultPanel.classList.add('hidden');
      A.btnLoading(button, true);
      try {
        const result = await A.api('/api/wireguard/enrollments', {
          method: 'POST',
          body: { userId, deviceName, ttlSeconds },
        });
        const enrollment = result.enrollment || {};
        document.getElementById('wireguardEnrollmentCode').value = result.code || '';
        document.getElementById('wireguardEnrollmentUserIDResult').value = enrollment.userId || '';
        document.getElementById('wireguardEnrollmentDeviceIDResult').value = enrollment.deviceId || '';
        const expiresAt = enrollment.expiresAt ? new Date(enrollment.expiresAt).toLocaleString() : '—';
        document.getElementById('wireguardEnrollmentMeta').textContent =
          '设备名称：' + (enrollment.deviceName || deviceName || '新设备') + ' · 到期时间：' + expiresAt;
        resultPanel.classList.remove('hidden');

        const qrHost = document.getElementById('wireguardEnrollmentQR');
        qrHost.innerHTML = '';
        if (result.code && window.QRCode) {
          new QRCode(qrHost, {
            text: result.code,
            width: 200,
            height: 200,
            colorDark: '#111827',
            colorLight: '#ffffff',
            correctLevel: QRCode.CorrectLevel.M,
          });
        } else {
          qrHost.textContent = '二维码暂不可用，请复制邀请码';
        }
        if (result.code) A.copyText(result.code);
        A.toast('连接邀请已生成；用户和设备标识已自动创建', 'success');
        await loadWireGuard();
      } catch (err) {
        if (!handleAuthError(err)) A.toast('生成连接邀请失败：' + err.message, 'error');
      } finally {
        A.btnLoading(button, false);
      }
    });
  }


  /* ============================================================
     WireGuard 用户配额
     ============================================================ */
  const wireguardQuotaForm = document.getElementById('wireguardQuotaForm');
  const wireguardQuotaLoadBtn = document.getElementById('wireguardQuotaLoadBtn');
  const wireguardQuotaUsage = document.getElementById('wireguardQuotaUsage');

  function wireguardQuotaPath(userID) {
    return '/api/wireguard/users/' + encodeURIComponent(userID);
  }

  async function loadWireGuardQuota() {
    const userID = document.getElementById('wireguardQuotaUserID').value.trim();
    if (!userID) {
      A.toast('请先填写用户 ID', 'warning');
      return;
    }
    try {
      const result = await A.api(wireguardQuotaPath(userID));
      const quota = result.quota || {};
      const usage = result.usage || {};
      document.getElementById('wireguardQuotaMaxDevices').value = String(quota.maxDevices || 0);
      document.getElementById('wireguardQuotaReceive').value = String(quota.maxReceiveBytes || 0);
      document.getElementById('wireguardQuotaTransmit').value = String(quota.maxTransmitBytes || 0);
      document.getElementById('wireguardQuotaPeriod').value = quota.period || 'lifetime';
      const periodStart = usage.periodStart ? new Date(usage.periodStart).toLocaleString() : '累计周期';
      if (wireguardQuotaUsage) {
        wireguardQuotaUsage.textContent =
          '周期起点：' + periodStart +
          '；接收：' + String(usage.receiveBytes || 0) + ' 字节' +
          '；发送：' + String(usage.transmitBytes || 0) + ' 字节';
      }
    } catch (err) {
      if (!handleAuthError(err)) A.toast('读取用户配额失败：' + err.message, 'error');
    }
  }

  if (wireguardQuotaLoadBtn) {
    wireguardQuotaLoadBtn.addEventListener('click', loadWireGuardQuota);
  }

  if (wireguardQuotaForm) {
    wireguardQuotaForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const userID = document.getElementById('wireguardQuotaUserID').value.trim();
      const readLimit = (id, label) => {
        const value = Number(document.getElementById(id).value || 0);
        if (!Number.isSafeInteger(value) || value < 0) throw new Error(label + '必须是非负安全整数');
        return value;
      };
      if (!userID) {
        A.toast('用户 ID 不能为空', 'warning');
        return;
      }
      let quota;
      try {
        quota = {
          maxDevices: readLimit('wireguardQuotaMaxDevices', '最大设备数'),
          maxReceiveBytes: readLimit('wireguardQuotaReceive', '接收流量上限'),
          maxTransmitBytes: readLimit('wireguardQuotaTransmit', '发送流量上限'),
          period: document.getElementById('wireguardQuotaPeriod').value
        };
      } catch (err) {
        A.toast(err.message, 'warning');
        return;
      }
      const button = document.getElementById('wireguardQuotaSaveBtn');
      A.btnLoading(button, true);
      try {
        await A.api(wireguardQuotaPath(userID), { method: 'PUT', body: quota });
        A.toast('用户配额已保存；如已超额，相关设备已停用', 'success');
        await loadWireGuardQuota();
        await loadWireGuard();
      } catch (err) {
        if (!handleAuthError(err)) A.toast('保存用户配额失败：' + err.message, 'error');
      } finally {
        A.btnLoading(button, false);
      }
    });
  }

  /* ============================================================
     配置
     ============================================================ */
  const mcp = (id) => document.getElementById('mcp' + id);
  let mcpBaseline = null;
  let mcpLiveURL = '';
  let mcpBusy = false;

  function syncMCPFields() {
    const enabled = mcp('Enabled').checked;
    const proxy = mcp('Mode').value === 'proxy';
    mcp('Enabled').disabled = mcpBusy || !mcpBaseline;
    mcp('Fields').classList.toggle('hidden', !enabled);
    mcp('Fields').disabled = !enabled || mcpBusy;
    mcp('Direct').classList.toggle('hidden', proxy);
    mcp('Cert').disabled = mcp('Key').disabled = proxy;
    mcp('Proxy').classList.toggle('hidden', !proxy);
    mcp('Port').disabled = !proxy;
    mcp('ProxyHint').textContent = '仅供 Nginx 转发使用。将 /mcp 转发到 http://127.0.0.1:' +
      (mcp('Port').value || '端口') + '/mcp，保留 Host 和 Authorization，并设置 X-Forwarded-Proto 为 https。';
    mcp('Reload').disabled = mcpBusy;
    mcp('CopyURL').disabled = mcpBusy || !mcpLiveURL || mcp('URL').value.trim() !== mcpLiveURL;
    const configured = mcpBaseline && Object.values(mcpBaseline).some(Boolean);
    mcp('Save').disabled = mcpBusy || !mcpBaseline || (!enabled && !configured);
    mcp('Save').textContent = mcpBusy ? '处理中…' : (!enabled && mcpBaseline?.mcpPublicURL ? '关闭公网 MCP' : '保存并应用 MCP');
  }

  function mcpFeedback(title, message) {
    mcp('Feedback').innerHTML = title ? A.inlineError(title, message) : '';
    mcp('Feedback').classList.toggle('hidden', !title);
  }

  function renderMCP(status) {
    const c = status.config;
    mcpBaseline = c;
    mcpLiveURL = status.listening ? c.mcpPublicURL : '';
    mcp('Enabled').checked = !!c.mcpPublicURL;
    mcp('Mode').value = c.mcpProxyPort ? 'proxy' : 'direct';
    mcp('URL').value = c.mcpPublicURL;
    mcp('Cert').value = c.mcpTLSCertPath;
    mcp('Key').value = c.mcpTLSKeyPath;
    mcp('Port').value = c.mcpProxyPort || 7461;
    if (status.controlFingerprint) showControlPin(status.controlFingerprint);
    mcp('State').textContent = status.failure ? '启动失败' : (status.listening ? '监听中' : '已关闭');
    mcp('State').className = 'badge badge--' + (status.failure ? 'error' : (status.listening ? 'success' : 'neutral'));
    mcp('Summary').textContent = status.listening
      ? '当前监听 ' + status.listening + '。请在客户端「AI 诊断」中授权后，从外网验证连接。'
      : '通过 HTTPS 连接 AI 工具。每台电脑仍需在客户端单独授权。';
    mcpFeedback(status.failure ? '公网入口未启动' : '', status.failure);
  }

  async function loadMCP(payload) {
    if (mcpBusy) return;
    mcpBusy = true;
    syncMCPFields();
    try {
      const status = await A.api('/api/mcp/config', payload ? { method: 'POST', body: payload } : {});
      renderMCP(status);
      if (payload) A.toast(status.listening ? '公网 MCP 配置已生效' : '公网 MCP 已关闭', 'success');
    } catch (err) {
      if (handleAuthError(err)) return;
      if (!mcpBaseline) mcp('State').textContent = '读取失败';
      mcpFeedback(payload ? '配置未应用' : '读取失败', err.message);
    } finally {
      mcpBusy = false;
      syncMCPFields();
    }
  }

  mcp('Enabled').addEventListener('change', syncMCPFields);
  mcp('Mode').addEventListener('change', syncMCPFields);
  mcp('URL').addEventListener('input', syncMCPFields);
  mcp('Port').addEventListener('input', syncMCPFields);
  mcp('CopyURL').addEventListener('click', () => A.copyText(mcpLiveURL));
  mcp('CopyPin').addEventListener('click', () => A.copyText(mcp('Pin').value));
  function showControlPin(pin) {
    mcp('Pin').value = pin;
    mcp('PinRow').classList.remove('hidden');
    document.getElementById('controlHelp').textContent = '填写到客户端的「分享本机服务」或「客户端配置」中。通过邀请码连接的设备会自动验证。';
  }
  document.getElementById('loadControlPin').addEventListener('click', async (event) => {
    const btn = event.currentTarget;
    A.btnLoading(btn, true);
    try {
      const data = await A.api('/api/control/fingerprint', { method: 'POST' });
      showControlPin(data.controlFingerprint);
    } catch (err) {
      if (!handleAuthError(err)) document.getElementById('controlHelp').textContent = err.message;
    } finally {
      A.btnLoading(btn, false);
    }
  });
  mcp('Reload').addEventListener('click', () => loadMCP());
  mcp('Form').addEventListener('submit', (event) => {
    event.preventDefault();
    if (!mcpBaseline || mcpBusy) return;
    const enabled = mcp('Enabled').checked;
    const proxy = mcp('Mode').value === 'proxy';
    const config = enabled ? {
      mcpPublicURL: mcp('URL').value.trim(),
      mcpProxyPort: proxy ? Number(mcp('Port').value) : 0,
      mcpTLSCertPath: proxy ? '' : mcp('Cert').value.trim(),
      mcpTLSKeyPath: proxy ? '' : mcp('Key').value.trim(),
    } : {};
    if (mcpBaseline.mcpPublicURL && mcpBaseline.mcpPublicURL !== config.mcpPublicURL) {
      const prompt = enabled ? '更换公网地址会结束临时授权。已保存的永久只读授权只能在原地址和身份下恢复。确定保存吗？'
        : '关闭后将停止公网访问并清除入口设置，保留服务器证书。重新启用原入口后，客户端可自动恢复永久只读授权。要彻底撤销，请在对应客户端操作。确定关闭吗？';
      if (!window.confirm(prompt)) return;
    }
    loadMCP({ enabled, baseline: mcpBaseline, config });
  });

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
      document.getElementById('cfgWireGuardRequireApproval').checked = !!c.wireguardRequireApproval;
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
      wireguardRequireApproval: document.getElementById('cfgWireGuardRequireApproval').checked,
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
  const autoScrollLogs = document.getElementById('autoScrollLogs');
  function scrollLogsToEnd() {
    if (autoScrollLogs.checked) logViewer.scrollTop = logViewer.scrollHeight;
  }
  autoScrollLogs.addEventListener('change', scrollLogsToEnd);
  let previousLogLines = [];
  const loadLogs = refreshable(async first => {
    if (first) {
      logViewer.innerHTML = '<div class="skeleton sk-line" style="height:12px"></div>'.repeat(12);
    }
    try {
      const d = await readDashboard('/api/logs?n=500');
      renderLogs(d.logs || []);
    } catch (err) {
      if (handleAuthError(err)) return;
      previousLogLines = [];
      logViewer.innerHTML = '<div style="color:#FCA5A5;padding:12px">日志加载失败：' + A.escapeHtml(err.message) + '</div>';
    }
  });

  function renderLogs(list) {
    if (!list.length) {
      previousLogLines = [];
      if (logViewer.textContent === '暂无日志输出') return;
      logViewer.innerHTML = '<div style="color:#64748B;padding:12px">暂无日志输出</div>';
      return;
    }
    const lines = list.map((l) => {
      const t = new Date(l.time);
      const ts = String(t.getHours()).padStart(2, '0') + ':' +
        String(t.getMinutes()).padStart(2, '0') + ':' +
        String(t.getSeconds()).padStart(2, '0');
      return '<div class="log-line log-line--' + A.escapeHtml(l.level) + '">' +
        '<span class="log-line__time">' + ts + '</span>' +
        '<span class="log-line__level">' + A.escapeHtml(l.level) + '</span>' +
        '<span class="log-line__msg">' + A.escapeHtml(l.msg) + '</span></div>';
    });
    // 日志接口只返回最近 500 条。窗口前移时保留重叠内容，避免重复滚动和朗读。
    const offset = previousLogLines.indexOf(lines[0]);
    const retained = offset < 0 ? [] : previousLogLines.slice(offset);
    if (retained.length && retained.every((line, i) => lines[i] === line)) {
      if (!offset && retained.length === lines.length) return;
      for (let i = 0; i < offset; i++) logViewer.firstElementChild.remove();
      logViewer.insertAdjacentHTML('beforeend', lines.slice(retained.length).join(''));
    } else {
      logViewer.innerHTML = lines.join('');
    }
    previousLogLines = lines;
    scrollLogsToEnd();
  }

  /* ============================================================
     自动刷新
     ============================================================ */
  setInterval(() => {
    if (document.hidden) return;
    if (!navigator.onLine) return;
    const poll = { background: true };
    if (currentView === 'overview') loadOverview(poll);
    else if (currentView === 'clients' && document.getElementById('autoRefreshClients').checked) loadClients(poll);
    else if (currentView === 'proxies') loadProxies(poll);
    else if (currentView === 'wireguard') loadWireGuard(poll);
    else if (currentView === 'logs') loadLogs(poll);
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
