/* ============================================================
   Tunnel 客户端控制台 · 单文件版应用逻辑

   数据源抽象：所有数据访问都经过 DataSource 接口。
   - demoMode=true  → DemoSource（内置模拟数据，可直接预览）
   - demoMode=false → HttpSource（调用真实后端 /api/*）
   渲染层完全不感知数据来源，替换后端时无需改动 UI 代码。
   ============================================================ */
(function () {
  'use strict';

  const CFG = window.TUNNEL_CONFIG || {};
  const A = window.Aurora;

  /* ============================================================
     数据源：HTTP（真实后端）
     ============================================================ */
  const HttpSource = {
    kind: 'http',

    async login(user, pwd) {
      const r = await A.api(this.url('/login'), { method: 'POST', body: { user, pwd } });
      if (!r || !r.ok) throw new Error('登录失败');
      return true;
    },
    async logout() {
      try { await A.api(this.url('/logout'), { method: 'POST' }); } catch (e) { /* 忽略 */ }
      return true;
    },
    async status() {
      return A.api(this.url('/status'));
    },
    async proxies() {
      const d = await A.api(this.url('/proxy/list'));
      return (d && d.proxies) || [];
    },
    async templates() {
      const d = await A.api(this.url('/proxy/templates'));
      return (d && d.templates) || [];
    },
    async saveProxy(p, mode) {
      return A.api(this.url('/proxy/save?mode=' + mode), { method: 'POST', body: p });
    },
    async saveFTP(p, mode) {
      return A.api(this.url('/proxy/save-ftp?mode=' + mode), { method: 'POST', body: p });
    },
    async deleteProxy(name) {
      return A.api(this.url('/proxy/delete?name=' + encodeURIComponent(name)), { method: 'POST' });
    },
    async toggleProxy(name, enabled) {
      return A.api(this.url('/proxy/toggle'), { method: 'POST', body: { name, enabled } });
    },
    async getConfig() {
      return A.api(this.url('/config'));
    },
    async saveConfig(cfg) {
      return A.api(this.url('/config'), { method: 'POST', body: cfg });
    },
    async reload() {
      return A.api(this.url('/reload'), { method: 'POST' });
    },
    async logs() {
      const d = await A.api(this.url('/logs?n=500'));
      return (d && d.logs) || [];
    },
    url(path) {
      const base = CFG.apiBase || '';
      const prefix = CFG.apiPrefix || '/api';
      return base + prefix + path;
    }
  };

  /* ============================================================
     数据源：演示（内置模拟数据，无需后端）
     ============================================================ */
  const DemoSource = (function () {
    const SESSION_KEY = 'tunnel-demo-session';

    // 模拟状态：在线 / 重连中
    const state = {
      status: 'online',
      runId: 'a3f8c1d92e7b4056',
      serverAddr: '203.0.113.24:7000',
      hostname: 'dev-workstation',
      lastError: '',
      trafficIn: 18_432_512,
      trafficOut: 142_600_192
    };

    // 模拟隧道列表
    let proxies = [
      { name: 'ssh', type: 'tcp', localIp: '127.0.0.1', localPort: 22, remotePort: 6022,
        customDomain: '', subDomain: '', enabled: true, online: true,
        remoteAddr: '203.0.113.24:6022', domain: '', error: '',
        conns: 37, trafficIn: 2_411_008, trafficOut: 3_882_496 },
      { name: 'web-dev', type: 'tcp', localIp: '127.0.0.1', localPort: 3000, remotePort: 8080,
        customDomain: '', subDomain: '', enabled: true, online: true,
        remoteAddr: '203.0.113.24:8080', domain: '', error: '',
        conns: 1204, trafficIn: 8_912_896, trafficOut: 96_438_272 },
      { name: 'api-docs', type: 'http', localIp: '127.0.0.1', localPort: 8000, remotePort: 0,
        customDomain: 'docs.example.com', subDomain: '', enabled: true, online: true,
        remoteAddr: '', domain: 'docs.example.com', error: '',
        conns: 86, trafficIn: 1_204_224, trafficOut: 22_913_024 },
      { name: 'game-udp', type: 'udp', localIp: '192.168.1.50', localPort: 27015, remotePort: 27015,
        customDomain: '', subDomain: '', enabled: true, online: false,
        remoteAddr: '', domain: '', error: '服务端端口 27015 不在允许范围 2000-9000 内',
        conns: 0, trafficIn: 0, trafficOut: 0 },
      { name: 'mysql-debug', type: 'tcp', localIp: '127.0.0.1', localPort: 3306, remotePort: 13306,
        customDomain: '', subDomain: '', enabled: false, online: false,
        remoteAddr: '', domain: '', error: '',
        conns: 0, trafficIn: 0, trafficOut: 0 }
    ];

    // 模拟配置
    let cfg = {
      serverAddr: '203.0.113.24', serverPort: 7000, token: '********',
      dashboardPort: 7400, dashboardUser: 'admin', dashboardPwd: '********',
      logLevel: 'info'
    };

    // 模拟日志：启动时生成一批，之后持续追加
    const LEVELS = ['DEBUG', 'INFO', 'WARN', 'ERROR'];
    const SAMPLES = [
      ['INFO', 'client · 本地管理面板已启动: http://127.0.0.1:7400'],
      ['INFO', 'client · 正在连接服务端 203.0.113.24:7000 …'],
      ['INFO', 'client · 已连接服务端，runID=a3f8c1d92e7b4056'],
      ['INFO', 'client · 隧道 ssh 建立成功'],
      ['INFO', 'client · 隧道 web-dev 建立成功'],
      ['INFO', 'client · 隧道 api-docs 建立成功'],
      ['WARN', 'client · 隧道 game-udp 建立失败: 服务端端口 27015 不在允许范围 2000-9000 内'],
      ['DEBUG', 'client · 收到服务端心跳 ping，已回复 pong'],
      ['INFO', 'client · 隧道 web-dev 新增连接，已代理到 127.0.0.1:3000'],
      ['DEBUG', 'client · 工作连接建立 reqID=7c1e9f2a4b8d6035'],
      ['INFO', 'client · 隧道 ssh 连接结束，累计传输 64.2 KB'],
      ['WARN', 'client · 连接内网服务 192.168.1.50:27015 超时，将在下次请求时重试'],
      ['ERROR', 'client · 隧道 api-docs 后端响应超时（>30s），已关闭该次连接'],
      ['DEBUG', 'client · 配置已重载，重新上报 5 条端口映射'],
      ['INFO', 'client · 检测到网络恢复，已自动重连服务端']
    ];

    let logs = [];
    (function seedLogs() {
      const now = Date.now();
      for (let i = 0; i < 26; i++) {
        const s = SAMPLES[i % SAMPLES.length];
        logs.push({
          time: now - (26 - i) * 9000 - Math.floor(Math.random() * 3000),
          level: s[0],
          msg: s[1]
        });
      }
    })();

    // 持续产生新日志，让面板看起来是"活的"
    setInterval(function () {
      if (logs.length > 400) logs = logs.slice(-300);
      const s = SAMPLES[Math.floor(Math.random() * SAMPLES.length)];
      logs.push({ time: Date.now(), level: s[0], msg: s[1] });
    }, 4000);

    // 流量数字缓慢增长，模拟真实流量
    setInterval(function () {
      state.trafficIn += Math.floor(Math.random() * 9000);
      state.trafficOut += Math.floor(Math.random() * 42000);
      proxies.forEach(function (p) {
        if (p.online) {
          p.trafficIn += Math.floor(Math.random() * 2000);
          p.trafficOut += Math.floor(Math.random() * 9000);
        }
      });
    }, 3000);

    function delay(ms) {
      return new Promise(function (r) { setTimeout(r, ms === undefined ? 260 : ms); });
    }

    function clone(o) { return JSON.parse(JSON.stringify(o)); }

    return {
      kind: 'demo',

      async login(user, pwd) {
        await delay(500);
        const cred = CFG.demoCredentials || { user: 'admin', pwd: 'admin' };
        if (user !== cred.user || pwd !== cred.pwd) {
          const e = new Error('用户名或密码错误');
          e.code = 401;
          throw e;
        }
        sessionStorage.setItem(SESSION_KEY, '1');
        return true;
      },
      async logout() {
        sessionStorage.removeItem(SESSION_KEY);
        return true;
      },
      hasSession() {
        return sessionStorage.getItem(SESSION_KEY) === '1';
      },

      async status() {
        await delay(220);
        const online = proxies.filter(function (p) { return p.online; }).length;
        let tin = 0, tout = 0;
        proxies.forEach(function (p) { tin += p.trafficIn; tout += p.trafficOut; });
        return {
          version: (CFG.brand && CFG.brand.version) || 'v1.0.0',
          status: state.status,
          lastError: state.lastError,
          runId: state.runId,
          serverAddr: state.serverAddr,
          hostname: state.hostname,
          uptime: '已连接',
          proxyTotal: proxies.length,
          proxyOnline: online,
          trafficIn: tin + state.trafficIn,
          trafficOut: tout + state.trafficOut
        };
      },

      async proxies() {
        await delay(260);
        return clone(proxies);
      },
      async templates() {
        await delay(100);
        return [
          {id:'ssh',name:'SSH / SFTP',type:'tcp',port:22,description:'SSH 与 SFTP 共用 TCP 22'},
          {id:'ftp-control',name:'FTP / FTPS 被动模式',type:'tcp',port:21,description:'控制连接与被动数据端口组；服务端需配置 PASV 地址和范围'},
          {id:'mysql',name:'MySQL',type:'tcp',port:3306,description:'MySQL 数据库'},
          {id:'postgresql',name:'PostgreSQL',type:'tcp',port:5432,description:'PostgreSQL 数据库'},
          {id:'redis',name:'Redis',type:'tcp',port:6379,description:'Redis 服务'},
          {id:'mongodb',name:'MongoDB',type:'tcp',port:27017,description:'MongoDB 数据库'},
          {id:'rdp',name:'RDP',type:'tcp',port:3389,description:'远程桌面'},
          {id:'vnc',name:'VNC',type:'tcp',port:5900,description:'VNC 远程桌面'},
          {id:'smtp-relay',name:'SMTP Relay',type:'tcp',port:25,description:'服务器间邮件传输'},
          {id:'smtp',name:'SMTP Submission',type:'tcp',port:587,description:'客户端邮件提交'},
          {id:'imap',name:'IMAP',type:'tcp',port:143,description:'IMAP 邮件访问'},
          {id:'imaps',name:'IMAPS',type:'tcp',port:993,description:'TLS 加密 IMAP'},
          {id:'mqtt',name:'MQTT',type:'tcp',port:1883,description:'MQTT 消息代理'},
          {id:'mqtt-tls',name:'MQTT TLS',type:'tcp',port:8883,description:'TLS 加密 MQTT'},
          {id:'minecraft-java',name:'Minecraft Java',type:'tcp',port:25565,description:'Minecraft Java Edition'},
          {id:'dns-udp',name:'DNS UDP',type:'udp',port:53,description:'DNS UDP；TCP 53 另建 TCP 隧道'},
          {id:'ntp',name:'NTP',type:'udp',port:123,description:'Network Time Protocol'},
          {id:'syslog-udp',name:'Syslog UDP',type:'udp',port:514,description:'Syslog UDP'},
          {id:'wireguard',name:'WireGuard',type:'udp',port:51820,description:'WireGuard 默认 UDP 端口'},
          {id:'vless-reality-tcp',name:'V2RayN · VLESS + REALITY (TCP)',type:'tcp',port:443,description:'Xray / sing-box VLESS TCP；Tunnel 只透明转发 TCP，不解密 REALITY'},
          {id:'vmess-tcp',name:'V2RayN · VMess (TCP)',type:'tcp',port:10086,description:'VMess TCP 入站；Tunnel 只透明转发 TCP'},
          {id:'trojan-tcp',name:'V2RayN · Trojan (TCP/TLS)',type:'tcp',port:443,description:'Trojan TCP/TLS 入站；Tunnel 不终止或修改 TLS'},
          {id:'shadowsocks-tcp',name:'V2RayN · Shadowsocks (TCP)',type:'tcp',port:8388,description:'Shadowsocks TCP 入站；UDP 需单独配置'},
          {id:'socks5-tcp',name:'代理入口 · SOCKS5 (TCP)',type:'tcp',port:1080,description:'SOCKS5 TCP 入口；Tunnel 不解析认证或代理请求'},
          {id:'http-proxy-tcp',name:'代理入口 · HTTP Proxy (TCP)',type:'tcp',port:8080,description:'HTTP 正向代理 TCP 入口；Tunnel 不解析代理请求或处理认证'}
        ];
      },

      async saveProxy(p, mode) {
        await delay(420);
        if (mode === 'add') {
          const dup = proxies.some(function (e) { return e.name === p.name; });
          if (dup) {
            const e = new Error('隧道名称「' + p.name + '」已存在，请换一个名称');
            e.code = 409;
            throw e;
          }
        }
        const idx = proxies.findIndex(function (e) { return e.name === p.name; });
        const isDomain = p.type === 'http' || p.type === 'https';
        const merged = Object.assign({}, idx >= 0 ? proxies[idx] : {}, p);
        merged.online = !!merged.enabled;
        merged.error = merged.enabled ? '' : '';
        merged.remoteAddr = (!isDomain && merged.enabled)
          ? (state.serverAddr.split(':')[0] + ':' + (merged.remotePort || '自动'))
          : '';
        merged.domain = isDomain ? (merged.customDomain || (merged.subDomain ? merged.subDomain + '.*' : '')) : '';
        if (merged.remotePort === 0 && !isDomain) {
          merged.remotePort = 10000 + Math.floor(Math.random() * 40000);
          merged.remoteAddr = state.serverAddr.split(':')[0] + ':' + merged.remotePort;
        }
        if (idx >= 0) proxies[idx] = merged; else proxies.push(merged);

        logs.push({ time: Date.now(), level: 'INFO', msg: 'client · 隧道 ' + p.name + ' 配置已保存，正在应用到服务端' });
        if (merged.enabled) {
          logs.push({ time: Date.now() + 1, level: 'INFO', msg: 'client · 隧道 ' + p.name + ' 建立成功' });
        }
        return { ok: true };
      },

      async saveFTP(p, mode) {
        await delay(420);
        const existing = proxies.some(function (x) { return x.group === p.name || x.name === p.name; });
        if (mode === 'add' && existing) {
          const e = new Error('FTP 隧道组已存在，请换一个名称');
          e.code = 409;
          throw e;
        }
        proxies = proxies.filter(function (x) { return x.group !== p.name && x.name !== p.name; });
        const group = p.name;
        proxies.push({
          name: group, group: group, appProtocol: 'ftp-control', type: 'tcp',
          localIp: p.localIp, localPort: p.controlPort, remotePort: p.controlPort,
          passivePortStart: p.passivePortStart, passivePortEnd: p.passivePortEnd,
          enabled: p.enabled, online: !!p.enabled, customDomain: '', subDomain: '',
          remoteAddr: p.enabled ? state.serverAddr.split(':')[0] + ':' + p.controlPort : ''
        });
        for (let port = p.passivePortStart; port <= p.passivePortEnd; port++) {
          proxies.push({
            name: group + '-pasv-' + port, group: group, appProtocol: 'ftp-passive',
            type: 'tcp', localIp: p.localIp, localPort: port, remotePort: port,
            enabled: p.enabled, online: !!p.enabled, customDomain: '', subDomain: '',
            remoteAddr: p.enabled ? state.serverAddr.split(':')[0] + ':' + port : ''
          });
        }
        return { ok: true };
      },

      async deleteProxy(name) {
        await delay(380);
        const before = proxies.length;
        proxies = proxies.filter(function (p) { return p.name !== name; });
        if (proxies.length === before) {
          const e = new Error('隧道不存在');
          e.code = 404;
          throw e;
        }
        logs.push({ time: Date.now(), level: 'INFO', msg: 'client · 隧道 ' + name + ' 已删除，正在同步到服务端' });
        return { ok: true };
      },

      async toggleProxy(name, enabled) {
        await delay(340);
        const p = proxies.find(function (x) { return x.name === name; });
        if (!p) {
          const e = new Error('隧道不存在');
          e.code = 404;
          throw e;
        }
        p.enabled = enabled;
        p.online = enabled && !p.error;
        logs.push({
          time: Date.now(), level: 'INFO',
          msg: 'client · 隧道 ' + name + ' 已' + (enabled ? '启用' : '停用') + '，正在同步到服务端'
        });
        return { ok: true };
      },

      async getConfig() {
        await delay(200);
        return clone(cfg);
      },

      async saveConfig(request) {
        await delay(460);
        const next = request && request.config ? request.config : request;
        const baseline = request && request.config ? request.baseline : null;
        const needRestart = next.dashboardPort !== cfg.dashboardPort;
        const merged = Object.assign({}, cfg);
        Object.keys(next).forEach(function (key) {
          if (!baseline || next[key] !== baseline[key]) merged[key] = next[key];
        });
        cfg = merged;
        if (cfg.token === '********' || !cfg.token) cfg.token = '********';
        if (cfg.dashboardPwd === '********' || !cfg.dashboardPwd) cfg.dashboardPwd = '********';
        state.serverAddr = cfg.serverAddr + ':' + cfg.serverPort;
        logs.push({ time: Date.now(), level: 'INFO', msg: 'client · 配置已保存，按新配置重新连接服务端' });
        return { ok: true, needRestart: needRestart };
      },

      async reload() {
        await delay(700);
        logs.push({ time: Date.now(), level: 'INFO', msg: 'client · 已触发重连，正在重新上报端口映射' });
        return { ok: true };
      },

      async logs() {
        await delay(240);
        return clone(logs).slice(-500);
      },

      // 演示模式专属：切换模拟连接状态，用于预览各状态界面
      simulate(newStatus, errMsg) {
        state.status = newStatus;
        state.lastError = errMsg || '';
        if (newStatus === 'disconnected' || newStatus === 'retrying') {
          proxies.forEach(function (p) { if (p.enabled) p.online = false; });
        } else if (newStatus === 'online') {
          proxies.forEach(function (p) { p.online = p.enabled && !p.error; });
        }
      }
    };
  })();

  // 选定数据源
  const DS = CFG.demoMode ? DemoSource : HttpSource;

  /* ============================================================
     视图骨架：登录 / 主应用
     ============================================================ */
  const loginView = document.getElementById('loginView');
  const appView = document.getElementById('appView');

  function showLogin() {
    appView.classList.add('hidden');
    loginView.classList.remove('hidden');
  }
  function showApp() {
    loginView.classList.add('hidden');
    appView.classList.remove('hidden');
    switchView(currentView);
  }

  /* ---------- 品牌信息注入 ---------- */
  function applyBrand() {
    const b = CFG.brand || {};
    document.querySelectorAll('[data-brand-mark]').forEach(function (e) { e.textContent = b.mark || 'T'; });
    document.querySelectorAll('[data-brand-name]').forEach(function (e) { e.textContent = b.name || 'Tunnel 客户端'; });
    document.querySelectorAll('[data-brand-sub]').forEach(function (e) { e.textContent = b.sub || '客户端管理面板'; });
    const v = document.getElementById('versionTag');
    if (v) v.textContent = b.version || 'v1.0.0';
    document.title = (b.name || 'Tunnel 客户端') + ' · 控制台';
  }

  /* ============================================================
     图标注入
     ============================================================ */
  function injectIcons() {
    document.querySelectorAll('[data-icon]').forEach(function (el) {
      if (el.dataset.iconInjected) return;
      el.innerHTML = A.svg(el.dataset.icon, el.dataset.size ? +el.dataset.size : 18);
      el.dataset.iconInjected = '1';
    });
    const tt = document.querySelector('[data-theme-toggle]');
    if (tt && !tt.dataset.iconInjected) {
      tt.innerHTML = A.svg('settings', 18);
      tt.dataset.iconInjected = '1';
    }
  }

  /* ============================================================
     登录
     ============================================================ */
  const loginForm = document.getElementById('loginForm');
  const loginBtn = document.getElementById('loginBtn');
  const loginError = document.getElementById('loginError');

  function setFieldError(id, msg) {
    const f = document.getElementById(id);
    if (!f) return;
    if (msg) { f.classList.add('is-invalid'); const s = f.querySelector('.field__error span'); if (s) s.textContent = msg; }
    else f.classList.remove('is-invalid');
  }

  loginForm.addEventListener('submit', async function (e) {
    e.preventDefault();
    loginError.classList.add('hidden');
    setFieldError('field-user', '');
    setFieldError('field-pwd', '');

    const user = document.getElementById('user').value.trim();
    const pwd = document.getElementById('pwd').value;
    let invalid = false;
    if (!user) { setFieldError('field-user', '请输入用户名'); invalid = true; }
    if (!pwd) { setFieldError('field-pwd', '请输入密码'); invalid = true; }
    if (invalid) return;

    A.btnLoading(loginBtn, true);
    try {
      await DS.login(user, pwd);
      A.toast('登录成功', 'success');
      showApp();
    } catch (err) {
      if (err.code === 401) {
        loginError.innerHTML = A.inlineError('用户名或密码错误', '请检查后重试');
      } else {
        loginError.innerHTML = A.inlineError('无法连接后端服务', err.message);
      }
      loginError.classList.remove('hidden');
    } finally {
      A.btnLoading(loginBtn, false);
    }
  });

  document.getElementById('logoutBtn').addEventListener('click', async function () {
    await DS.logout();
    A.toast('已退出登录', 'info');
    showLogin();
  });

  /* ============================================================
     视图切换
     ============================================================ */
  const navItems = document.querySelectorAll('.nav__item[data-view]');
  const panels = document.querySelectorAll('[data-view-panel]');
  let currentView = 'overview';

  function switchView(name) {
    currentView = name;
    navItems.forEach(function (n) { n.classList.toggle('is-active', n.dataset.view === name); });
    panels.forEach(function (p) {
      const on = p.dataset.viewPanel === name;
      p.classList.toggle('hidden', !on);
      if (on) { p.classList.remove('fade-in'); void p.offsetWidth; p.classList.add('fade-in'); }
    });
    injectIcons();
    if (name === 'overview') loadOverview();
    if (name === 'proxies') loadProxies();
    if (name === 'config') loadConfig();
    if (name === 'logs') loadLogs();
  }
  navItems.forEach(function (n) { n.addEventListener('click', function () { switchView(n.dataset.view); }); });
  document.querySelectorAll('[data-refresh]').forEach(function (b) {
    b.addEventListener('click', function () { switchView(b.dataset.refresh); });
  });

  function handleAuthError(err) {
    if (err && err.code === 401) {
      A.toast('登录已过期，请重新登录', 'warning');
      setTimeout(showLogin, 800);
      return true;
    }
    return false;
  }

  /* ============================================================
     连接状态芯片
     ============================================================ */
  const STATUS_META = {
    online:       { label: '已连接', dot: '' },
    connecting:   { label: '连接中', dot: 'sync-dot--pending' },
    retrying:     { label: '重连中', dot: 'sync-dot--pending' },
    disconnected: { label: '已断开', dot: 'sync-dot--error' }
  };

  function renderStatusChip(status) {
    const meta = STATUS_META[status] || { label: status || '未知', dot: 'sync-dot--error' };
    document.querySelectorAll('[data-sync-chip]').forEach(function (chip) {
      const dot = chip.querySelector('.sync-dot');
      if (dot) dot.className = 'sync-dot' + (meta.dot ? ' ' + meta.dot : '');
      const label = chip.querySelector('[data-sync-label]');
      if (label) label.textContent = meta.label;
    });
  }

  function statusBadge(status) {
    const map = {
      online:       '<span class="badge badge--success"><span class="badge__dot"></span>已连接</span>',
      connecting:   '<span class="badge badge--warning"><span class="badge__dot"></span>连接中</span>',
      retrying:     '<span class="badge badge--warning"><span class="badge__dot"></span>重连中</span>',
      disconnected: '<span class="badge badge--error"><span class="badge__dot"></span>已断开</span>'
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
      const s = await DS.status();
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
        desc: '后端服务未响应，请确认 tunnel-client 进程正在运行',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message
      });
      card.querySelector('[data-retry]').addEventListener('click', loadOverview);
      statGrid.appendChild(card);
      statusBody.innerHTML = '';
    } finally {
      A.progressEnd();
    }
  }

  function renderOverview(s) {
    renderStatusChip(s.status);

    const stats = [
      { icon: 'link', label: '连接状态', html: statusBadge(s.status), hint: s.runId ? '会话 ' + String(s.runId).slice(0, 12) : '未建立会话' },
      { icon: 'tunnel', label: '端口映射', value: s.proxyOnline + ' / ' + s.proxyTotal, hint: '已建立 / 已配置' },
      { icon: 'download', label: '下行流量', value: A.formatBytes(s.trafficOut), hint: '内网 → 访客', mono: true },
      { icon: 'activity', label: '上行流量', value: A.formatBytes(s.trafficIn), hint: '访客 → 内网', mono: true }
    ];

    statGrid.innerHTML = stats.map(function (x) {
      return '<div class="stat">' +
        '<div class="stat__row">' +
        '<div class="stat__icon">' + A.svg(x.icon, 19) + '</div>' +
        '<div style="flex:1;min-width:0">' +
        '<div class="stat__label">' + x.label + '</div>' +
        (x.html
          ? '<div style="margin-top:4px">' + x.html + '</div>'
          : '<div class="stat__value' + (x.mono ? ' stat__value--mono' : '') + '">' + A.escapeHtml(x.value) + '</div>') +
        '</div></div>' +
        '<div class="stat__hint">' + A.escapeHtml(x.hint) + '</div>' +
        '</div>';
    }).join('');

    let html = '<table class="ui-table"><tbody>' +
      '<tr><td style="width:140px">服务端地址</td><td><span class="mono">' + A.escapeHtml(s.serverAddr) + '</span></td></tr>' +
      '<tr><td>本机名称</td><td>' + A.escapeHtml(s.hostname) + '</td></tr>' +
      '<tr><td>会话 ID</td><td><span class="mono">' + A.escapeHtml(s.runId || '—') + '</span></td></tr>' +
      '<tr><td>客户端版本</td><td>' + A.escapeHtml(String(s.version || '').replace(/^v/, '')) + '</td></tr>' +
      '</tbody></table>';

    if (s.status !== 'online' && s.lastError) {
      html += '<div style="margin-top:var(--space-4)">' + A.inlineError('连接未建立', s.lastError) + '</div>';
    }
    statusBody.innerHTML = html;

    const online = s.status === 'online';
    const srv = document.getElementById('topoServer');
    srv.className = 'topo__node ' + (online ? 'topo__node--ok' : 'topo__node--err');
    srv.innerHTML = '服务端<small>' + A.escapeHtml(s.serverAddr) + '</small>';

    const cli = document.getElementById('topoClient');
    cli.className = 'topo__node ' + (online ? 'topo__node--active' : 'topo__node--err');
    cli.innerHTML = '本客户端<small>' + (online ? '已连接' : '未连接') + '</small>';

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
      const list = await DS.proxies();
      proxiesFirst = false;
      renderProxies(list || []);
    } catch (err) {
      proxiesFirst = false;
      if (handleAuthError(err)) return;
      proxiesBody.innerHTML = A.errorState({
        title: '端口映射加载失败',
        desc: '无法读取映射配置，请确认后端服务正在运行',
        code: 'HTTP ' + (err.code || 'ERR') + ' · ' + err.message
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
        action: '<button class="btn btn--primary btn--sm" id="emptyAddBtn">' + A.svg('plus', 15) + '添加映射</button>'
      });
      const b = document.getElementById('emptyAddBtn');
      if (b) b.addEventListener('click', function () { openProxyModal('add'); });
      return;
    }

    const rows = list.map(function (p) {
      const isDomain = p.type === 'http' || p.type === 'https';
      let access;
      if (isDomain) {
        access = (p.domain || p.customDomain)
          ? '<span class="mono">' + A.escapeHtml(p.domain || p.customDomain) + '</span>'
          : '<span class="muted">未配置域名</span>';
      } else if (p.remoteAddr) {
        access = '<span class="mono">' + A.escapeHtml(p.remoteAddr) + '</span>' +
          '<button class="btn btn--tertiary btn--sm" style="height:24px;padding:0 6px;margin-left:4px" data-copy="' +
          A.escapeHtml(p.remoteAddr) + '">' + A.svg('copy', 13) + '</button>';
      } else if (p.remotePort) {
        access = '<span class="mono">:' + p.remotePort + '</span> <span class="muted">待建立</span>';
      } else {
        access = '<span class="muted">自动分配</span>';
      }

      let state;
      if (!p.enabled) state = '<span class="badge badge--neutral"><span class="badge__dot"></span>已停用</span>';
      else if (p.online) state = '<span class="badge badge--success"><span class="badge__dot"></span>已建立</span>';
      else if (p.error) state = '<span class="badge badge--error" title="' + A.escapeHtml(p.error) + '"><span class="badge__dot"></span>失败</span>';
      else state = '<span class="badge badge--warning"><span class="badge__dot"></span>待建立</span>';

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
        '<td><input type="checkbox" class="switch" data-toggle="' + A.escapeHtml(p.name) + '"' +
        (p.enabled ? ' checked' : '') + ' aria-label="启用 ' + A.escapeHtml(p.name) + '"></td>' +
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

    injectIcons();
    bindProxyActions(list);
  }

  function bindProxyActions(list) {
    const byName = {};
    list.forEach(function (p) { byName[p.name] = p; });

    proxiesBody.querySelectorAll('[data-copy]').forEach(function (b) {
      b.addEventListener('click', function () { A.copyText(b.dataset.copy); });
    });
    proxiesBody.querySelectorAll('[data-edit]').forEach(function (b) {
      b.addEventListener('click', function () { openProxyModal('edit', byName[b.dataset.edit]); });
    });
    proxiesBody.querySelectorAll('[data-del]').forEach(function (b) {
      b.addEventListener('click', function () { deleteProxy(b.dataset.del, b); });
    });
    proxiesBody.querySelectorAll('[data-toggle]').forEach(function (sw) {
      sw.addEventListener('change', function () { toggleProxy(sw.dataset.toggle, sw.checked, sw); });
    });
  }

  async function deleteProxy(name, btn) {
    if (!confirm('确定要删除映射「' + name + '」吗？\n删除后该隧道会立即关闭，配置不可恢复。')) return;
    A.btnLoading(btn, true);
    try {
      await DS.deleteProxy(name);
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
      await DS.toggleProxy(name, enabled);
      A.toast('映射 ' + name + ' 已' + (enabled ? '启用' : '停用'), 'success');
      setTimeout(loadProxies, 320);
    } catch (err) {
      sw.checked = !enabled;
      sw.disabled = false;
      if (handleAuthError(err)) return;
      A.toast('操作失败：' + err.message, 'error');
      return;
    }
    sw.disabled = false;
  }

  /* ---------- 隧道编辑弹窗 ---------- */
  const proxyForm = document.getElementById('proxyForm');
  const pType = document.getElementById('pType');
  const pTemplate = document.getElementById('pTemplate');
  const ftpFields = document.getElementById('ftpFields');
  let proxyTemplates = [];
  const portFields = document.getElementById('portFields');
  const domainFields = document.getElementById('domainFields');

  pType.addEventListener('change', function () {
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
      proxyTemplates = await DS.templates();
      pTemplate.innerHTML = '<option value="">自定义 TCP / UDP / HTTP / HTTPS</option>' +
        proxyTemplates.map(function (x) {
          return '<option value="' + A.escapeHtml(x.id) + '">' +
            A.escapeHtml(x.name) + ' · ' + x.type.toUpperCase() + ' ' + x.port + '</option>';
        }).join('');
    } catch (err) {
      if (!handleAuthError(err)) A.toast('协议模板加载失败：' + err.message, 'warning');
    }
  }
  loadProxyTemplates();

  pTemplate.addEventListener('change', function () {
    const template = proxyTemplates.find(function (x) { return x.id === pTemplate.value; });
    if (!template) {
      ftpFields.classList.add('hidden');
      document.getElementById('pTemplateHint').textContent = '自定义传输类型与端口。';
      return;
    }
    pType.value = template.type;
    pType.dispatchEvent(new Event('change'));
    document.getElementById('pLocalPort').value = template.port;
    if (!document.getElementById('pName').value.trim()) document.getElementById('pName').value = template.id;
    document.getElementById('pTemplateHint').textContent = template.description;
  });

  function openProxyModal(mode, p) {
    document.getElementById('proxyMode').value = mode;
    document.getElementById('proxyModalTitle').textContent = mode === 'add' ? '添加端口映射' : '编辑端口映射';
    document.getElementById('proxyFormMsg').classList.add('hidden');
    ['pName', 'pLocalPort', 'pRemotePort'].forEach(function (id) { setProxyFieldError(id, ''); });

    p = p || {};
    const nameEl = document.getElementById('pName');
    nameEl.value = p.name || '';
    nameEl.readOnly = mode === 'edit';
    nameEl.style.opacity = mode === 'edit' ? '.7' : '';
    pType.value = p.type || 'tcp';
    pType.dispatchEvent(new Event('change'));
    pTemplate.value = p.appProtocol || '';
    ftpFields.classList.toggle('hidden', pTemplate.value !== 'ftp-control');
    pTemplate.value = p.appProtocol || '';
    const selectedTemplate = proxyTemplates.find(function (x) { return x.id === pTemplate.value; });
    document.getElementById('pTemplateHint').textContent = selectedTemplate
      ? selectedTemplate.description
      : '选择常见服务可自动填充传输类型与内网端口；模板不代表 Tunnel 实现了应用层协议。';
    document.getElementById('pLocalIP').value = p.localIp || '';
    document.getElementById('pLocalPort').value = p.localPort || '';
    document.getElementById('pRemotePort').value = p.remotePort || '';
    document.getElementById('pFtpPassiveStart').value = p.passivePortStart || 50000;
    document.getElementById('pFtpPassiveEnd').value = p.passivePortEnd || 50100;
    document.getElementById('pCustomDomain').value = p.customDomain || '';
    document.getElementById('pSubDomain').value = p.subDomain || '';
    document.getElementById('pEnabled').checked = p.enabled !== false;

    A.openModal('proxyModal');
    setTimeout(function () { nameEl.focus(); }, 60);
  }

  document.getElementById('addProxyBtn').addEventListener('click', function () { openProxyModal('add'); });

  document.getElementById('autoPortBtn').addEventListener('click', function () {
    document.getElementById('pRemotePort').value = '0';
    setProxyFieldError('pRemotePort', '');
    A.toast('已设为自动分配，由服务端选择可用端口', 'info');
  });

  proxyForm.addEventListener('submit', async function (e) {
    e.preventDefault();
    const msgBox = document.getElementById('proxyFormMsg');
    msgBox.classList.add('hidden');
    ['pName', 'pLocalPort', 'pRemotePort'].forEach(function (id) { setProxyFieldError(id, ''); });

    const mode = document.getElementById('proxyMode').value;
    const type = pType.value;
    const isDomain = type === 'http' || type === 'https';

    const name = document.getElementById('pName').value.trim();
    const localPort = +document.getElementById('pLocalPort').value;
    const remotePortRaw = document.getElementById('pRemotePort').value.trim();
    const customDomain = document.getElementById('pCustomDomain').value.trim();
    const subDomain = document.getElementById('pSubDomain').value.trim();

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
      name: name,
      type: type,
      localIp: document.getElementById('pLocalIP').value.trim() || '127.0.0.1',
      localPort: localPort,
      remotePort: isDomain ? 0 : (remotePortRaw === '' ? 0 : +remotePortRaw),
      customDomain: isDomain ? customDomain : '',
      subDomain: isDomain ? subDomain : '',
      enabled: document.getElementById('pEnabled').checked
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
          return;
        }
        await DS.saveFTP({
          name: name,
          localIp: payload.localIp,
          controlPort: localPort,
          passivePortStart: passiveStart,
          passivePortEnd: passiveEnd,
          enabled: payload.enabled
        }, mode);
      } else {
        await DS.saveProxy(payload, mode);
      }
      A.closeModal('proxyModal');
      A.toast(mode === 'add' ? '映射已添加并应用' : '映射已更新并应用', 'success');
      loadProxies();
    } catch (err) {
      if (handleAuthError(err)) return;
      if (err.code === 409) setProxyFieldError('pName', err.message);
      else {
        msgBox.innerHTML = A.inlineError('保存失败', err.message);
        msgBox.classList.remove('hidden');
      }
    } finally {
      A.btnLoading(btn, false);
    }
  });

  /* ============================================================
     配置
     ============================================================ */
  const configForm = document.getElementById('configForm');
  const configMsg = document.getElementById('configMsg');
  let configLoaded = false;
  let configBaseline = null;

  async function loadConfig() {
    if (!configLoaded) A.progressStart();
    try {
      const c = await DS.getConfig();
      configLoaded = true;
      configBaseline = Object.assign({}, c);
      document.getElementById('cfgServerAddr').value = c.serverAddr || '';
      document.getElementById('cfgServerPort').value = c.serverPort || '';
      document.getElementById('cfgToken').value = c.token || '';
      document.getElementById('cfgDashboardPort').value = c.dashboardPort || '';
      document.getElementById('cfgDashboardUser').value = c.dashboardUser || '';
      document.getElementById('cfgDashboardPwd').value = c.dashboardPwd || '';
      document.getElementById('cfgLogLevel').value = c.logLevel || 'info';
      configMsg.classList.add('hidden');
    } catch (err) {
      if (handleAuthError(err)) return;
      configMsg.innerHTML = A.inlineError('配置加载失败', err.message);
      configMsg.classList.remove('hidden');
    } finally {
      A.progressEnd();
    }
  }

  document.getElementById('reloadConfigBtn').addEventListener('click', function () {
    configMsg.classList.add('hidden');
    configLoaded = false;
    loadConfig();
  });

  function setCfgError(id, msg) {
    const f = document.getElementById(id).closest('.field');
    if (msg) { f.classList.add('is-invalid'); f.querySelector('.field__error span').textContent = msg; }
    else f.classList.remove('is-invalid');
  }

  configForm.addEventListener('submit', async function (e) {
    e.preventDefault();
    configMsg.classList.add('hidden');
    ['cfgServerAddr', 'cfgServerPort', 'cfgDashboardPort'].forEach(function (id) { setCfgError(id, ''); });

    const serverAddr = document.getElementById('cfgServerAddr').value.trim();
    const serverPort = +document.getElementById('cfgServerPort').value;
    const dashPort = +document.getElementById('cfgDashboardPort').value;

    let bad = false;
    if (!serverAddr) { setCfgError('cfgServerAddr', '请填写服务端地址'); bad = true; }
    if (!(serverPort >= 1 && serverPort <= 65535)) { setCfgError('cfgServerPort', '请输入 1-65535 之间的端口'); bad = true; }
    if (!(dashPort >= 1 && dashPort <= 65535)) { setCfgError('cfgDashboardPort', '请输入 1-65535 之间的端口'); bad = true; }
    if (bad) return;

    const payload = {
      serverAddr: serverAddr,
      serverPort: serverPort,
      token: document.getElementById('cfgToken').value,
      dashboardPort: dashPort,
      dashboardUser: document.getElementById('cfgDashboardUser').value.trim(),
      dashboardPwd: document.getElementById('cfgDashboardPwd').value,
      logLevel: document.getElementById('cfgLogLevel').value
    };

    const btn = document.getElementById('saveConfigBtn');
    A.btnLoading(btn, true);
    try {
      const res = await DS.saveConfig({
        baseline: configBaseline || null,
        config: payload,
      });
      configBaseline = Object.assign({}, configBaseline || null, payload);
      if (res && res.needRestart) {
        configMsg.innerHTML = '<div class="inline-error" style="background:var(--color-warning-bg);border-color:color-mix(in srgb,var(--color-warning) 30%,transparent)">' +
          '<span class="inline-error__icon" style="color:#B45309">' + A.svg('warn', 16) + '</span>' +
          '<div class="inline-error__body"><div class="inline-error__title" style="color:#B45309">配置已保存，需重启客户端</div>' +
          '<div class="inline-error__desc">面板端口已变更，需重启 tunnel-client 进程后生效。其余配置已即时应用并重连。</div></div></div>';
        A.toast('面板端口变更需重启生效', 'warning');
      } else {
        configMsg.innerHTML = '<div class="inline-error" style="background:var(--color-success-bg);border-color:color-mix(in srgb,var(--color-success) 25%,transparent)">' +
          '<span class="inline-error__icon" style="color:var(--color-success)">' + A.svg('check', 16) + '</span>' +
          '<div class="inline-error__body"><div class="inline-error__title" style="color:#15803D">配置已保存</div>' +
          '<div class="inline-error__desc">已按新配置重新连接服务端并重新上报端口映射。</div></div></div>';
        A.toast('配置已保存', 'success');
      }
      configMsg.classList.remove('hidden');
      setTimeout(loadOverview, 700);
    } catch (err) {
      if (handleAuthError(err)) return;
      configMsg.innerHTML = A.inlineError('保存失败', err.message);
      configMsg.classList.remove('hidden');
      A.toast('保存失败：' + err.message, 'error');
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
      const list = await DS.logs();
      logsFirst = false;
      renderLogs(list || []);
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
    logViewer.innerHTML = list.map(function (l) {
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
     重连 / 自动刷新 / 离线
     ============================================================ */
  document.getElementById('reloadConnBtn').addEventListener('click', async function (e) {
    const btn = e.currentTarget;
    A.btnLoading(btn, true);
    try {
      await DS.reload();
      A.toast('已触发重连，正在重新上报映射', 'success');
      setTimeout(function () { A.btnLoading(btn, false); loadOverview(); }, 1300);
    } catch (err) {
      A.btnLoading(btn, false);
      if (handleAuthError(err)) return;
      A.toast('重连失败：' + err.message, 'error');
    }
  });

  document.getElementById('offlineRetryBtn').addEventListener('click', function () {
    overviewFirst = false; proxiesFirst = false; logsFirst = false;
    switchView(currentView);
  });

  const interval = CFG.refreshInterval || 0;
  if (interval > 0) {
    setInterval(function () {
      if (document.hidden || !navigator.onLine) return;
      if (loginView.classList.contains('hidden') === false) return;
      if (currentView === 'overview') loadOverview();
      else if (currentView === 'proxies') loadProxies();
      else if (currentView === 'logs') loadLogs();
    }, interval);
  }

  window.addEventListener('online', function () { setTimeout(function () { switchView(currentView); }, 400); });

  /* ============================================================
     演示模式专属：状态预览面板
     ============================================================ */
  function initPlayground() {
    const stage = document.getElementById('previewStage');
    const card = document.getElementById('statePlayground');
    if (!stage || !card) return;
    card.classList.remove('hidden');

    const views = {
      default: function () {
        return '<div class="stack" style="gap:12px">' +
          '<div style="border:1px solid var(--border-default);border-radius:12px;padding:14px;background:var(--bg-surface-elevated)">' +
          '<div class="row" style="justify-content:space-between"><span style="font:var(--font-callout);font-weight:600">连接状态</span>' +
          statusBadge('online') + '</div><div class="muted" style="margin-top:6px">会话 a3f8c1d9 · 已建立 3 条隧道</div></div>' +
          '<div style="border:1px solid var(--border-default);border-radius:12px;padding:14px;background:var(--bg-surface-elevated)">' +
          '<div class="row" style="justify-content:space-between"><span style="font:var(--font-callout);font-weight:600">端口映射</span>' +
          '<span class="badge badge--success"><span class="badge__dot"></span>3 / 5 生效</span></div>' +
          '<div class="muted" style="margin-top:6px">ssh · web-dev · api-docs 正常转发中</div></div></div>';
      },
      loading: function () {
        return '<div aria-busy="true"><div class="sk-row"><div class="skeleton sk-avatar"></div>' +
          '<div class="sk-body"><div class="skeleton sk-line sk-line--w70"></div>' +
          '<div class="skeleton sk-line sk-line--w40" style="margin-bottom:0"></div></div></div>' +
          '<div class="skeleton" style="height:64px;border-radius:12px;margin-bottom:12px"></div>' +
          '<div class="skeleton" style="height:64px;border-radius:12px;margin-bottom:12px"></div>' +
          '<div class="skeleton" style="height:64px;border-radius:12px"></div></div>';
      },
      empty: function () {
        return A.emptyState({
          icon: 'tunnel',
          title: '还没有配置端口映射',
          desc: '添加第一条映射，把内网服务暴露到服务端，之后就能从公网访问。',
          action: '<button class="btn btn--primary btn--sm">' + A.svg('plus', 15) + '添加映射</button>'
        });
      },
      error: function () {
        return A.errorState({
          title: '内容加载失败',
          desc: '服务器暂时无法响应，请稍后重试。你的本地配置已安全保存。',
          code: '错误码：500 · traceId: a3f8c1d92e7b'
        });
      },
      offline: function () {
        return '<div class="offline-banner is-visible" style="margin-bottom:16px">' + A.svg('wifiOff', 16) +
          '<span>当前无网络连接，展示的是最后一次成功加载的数据</span></div>' +
          A.emptyState({
            icon: 'wifiOff', compact: true,
            title: '已切换到离线模式',
            desc: '网络恢复后会自动重连并刷新，无需手动操作。'
          });
      }
    };

    document.querySelectorAll('[data-preview]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        document.querySelectorAll('[data-preview]').forEach(function (b) {
          b.classList.toggle('btn--primary', b === btn);
          b.classList.toggle('btn--secondary', b !== btn);
        });
        stage.style.opacity = '0';
        setTimeout(function () {
          stage.innerHTML = views[btn.dataset.preview]();
          injectIcons();
          stage.style.opacity = '1';
        }, 130);
      });
    });
    stage.style.transition = 'opacity 200ms cubic-bezier(.2,0,0,1)';
    stage.innerHTML = views.default();
  }

  /* ============================================================
     启动
     ============================================================ */
  function boot() {
    applyBrand();
    injectIcons();
    A.initTheme();
    A.initModals();
    A.initOffline();

    if (CFG.demoMode) {
      const badge = document.getElementById('demoBadge');
      if (badge) badge.classList.remove('hidden');
      const hint = document.getElementById('loginDemoHint');
      if (hint) {
        const cred = CFG.demoCredentials || { user: 'admin', pwd: 'admin' };
        hint.innerHTML = '<div class="inline-error" style="background:var(--color-info-bg);border-color:color-mix(in srgb,var(--color-info) 25%,transparent)">' +
          '<span class="inline-error__icon" style="color:var(--color-info)">' + A.svg('info', 16) + '</span>' +
          '<div class="inline-error__body"><div class="inline-error__title" style="color:#1D4ED8">演示模式</div>' +
          '<div class="inline-error__desc">当前使用内置模拟数据，无需后端。默认账号 ' +
          A.escapeHtml(cred.user) + ' / ' + A.escapeHtml(cred.pwd) + '</div></div></div>';
        hint.classList.remove('hidden');
      }
      initPlayground();
      if (DemoSource.hasSession()) showApp(); else showLogin();
    } else {
      showLogin();
    }
  }

  boot();

  // 暴露给宿主项目，便于二次集成
  window.TunnelConsole = {
    dataSource: DS,
    switchView: switchView,
    reload: function () { switchView(currentView); },
    config: CFG
  };
})();
