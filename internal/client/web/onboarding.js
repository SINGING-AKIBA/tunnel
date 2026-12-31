/* 首屏与分享引导共用原有连接配置和映射接口，不在浏览器中保存凭据。 */
'use strict';
window.createOnboarding = function ({ navigate, getConfig, saveConnection, refresh, reloadList, authError }) {
  const A = window.Aurora;
  const el = (id) => document.getElementById(id);
  let current = null;
  let mappings = [];
  let selected = '';
  let adding = false;
  let saving = false;

  const menu = el('moreMenu');
  const sidebar = menu.closest('.sidebar');
  function closeMenu() {
    menu.setAttribute('aria-expanded', 'false');
    sidebar.classList.remove('show-more');
  }
  menu.addEventListener('click', () => {
    const open = sidebar.classList.toggle('show-more');
    menu.setAttribute('aria-expanded', String(open));
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && sidebar.classList.contains('show-more')) {
      closeMenu();
      menu.focus();
    }
  });
  document.addEventListener('click', (event) => {
    if (!sidebar.contains(event.target)) closeMenu();
  });
  document.querySelectorAll('[data-go]').forEach((btn) => {
    btn.addEventListener('click', () => navigate(btn.dataset.go));
  });
  document.querySelectorAll('[data-copy-field]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const value = el(btn.dataset.copyField).textContent;
      if (value) A.copyText(value);
    });
  });

  function feedback(id, text, tone = '') {
    const box = el(id);
    if (box.textContent !== text) box.textContent = text;
    box.dataset.tone = tone;
  }

  function ensure(field, valid, message) {
    if (valid) return;
    field.setAttribute('aria-invalid', 'true');
    field.addEventListener('input', () => field.removeAttribute('aria-invalid'), { once: true });
    field.focus();
    throw new Error(message);
  }

  function readServer(hostField, portField) {
    const host = hostField.value.trim().replace(/^\[([0-9a-f:]+)\]$/i, '$1');
    const port = Number(portField.value);
    let valid = !!host && !/[\s/?#@\\]/.test(host);
    if (host.includes(':')) {
      try { new URL('http://[' + host + ']/'); } catch (_) { valid = false; }
    }
    ensure(hostField, valid, '请只填服务器域名或 IP，不要带 http://、路径或端口。');
    ensure(portField, port >= 1 && port <= 65535 && Number.isInteger(port), '控制端口应为 1 到 65535 的整数，默认是 7000。');
    return { serverAddr: host, serverPort: port };
  }

  function connectionIssue(reason) {
    const text = String(reason || '');
    if (/identity does not match|指纹不匹配/i.test(text)) return '服务器身份不匹配。仅在确认同一服务器换证后，才可在「客户端配置」中更新 TLS 指纹。未完成注册请使用新邀请码。';
    if (/invalid wireguard device credential/i.test(text)) return '服务器不接受本机的 VPN 设备凭据。请核对服务器和设备记录，换服务器时不能沿用旧设备身份。';
    if (/token 不正确/i.test(text)) return '接入令牌不正确，请让管理员在「客户端配置」中更新。';
    if (/server data plane is not ready/i.test(text)) return '服务器还没有准备好 VPN。请管理员检查 WireGuard 设置。客户端会自动重试，暂时无需更换邀请码。';
    if (/尝试过多|未就绪|未启用|未绑定|缺少|TLS 安全连接/i.test(text)) return text;
    if (/invalid wireguard enrollment|enrollment (?:expired|revoked|already used)|邀请码(?:无效|已使用|已过期)/i.test(text)) return '邀请码无效、已使用或已过期。请联系管理员重新生成，并核对服务器地址。';
    if (/quota exceeded/i.test(text)) return '设备数或流量已达到上限，请联系管理员检查配额。';
    if (/revoked|disabled|device (token|credential|not found)|设备已|凭证无效/i.test(text)) return '设备未获授权。请管理员检查设备是否被禁用或撤销。';
    if (/wintun\.dll/i.test(text)) return '未能加载 VPN 驱动。请完整解压 Windows 安装包，确认 wintun.dll 与客户端放在同一文件夹。';
    if (/handshake|握手/i.test(text)) return 'VPN 握手未完成。请管理员检查服务器 UDP 端口、防火墙及 WireGuard 网络自检。';
    if (/no such host|lookup |resolve /i.test(text)) return '找不到服务器，请核对域名和当前网络。';
    if (/connectex|refused|timeout|timed out|unreachable/i.test(text)) return '无法连接服务器。请核对服务器地址和控制端口，并请管理员确认服务已启动。';
    return text;
  }

  function shareLocked() {
    const cfg = getConfig();
    return !cfg || !current || current.wireguardOnly || cfg.wireguardOnly ||
      (!cfg.token && (cfg.wireguardEnrollmentToken || cfg.wireguardDeviceTokenPresent || current.enrolled));
  }

  function render(status, vpn) {
    current = status;
    const cfg = getConfig();
    if (!cfg) return;
    const locked = shareLocked();
    const connected = status.status === 'online';
    const registering = !!cfg.wireguardEnrollmentToken && !status.enrolled;
    const count = (cfg.proxies || []).filter((p) => p && p.appProtocol !== 'ftp-passive').length;
    el('navProxies').hidden = !!locked || !count;
    el('navProxies').textContent = String(count);
    if (vpn) {
      const ready = vpn.state === 'connected' && vpn.hasHandshake;
      el('proxySummary').textContent = ready
        ? (vpn.mode === 'global' ? '全局 IPv4 已握手，请验证网页访问' : 'VPN 已握手，请在应用中设置代理')
        : vpn.state === 'pending' ? '设备已注册，正在等待管理员批准'
        : vpn.state === 'error' ? '代理未就绪，查看原因与处理方法'
        : registering ? '注册尚未完成，请查看连接进度'
        : status.enrolled ? '此设备已注册，可直接连接' : '首次连接需要管理员发来的邀请码';
      el('startProxy').textContent = ready ? '查看代理设置' : status.enrolled ? '管理应用代理' : '设置应用代理';
    }
    el('shareSummary').textContent = locked ? (registering ? '有未完成的代理注册，查看处理方法' : '此设备只有代理权限，查看说明')
      : count ? '已配置 ' + count + ' 条映射' + (connected ? '' : '，服务器未连接')
      : connected ? '服务器已连接，可选择本机端口' : '首次分享需要管理员配置发布权限';
    el('startShare').textContent = locked ? '查看所需权限' : count ? '管理服务分享' : '设置服务分享';
    el('shareLocked').hidden = !locked;
    el('backToInvite').hidden = !locked || !registering;
    el('shareAccess').hidden = !!locked;
    el('shareCreate').hidden = !!locked || !connected;
    el('addProxyBtn').hidden = !!locked || (!connected && !cfg.token && !count);
    el('shareList').hidden = !!locked || (!count && !mappings.length);
    if (locked) {
      el('shareLocked').textContent = registering
        ? '应用代理注册还没有完成。如果选错了用途，请先到应用代理页取消本次注册，再请管理员配置服务分享。'
        : '这个设备仅获准使用应用代理。分享服务需要单独的发布权限，请让管理员配置有权限的客户端。无需重复扫码，也不要把邀请码或面板密码发给访客。';
      return;
    }

    el('shareSetup').hidden = connected || !!cfg.token;
    el('shareEdit').hidden = !el('shareSetup').hidden;
    const error = status.status === 'retrying' && !status.needsSetup && connectionIssue(status.lastError);
    const serverText = connected ? '已连接 ' + status.serverAddr
      : status.needsSetup ? ''
      : error || '正在连接 ' + status.serverAddr + '，连接成功后可选择本机服务。';
    if (el('shareServerState').textContent !== serverText) el('shareServerState').textContent = serverText;
    renderResult();
  }

  function populate(cfg) {
    const first = !cfg.token && !cfg.wireguardDeviceTokenPresent && !cfg.wireguardEnrollmentToken &&
      cfg.serverAddr === '127.0.0.1' && cfg.serverPort === 7000 && !cfg.proxies?.length;
    el('shareHost').value = first ? '' : cfg.serverAddr || '';
    el('sharePort').value = cfg.serverPort || 7000;
    el('shareToken').value = '';
    el('sharePin').value = cfg.wireguardServerFingerprint || '';
    el('cfgQuickServerAddr').value = el('shareHost').value;
    el('cfgQuickServerPort').value = el('sharePort').value;
    const registered = cfg.wireguardDeviceTokenPresent || (cfg.token && cfg.wireguardServerKey);
    el('invitationLabel').textContent = registered ? '新邀请码（仅更换设备时填写）' : '一次性邀请码';
    el('cfgWireGuardEnrollmentToken').placeholder = registered ? '已注册，重连时留空' : '粘贴以 wg1. 开头的邀请码';
    el('vpnSubtitle').textContent = registered
      ? '已保存本机身份。重新连接无需再次扫码。'
      : '请使用管理员提供的连接信息。二维码只包含邀请码。';
  }

  el('shareSetup').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (shareLocked() || saving) return;
    const btn = el('saveShareServer');
    const token = el('shareToken').value.trim();
    const pin = el('sharePin').value.trim().toLowerCase();
    saving = true;
    try {
      const address = readServer(el('shareHost'), el('sharePort'));
      ensure(el('shareToken'), !!token && token !== '********' && !/^wg1\./.test(token),
        '请使用发布服务器的接入令牌。应用代理邀请码不能发布服务。');
      ensure(el('sharePin'), /^[a-f0-9]{64}$/.test(pin), '请向管理员获取 64 位连接指纹，用于验证发布服务器。');
      feedback('shareSetupError', '正在保存并连接…');
      A.btnLoading(btn, true);
      await saveConnection({ ...address, token, wireguardServerFingerprint: pin });
      feedback('shareSetupError', '');
      await refresh();
    } catch (err) {
      if (!authError(err)) feedback('shareSetupError', err.message, 'error');
    } finally {
      saving = false;
      A.btnLoading(btn, false);
    }
  });
  el('shareSetup').addEventListener('input', () => feedback('shareSetupError', ''));
  el('quickShare').addEventListener('input', () => feedback('shareError', ''));

  function accessAddress(p) {
    if (!p.online || !p.enabled) return '';
    if (p.type === 'http' || p.type === 'https') {
      const host = p.domain || p.remoteAddr || p.customDomain;
      return host && !host.includes('*') ? p.type + '://' + host : '';
    }
    if (!p.remoteAddr) return '';
    return p.type === 'tcp' && p.appProtocol === 'web-http' ? 'http://' + p.remoteAddr : p.remoteAddr;
  }

  function renderResult() {
    const item = mappings.find((p) => p.name === selected);
    el('quickShare').hidden = !!item || (!adding && mappings.length > 0);
    el('newQuickShare').hidden = !el('quickShare').hidden;
    el('shareResult').hidden = !item;
    const address = item ? accessAddress(item) : '';
    if (el('shareAddress').textContent !== address) el('shareAddress').textContent = address;
    if (!item) return;
    const isWeb = item.appProtocol === 'web-http';
    const loopback = /^(?:127\.|localhost$|::1$)/i.test(getConfig()?.serverAddr || '');
    const message = !item.enabled ? '已停止分享，配置保留在下方列表。'
      : item.error ? '分享失败。' + item.error + ' 请在下方编辑这条映射后重试。'
      : !item.online ? '已保存，正在等待服务器建立映射…'
      : address && loopback ? '映射已建立。当前地址只适合在这台电脑上测试。'
      : address ? '映射已建立，请从另一网络验证访问。'
      : '映射已建立，但服务器没有返回地址。请管理员查看「隧道映射」或升级服务端。';
    feedback('shareOutcome', message, item.error ? 'error' : address ? 'success' : '');
    el('shareLink').hidden = !address;
    el('shareTest').textContent = address && loopback
      ? '对外分享时，请让管理员确认服务器的可访问地址，再把主机名和实际分配的端口一起提供给访客。'
      : address
      ? (isWeb ? '请用手机关闭 Wi-Fi 后打开此地址，核对页面内容。' : '请在另一网络中用对应的应用连接此地址。') +
        '如果无法访问，请管理员确认公网主机名和防火墙端口。'
      : '';
    el('stopShare').hidden = !item.enabled;
  }

  function updateList(list) {
    mappings = list;
    // 保存后状态刷新可能先返回，只有新的映射清单能确认所选映射已不存在。
    if (selected && !list.some((p) => p.name === selected)) selected = '';
    el('shareList').hidden = !!shareLocked() || !list.length;
    el('navProxies').hidden = !!shareLocked() || !list.length;
    el('navProxies').textContent = String(list.length);
    renderResult();
  }

  el('newQuickShare').addEventListener('click', () => {
    selected = '';
    adding = true;
    renderResult();
    el('shareLocal').focus();
  });
  function updatePreview() {
    const local = el('shareLocal');
    const preview = el('previewLocal');
    el('shareConfirm').checked = false;
    preview.hidden = el('shareKind').value !== 'web' || !local.value || !local.validity.valid;
    if (preview.hidden) preview.removeAttribute('href');
    else preview.href = 'http://127.0.0.1:' + Number(local.value) + '/';
  }
  ['shareKind', 'shareLocal', 'shareRemote'].forEach((id) => el(id).addEventListener('input', updatePreview));

  el('quickShare').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (saving || shareLocked() || current.status !== 'online') return;
    const local = el('shareLocal');
    const remote = el('shareRemote');
    const localPort = Number(local.value);
    const isWeb = el('shareKind').value === 'web';
    const cfg = getConfig();
    const btn = el('publishBtn');
    saving = true;
    try {
      ensure(local, local.validity.valid, '请填写正在运行的本机服务端口，范围为 1 到 65535。');
      const reserved = [Number(location.port), cfg.dashboardPort, 17441,
        ...[cfg.wireguardProxySocks5Addr || '127.0.0.1:10808', cfg.wireguardProxyHttpAddr || '127.0.0.1:10809']
          .map((address) => Number(address.split(':').pop()))];
      ensure(local, !reserved.includes(localPort), '这个端口用于本机管理、诊断或代理，请改填要分享的服务端口。');
      ensure(remote, remote.validity.valid, '公网端口应为 1 到 65535 的整数，留空可自动分配。');
      ensure(el('shareConfirm'), el('shareConfirm').checked, '请先确认服务可以对外开放。');
      const name = (isWeb ? 'web-' : 'tcp-') + localPort;
      ensure(local, !mappings.some((p) => p.name === name), '该分享已存在，请在下方映射列表中启用或编辑。');
      A.btnLoading(btn, true);
      await A.api('/api/proxy/save?mode=add', { method: 'POST', body: {
        name, type: 'tcp', appProtocol: isWeb ? 'web-http' : '', localIp: '127.0.0.1',
        localPort, remotePort: Number(remote.value), enabled: true,
      } });
      selected = name;
      adding = false;
      feedback('shareError', '');
      event.target.reset();
      updatePreview();
      await reloadList();
      await refresh();
    } catch (err) {
      if (!authError(err)) feedback('shareError', err.message, 'error');
    } finally {
      saving = false;
      A.btnLoading(btn, false);
    }
  });
  el('stopShare').addEventListener('click', async (event) => {
    if (!selected || saving) return;
    const btn = event.currentTarget;
    saving = true;
    A.btnLoading(btn, true);
    try {
      await A.api('/api/proxy/toggle', { method: 'POST', body: { name: selected, enabled: false } });
      await reloadList();
      await refresh();
    } catch (err) {
      if (!authError(err)) feedback('shareOutcome', '停止分享失败。' + err.message, 'error');
    } finally {
      saving = false;
      A.btnLoading(btn, false);
    }
  });
  return { closeMenu, populate, render, updateList, readServer, ensure, feedback, connectionIssue, accessAddress };
};
