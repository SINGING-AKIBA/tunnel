// Only used on an ephemeral hosted Windows VM with its own WSL2 guest.
'use strict';

async function verifyGlobal(h, probe) {
  const { client, status, poll, need, begin } = h;
  need(process.env.GITHUB_ACTIONS === 'true' && process.env.RUNNER_ENVIRONMENT === 'github-hosted');
  const disconnect = async () => {
    const [response] = await Promise.all([
      client.waitForResponse(r => r.url().endsWith('/api/wireguard/disconnect'), { timeout: 10000 }),
      client.locator('#disconnectWireGuardBtn').click(),
    ]);
    need(response.ok());
    await poll(async () => {
      const s = await status();
      return s?.state === 'disconnected' && !s.cleanupPending;
    }, 8000);
    // The dashboard reloads saved settings after disconnect. Wait for it
    // before choosing the next mode, so the refresh cannot undo the selection.
    await client.locator('#wireguardConnectHint').filter({ hasText: '代理已断开' }).waitFor();
    await client.locator('#connectWireGuardBtn:enabled').waitFor();
  };
  const connect = async mode => {
    await client.locator('#cfgWireGuardMode').selectOption(mode);
    if (mode === 'global') {
      client.once('dialog', d => d.type() === 'confirm' && d.message().includes('全局代理') ? d.accept() : d.dismiss());
    }
    const [response] = await Promise.all([
      client.waitForResponse(r => r.url().endsWith('/api/config') && r.request().method() === 'POST'),
      client.locator('#connectWireGuardBtn').click(),
    ]);
    const sent = response.request().postDataJSON()?.config;
    console.log('CI_VPN_DIAGNOSTIC switch_status,mode_match=' +
      [response.status(), Number(sent?.wireguardMode === mode)].join(','));
    need(response.ok() && sent?.wireguardMode === mode && !sent.wireguardEnrollmentToken);
    let last = '';
    return poll(async () => {
      const s = await status();
      const detail = String(s?.lastError || '');
      const reason = !detail ? 'none' : /wintun|native tun/i.test(detail) ? 'wintun' :
        /handshake|握手/i.test(detail) ? 'handshake' : /route|路由/i.test(detail) ? 'route' :
          /listen|proxy|代理/i.test(detail) ? 'proxy' : /WFP/.test(detail) ? 'wfp' : 'other';
      const state = ['connected', 'connecting', 'disconnected', 'reconnecting', 'error'].includes(s?.state) ? s.state : 'unknown';
      const evidence = [state, reason, Number(s?.mode === mode), Number(!!s?.hasHandshake)].join(',');
      if (last !== evidence) console.log('CI_VPN_DIAGNOSTIC switch_state,reason,mode_match,handshake=' + evidence);
      last = evidence;
      return s?.state === 'connected' && s.hasHandshake && s.mode === mode && !s.lastError ? s : null;
    }, 18000);
  };
  begin('disconnect_application_proxy');
  await disconnect();
  begin('global');
  const index = h.network.checkGlobal(await connect('global'));
  console.log('CI_VPN_STAGE global_wintun_handshake');
  await probe();
  begin('disconnect_global');
  await disconnect();
  console.log('CI_VPN_STAGE global_disconnected');
  await h.network.checkCleanup(index);
  begin('reconnect_application_proxy');
  h.network.checkApp(await connect('app-proxy'));
}

async function verifyWeb(h) {
  const { begin, need, poll, client, server, browser, linux, curl, counters, protocols, status, runDir } = h;
  const global = process.env.VPN_PROFILE === 'global';
  const forward = () => linux('/usr/sbin/iptables', '-S', 'FORWARD').trim();
  const baseline = linux('/usr/sbin/iptables', '-S').trim();
  need(baseline.includes('-P FORWARD DROP') && baseline.includes('-A FORWARD -j DOCKER-USER') === global);
  const dropped = () => {
    let output;
    try {
      output = linux('/usr/sbin/iptables', '-w', '2', '-n', '-v', '-x', '-L', 'FORWARD');
    } catch (e) {
      console.log('CI_VPN_DIAGNOSTIC iptables_exit=' + (Number.isInteger(e.status) ? e.status : 'unknown'));
      throw e;
    }
    const count = output.match(/policy\s+DROP\s+(\d+)\s+packets/i);
    if (!count) console.log('CI_VPN_DIAGNOSTIC drop_counter=missing');
    need(count);
    return Number(count[1]);
  };
  const showCheck = async expected => {
    const [response] = await Promise.all([
      client.waitForResponse(r => r.url().endsWith('/api/wireguard/check'), { timeout: 16000 }),
      client.locator('#vpnCheckBtn').click(),
    ]);
    need(response.ok());
    const result = await response.json();
    const reason = result.ok ? 'success' : /DNS|解析/.test(result.message) ? 'dns' :
      /TCP 443/.test(result.message) ? 'https' : /状态/.test(result.message) ? 'status' : 'other';
    console.log('CI_VPN_DIAGNOSTIC dashboard_check=' + reason);
    need(result.ok === expected);
    await client.locator('#vpnCheckResult[data-done=true][data-tone=' + (expected ? 'success' : 'error') + ']').waitFor();
    await client.locator('#vpnTitle').filter({ hasText: expected ? 'HTTPS 检测通过' : 'HTTPS 检测未通过' }).waitFor();
  };
  const blocked = args => {
    const before = dropped();
    console.log('CI_VPN_STAGE linux_forward_drop_confirmed');
    const result = curl([...args, '--max-time', '3'], 'https://1.1.1.1/');
    const delta = dropped() - before;
    console.log('CI_VPN_DIAGNOSTIC curl_status,linux_drops=' + [result.status ?? 'unknown', delta].join(','));
    need(!result.error && result.status === 28 && delta > 0);
  };
  begin('app_proxy_handshake_without_forwarding');
  blocked(['--noproxy', '', '--proxy', protocols[0][1]]);
  begin('app_dashboard_check_blocked');
  await showCheck(false);
  need((await status()).hasHandshake);
  console.log('CI_VPN_STAGE app_proxy_handshake_web_blocked_by_linux');
  if (global) {
    await verifyGlobal(h, async () => {
      begin('global_handshake_without_forwarding');
      blocked(['--noproxy', '*']);
      console.log('CI_VPN_STAGE global_handshake_web_blocked_by_linux');
    });
  }

  begin('admin_web_policy');
  const form = server.locator('#wgEgressForm');
  await form.locator('[type=submit]:enabled').waitFor();
  need(await form.locator('[name=tcp]').inputValue() === '80,443');
  need(await form.locator('[name=udp]').inputValue() === '');
  need(await form.locator('[name=dns]').inputValue() === '1.1.1.1,1.0.0.1');
  need(await form.locator('#wgEgressRevoke').isDisabled());
  need(linux('/usr/sbin/iptables', '-S').trim() === baseline);
  server.once('dialog', d => d.type() === 'confirm' && d.message().includes('80,443') &&
    d.message().includes('1.1.1.1') ? d.accept() : d.dismiss());
  const [preview] = await Promise.all([
    server.waitForResponse(r => r.url().endsWith('/api/wireguard/egress-ports') &&
      r.request().method() === 'POST' && r.request().postDataJSON().action === 'preview'),
    form.locator('[type=submit]').click(),
  ]);
  if (preview.status() === 409) console.log('CI_VPN_STAGE admin_preview_rejected_firewall');
  need(preview.ok());
  need((await preview.json()).parent === (global ? 'DOCKER-USER' : 'FORWARD'));
  await form.locator('#wgEgressRevoke:enabled').waitFor();
  need(forward().includes('-P FORWARD DROP'));
  console.log('CI_VPN_STAGE admin_confirmed_scoped_egress_default_drop_preserved');

  const site = 'https://example.com/';
  function traffic() {
    const totals = [0, 0, 0, 0];
    const rules = linux('/usr/sbin/iptables-save', '-c', '-t', 'filter');
    for (const line of rules.split('\n')) {
      const match = line.match(/^\[(\d+):\d+\] -A TLSWG-.* --([ds])port (53|443)\b/);
      if (!match) continue;
      const i = (match[3] === '53' ? 0 : 2) + Number(match[2] === 's');
      totals[i] += Number(match[1]);
    }
    return totals;
  }
  // In this nested deployment the Linux WAN uses the same hosted VM.
  // Independently test the guest's own uplink, with DNS resolved before
  // changing Windows routes. Never forward a test credential to the site.
  const address = global ? linux('cat', runDir + '/origin.ip').trim() :
    linux('python3', '-c', "import socket; print(socket.gethostbyname('example.com'))").trim();
  need(/^\d{1,3}(\.\d{1,3}){3}$/.test(address));
  const checkWAN = () => {
    try {
      linux('python3', '-c',
        "import socket,ssl,sys; s=socket.create_connection((sys.argv[1],443),3); " +
        "ssl.create_default_context().wrap_socket(s,server_hostname='example.com').close()", address);
      console.log('CI_VPN_DIAGNOSTIC linux_wan_tls=ok');
    } catch (_) {
      console.log('CI_VPN_DIAGNOSTIC linux_wan_tls=failed');
    }
  };
  async function webpage(proxy) {
    const before = counters();
    const packets = traffic();
    // Chromium uses SOCKS5 for proxy-side resolution. socks5h is curl syntax.
    const ctx = await browser.newContext(proxy ? { proxy: { server: proxy.replace('socks5h:', 'socks5:') } } : {});
    try {
      const page = await ctx.newPage();
      const response = await page.goto(site, { waitUntil: 'domcontentloaded', timeout: 10000 });
      console.log('CI_VPN_DIAGNOSTIC edge_http_status=' + (response?.status() || 0));
      need(response?.ok() && (await page.title()).includes('Example Domain'));
      const after = counters();
      need(after.rx > before.rx && after.tx > before.tx);
    } catch (error) {
      const code = String(error.message).match(/net::(ERR_[A-Z0-9_]+)/)?.[1]?.toLowerCase();
      console.log('CI_VPN_DIAGNOSTIC edge_error=' + (code || (error.name === 'TimeoutError' ? 'timeout' : 'other')));
      throw error;
    } finally {
      await ctx.close();
      const delta = traffic().map((n, i) => n - packets[i]);
      console.log('CI_VPN_DIAGNOSTIC dns_out,dns_back,https_out,https_back=' + delta.join(','));
      need(delta[2] > 0 && delta[3] > 0);
    }
  }
  checkWAN();
  if (global) {
    await verifyGlobal(h, async () => {
      begin('global_edge_https');
      checkWAN();
      await webpage();
      linux('grep', '-Fq', 'query[A] example.com from 198.18.77.1', runDir + '/resolver.log');
      console.log('CI_VPN_STAGE global_edge_public_https_verified');
    });
  } else {
    begin('app_proxy_dashboard_https');
    await showCheck(true);
    for (const [name, proxy] of protocols) {
      begin(name + '_edge_https');
      await webpage(proxy);
      console.log('CI_VPN_STAGE ' + name + '_edge_public_https_verified');
    }
  }

  begin('admin_revoke_web_policy');
  server.once('dialog', d => d.type() === 'confirm' && d.message().includes('撤销') ? d.accept() : d.dismiss());
  await form.locator('#wgEgressRevoke').click();
  await poll(() => linux('/usr/sbin/iptables', '-S').trim() === baseline);
  await form.locator('#wgEgressStatus').filter({ hasText: '已撤销' }).waitFor();
  need(await form.locator('[name=tcp]').inputValue() === '' && await form.locator('[name=dns]').inputValue() === '');
  blocked(['--noproxy', '', '--proxy', protocols[0][1]]);
  console.log('CI_VPN_STAGE egress_revoked_and_blocked_again');
}

module.exports = { verifyWeb, verifyGlobal };
