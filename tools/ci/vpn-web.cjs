// Only used on an ephemeral hosted Windows VM with its own WSL2 guest.
'use strict';

async function verifyGlobal(h, probe) {
  const { client, status, poll, need, begin } = h;
  need(process.env.GITHUB_ACTIONS === 'true' && process.env.RUNNER_ENVIRONMENT === 'github-hosted');
  const disconnect = async () => {
    await client.locator('#disconnectWireGuardBtn').click();
    await poll(async () => {
      const s = await status();
      return s?.state === 'disconnected' && !s.cleanupPending;
    }, 8000);
    await client.locator('#connectWireGuardBtn').waitFor();
  };
  const connect = async mode => {
    await client.locator('#cfgWireGuardMode').selectOption(mode);
    if (mode === 'global') {
      client.once('dialog', d => d.type() === 'confirm' && d.message().includes('全局代理') ? d.accept() : d.dismiss());
    }
    await client.locator('#connectWireGuardBtn').click();
    await poll(async () => {
      const s = await status();
      return s?.state === 'connected' && s.hasHandshake && s.mode === mode && !s.lastError;
    }, 12000);
  };
  begin('disconnect_application_proxy');
  await disconnect();
  begin('global');
  await connect('global');
  console.log('CI_VPN_STAGE global_wintun_handshake');
  await probe();
  begin('disconnect_global');
  await disconnect();
  console.log('CI_VPN_STAGE global_disconnected');
  begin('reconnect_application_proxy');
  await connect('app-proxy');
}

async function verifyWeb(h) {
  const { begin, need, poll, client, server, browser, linux, curl, counters, protocols, status } = h;
  const forward = () => linux('/usr/sbin/iptables', '-S', 'FORWARD').trim();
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
  await verifyGlobal(h, async () => {
    begin('global_handshake_without_forwarding');
    blocked(['--noproxy', '*']);
    console.log('CI_VPN_STAGE global_handshake_web_blocked_by_linux');
  });

  begin('admin_web_policy');
  const form = server.locator('#wgEgressForm');
  await form.locator('#wgEgressWeb').click();
  need(await form.locator('[name=tcp]').inputValue() === '80,443');
  need(await form.locator('[name=dns]').inputValue() === '1.1.1.1,1.0.0.1');
  need(forward() === '-P FORWARD DROP');
  server.once('dialog', d => d.type() === 'confirm' && d.message().includes('80,443') &&
    d.message().includes('1.1.1.1') ? d.accept() : d.dismiss());
  const [preview] = await Promise.all([
    server.waitForResponse(r => r.url().endsWith('/api/wireguard/egress-ports') &&
      r.request().method() === 'POST' && r.request().postDataJSON().action === 'preview'),
    form.locator('[type=submit]').click(),
  ]);
  if (preview.status() === 409) console.log('CI_VPN_STAGE admin_preview_rejected_firewall');
  need(preview.ok());
  await form.locator('#wgEgressRevoke:enabled').waitFor();
  need(forward().includes('-P FORWARD DROP'));
  console.log('CI_VPN_STAGE admin_confirmed_scoped_egress_default_drop_preserved');

  const site = 'https://example.com/';
  async function webpage(proxy) {
    const before = counters();
    // Chromium uses SOCKS5 for proxy-side resolution. socks5h is curl syntax.
    const ctx = await browser.newContext(proxy ? { proxy: { server: proxy.replace('socks5h:', 'socks5:') } } : {});
    try {
      const page = await ctx.newPage();
      const response = await page.goto(site, { waitUntil: 'domcontentloaded', timeout: 10000 });
      console.log('CI_VPN_DIAGNOSTIC edge_http_status=' + (response?.status() || 0));
      need(response?.ok() && (await page.title()).includes('Example Domain'));
      const after = counters();
      need(after.rx > before.rx && after.tx > before.tx);
    } finally {
      await ctx.close();
    }
  }
  begin('app_proxy_dashboard_https');
  await showCheck(true);
  for (const [name, proxy] of protocols) {
    begin(name + '_edge_https');
    await webpage(proxy);
    console.log('CI_VPN_STAGE ' + name + '_edge_public_https_verified');
  }
  await verifyGlobal(h, async () => {
    begin('global_edge_https');
    await webpage();
    console.log('CI_VPN_STAGE global_edge_public_https_verified');
  });

  begin('admin_revoke_web_policy');
  server.once('dialog', d => d.type() === 'confirm' && d.message().includes('撤销') ? d.accept() : d.dismiss());
  await form.locator('#wgEgressRevoke').click();
  await poll(() => forward() === '-P FORWARD DROP');
  blocked(['--noproxy', '', '--proxy', protocols[0][1]]);
  console.log('CI_VPN_STAGE egress_revoked_and_blocked_again');
}

module.exports = { verifyWeb, verifyGlobal };
