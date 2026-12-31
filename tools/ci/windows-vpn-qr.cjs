// Hosted Windows runner only. Secrets and the server-rendered QR never leave this process.
'use strict';
const { execFileSync, spawnSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const net = require('node:net');
const { readFile, stat } = require('node:fs/promises');
const { join } = require('node:path');
const { setTimeout: sleep } = require('node:timers/promises');
const { verifyWeb, verifyGlobal } = require('./vpn-web.cjs');

let stage = 'bootstrap';
function begin(name) {
  stage = name;
  console.log('CI_VPN_STAGE begin_' + name);
}
begin(stage);

function need(condition) {
  if (!condition) throw new Error('assertion failed');
}

async function poll(check, timeout = 15000) {
  const deadline = Date.now() + timeout;
  do {
    try {
      const value = await check();
      if (value) return value;
    } catch (_) {
      // Only the outer, allowlisted stage is printed, including on Playwright timeouts.
    }
    await sleep(500);
  } while (Date.now() < deadline);
  throw new Error('timeout');
}

function wsl(distro, ...args) {
  return execFileSync('wsl.exe', ['-d', distro, '-u', 'root', '--exec', ...args], {
    encoding: 'utf8',
    timeout: 10000,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  }).replaceAll('\0', '');
}

async function login(page, base, credentials) {
  await poll(async () => (await page.goto(base, { waitUntil: 'domcontentloaded', timeout: 2000 }))?.ok(), 9000);
  await page.locator('#user').fill(credentials.user);
  await page.locator('#pwd').fill(credentials.password);
  await page.locator('#loginBtn').click();
  await page.locator('[data-view="wireguard"]').click();
}

async function json(request, url) {
  const response = await request.get(url, { timeout: 2000 });
  if (!response.ok()) return null;
  return response.json();
}

function windowsNetwork(command) {
  return execFileSync('powershell.exe',
    ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', "$ErrorActionPreference='Stop'; " + command], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 10000, windowsHide: true,
    }).trim();
}

// Only compare the fixture's adapters. WSL and the hosted VM own unrelated interfaces.
function networkChecks(adapter) {
  need(/^[a-zA-Z0-9 _-]{1,64}$/.test(adapter));
  const inventory = () => windowsNetwork(
    "Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -eq '" + adapter + "' -or " +
    "$_.DriverFileName -eq 'wintun.sys' -or $_.InterfaceDescription -match 'Wintun|WireGuard' } | " +
    'Select-Object -ExpandProperty InterfaceGuid | Sort-Object');
  const baseline = inventory();
  return {
    checkApp(status) {
      begin('application_proxy_userspace');
      need(status?.state === 'connected' && status.mode === 'app-proxy' && status.hasHandshake &&
        status.userspace === true && status.interface === '' && !status.cleanupPending && !status.lastError &&
        status.proxySocks5 === '127.0.0.1:10808' && status.proxyHttp === '127.0.0.1:10809');
      need(inventory() === baseline);
      console.log('CI_VPN_STAGE userspace_proxy_without_new_adapter');
    },
    checkGlobal(status) {
      begin('global_wintun_interface');
      need(status?.userspace === false && status.interface === adapter);
      const [index, mtu, routes] = windowsNetwork(
        "$id = (Get-NetAdapter -Name '" + adapter + "' -IncludeHidden).ifIndex; " +
        '$id; (Get-NetIPInterface -InterfaceIndex $id -AddressFamily IPv4).NlMtu; ' +
        '@(Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object InterfaceIndex -eq $id).Count'
      ).split(/\s+/).map(Number);
      need(Number.isSafeInteger(index) && index > 0 && mtu === 1420 && routes > 0);
      return index;
    },
    async checkCleanup(index) {
      begin('windows_network_cleanup');
      await poll(() => inventory() === baseline && windowsNetwork(
        '@(Get-NetRoute | Where-Object InterfaceIndex -eq ' + index + ').Count') === '0', 12000);
      console.log('CI_VPN_STAGE windows_wintun_adapter_and_routes_removed');
    },
  };
}

async function run() {
  delete process.env.DEBUG;
  delete process.env.PWDEBUG;
  const [playwrightHome, distro, runDir, clientDir] = process.argv.slice(2);
  need(playwrightHome && distro === 'Ubuntu' && /^\/tmp\/tunnel-ci-\d+-\d+$/.test(runDir) && clientDir);
  const { chromium } = require(join(playwrightHome, 'node_modules', 'playwright-core'));
  const metadata = JSON.parse(wsl(distro, 'cat', runDir + '/endpoint.json'));
  const panel = JSON.parse(wsl(distro, 'cat', runDir + '/panel.secret'));
  need(/^\d{1,3}(\.\d{1,3}){3}$/.test(metadata.serverAddr));
  need(Number.isInteger(metadata.serverPort) && metadata.serverPort > 0 && metadata.serverPort <= 65535);
  need(Number.isInteger(panel.port) && panel.port > 0 && panel.port <= 65535);
  const serverBase = 'http://127.0.0.1:' + panel.port;
  const lock = await poll(async () => (await readFile(join(clientDir, 'dashboard-access.txt'), 'utf8')));
  const clientBase = lock.match(/^URL: (http:\/\/127\.0\.0\.1:\d+)\r?$/m)?.[1];
  const clientUser = lock.match(/^Username: ([^\r\n]+)\r?$/m)?.[1];
  const clientPassword = lock.match(/^Password: ([^\r\n]+)\r?$/m)?.[1];
  need(clientBase && clientUser && clientPassword);
  const clientConf = join(clientDir, 'client.json');
  const key = join(clientDir, 'wireguard-client.key');
  const initial = JSON.parse(await readFile(clientConf, 'utf8'));
  need(!initial.wireguardDeviceToken && !initial.wireguardEnrollmentToken);
  need(!(await stat(key).catch(e => e.code === 'ENOENT' ? null : Promise.reject(e))));
  const network = networkChecks(initial.wireguardInterface || 'TunnelWG');

  begin('browser_start');
  const browser = await chromium.launch({ channel: 'msedge', headless: true, timeout: 8000 });
  let server;
  let client;
  let clientAuthenticated = false;
  let inviteId;
  let consumed = false;
  try {
    const serverContext = await browser.newContext();
    const clientContext = await browser.newContext();
    serverContext.setDefaultTimeout(6500);
    clientContext.setDefaultTimeout(6500);
    server = await serverContext.newPage();
    client = await clientContext.newPage();
    begin('server_panel_login');
    await login(server, serverBase, panel);
    begin('server_qr');
    await server.locator('#wireguardEnrollmentDeviceName').fill('Windows hosted E2E');
    const [created] = await Promise.all([
      server.waitForResponse(r => r.url() === serverBase + '/api/wireguard/enrollments' &&
        r.request().method() === 'POST'),
      server.locator('#wireguardEnrollmentCreateBtn').click(),
    ]);
    need(created.status() === 201);
    const { enrollment, code } = await created.json();
    inviteId = enrollment?.id;
    const deviceId = enrollment?.deviceId;
    need(inviteId && deviceId && /^wg1\.[^.]+\.[^.]+$/.test(code));
    const qr = server.locator('#wireguardEnrollmentQR');
    await qr.locator('img:visible, canvas:visible').first().waitFor();
    const png = await qr.screenshot({ type: 'png', timeout: 7000 }); // Buffer only, with the real UI's white margin.
    console.log('CI_VPN_STAGE server_ui_invitation_and_qr');

    begin('client_panel_login');
    await login(client, clientBase, { user: clientUser, password: clientPassword });
    clientAuthenticated = true;
    begin('client_qr_decode');
    await client.locator('#scanWireGuardQRBtn').click();
    const [chooser] = await Promise.all([
      client.waitForEvent('filechooser'),
      client.locator('#wireguardQRImageBtn').click(),
    ]);
    await chooser.setFiles({ name: 'invitation.png', mimeType: 'image/png', buffer: png });
    await poll(async () => (await client.locator('#cfgWireGuardEnrollmentToken').inputValue()) === code, 10000);
    png.fill(0);
    await client.locator('#cfgQuickServerAddr').fill(metadata.serverAddr);
    await client.locator('#cfgQuickServerPort').fill(String(metadata.serverPort));
    console.log('CI_VPN_STAGE client_ui_qr_decoded');

    begin('client_submit_config');
    const [submit] = await Promise.all([
      client.waitForResponse(r => r.url() === clientBase + '/api/config' &&
        r.request().method() === 'POST', { timeout: 10000 }),
      client.locator('#connectWireGuardBtn').click(),
    ]);
    need(submit.ok());
    const sent = submit.request().postDataJSON()?.config;
    need(sent?.serverAddr === metadata.serverAddr && sent?.serverPort === metadata.serverPort &&
      sent?.wireguardEnrollmentToken === code);
    console.log('CI_VPN_STAGE client_submitted_scanned_invitation_and_endpoint');

    begin('enrollment');
    let evidence = '';
    const device = await poll(async () => {
      const items = await json(server.request, serverBase + '/api/wireguard/enrollments');
      const entry = items?.find(x => x.id === inviteId);
      const current = await json(client.request, clientBase + '/api/status');
      const error = String(current?.lastError || '');
      const reason = !error ? 'none' : /in use|access is denied|sharing violation|rename|保存/i.test(error)
        ? 'storage' : /enrollment|邀请码/i.test(error) ? 'invitation'
          : /timeout|deadline/i.test(error) ? 'timeout' : /EOF|closed/i.test(error) ? 'connection' : 'other';
      if (reason !== 'none') console.log('CI_VPN_DIAGNOSTIC registration=' + reason);
      // Avoid racing a Windows atomic rename by opening the file only after enrollment.
      if (!current?.enrolled || !entry?.usedAt) return null;
      const state = JSON.parse(await readFile(clientConf, 'utf8'));
      const newEvidence = [
        Number(!!entry?.usedAt), Number(!!state.wireguardDeviceToken),
        Number(!!state.wireguardEnrollmentToken), Number(state.wireguardDeviceId === deviceId),
        Number(state.wireguardEndpoint === metadata.wireguardEndpoint),
        Number(state.wireguardServerFingerprint === code.split('.')[1].toLowerCase()),
      ].join(',');
      if (newEvidence !== evidence) {
        evidence = newEvidence;
        console.log('CI_VPN_DIAGNOSTIC used,credential,invitation,device,endpoint,tls=' + evidence);
      }
      if (!entry?.usedAt || !state.wireguardDeviceToken || state.wireguardEnrollmentToken ||
          state.wireguardDeviceId !== deviceId || !state.wireguardServerKey ||
          state.wireguardEndpoint !== metadata.wireguardEndpoint ||
          state.wireguardServerFingerprint !== code.split('.')[1].toLowerCase() ||
          !state.wireguardAddress4 || !state.wireguardAllowedIps?.length || state.token) return null;
      const devices = await json(server.request, serverBase + '/api/wireguard/devices');
      return devices?.find(x => x.ID === deviceId && x.PublicKey && x.Enabled && !x.RevokedAt);
    });
    consumed = true;
    need((await stat(key)).size > 0);
    console.log('CI_VPN_STAGE invitation_consumed_registration_and_persistence');

    begin('wireguard_handshake');
    const serverPeer = (field) => wsl(distro, 'wg', 'show', 'wg-tunnel-srv', field)
      .trim().split('\n').map(row => row.trim().split(/\s+/))
      .find(parts => parts[0] === device.PublicKey);
    let handshakeEvidence = '';
    const clientState = await poll(async () => {
      const status = await json(client.request, clientBase + '/api/wireguard/status');
      if (!status) return null;
      const reasonText = String(status.lastError || '').toLowerCase();
      const reasons = [
        [/access is denied|permission|administrator|管理员/, 'permissions'],
        [/wintun|create native tun/, 'wintun'],
        [/native wireguard addresses|assign ipv[46] address/, 'native_address'],
        [/native wireguard routes|native windows .*route/, 'native_route'],
        [/application proxy route/, 'app_route'],
        [/listen socks5|listen http connect|无法监听/, 'proxy_listener'],
        [/用户态|netstack/, 'userspace'],
        [/探测地址暂不可达/, 'probe_route'],
        [/首次握手超时/, 'handshake_timeout'],
        [/peer stat|读取 wireguard 握手状态失败/, 'stats'],
        [/configure native wireguard device|start native wireguard device/, 'native_engine'],
      ];
      const reason = reasons.find(([pattern]) => pattern.test(reasonText))?.[1] ||
        (reasonText ? 'other' : 'none');
      const peer = serverPeer('latest-handshakes');
      const endpoint = serverPeer('endpoints');
      const state = ['connected','disconnected','connecting','pending','error'].includes(status.state)
        ? status.state : 'other';
      const evidence = [
        state, reason, Number(status.hasHandshake === true),
        Number(status.publicKey === device.PublicKey), Number(!!peer),
        Number(Number(peer?.[1]) > 0), Number(!!endpoint?.[1] && endpoint[1] !== '(none)'),
      ].join(',');
      if (evidence !== handshakeEvidence) {
        handshakeEvidence = evidence;
        console.log('CI_VPN_DIAGNOSTIC state,reason,client_handshake,key_match,server_peer,server_handshake,server_endpoint=' + evidence);
      }
      if (state !== 'connected' || status.hasHandshake !== true ||
          status.publicKey !== device.PublicKey || status.mode !== 'app-proxy') return null;
      return status;
    });
    const serverHandshake = wsl(distro, 'wg', 'show', 'wg-tunnel-srv', 'latest-handshakes')
      .trim().split('\n').map(s => s.trim().split(/\s+/))
      .find(parts => parts[0] === device.PublicKey);
    need(Number(serverHandshake?.[1]) > 0 && clientState.lastHandshake);
    console.log('CI_VPN_STAGE wireguard_both_sides_handshake');

    network.checkApp(clientState);

    const target = 'http://198.18.77.2:18080/echo';
    const baseCurl = ['-q', '--silent', '--show-error', '--fail', '--connect-timeout', '3', '--max-time', '7'];
    const curl = (args, url = target) => spawnSync('curl.exe', [...baseCurl, ...args, url], {
      encoding: 'utf8', timeout: 8500, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    });
    begin('direct_negative_control');
    const direct = curl(['--noproxy', '*', '--data-binary', 'direct-probe']);
    need(!direct.error && [7, 28].includes(direct.status));
    console.log('CI_VPN_STAGE negative_control_direct_unreachable');

    const counters = () => {
      const row = wsl(distro, 'wg', 'show', 'wg-tunnel-srv', 'transfer')
        .trim().split('\n').map(s => s.trim().split(/\s+/))
        .find(parts => parts[0] === device.PublicKey);
      need(row?.length === 3);
      return { rx: Number(row[1]), tx: Number(row[2]) };
    };
    const protocols = [
      ['socks5', 'socks5h://127.0.0.1:10808', []],
      ['http_connect', 'http://127.0.0.1:10809', ['--proxytunnel']],
    ];
    const web = {
      begin, need, poll, client, server, browser, curl, counters, protocols, runDir, network,
      linux: (...args) => wsl(distro, ...args),
      status: () => json(client.request, clientBase + '/api/wireguard/status'),
    };
    if (['web', 'global'].includes(process.env.VPN_PROFILE)) {
      await verifyWeb(web);
      return;
    }
    // Plain HTTP uses the same mixed port as SOCKS5. The other listener still tests CONNECT.
    protocols.push(['http_forward', 'http://127.0.0.1:10808', []]);
    async function verifyProxies() {
      const failures = [];
      for (const [name, proxy, flags] of protocols) {
        begin(name);
        let step = 'initial_counters';
        try {
          const oldServer = counters();
          const oldClient = await json(client.request, clientBase + '/api/wireguard/status');
          need(oldClient?.hasHandshake);
          const payload = randomBytes(2048).toString('hex');
          step = 'curl_request';
          const response = curl(['--noproxy', '', '--proxy', proxy, ...flags, '--data-binary', payload]);
          const code = Number.isInteger(response.status) ? response.status : (response.error?.code === 'ETIMEDOUT' ? 124 : 125);
          if (code !== 0) {
            const stderr = String(response.stderr || '');
            const socksReply = Number(stderr.match(/SOCKS5 connection[^\n]*\(([1-8])\)/i)?.[1] || 0);
            const proxyHTTP = Number(stderr.match(/CONNECT tunnel failed, response ([1-5]\d\d)/i)?.[1] || 0);
            let delta = [-1, -1];
            try {
              const next = counters();
              delta = [Math.max(0, next.rx - oldServer.rx), Math.max(0, next.tx - oldServer.tx)];
            } catch (_) {}
            console.log('CI_VPN_DIAGNOSTIC ' + name + '_curl,socks_reply,http_status,server_rx,server_tx=' +
              [code, socksReply, proxyHTTP, ...delta.map(n => n < 0 ? 'unknown' : n)].join(','));
            try {
              const events = wsl(distro, 'cat', runDir + '/exit.events').trim().split('\n');
              console.log('CI_VPN_DIAGNOSTIC exit_headers,exit_payloads,exit_replies=' +
                ['headers', 'payload', 'reply'].map(label => events.filter(event => event.trim() === label).length).join(','));
            } catch (_) {}
            throw new Error('proxy request failed');
          }
          step = 'echo_payload_and_linux_source';
          const echo = JSON.parse(response.stdout);
          if (echo.payload !== payload || echo.source !== '198.18.77.1') {
            console.log('CI_VPN_DIAGNOSTIC ' + name + '_payload_matches,linux_source_matches=' +
              [Number(echo.payload === payload), Number(echo.source === '198.18.77.1')].join(','));
            throw new Error('unexpected echo');
          }
          step = 'transfer_counters';
          const delta = await poll(async () => {
            const s = counters();
            const c = await json(client.request, clientBase + '/api/wireguard/status');
            if (!c?.hasHandshake) return null;
            const diff = [s.rx-oldServer.rx, s.tx-oldServer.tx,
              c.receiveBytes-oldClient.receiveBytes, c.transmitBytes-oldClient.transmitBytes];
            return diff.every(d => d >= payload.length) ? diff : null;
          }, 6000);
          console.log('CI_VPN_STAGE ' + name + ' linux_snat_verified byte_deltas=' + delta.join(','));
        } catch (_) {
          failures.push(name + '_' + step);
          console.error('CI_VPN_FAILURE stage=' + name + '_' + step);
        }
      }
      if (failures.length !== 0) {
        stage = 'application_proxy_acceptance';
        throw new Error('one or more required proxy checks failed');
      }
    }
    await verifyProxies();
    console.log('CI_VPN_STAGE core_proxies_verified');

    // 隔离环境中主 DNS 丢包，备用 DNS 指向测试区。只读取两条规则的包计数。
    const dnsCounts = () => {
      const { nftables } = JSON.parse(web.linux('/usr/sbin/nft', '-j', 'list', 'chain', 'inet', 'tunnel_ci_dns', 'failover'));
      const counts = nftables.filter(item => item.rule)
        .map(({ rule }) => rule.expr.find(expr => expr.counter)?.counter.packets);
      need(counts.length === 2 && counts.every(Number.isSafeInteger));
      return counts;
    };
    let [primary, backup] = dnsCounts();
    for (const [name, proxy, flags] of protocols) {
      begin('dns_' + name);
      const hostname = name + '.tunnel-ci.test';
      const payload = randomBytes(128).toString('hex');
      const started = Date.now();
      const response = curl(['--noproxy', '', '--proxy', proxy, ...flags, '--data-binary', payload],
        'http://' + hostname + ':18080/echo');
      const elapsed = Date.now() - started;
      const [dropped, answered] = dnsCounts();
      console.log('CI_VPN_DIAGNOSTIC ' + name + '_dns_drop,backup,http_ms=' +
        [dropped - primary, answered - backup, elapsed].join(','));
      need(answered > backup && (name === 'socks5' ? dropped > primary : dropped === primary));
      [primary, backup] = [dropped, answered];
      need(response.status === 0);
      const echo = JSON.parse(response.stdout);
      need(echo.payload === payload && echo.source === '198.18.77.1');
      // Do not read or publish the raw resolver log. A matching A query
      // must have reached the controlled resolver from the Linux SNAT IP.
      wsl(distro, 'grep', '-Fq', 'query[A] ' + hostname + ' from 198.18.77.1', runDir + '/resolver.log');
      console.log('CI_VPN_STAGE dns_' + name + '_resolved_over_tunnel');
    }
    console.log('CI_VPN_STAGE dns_failover_and_cooldown_verified');

    await verifyGlobal(web, async () => {
      begin('global_isolated_dns_http');
      const payload = randomBytes(1024).toString('hex');
      const response = curl(['--noproxy', '*', '--data-binary', payload],
        'http://global.tunnel-ci.test:18080/echo');
      need(response.status === 0);
      const echo = JSON.parse(response.stdout);
      need(echo.payload === payload && echo.source === '198.18.77.1');
      wsl(distro, 'grep', '-Fq', 'query[A] global.tunnel-ci.test from 198.18.77.1', runDir + '/resolver.log');
      need(dnsCounts()[1] > backup);
      console.log('CI_VPN_STAGE global_dns_http_and_snat_verified');
    });
    begin('server_stop');
    const preRestart = JSON.parse(await readFile(clientConf, 'utf8'));
    const beforeTime = Number(serverHandshake[1]);
    const listening = port => new Promise(resolve => {
      const socket = net.createConnection({ host: '127.0.0.1', port });
      const finish = result => { socket.destroy(); resolve(result); };
      socket.once('connect', () => finish(true));
      socket.once('error', () => finish(false));
      socket.setTimeout(500, () => finish(null));
    });
    const stoppedProxies = async () => {
      const status = await json(client.request, clientBase + '/api/wireguard/status');
      if (!status || status.state === 'connected') return false;
      const listeners = await Promise.all([10808, 10809].map(listening));
      return listeners.every(value => value === false);
    };

    wsl(distro, 'touch', runDir + '/stop-server');
    await poll(() => {
      wsl(distro, 'test', '-f', runDir + '/server-stopped');
      return true;
    }, 12000);
    console.log('CI_VPN_STAGE linux_server_process_stopped');
    // A transient server outage can leave local proxy listeners open for
    // reconnect. What must stop is traffic; revocation below requires teardown.
    for (const [, proxy, flags] of protocols) {
      const offline = curl(['--noproxy', '', '--proxy', proxy, ...flags, '--max-time', '3',
        '--data-binary', 'server-offline-probe']);
      need(!offline.error && [7, 22, 28, 52, 56, 97].includes(offline.status));
    }
    console.log('CI_VPN_STAGE offline_proxy_traffic_blocked');

    begin('server_restart_reconnect');
    wsl(distro, 'touch', runDir + '/start-server');
    const resumed = await poll(async () => {
      const c = await json(client.request, clientBase + '/api/wireguard/status');
      if (!c?.hasHandshake || c.state !== 'connected' || c.publicKey !== device.PublicKey) return false;
      if (Number(serverPeer('latest-handshakes')?.[1]) > beforeTime) return c;
      // Real proxy traffic drives the retained WireGuard peer to establish a
      // fresh session; do not rescan or manually reconnect the client.
      const [, proxy, flags] = protocols[0];
      curl(['--noproxy', '', '--proxy', proxy, ...flags, '--max-time', '2',
        '--data-binary', 'recovery-probe']);
      return false;
    }, 50000);
    const afterRestart = JSON.parse(await readFile(clientConf, 'utf8'));
    need(afterRestart.wireguardDeviceToken === preRestart.wireguardDeviceToken &&
      afterRestart.wireguardDeviceId === preRestart.wireguardDeviceId && !afterRestart.wireguardEnrollmentToken);
    network.checkApp(resumed);
    begin('restarted_origin_health');
    await poll(() => {
      wsl(distro, 'test', '-f', runDir + '/restarted-healthy');
      return true;
    }, 10000);
    console.log('CI_VPN_STAGE restarted_origin_and_forwarding_healthy');
    let recoveryTrafficOK = false;
    try {
      await verifyProxies();
      recoveryTrafficOK = true;
      console.log('CI_VPN_STAGE automatic_reconnect_with_existing_device_credential');
    } catch (_) {
      console.error('CI_VPN_FAILURE stage=restart_proxy_traffic');
    }

    // Record independent revocation evidence even if restart traffic failed.
    begin('revocation');
    await login(server, serverBase, panel);
    const response = await server.request.delete(serverBase + '/api/wireguard/devices/' + encodeURIComponent(deviceId),
      { timeout: 5000 });
    need(response.status() === 204);
    await poll(stoppedProxies, 15000);
    const remainingPeers = wsl(distro, 'wg', 'show', 'wg-tunnel-srv', 'peers').trim().split(/\s+/);
    need(!remainingPeers.includes(device.PublicKey));
    const devices = await json(server.request, serverBase + '/api/wireguard/devices');
    need(devices?.some(x => x.ID === deviceId && x.RevokedAt));
    console.log('CI_VPN_STAGE device_revoked_peer_removed_proxy_listeners_closed');

    if (!recoveryTrafficOK) {
      stage = 'restart_proxy_traffic';
      throw new Error('recovery traffic failed');
    }

  } finally {
    if (server && inviteId && !consumed) {
      await server.request.delete(serverBase + '/api/wireguard/enrollments/' + encodeURIComponent(inviteId),
        { timeout: 5000 }).catch(() => {});
    }
    if (clientAuthenticated) {
      await client.request.post(clientBase + '/api/quit', { timeout: 5000 }).catch(() => {});
    }
    await browser.close();
  }
}

run().catch(() => {
  // Do not log raw browser, command or response errors; they can contain a fixture secret.
  console.error('CI_VPN_FAILURE stage=' + stage);
  process.exitCode = 1;
});
